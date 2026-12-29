# SPDX-License-Identifier: BSD-3-Clause
"""Disposable authority controls. Never enter a cgroup or sandbox."""

from dataclasses import replace
import hashlib
import os
from pathlib import Path
import platform
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from process import guardian_service as service, linux_guardian


@unittest.skipUnless(
    sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86_64"
)
class ServiceTests(unittest.TestCase):
    def test_fixed_mounts_and_command(self) -> None:
        args = service.sandbox()
        self.assertEqual(args[-2:], ["--", "/bin/entry"])
        self.assertEqual(args.count("--ro-bind"), 2)
        self.assertEqual(args.count("--bind"), 1)
        self.assertEqual(args[args.index("--bind") + 2], "/work")
        for flag in (
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--clearenv",
            "--disable-userns",
        ):
            self.assertIn(flag, args)
        self.assertNotIn(str(Path.home()), args)

    def test_refuse_untrusted_path_and_missing_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alias").symlink_to(root)
            with self.assertRaises(ValueError):
                service.trusted(root / "alias")
            with patch.object(service, "trusted"), patch.object(service, "SLOT", root):
                with self.assertRaisesRegex(ValueError, "durable"):
                    service.check_slot(123, 456)

    def test_snapshot_matches_authorized_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, "trusted"):
            path = Path(tmp) / "request"
            path.write_bytes(b"fixture")
            digest = hashlib.sha256(b"fixture").hexdigest().encode()
            service.verify_input(path, digest)
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                service.verify_input(path, digest)

    def test_owner_generation_and_deadline(self) -> None:
        item = service.Permit(
            "a" * 64,
            1,
            "boot",
            13,
            14,
            "b" * 64,
            time.monotonic_ns() + 10**9,
            "c" * 64,
            "d" * 64,
        )
        packet = b"b" * 64
        item.check(13, 14, packet, "boot")
        for bad in (
            replace(item, generation=0),
            replace(item, task="../"),
            replace(item, owner=14),
            replace(item, ticks=15),
            replace(item, boot="old"),
            replace(item, deadline_ns=1),
        ):
            with self.assertRaises(ValueError):
                bad.check(13, 14, packet, "boot")
        with self.assertRaises(ValueError):
            item.check(13, 14, b"exec", "boot")

    def test_kernel_peer_identity(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b:
            with self.assertRaises(PermissionError):
                service.peer_fd(a, os.getuid() + 1)
            try:
                pid, fd = service.peer_fd(a, os.getuid())
            except OSError as error:
                if error.errno == 92:
                    self.skipTest("SO_PEERPIDFD unavailable")
                raise
            try:
                self.assertEqual(pid, os.getpid())
                self.assertFalse(os.get_inheritable(fd))
                self.assertEqual(
                    os.readlink(f"/proc/self/fd/{fd}"), "anon_inode:[pidfd]"
                )
            finally:
                os.close(fd)

    def test_admission_fence_and_duplicate(self) -> None:
        ticks = int(
            Path("/proc/self/stat").read_bytes().rsplit(b") ", 1)[1].split()[19]
        )
        first = service.Permit(
            "a" * 64,
            1,
            service.BOOT.read_text().strip(),
            os.getpid(),
            ticks,
            "b" * 64,
            time.monotonic_ns() + 10**10,
            "c" * 64,
            "d" * 64,
        )
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "fences"
            store.mkdir()

            def run() -> int:
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with a, b:
                    b.sendall(b"b" * 64)
                    with patch.object(
                        service,
                        "peer_fd",
                        return_value=(
                            os.getpid(),
                            linux_guardian.open_pidfd(os.getpid()),
                        ),
                    ):
                        return service.serve(a, 1000, 2000, 2000, 64)

            with (
                patch.object(service, "STATE", Path(tmp)),
                patch.object(service, "permit", return_value=first) as permit,
                patch.object(service, "check_slot"),
                patch.object(service, "verify_input"),
                patch.object(service, "verify_seal"),
                patch.object(linux_guardian, "supervise", return_value=17) as supervise,
            ):
                self.assertEqual(run(), 17)
                self.assertTrue((store / "active").is_file())
                self.assertEqual(supervise.call_args.args[1].timeout, 680)
                deadline = supervise.call_args.args[3]
                self.assertGreater(deadline(), time.monotonic())
                permit.return_value = replace(first, generation=2)
                with self.assertRaises(ValueError):
                    deadline()
                with self.assertRaises(FileExistsError):
                    run()
                permit.return_value = first
                with self.assertRaisesRegex(ValueError, "already admitted"):
                    run()
                supervise.assert_called_once()
