# SPDX-License-Identifier: BSD-3-Clause
"""Unprivileged kernel lifecycle tests with simulated cgroup files only."""

from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from process import linux_guardian as guardian, linux_reaper, python_process as process

CLAIM = guardian.Claim("a" * 64, 3, 1, 128 << 20, 12, 5)

JOB = Path(__file__).resolve().parent / "fixtures" / "guardian_session.py"


def fixture(root: Path, owner: int) -> None:
    writes: list[str] = []
    retired: list[guardian.Fence] = []
    saved: list[guardian.Fence] = []

    def record(fd: int, name: str, value: str) -> None:
        assert saved and os.fstat(fd).st_ino == saved[0].inode
        writes.append(name)
        if name == "cgroup.procs":
            assert not (root / "ready").exists()

    def empty(fd: int) -> bool:
        assert os.fstat(fd).st_ino == saved[0].inode
        return not writes or writes[-1] == "cgroup.kill"

    def finish(fence: guardian.Fence) -> None:
        assert not linux_reaper.has_children()
        assert (root / "eof").exists()
        assert not (root / CLAIM.name()).exists()
        retired.append(fence)

    pidfd = guardian.open_pidfd(owner)
    deadline = time.monotonic() + 4
    try:
        with (
            patch.object(guardian, "_jobs", return_value=root),
            patch.object(guardian, "_write", side_effect=record),
            patch.object(guardian, "_empty", side_effect=empty),
            patch.object(
                process,
                "python_argv",
                return_value=[sys.executable, "-IB", str(JOB), str(root)],
            ),
        ):
            try:
                guardian.supervise(
                    1000,
                    CLAIM,
                    pidfd,
                    lambda: deadline,
                    2000,
                    2000,
                    root,
                    ["/unused"],
                    saved.append,
                    finish,
                )
            except TimeoutError:
                assert time.monotonic() < deadline
            else:
                raise AssertionError("dead owner was missed")
        assert saved == retired and len(saved) == 1
        assert writes == [
            "cgroup.kill",
            "cpu.max",
            "memory.max",
            "memory.swap.max",
            "pids.max",
            "cgroup.procs",
            "cgroup.kill",
        ]
        assert not linux_reaper.active()
    finally:
        os.close(pidfd)


class GuardianCapabilityTests(unittest.TestCase):
    def test_waitid_must_confirm_child_retirement(self) -> None:
        with patch.object(os, "waitid", None, create=True):
            with self.assertRaisesRegex(guardian.GroupUnverified, "unavailable"):
                guardian.no_waitable_children()
        with patch.object(os, "waitid", side_effect=ChildProcessError, create=True):
            self.assertTrue(guardian.no_waitable_children())
        with patch.object(os, "waitid", return_value=None, create=True):
            self.assertFalse(guardian.no_waitable_children())


@unittest.skipUnless(sys.platform == "linux", "Linux cgroup v2 guardian")
class GuardianTests(unittest.TestCase):
    def test_owner_crash_pipeline_session_and_parallel_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                process.Popen(
                    [sys.executable, "-IB", "-c", "import time; time.sleep(8)"]
                ) as owner,
                process.Popen(
                    [
                        sys.executable,
                        "-IB",
                        "-c",
                        "import sys; print(input(),flush=True)",
                    ],
                    stdin=process.PIPE,
                    stdout=process.PIPE,
                    text=True,
                ) as sibling,
                process.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        "import runpy,sys,pathlib; runpy.run_path(sys.argv[1])['fixture'](pathlib.Path(sys.argv[2]),int(sys.argv[3]))",
                        str(Path(__file__).resolve()),
                        temp,
                        str(owner.pid),
                    ]
                ) as supervisor,
            ):
                try:
                    end = time.monotonic() + 3
                    while (
                        not (root / "ready").exists()
                        and time.monotonic() < end
                        and supervisor.poll() is None
                    ):
                        time.sleep(0.01)
                    self.assertTrue((root / "ready").exists())
                    owner.kill()
                    owner.wait(timeout=2)
                    self.assertEqual(supervisor.wait(timeout=6), 0)
                    self.assertEqual(
                        sibling.communicate("alive\n", timeout=2)[0], "alive\n"
                    )
                    self.assertEqual(sibling.returncode, 0)
                finally:
                    if owner.poll() is None:
                        owner.terminate()
                    if sibling.poll() is None:
                        sibling.terminate()

    def test_reconciliation_rejects_replaced_generation_and_holds_unknown_waits(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(guardian, "_jobs", return_value=Path(temp)),
        ):
            path = Path(temp) / CLAIM.name()
            path.mkdir()
            kill = path / "cgroup.kill"
            kill.touch()
            (path / "cgroup.events").write_text("populated 0\n")
            info = path.stat()
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            with process.Popen(
                [sys.executable, "-IB", "-c", "import time;time.sleep(0.3)"]
            ) as child:
                ticks = int(
                    Path(f"/proc/{child.pid}/stat")
                    .read_bytes()
                    .rpartition(b") ")[2]
                    .split()[19]
                )
                fence = guardian.Fence(
                    CLAIM, boot, info.st_dev, info.st_ino, child.pid, ticks
                )
                with self.assertRaisesRegex(guardian.GroupUnverified, "still present"):
                    guardian.reconcile(1000, fence)
                child.wait(timeout=2)
            for stale in (
                replace(fence, inode=fence.inode + 1),
                replace(fence, boot="other"),
            ):
                with self.assertRaisesRegex(guardian.GroupUnverified, "stale"):
                    guardian.reconcile(1000, stale)
                self.assertEqual(kill.read_bytes(), b"")
            with self.assertRaisesRegex(guardian.GroupUnverified, "unverified"):
                guardian.reconcile(1000, fence)
            self.assertEqual(kill.read_bytes(), b"1")
            self.assertTrue(path.exists())

            kill.unlink()
            with self.assertRaises(FileNotFoundError):
                guardian.reconcile(1000, fence)
            kill.touch()
            for state in ("", "populated 0\npopulated 1"):
                (path / "cgroup.events").write_text(state)
                with self.assertRaisesRegex(guardian.GroupUnverified, "unknown"):
                    guardian.reconcile(1000, fence)

    def test_expired_lease_prevents_launch(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(guardian, "_jobs", return_value=Path(temp)),
            patch.object(guardian, "_write"),
            patch.object(guardian, "_empty", return_value=True),
            patch.object(process, "Popen") as launch,
        ):
            pidfd = guardian.open_pidfd(os.getpid())
            try:
                with self.assertRaises(TimeoutError):
                    guardian.supervise(
                        1000,
                        CLAIM,
                        pidfd,
                        lambda: 0.0,
                        2000,
                        2000,
                        Path(temp),
                        ["/unused"],
                        lambda f: None,
                        lambda f: None,
                    )
                launch.assert_not_called()
            finally:
                os.close(pidfd)

    def test_no_kill_control_no_child_or_release(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(guardian, "_jobs", return_value=Path(temp)),
            patch.object(guardian, "_empty", return_value=True),
            patch.object(process, "Popen") as launch,
        ):
            pidfd = guardian.open_pidfd(os.getpid())
            saved: list[guardian.Fence] = []
            retired: list[guardian.Fence] = []
            try:
                with self.assertRaises(FileNotFoundError):
                    guardian.supervise(
                        1000,
                        CLAIM,
                        pidfd,
                        lambda: time.monotonic() + 5,
                        2000,
                        2000,
                        Path(temp),
                        ["/unused"],
                        saved.append,
                        retired.append,
                    )
                launch.assert_not_called()
                self.assertEqual(len(saved), 1)
                self.assertFalse(retired)
                self.assertTrue((Path(temp) / CLAIM.name()).is_dir())
            finally:
                os.close(pidfd)

    def test_invalid_caps_and_untrusted_path_rejected(self) -> None:
        for claim in (
            replace(CLAIM, task="../other"),
            replace(CLAIM, generation=0),
            replace(CLAIM, pids=-1),
        ):
            with self.assertRaises(ValueError):
                claim.name()
        with (
            patch.object(os, "geteuid", return_value=1000),
            self.assertRaises(PermissionError),
        ):
            guardian.supervise(
                1000,
                CLAIM,
                -1,
                lambda: 0.0,
                2000,
                2000,
                Path("/"),
                ["/unused"],
                lambda f: None,
                lambda f: None,
            )
