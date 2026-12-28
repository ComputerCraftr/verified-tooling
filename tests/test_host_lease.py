# SPDX-License-Identifier: BSD-3-Clause
"""Temporary-file controls for the host lease."""

import json
import os
from pathlib import Path
import signal
import shutil
import sys
import tempfile
import time
import threading
import unittest
from unittest.mock import patch

from host_lease import LeaseChanged, acquire, create_run_scratch
import python_process as process


@unittest.skipUnless(sys.platform in ("darwin", "linux", "freebsd"), "POSIX lease")
class HostLeaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.lock = self.root / "host.lock"
        self.lock.write_bytes(b"original lock bytes")
        self.receipt = self.root / "owner.json"

    def wait_for(self, path: Path, timeout: float = 5) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), f"timed out waiting for {path.name}")

    def test_private_runtime_identity_and_distinct_scratch(self) -> None:
        with patch(
            "host_lease.runtime.socket.gethostname", return_value="fixture-host"
        ):
            first = create_run_scratch(self.root, "compiler")
            second = create_run_scratch(self.root, "compiler")
            other = create_run_scratch(self.root, "proof")
        self.assertEqual(first.resource_dir, second.resource_dir)
        self.assertNotEqual(first.resource_dir, other.resource_dir)
        self.assertNotEqual(first.run_dir, second.run_dir)
        self.assertEqual(first.owner_receipt, first.resource_dir / "owner.json")
        for path in (first.resource_dir, first.run_dir, second.run_dir, other.run_dir):
            self.assertEqual(path.stat().st_uid, os.getuid())
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            self.assertFalse(path.is_symlink())

    def test_private_runtime_refuses_insecure_paths(self) -> None:
        for name in ("", ".", "../unsafe", "has space", "a/b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                create_run_scratch(self.root, name)
        link = self.root.parent / (self.root.name + "-link")
        link.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaises(ValueError):
                create_run_scratch(link, "compiler")
        finally:
            link.unlink()
        self.root.chmod(0o755)
        try:
            with self.assertRaises(ValueError):
                create_run_scratch(self.root, "compiler")
        finally:
            self.root.chmod(0o700)
        with patch("host_lease.runtime.os.getuid", return_value=-1):
            with self.assertRaises(ValueError):
                create_run_scratch(self.root, "compiler")

    def test_atomic_receipt_failure_preserves_old_bytes(self) -> None:
        self.receipt.write_bytes(b"older")
        with patch("host_lease.lease.os.replace", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                with acquire(self.lock, self.receipt, wait_seconds=2):
                    pass
        self.assertEqual(self.receipt.read_bytes(), b"older")
        self.assertEqual(list(self.root.glob(".lease-receipt-*")), [])
        with acquire(self.lock, self.receipt, wait_seconds=2):
            self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)

    def test_generations_nested_refusal_and_existing_inode(self) -> None:
        before = self.lock.stat()
        with acquire(self.lock, self.receipt, wait_seconds=2) as lease:
            lease.assert_current()
            first = json.loads(self.receipt.read_bytes())
            self.assertEqual(first["state"], "held")
            self.assertEqual(first["pid"], os.getpid())
            self.assertTrue(first["process_start"])
            self.assertEqual(
                (first["lock_device"], first["lock_inode"]),
                (before.st_dev, before.st_ino),
            )
            with self.assertRaisesRegex(RuntimeError, "nested"):
                with acquire(self.lock, self.receipt, wait_seconds=0.1):
                    pass
        self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "released")
        with acquire(self.lock, self.receipt, wait_seconds=2):
            second = json.loads(self.receipt.read_bytes())
            self.assertNotEqual(first["generation"], second["generation"])
            self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertEqual(self.lock.read_bytes(), b"original lock bytes")
        self.assertEqual(self.lock.stat().st_ino, before.st_ino)

    def test_missing_changed_lock_and_changed_receipt_fail_closed(self) -> None:
        absent = self.root / "absent.lock"
        with self.assertRaises(FileNotFoundError):
            with acquire(absent, self.receipt, wait_seconds=0.1):
                pass
        self.assertFalse(absent.exists())
        with self.assertRaises(LeaseChanged):
            with acquire(self.lock, self.receipt, wait_seconds=2):
                self.lock.rename(self.root / "old.lock")
                self.lock.write_bytes(b"replacement")
        with self.assertRaises(LeaseChanged):
            with acquire(self.lock, self.receipt, wait_seconds=2):
                self.receipt.write_text("{}")
        self.assertEqual(self.receipt.read_text(), "{}")

    def test_bad_options_and_symlink_lock_are_refused(self) -> None:
        for value in (0, -1, float("nan"), float("inf"), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                with acquire(self.lock, self.receipt, wait_seconds=value):
                    pass
        with self.assertRaises(ValueError):
            with acquire(self.lock, self.lock, wait_seconds=1):
                pass
        link = self.root / "linked.lock"
        link.symlink_to(self.lock)
        with self.assertRaises(OSError):
            with acquire(link, self.receipt, wait_seconds=1):
                pass
        self.assertEqual(self.lock.read_bytes(), b"original lock bytes")

    def test_lock_replacement_during_child_reaps_before_return(self) -> None:
        ready, finished = (self.root / name for name in ("ready", "finished"))
        child_script = "\n".join(
            (
                "from pathlib import Path",
                "import signal,sys,time",
                "def stop(*_): Path(sys.argv[2]).touch(); raise SystemExit(0)",
                "signal.signal(signal.SIGTERM,stop)",
                "Path(sys.argv[1]).touch()",
                "while True: time.sleep(.02)",
            )
        )

        def replace_lock() -> None:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            if ready.exists():
                self.lock.rename(self.root / "displaced.lock")
                self.lock.write_bytes(b"replacement")

        worker = threading.Thread(target=replace_lock)
        worker.start()
        try:
            with self.assertRaises(LeaseChanged):
                with acquire(self.lock, self.receipt, wait_seconds=2) as lease:
                    lease.run(
                        [
                            sys.executable,
                            "-B",
                            "-c",
                            child_script,
                            str(ready),
                            str(finished),
                        ]
                    )
            self.assertTrue(finished.exists())
        finally:
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())

    def test_other_process_contends_then_acquires(self) -> None:
        ready = self.root / "ready"
        release = self.root / "release"
        worker = "\n".join(
            (
                "from pathlib import Path",
                "from host_lease import acquire",
                "import sys,time",
                "with acquire(Path(sys.argv[1]),Path(sys.argv[2]),wait_seconds=3):",
                " Path(sys.argv[3]).touch()",
                " while not Path(sys.argv[4]).exists(): time.sleep(.01)",
            )
        )
        child = process.Popen(
            process.python_argv(
                "source",
                "-c",
                worker,
                str(self.lock),
                str(self.receipt),
                str(ready),
                str(release),
            ),
            text=True,
            encoding="utf-8",
        )
        try:
            self.wait_for(ready)
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                with acquire(self.lock, self.receipt, wait_seconds=0.15):
                    pass
            self.assertLess(time.monotonic() - start, 2)
            release.touch()
            self.assertEqual(child.wait(timeout=5), 0)
            with acquire(self.lock, self.receipt, wait_seconds=1):
                self.assertEqual(
                    json.loads(self.receipt.read_bytes())["pid"], os.getpid()
                )
        finally:
            release.touch()
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)

    def test_signal_reaps_child_before_releasing_lock(self) -> None:
        ready, received, finished = (
            self.root / n for n in ("ready", "received", "finished")
        )
        script = "\n".join(
            (
                "from pathlib import Path",
                "import signal,sys,time",
                "def stop(*_):",
                " Path(sys.argv[2]).touch()",
                " time.sleep(.7)",
                " Path(sys.argv[3]).touch()",
                " raise SystemExit(0)",
                "signal.signal(signal.SIGTERM,stop)",
                "Path(sys.argv[1]).touch()",
                "while True: time.sleep(.05)",
            )
        )
        worker = "\n".join(
            (
                "from pathlib import Path",
                "from host_lease import acquire",
                "import sys",
                "try:",
                " with acquire(Path(sys.argv[1]),Path(sys.argv[2]),wait_seconds=3) as lease:",
                "  lease.run([sys.executable,'-B','-c',sys.argv[3],*sys.argv[4:]],cleanup_seconds=3)",
                "except InterruptedError: pass",
            )
        )
        child = process.Popen(
            process.python_argv(
                "source",
                "-c",
                worker,
                str(self.lock),
                str(self.receipt),
                script,
                str(ready),
                str(received),
                str(finished),
            ),
            text=True,
            encoding="utf-8",
        )
        try:
            self.wait_for(ready)
            os.kill(child.pid, signal.SIGTERM)
            self.wait_for(received)
            with self.assertRaises(TimeoutError):
                with acquire(self.lock, self.receipt, wait_seconds=0.15):
                    pass
            self.assertFalse(finished.exists())
            self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "held")
            self.assertEqual(child.wait(timeout=5), 0)
            self.assertTrue(finished.exists())
            self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "released")
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)

    def test_gitlink_package_import(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        package = self.root / "verified_tooling"
        package.mkdir()
        shutil.copyfile(repo / "python_process.py", package / "python_process.py")
        shutil.copytree(
            repo / "host_lease",
            package / "host_lease",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        code = "\n".join(
            (
                "import sys",
                "from pathlib import Path",
                "sys.path.insert(0, sys.argv[1])",
                "from verified_tooling.host_lease import acquire",
                "with acquire(Path(sys.argv[2]), Path(sys.argv[3]), wait_seconds=2): print('held')",
            )
        )
        result = process.run(
            process.python_argv(
                "isolated",
                "-c",
                code,
                str(self.root),
                str(self.lock),
                str(self.receipt),
            ),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout.strip(), "held")
        self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "released")

    def test_timeout_reaps_child_before_return(self) -> None:
        with acquire(self.lock, self.receipt, wait_seconds=2) as lease:
            with self.assertRaises(TimeoutError):
                lease.run(
                    [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
                    timeout=0.15,
                )
            self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "held")
        self.assertEqual(json.loads(self.receipt.read_bytes())["state"], "released")


class UnsupportedPlatformTests(unittest.TestCase):
    def test_unsupported_platform_fails_before_creating_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "lock"
            receipt = root / "receipt"
            with patch("host_lease.lease.sys.platform", "unsupported"):
                with self.assertRaises(RuntimeError):
                    with acquire(lock, receipt, wait_seconds=1):
                        pass
                with self.assertRaises(RuntimeError):
                    create_run_scratch(root, "task")
            self.assertEqual(list(root.iterdir()), [])
