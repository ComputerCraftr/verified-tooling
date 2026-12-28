# SPDX-License-Identifier: BSD-3-Clause
"""Exercise native launchers against the real shared scheduler."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from typing import ClassVar, cast

from host_lease.platforms import supported


@unittest.skipUnless(supported(sys.platform), "scheduler requires POSIX")
class NativeSchedulerClients(unittest.TestCase):
    checkout: ClassVar[Path]
    donor: ClassVar[Path]
    binaries: ClassVar[tempfile.TemporaryDirectory[str]]
    rust: ClassVar[Path]
    cpp: ClassVar[Path]
    env: ClassVar[dict[str, str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.checkout = Path(__file__).resolve().parents[2]
        cls.donor = Path(
            os.environ.get("VERIFIED_TOOLING_TEST_DONOR_ROOT", str(cls.checkout))
        ).resolve()
        if not (cls.donor / "host_lease/scheduler.py").is_file():
            raise RuntimeError(
                "real host_lease.scheduler is required; set VERIFIED_TOOLING_TEST_DONOR_ROOT"
            )
        if shutil.which("rustc") is None or shutil.which("c++") is None:
            raise unittest.SkipTest("both Rust and C++ compilers are required")
        cls.binaries = tempfile.TemporaryDirectory(prefix="lease-client-build-")
        out = Path(cls.binaries.name)
        cls.rust, cls.cpp = out / "lease-rust", out / "lease-cpp"
        for command in (
            [
                "rustc",
                "--edition=2021",
                "-D",
                "warnings",
                str(cls.checkout / "clients/rust/main.rs"),
                "-o",
                str(cls.rust),
            ],
            [
                "c++",
                "-std=c++17",
                "-Wall",
                "-Wextra",
                "-Werror",
                str(cls.checkout / "clients/cpp/main.cpp"),
                "-o",
                str(cls.cpp),
            ],
        ):
            subprocess.run(command, check=True, timeout=60)
        cls.env = os.environ.copy()
        cls.env["VERIFIED_TOOLING_PYTHON"] = sys.executable
        cls.env["VERIFIED_TOOLING_SCHEDULER_MODULE"] = "host_lease.scheduler"
        cls.env["PYTHONPATH"] = (
            str(cls.donor) + os.pathsep + cls.env.get("PYTHONPATH", "")
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.binaries.cleanup()

    def test_malformed_requests_match_real_scheduler(self) -> None:
        for payload in (b"{", b'{"schema":"unsupported"}'):
            direct = subprocess.run(
                [sys.executable, "-m", "host_lease.scheduler"],
                input=payload,
                capture_output=True,
                env=self.env,
                cwd=self.donor,
                timeout=10,
            )
            self.assertNotEqual(direct.returncode, 0)
            expected: object = json.loads(direct.stdout)
            self.assertIsInstance(expected, dict)
            for binary in (self.rust, self.cpp):
                with self.subTest(binary=binary.name, payload=payload):
                    actual = subprocess.run(
                        [str(binary)],
                        input=payload,
                        capture_output=True,
                        env=self.env,
                        cwd=self.donor,
                        timeout=10,
                    )
                    self.assertEqual(actual.returncode, direct.returncode)
                    self.assertEqual(json.loads(actual.stdout), expected)

    def test_unrecognized_module_is_refused_before_launch(self) -> None:
        env = self.env | {"VERIFIED_TOOLING_SCHEDULER_MODULE": "not-an-approved-module"}
        for binary in (self.rust, self.cpp):
            with self.subTest(binary=binary.name):
                result = subprocess.run(
                    [str(binary)], input=b"{}", capture_output=True, env=env, timeout=10
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"unsupported host-lease scheduler module", result.stderr)

    def test_child_failure_is_reported_and_propagated(self) -> None:
        for binary in (self.rust, self.cpp):
            with (
                self.subTest(binary=binary.name),
                tempfile.TemporaryDirectory(
                    prefix="lease-client-failure-"
                ) as temporary,
            ):
                root = Path(temporary).resolve()
                target = root / "target"
                target.mkdir()
                request = self._request(
                    root,
                    target,
                    root / "entered",
                    root / "active",
                    root / "release",
                    False,
                )
                request["command"] = [sys.executable, "-c", "raise SystemExit(7)"]
                proc = self._start(binary, request)
                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 7, stderr.decode(errors="replace"))
                receipt: object = json.loads(stdout)
                self.assertIsInstance(receipt, dict)
                item = cast(dict[str, object], receipt)
                self.assertEqual(item.get("status"), "failed")
                self.assertEqual(item.get("exit_code"), 7)

    def _request(
        self,
        root: Path,
        target: Path,
        entered: Path,
        active: Path,
        release: Path,
        wait: bool,
    ) -> dict[str, object]:
        child = "\n".join(
            (
                "import os,sys,time",
                "from pathlib import Path",
                "entered,active,release=map(Path,sys.argv[1:4])",
                "fd=os.open(active,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)",
                "os.close(fd)",
                "entered.touch()",
                "print('child-output',flush=True)",
                "deadline=time.monotonic()+20",
                "while sys.argv[4]=='wait' and not release.exists() and time.monotonic()<deadline: time.sleep(.01)",
                "expired=sys.argv[4]=='wait' and not release.exists()",
                "active.unlink()",
                "raise SystemExit(8 if expired else 0)",
            )
        )
        profile = root / "host profile.json"
        if not profile.exists():
            profile.write_text(
                json.dumps(
                    {
                        "schema": "verified-tooling-host-profile-v1",
                        "legacy_lock": None,
                        "limits": {
                            "max_parallel": 1,
                            "cpu_units": 1,
                            "memory_bytes": 0,
                            "disk_bytes": 0,
                            "min_free_memory_bytes": 0,
                            "min_free_disk_bytes": 0,
                            "max_load_milli": 0,
                        },
                    }
                )
            )
            profile.chmod(0o600)
        return {
            "schema": "verified-tooling-profile-job-v1",
            "profile": str(profile),
            "source": "fixture:two-native-clients",
            "scope": entered.name,
            "toolchain": sys.version,
            "features": [],
            "request": {
                "cpu_units": 1,
                "memory_bytes": 0,
                "disk_bytes": 0,
                "resources": ["target:" + str(target)],
                "wait_seconds": 15,
                "timeout_seconds": 25,
            },
            "command": [
                sys.executable,
                "-c",
                child,
                str(entered),
                str(active),
                str(release),
                "wait" if wait else "pass",
            ],
        }

    def _start(
        self, binary: Path, request: dict[str, object]
    ) -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(
            [str(binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            cwd=self.donor,
        )
        self.assertIsNotNone(proc.stdin)
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(request).encode())
        proc.stdin.close()
        proc.stdin = None
        return proc

    def _wait_path(self, path: Path, proc: subprocess.Popen[bytes]) -> None:
        deadline = time.monotonic() + 12
        while (
            not path.is_file() and proc.poll() is None and time.monotonic() < deadline
        ):
            time.sleep(0.02)
        self.assertTrue(path.is_file(), f"scheduler failed to enter: {proc.poll()}")

    @staticmethod
    def _queue_phases(path: Path) -> set[object]:
        try:
            state: object = json.loads(path.read_bytes())
        except (OSError, ValueError):
            return set()
        if not isinstance(state, dict):
            return set()
        entries = cast(dict[str, object], state).get("entries")
        if not isinstance(entries, list):
            return set()
        return {
            cast(dict[str, object], item).get("phase")
            for item in cast(list[object], entries)
            if isinstance(item, dict)
        }

    def _wait_queued(self, root: Path, proc: subprocess.Popen[bytes]) -> None:
        deadline = time.monotonic() + 12
        while proc.poll() is None and time.monotonic() < deadline:
            if any(
                {"running", "waiting"} <= self._queue_phases(path)
                for path in root.rglob("state.json")
            ):
                return
            time.sleep(0.02)
        self.fail(f"second client never queued behind first: {proc.poll()}")

    @staticmethod
    def _close_process(proc: subprocess.Popen[bytes]) -> None:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=10)

    def test_rust_and_cpp_contend_in_both_orders(self) -> None:
        for first, second in ((self.rust, self.cpp), (self.cpp, self.rust)):
            with (
                self.subTest(first=first.name),
                tempfile.TemporaryDirectory(prefix="lease-client-run-") as temporary,
            ):
                root = Path(temporary).resolve()
                target = root / "target"
                target.mkdir()
                active, release = root / "active", root / "release"
                entered1, entered2 = root / "first", root / "second"
                processes: list[subprocess.Popen[bytes]] = []
                try:
                    one = self._start(
                        first,
                        self._request(root, target, entered1, active, release, True),
                    )
                    processes.append(one)
                    self._wait_path(entered1, one)
                    two = self._start(
                        second,
                        self._request(root, target, entered2, active, release, False),
                    )
                    processes.append(two)
                    self._wait_queued(root, two)
                    self.assertFalse(entered2.exists())
                    self.assertIsNone(one.poll())
                    release.touch()
                    for proc in processes:
                        stdout, stderr = proc.communicate(timeout=30)
                        self.assertEqual(
                            proc.returncode, 0, stderr.decode(errors="replace")
                        )
                        receipt: object = json.loads(stdout)
                        self.assertIsInstance(receipt, dict)
                        item = cast(dict[str, object], receipt)
                        self.assertEqual(
                            item.get("schema"), "verified-tooling-scheduler-receipt-v1"
                        )
                        self.assertEqual(item.get("status"), "passed")
                        self.assertEqual(item.get("exit_code"), 0)
                        self.assertIn(b"child-output", stderr)
                    self.assertTrue(entered2.is_file())
                    self.assertFalse(active.exists())
                finally:
                    release.touch()
                    for proc in processes:
                        self._close_process(proc)

    @unittest.skipUnless(os.name == "posix", "requires POSIX signal semantics")
    def test_queued_client_cancellation_does_not_start_child(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lease-client-cancel-") as temporary:
            root = Path(temporary).resolve()
            target = root / "target"
            target.mkdir()
            active, release = root / "active", root / "release"
            first, second = root / "first", root / "second"
            one = self._start(
                self.rust, self._request(root, target, first, active, release, True)
            )
            two: subprocess.Popen[bytes] | None = None
            try:
                self._wait_path(first, one)
                two = self._start(
                    self.cpp,
                    self._request(root, target, second, active, release, False),
                )
                self._wait_queued(root, two)
                two.send_signal(signal.SIGTERM)
                stdout, stderr = two.communicate(timeout=10)
                self.assertEqual(
                    two.returncode,
                    128 + signal.SIGTERM,
                    stderr.decode(errors="replace"),
                )
                receipt: object = json.loads(stdout)
                self.assertIsInstance(receipt, dict)
                self.assertEqual(
                    cast(dict[str, object], receipt).get("status"), "interrupted"
                )
                self.assertFalse(second.exists())
                release.touch()
                _, first_error = one.communicate(timeout=30)
                self.assertEqual(
                    one.returncode, 0, first_error.decode(errors="replace")
                )
            finally:
                release.touch()
                for proc in (one, two):
                    if proc is not None:
                        self._close_process(proc)


if __name__ == "__main__":
    unittest.main()
