# SPDX-License-Identifier: BSD-3-Clause
"""Real-process scheduler controls with only private temporary locks."""

from collections.abc import Callable
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, cast
from unittest.mock import patch

from host_lease import scheduler
from host_lease.platforms import supported
from process import python_process as process


@unittest.skipUnless(
    supported(sys.platform),
    "POSIX scheduler",
)
class SchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def payload(
        self,
        *,
        parallel: int = 1,
        resource: str = "target:/fixture/a",
        wait: float = 2,
        command: list[str] | None = None,
    ) -> dict[str, object]:
        return {
            "schema": "verified-tooling-scheduler-request-v1",
            "runtime_root": str(self.root),
            "limits": {
                "max_parallel": parallel,
                "cpu_units": 8,
                "memory_bytes": 1024**3,
                "disk_bytes": 1024**3,
                "min_free_memory_bytes": 0,
                "min_free_disk_bytes": 0,
                "max_load_milli": 0,
            },
            "request": {
                "cpu_units": 1,
                "memory_bytes": 1,
                "disk_bytes": 1,
                "resources": [resource],
                "wait_seconds": wait,
                "timeout_seconds": 10,
            },
            "command": command or [sys.executable, "-B", "-c", "pass"],
        }

    def command(self, name: str) -> list[str]:
        ready, release, done = (
            self.root / f"{name}-{n}" for n in ("ready", "release", "done")
        )
        code = "\n".join(
            (
                "from pathlib import Path",
                "import sys,time",
                "Path(sys.argv[1]).touch()",
                "while not Path(sys.argv[2]).exists(): time.sleep(.01)",
                "Path(sys.argv[3]).touch()",
            )
        )
        return [sys.executable, "-B", "-c", code, str(ready), str(release), str(done)]

    def wait_for(self, path: Path, timeout: float = 6) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), f"timed out waiting for {path.name}")

    def start(
        self,
        payload: dict[str, object],
        *,
        simulated_parallel: bool = False,
        restrict_affinity: bool = False,
    ) -> subprocess.Popen[str]:
        if restrict_affinity:
            code = (
                "import os; from host_lease import scheduler; "
                "os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2]); "
                "assert len(os.sched_getaffinity(0))==2; scheduler.main()"
            )
            argv = process.python_argv("source", "-c", code)
        elif simulated_parallel:
            # Simulate only the admission policy. Keep native process supervision
            # and kernel identity intact on macOS and FreeBSD.
            code = (
                "from types import SimpleNamespace; "
                "from host_lease import scheduler as s, scheduler_request as request; "
                "request.sys=SimpleNamespace(platform='linux'); "
                "s._available=lambda _: (8, 1<<40, 1<<40, 0.0); s.main()"
            )
            argv = process.python_argv("source", "-c", code)
        else:
            argv = process.python_argv("source", "-m", "host_lease.scheduler")
        child = process.Popen(
            argv,
            stdin=process.PIPE,
            stdout=process.PIPE,
            stderr=process.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.addCleanup(self.close_child, child)
        self.assertIsNotNone(child.stdin)
        assert child.stdin is not None
        child.stdin.write(json.dumps(payload))
        child.stdin.close()
        return child

    @staticmethod
    def close_child(child: subprocess.Popen[str]) -> None:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def finish(self, child: subprocess.Popen[str]) -> tuple[int, dict[str, Any]]:
        code = child.wait(timeout=20)
        assert child.stdout is not None and child.stderr is not None
        output, error = child.stdout.read(), child.stderr.read()
        child.stdout.close()
        child.stderr.close()
        self.assertTrue(output, error)
        return code, cast(dict[str, Any], json.loads(output))

    def state(self) -> dict[str, Any]:
        paths = list(self.root.glob("host-*/state.json"))
        self.assertEqual(len(paths), 1)
        return cast(dict[str, Any], json.loads(paths[0].read_bytes()))

    @unittest.skipUnless(sys.platform == "linux", "native Linux affinity")
    def test_native_linux_restricted_executor(self) -> None:
        for units, expected in [(3, "timeout"), (1, "passed")]:
            payload = self.payload(wait=0.35)
            cast(dict[str, object], payload["request"])["cpu_units"] = units
            code, result = self.finish(self.start(payload, restrict_affinity=True))
            self.assertEqual((code, result["status"]), (int(units == 3), expected))
            self.assertEqual(self.state()["entries"], [])

    @unittest.skipUnless(sys.platform == "linux", "native Linux output mount")
    def test_native_linux_target_mount(self) -> None:
        # Exercise the actual mount with a read-only capacity probe. No large allocation.
        target = Path("/dev/shm")
        self.assertNotEqual(target.stat().st_dev, self.root.stat().st_dev)
        free = shutil.disk_usage(target).free
        payload = self.payload(resource=f"target:{target}/unused", wait=0.35)
        cast(dict[str, object], payload["limits"])["disk_bytes"] = free + (1 << 30)
        cast(dict[str, object], payload["request"])["disk_bytes"] = free + (1 << 29)
        code, result = self.finish(self.start(payload))
        self.assertEqual((code, result["status"]), (1, "timeout"))
        self.assertEqual(self.state()["entries"], [])

    def test_unsettled_retirement_blocks_launch_but_allows_existing_release(
        self,
    ) -> None:
        running = self.start(self.payload(command=self.command("owner")))
        self.wait_for(self.root / "owner-ready")
        (directory,) = self.root.glob("host-*/state.json")
        intent = directory.parent / "cache-retirement-active.json"
        intent.touch()
        (self.root / "owner-release").touch()
        self.assertEqual(self.finish(running)[1]["status"], "passed")
        for broken_link in (False, True):
            if broken_link:
                intent.unlink()
                intent.symlink_to("missing")
            code, result = self.finish(
                self.start(self.payload(command=self.command("blocked")))
            )
            self.assertEqual((code, result["status"]), (1, "error"))
            self.assertIn("unresolved cache retirement", result["error"])
            self.assertFalse((self.root / "blocked-ready").exists())
            self.assertEqual(self.state()["entries"], [])
        intent.unlink()
        self.assertEqual(self.finish(self.start(self.payload()))[1]["status"], "passed")

    def test_one_slot_actual_contention_timeout(self) -> None:
        first = self.start(self.payload(command=self.command("one")))
        try:
            self.wait_for(self.root / "one-ready")
            second = self.start(self.payload(wait=0.2))
            code, result = self.finish(second)
            self.assertEqual(code, 1)
            self.assertEqual(result["status"], "timeout")
            self.assertEqual(len(self.state()["entries"]), 1)
            (self.root / "one-release").touch()
            code, result = self.finish(first)
            self.assertEqual((code, result["status"]), (0, "passed"))
            self.assertTrue((self.root / "one-done").exists())
            self.assertEqual(self.state()["entries"], [])
        finally:
            (self.root / "one-release").touch()
            if first.poll() is None:
                first.terminate()
                first.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "darwin", "macOS one-slot policy")
    def test_macos_idle_headroom_keeps_old_ticket(self) -> None:
        def request(memory: int) -> dict[str, object]:
            payload = self.payload(wait=8)
            cast(dict[str, object], payload["limits"])["memory_bytes"] = 1 << 60
            cast(dict[str, object], payload["request"])["memory_bytes"] = memory
            return payload

        older = self.start(request(1 << 60))
        try:
            deadline = time.monotonic() + 4
            while (
                not list(self.root.glob("host-*/state.json"))
                or not self.state()["entries"]
            ):
                if time.monotonic() >= deadline:
                    self.fail("older job never entered the queue")
                time.sleep(0.02)
            first = self.state()["entries"][0]
            self.assertEqual(first["scratch"], "")
            code, result = self.finish(self.start(request(1)))
            self.assertEqual((code, result["status"]), (0, "passed"))
            self.assertEqual(self.state()["entries"], [first])
        finally:
            if older.poll() is None:
                older.terminate()
                older.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "darwin", "macOS one-slot policy")
    def test_macos_rejects_multiple_slots(self) -> None:
        with self.assertRaises(ValueError):
            scheduler.run_request(self.payload(parallel=2))

    @unittest.skipUnless(
        sys.platform == "linux" and (os.cpu_count() or 0) >= 2,
        "native Linux parallel capacity",
    )
    def test_native_linux_two_overlap_and_third_times_out(self) -> None:
        first = self.start(
            self.payload(
                parallel=2,
                resource="target:/fixture/a",
                command=self.command("native-one"),
            )
        )
        second = None
        try:
            self.wait_for(self.root / "native-one-ready")
            second = self.start(
                self.payload(
                    parallel=2,
                    resource="target:/fixture/b",
                    command=self.command("native-two"),
                )
            )
            self.wait_for(self.root / "native-two-ready")
            self.assertFalse((self.root / "native-one-done").exists())
            third = self.start(
                self.payload(parallel=2, resource="target:/fixture/c", wait=0.3)
            )
            self.assertEqual(self.finish(third)[1]["status"], "timeout")
            self.assertEqual(len(self.state()["entries"]), 2)
            (self.root / "native-one-release").touch()
            (self.root / "native-two-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")
            self.assertEqual(self.finish(second)[1]["status"], "passed")
        finally:
            (self.root / "native-one-release").touch()
            (self.root / "native-two-release").touch()
            for child in (first, second):
                if child is not None and child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)

    def test_two_overlap_third_times_out_and_resource_conflict(self) -> None:
        first = self.start(
            self.payload(
                parallel=2, resource="target:/fixture/a", command=self.command("one")
            ),
            simulated_parallel=True,
        )
        second = None
        try:
            self.wait_for(self.root / "one-ready")
            conflict = self.start(
                self.payload(parallel=2, resource="prune:/fixture/a/sub", wait=0.2),
                simulated_parallel=True,
            )
            self.assertEqual(self.finish(conflict)[1]["status"], "timeout")
            second = self.start(
                self.payload(
                    parallel=2,
                    resource="target:/fixture/b",
                    command=self.command("two"),
                ),
                simulated_parallel=True,
            )
            self.wait_for(self.root / "two-ready")
            self.assertFalse((self.root / "one-done").exists())
            third = self.start(
                self.payload(parallel=2, resource="target:/fixture/c", wait=0.2),
                simulated_parallel=True,
            )
            self.assertEqual(self.finish(third)[1]["status"], "timeout")
            self.assertEqual(len(self.state()["entries"]), 2)
            (self.root / "one-release").touch()
            (self.root / "two-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")
            self.assertEqual(self.finish(second)[1]["status"], "passed")
            self.assertEqual(self.state()["entries"], [])
        finally:
            (self.root / "one-release").touch()
            (self.root / "two-release").touch()
            for child in (first, second):
                if child is not None and child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)

    def test_fifo_waiters_and_reservations(self) -> None:
        first = self.start(
            self.payload(
                parallel=1, resource="target:/fixture/a", command=self.command("one")
            ),
            simulated_parallel=True,
        )
        second = third = None
        try:
            self.wait_for(self.root / "one-ready")
            second = self.start(
                self.payload(
                    parallel=1,
                    resource="target:/fixture/b",
                    wait=30,
                    command=self.command("two"),
                ),
                simulated_parallel=True,
            )
            deadline = time.monotonic() + 5
            while len(self.state()["entries"]) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(self.state()["entries"]), 2)
            third = self.start(
                self.payload(
                    parallel=1,
                    resource="target:/fixture/c",
                    wait=30,
                    command=self.command("three"),
                ),
                simulated_parallel=True,
            )
            while len(self.state()["entries"]) < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(self.state()["entries"]), 3)
            (self.root / "one-release").touch()
            self.wait_for(self.root / "two-ready", timeout=15)
            self.assertFalse((self.root / "three-ready").exists())
            (self.root / "two-release").touch()
            self.wait_for(self.root / "three-ready", timeout=15)
            (self.root / "three-release").touch()
            for child in (first, second, third):
                self.assertEqual(self.finish(child)[1]["status"], "passed")
            self.assertEqual(self.state()["entries"], [])
        finally:
            for name in ("one", "two", "three"):
                (self.root / f"{name}-release").touch()
            for cleanup_child in (first, second, third):
                if cleanup_child is not None and cleanup_child.poll() is None:
                    cleanup_child.terminate()
                    cleanup_child.wait(timeout=5)

    def test_first_transaction_rejects_replaced_lock_before_state(self) -> None:
        code = "\n".join(
            (
                "import sys,time",
                "from pathlib import Path",
                "from host_lease.scheduler import _transaction",
                "root=Path(sys.argv[1])",
                "with _transaction(root, time.monotonic()+10):",
                "    (root/'held').touch()",
                "    while not (root/'release').exists(): time.sleep(.01)",
            )
        )
        child = process.Popen(
            process.python_argv("source", "-c", code, str(self.root)),
            stdout=process.PIPE,
            stderr=process.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.addCleanup(self.close_child, child)
        try:
            self.wait_for(self.root / "held")
            (self.root / "admission.lock").rename(self.root / "old.lock")
            transaction = getattr(scheduler, "_transaction")
            with self.assertRaisesRegex(scheduler.SchedulerError, "identity changed"):
                with transaction(self.root, time.monotonic() + 1):
                    self.fail("replacement lock was admitted")
        finally:
            (self.root / "release").touch()
        self.assertNotEqual(child.wait(timeout=10), 0)

    def test_profile_clients_share_a_queue_and_cannot_override_limits(self) -> None:
        template = self.payload(command=self.command("shared"))
        config = self.root / "host profile.json"
        config.write_text(
            json.dumps(
                {
                    "schema": "verified-tooling-host-profile-v1",
                    "limits": template["limits"],
                    "legacy_lock": None,
                }
            )
        )
        config.chmod(0o600)
        job: dict[str, object] = {
            "schema": "verified-tooling-profile-job-v1",
            "profile": str(config),
            "request": template["request"],
            "source": "tree:fixed",
            "scope": "native",
            "features": ["release", "neon"],
            "toolchain": "fixture",
            "command": template["command"],
        }
        first = self.start(job)
        try:
            self.wait_for(self.root / "shared-ready")
            other = self.start({**job, "features": ["neon", "release"]})
            self.assertEqual(self.finish(other)[1]["status"], "duplicate")
            linked = self.root / "alias"
            linked.symlink_to(config)
            invalid: list[dict[str, object]] = [
                {"limits": {}},
                {"runtime_root": str(self.root)},
                {"profile": str(linked)},
            ]
            for changes in invalid:
                self.assertEqual(
                    self.finish(self.start({**job, **changes}))[1]["status"], "error"
                )
            config.chmod(0o644)
            self.assertEqual(self.finish(self.start(job))[1]["status"], "error")
            self.assertEqual(len(list(self.root.glob("host-*/run-*"))), 1)
        finally:
            (self.root / "shared-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")

    def test_fair_shard_duplicate_and_profile_refusal(self) -> None:
        payload = self.payload(command=self.command("fair"))
        payload["schema"] = "verified-tooling-scheduler-request-v2"
        payload["shard"] = {
            "source": "commit:abc",
            "scope": "proof",
            "toolchain": "rust:1",
            "host": socket.gethostname(),
            "platform": sys.platform,
            "features": ["a", "b"],
        }
        first = self.start(payload)
        try:
            self.wait_for(self.root / "fair-ready")
            duplicate = self.start(payload)
            code, result = self.finish(duplicate)
            self.assertEqual((code, result["status"]), (1, "duplicate"))
            self.assertEqual(result["scratch"], "")
            self.assertEqual(len(list(self.root.glob("host-*/run-*"))), 1)
            incompatible = self.start(self.payload())
            self.assertEqual(self.finish(incompatible)[1]["status"], "error")
            self.assertEqual(len(self.state()["entries"]), 1)
            (self.root / "fair-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")
        finally:
            (self.root / "fair-release").touch()

    def test_fair_requeue_restores_old_ticket_without_scratch(self) -> None:
        def fair(name: str, wait: float) -> dict[str, object]:
            payload = self.payload(
                resource=f"target:/fixture/{name}",
                wait=wait,
                command=self.command(name),
            )
            payload["schema"] = "verified-tooling-scheduler-request-v2"
            payload["shard"] = {
                "source": name,
                "scope": "test",
                "toolchain": "rust",
                "host": socket.gethostname(),
                "platform": sys.platform,
                "features": [],
            }
            payload["requeue_seconds"] = 20
            return payload

        first = self.start(fair("first", 5))
        third = resumed = None
        try:
            self.wait_for(self.root / "first-ready")
            second_payload = fair("second", 0.2)
            second = self.start(second_payload)
            _, receipt = self.finish(second)
            self.assertEqual(receipt["status"], "requeue")
            self.assertEqual(receipt["scratch"], "")
            forged = dict(second_payload)
            forged["resume_token"] = "0" * 64
            self.assertEqual(self.finish(self.start(forged))[1]["status"], "error")
            self.assertEqual(len(self.state()["entries"]), 2)
            third = self.start(fair("third", 10))
            deadline = time.monotonic() + 5
            while len(self.state()["entries"]) < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(self.state()["entries"]), 3)
            request = cast(dict[str, object], second_payload["request"])
            request["wait_seconds"] = 10
            second_payload["resume_token"] = receipt["resume_token"]
            resumed = self.start(second_payload)
            deadline = time.monotonic() + 5
            while (
                not any(
                    x["phase"] == "waiting" and x["ticket"] == 1
                    for x in self.state()["entries"]
                )
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertTrue(
                any(
                    x["phase"] == "waiting" and x["ticket"] == 1
                    for x in self.state()["entries"]
                )
            )
            (self.root / "first-release").touch()
            self.wait_for(self.root / "second-ready")
            self.assertFalse((self.root / "third-ready").exists())
            (self.root / "second-release").touch()
            self.wait_for(self.root / "third-ready")
            (self.root / "third-release").touch()
            for child in (first, resumed, third):
                self.assertEqual(self.finish(child)[1]["status"], "passed")
        finally:
            for name in ("first", "second", "third"):
                (self.root / f"{name}-release").touch()

    def test_quiescent_legacy_bridge_hold_and_profile_binding(self) -> None:
        from host_lease import legacy_bridge

        lock = self.root / "legacy.lock"
        lock.write_text("fixture")
        lock.chmod(0o644)
        identity = legacy_bridge.identify(str(lock))
        payload = self.payload(command=self.command("bridge"))
        payload["schema"] = "verified-tooling-scheduler-request-v2"
        payload["shard"] = {
            "source": "bridge",
            "scope": "test",
            "toolchain": "rust",
            "host": socket.gethostname(),
            "platform": sys.platform,
            "features": [],
        }
        payload["legacy_lock"] = str(lock)
        first = self.start(payload)
        try:
            self.wait_for(self.root / "bridge-ready")
            with self.assertRaises(scheduler.SchedulerError):
                legacy_bridge.acquire(identity)
            mismatch = dict(payload)
            mismatch.pop("legacy_lock")
            mismatch["shard"] = {
                **cast(dict[str, object], payload["shard"]),
                "source": "other",
            }
            self.assertEqual(self.finish(self.start(mismatch))[1]["status"], "error")
            (self.root / "bridge-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")
            fd = legacy_bridge.acquire(identity)
            os.close(fd)
        finally:
            (self.root / "bridge-release").touch()

    def test_legacy_bridge_changed_inode_keeps_uncertain_ledger(self) -> None:
        lock = self.root / "legacy.lock"
        lock.write_text("first")
        lock.chmod(0o644)
        payload = self.payload(command=self.command("changed"))
        payload["schema"] = "verified-tooling-scheduler-request-v2"
        payload["shard"] = {
            "source": "changed",
            "scope": "test",
            "toolchain": "rust",
            "host": socket.gethostname(),
            "platform": sys.platform,
            "features": [],
        }
        payload["legacy_lock"] = str(lock)
        first = self.start(payload)
        try:
            self.wait_for(self.root / "changed-ready")
            replacement = self.root / "replacement"
            replacement.write_text("second")
            replacement.chmod(0o644)
            os.replace(replacement, lock)
            status, receipt = self.finish(first)
            self.assertEqual((status, receipt["status"]), (1, "unverified"))
            self.assertEqual(self.state()["entries"][0]["phase"], "bridge-uncertain")
        finally:
            (self.root / "changed-release").touch()

    def test_measured_free_is_not_double_charged(self) -> None:
        fits = cast(
            Callable[
                [dict[str, object], list[dict[str, object]], dict[str, object], Path],
                bool,
            ],
            getattr(scheduler, "_fits"),
        )
        limits: dict[str, object] = {
            "max_parallel": 2,
            "cpu_units": 8,
            "memory_bytes": 100,
            "disk_bytes": 100,
            "min_free_memory_bytes": 5,
            "min_free_disk_bytes": 5,
            "max_load_milli": 0,
        }
        incoming: dict[str, object] = {
            "claims": {"cpu_units": 1, "memory_bytes": 20, "disk_bytes": 20},
            "resources": [],
        }
        active: list[dict[str, object]] = [
            {
                "claims": {"cpu_units": 1, "memory_bytes": 70, "disk_bytes": 70},
                "resources": [],
            }
        ]
        with patch("host_lease.scheduler._available", return_value=(8, 30, 30, 0.0)):
            self.assertTrue(fits(incoming, active, limits, self.root))
        with patch("host_lease.scheduler._available", return_value=(8, 24, 30, 0.0)):
            self.assertFalse(fits(incoming, active, limits, self.root))

    def test_replaced_admission_lock_and_changed_limits_fail_closed(self) -> None:
        first = self.start(self.payload())
        self.assertEqual(self.finish(first)[1]["status"], "passed")
        state_path = next(self.root.glob("host-*/state.json"))
        directory = state_path.parent
        lock = directory / "admission.lock"
        lock.rename(directory / "old-admission.lock")
        second = self.start(self.payload())
        code, result = self.finish(second)
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "error")
        self.assertEqual(json.loads(state_path.read_bytes())["entries"], [])

    def test_different_capacity_policy_is_refused(self) -> None:
        first = self.start(self.payload())
        self.assertEqual(self.finish(first)[1]["status"], "passed")
        changed = self.payload()
        limits = cast(dict[str, object], changed["limits"])
        limits["memory_bytes"] = 2048**3
        second = self.start(changed)
        code, result = self.finish(second)
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "error")
        self.assertEqual(self.state()["entries"], [])

    def test_reused_pid_and_unknown_owner_are_fail_closed(self) -> None:
        entry: dict[str, object] = {
            "pid": os.getpid(),
            "start": "definitely-not-this-start",
        }
        owner_state = cast(
            Callable[[dict[str, object]], str], getattr(scheduler, "_owner_state")
        )
        self.assertEqual(owner_state(entry), "dead")
        with patch("host_lease.scheduler._start", side_effect=OSError("unavailable")):
            self.assertEqual(owner_state(entry), "unknown")
        with patch("host_lease.scheduler.os.kill", side_effect=PermissionError):
            self.assertEqual(owner_state(entry), "unknown")

    def test_unknown_launch_window_stays_reserved_after_owner_death(self) -> None:
        code = "import os; import host_lease.scheduler as s; s.groups.run_group=lambda *a,**k: os._exit(91); s.main()"
        child = process.Popen(
            process.python_argv("source", "-c", code),
            stdin=process.PIPE,
            stdout=process.PIPE,
            stderr=process.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert child.stdin is not None
        child.stdin.write(json.dumps(self.payload()))
        child.stdin.close()
        self.assertEqual(child.wait(timeout=5), 91)
        for stream in (child.stdout, child.stderr):
            if stream is not None:
                stream.close()
        entries = self.state()["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["phase"], "launching")
        self.assertIsNone(entries[0]["group"])
        next_child = self.start(self.payload(wait=0.2))
        self.assertEqual(self.finish(next_child)[1]["status"], "timeout")
        self.assertEqual(self.state()["entries"][0]["phase"], "launching")

    def test_forged_completion_receipt_does_not_release_reservation(self) -> None:
        first = self.start(self.payload())
        self.assertEqual(self.finish(first)[1]["status"], "passed")
        state_path = next(self.root.glob("host-*/state.json"))
        state = cast(dict[str, Any], json.loads(state_path.read_bytes()))
        scratch = state_path.parent / "run-forged"
        scratch.mkdir(mode=0o700)
        job, generation = "a" * 32, "b" * 32
        entry: dict[str, object] = {
            "job_id": job,
            "generation": generation,
            "pid": 99999999,
            "start": "old",
            "ticket": state["next_ticket"],
            "phase": "completed",
            "group": None,
            "claims": {"cpu_units": 1, "memory_bytes": 0, "disk_bytes": 0},
            "resources": [],
            "scratch": str(scratch),
        }
        state["next_ticket"] += 1
        state["entries"] = [entry]
        state_path.write_text(json.dumps(state))
        (scratch / "receipt.json").write_text(
            json.dumps(
                {
                    "schema": "verified-tooling-scheduler-receipt-v1",
                    "job_id": job,
                    "generation": generation,
                }
            )
        )
        next_child = self.start(self.payload(wait=0.5))
        code, result = self.finish(next_child)
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "error")
        self.assertEqual(len(self.state()["entries"]), 1)

    def test_unsupported_platform_fails_before_scratch(self) -> None:
        with patch("host_lease.scheduler.supported", return_value=False):
            with self.assertRaises(scheduler.SchedulerError):
                scheduler.run_request(self.payload())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cli_keeps_child_output_off_receipt_stdout(self) -> None:
        code = (
            "import sys; print('child-stdout'); print('child-stderr',file=sys.stderr)"
        )
        child = self.start(self.payload(command=[sys.executable, "-B", "-c", code]))
        status = child.wait(timeout=5)
        assert child.stdout is not None and child.stderr is not None
        output, error = child.stdout.read(), child.stderr.read()
        child.stdout.close()
        child.stderr.close()
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["status"], "passed")
        self.assertIn("child-stdout", error)
        self.assertIn("child-stderr", error)

    def test_dead_owner_with_live_group_is_held_then_recovered(self) -> None:
        first = self.start(self.payload(command=self.command("orphan")))
        try:
            self.wait_for(self.root / "orphan-ready")
            deadline = time.monotonic() + 5
            while (
                self.state()["entries"][0]["phase"] != "running"
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertEqual(self.state()["entries"][0]["phase"], "running")
            os.kill(first.pid, signal.SIGKILL)
            self.assertNotEqual(first.wait(timeout=5), 0)
            blocker = self.start(self.payload(wait=0.2))
            self.assertEqual(self.finish(blocker)[1]["status"], "timeout")
            self.assertEqual(len(self.state()["entries"]), 1)
            (self.root / "orphan-release").touch()
            self.wait_for(self.root / "orphan-done")
            recovering = self.start(self.payload(wait=4))
            code, receipt = self.finish(recovering)
            self.assertEqual((code, receipt["status"]), (0, "passed"))
            self.assertEqual(self.state()["entries"], [])
            abandoned: list[dict[str, Any]] = []
            for path in self.root.glob("host-*/run-*/receipt.json"):
                value = cast(dict[str, Any], json.loads(path.read_bytes()))
                if value["status"] == "abandoned":
                    abandoned.append(value)
            self.assertEqual(len(abandoned), 1)
        finally:
            (self.root / "orphan-release").touch()
            if first.poll() is None:
                first.terminate()
                first.wait(timeout=5)
            for stream in (first.stdout, first.stderr):
                if stream is not None:
                    stream.close()

    def test_running_sigterm_waits_for_child_and_releases(self) -> None:
        ready, done = (self.root / name for name in ("running-ready", "running-done"))
        script = "\n".join(
            (
                "from pathlib import Path",
                "import signal,sys,time",
                "def stop(*_): time.sleep(.2); Path(sys.argv[2]).touch(); raise SystemExit(0)",
                "signal.signal(signal.SIGTERM,stop)",
                "Path(sys.argv[1]).touch()",
                "while True: time.sleep(.02)",
            )
        )
        child = self.start(
            self.payload(
                command=[sys.executable, "-B", "-c", script, str(ready), str(done)]
            )
        )
        try:
            self.wait_for(ready)
            os.kill(child.pid, signal.SIGTERM)
            code, result = self.finish(child)
            self.assertEqual(
                (code, result["status"]), (128 + signal.SIGTERM, "interrupted")
            )
            self.assertTrue(done.exists())
            self.assertEqual(self.state()["entries"], [])
            self.assertEqual(
                json.loads((Path(result["scratch"]) / "receipt.json").read_bytes()),
                result,
            )
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)

    def test_waiter_sigterm_rolls_back_and_publishes_receipt(self) -> None:
        first = self.start(self.payload(command=self.command("one")))
        second = None
        try:
            self.wait_for(self.root / "one-ready")
            second = self.start(self.payload(wait=5))
            deadline = time.monotonic() + 5
            while len(self.state()["entries"]) != 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(self.state()["entries"]), 2)
            self.assertEqual(len(list(self.root.glob("host-*/run-*"))), 1)
            os.kill(second.pid, signal.SIGTERM)
            code, result = self.finish(second)
            self.assertEqual(
                (code, result["status"]), (128 + signal.SIGTERM, "interrupted")
            )
            self.assertEqual(result["scratch"], "")
            receipts = list(self.root.glob(f"host-*/receipt-{result['job_id']}.json"))
            self.assertEqual(len(receipts), 1)
            self.assertEqual(json.loads(receipts[0].read_text()), result)
            self.assertEqual(len(self.state()["entries"]), 1)
            (self.root / "one-release").touch()
            self.assertEqual(self.finish(first)[1]["status"], "passed")
        finally:
            (self.root / "one-release").touch()
            for child in (first, second):
                if child is not None and child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)
