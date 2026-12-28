# SPDX-License-Identifier: BSD-3-Clause
"""Owned scratch retirement keeps unknown evidence and durable outcomes."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from collections.abc import Callable
from typing import cast

from host_lease import scratch_retirement as retirement
from host_lease.scheduler_storage import atomic


@unittest.skipUnless(os.name == "posix", "private POSIX scheduler scratch")
class ScratchRetirementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.scratch = self.parent / "run-fixture"
        self.scratch.mkdir(mode=0o700)
        self.entry: dict[str, object] = {
            "job_id": "1" * 32,
            "generation": "2" * 32,
            "scratch": str(self.scratch),
        }
        self.receipt: dict[str, object] = {
            "schema": "verified-tooling-scheduler-receipt-v1",
            **self.entry,
            "status": "passed",
            "exit_code": 0,
        }
        retirement.mark(self.scratch, self.entry, atomic)
        retirement.attest(self.scratch, self.entry, atomic)
        atomic(self.scratch / "receipt.json", self.receipt)

    def test_terminal_statuses_and_zero_logs_publish_before_removal(self) -> None:
        (self.scratch / "stdout.log").touch()
        self.assertTrue(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertFalse(self.scratch.exists())
        compact = json.loads(
            (self.parent / ("retired-" + "1" * 32 + ".json")).read_bytes()
        )
        self.assertEqual(compact["receipt"], self.receipt)
        self.assertTrue(retirement.resume(self.scratch, self.entry))

    def test_unknown_bytecode_nonempty_logs_and_symlinks_hold(self) -> None:
        for name, content in (
            ("__pycache__", None),
            ("orphan.pyc", b""),
            ("orphan.pyo", b""),
            ("stdout.log", b"data"),
            ("unknown", b""),
        ):
            path = self.scratch / name
            if content is None:
                path.mkdir()
            else:
                path.write_bytes(content)
            self.assertFalse(
                retirement.retire(self.scratch, self.entry, self.receipt, atomic)
            )
            self.assertFalse((self.parent / ("retired-" + "1" * 32 + ".json")).exists())
            if content is None:
                path.rmdir()
            else:
                path.unlink()
        (self.scratch / "stderr.log").symlink_to(self.scratch / "receipt.json")
        self.assertFalse(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertTrue(self.scratch.exists())

    def test_unverified_receipts_and_mismatched_owners_hold(self) -> None:
        for status, code in (
            ("unverified", None),
            ("error", None),
            ("passed", 1),
            ("interrupted", 0),
        ):
            bad = {**self.receipt, "status": status, "exit_code": code}
            atomic(self.scratch / "receipt.json", bad)
            self.assertFalse(retirement.retire(self.scratch, self.entry, bad, atomic))
        self.assertFalse(
            retirement.recover(
                self.scratch, {**self.entry, "generation": "3" * 32}, atomic
            )
        )
        self.assertTrue(self.scratch.exists())

    def test_published_partial_removal_recovers_without_unknown_material(self) -> None:
        identity = {
            "schema": "verified-tooling-scratch-retirement-v1",
            **self.entry,
            "descendants_retired": True,
            "receipt": self.receipt,
        }
        atomic(self.parent / ("retired-" + "1" * 32 + ".json"), identity)
        (self.scratch / "receipt.json").unlink()
        self.assertTrue(retirement.resume(self.scratch, self.entry))
        self.assertFalse(self.scratch.exists())

    def test_real_scheduler_preserves_default_and_retires_opted_in_runs(self) -> None:
        import sys
        from unittest.mock import patch
        from host_lease import scheduler
        from host_lease.platforms import supported

        if not supported(sys.platform):
            self.skipTest("unsupported scheduler platform")
        self.enterContext(
            patch.object(
                scheduler, "_available", return_value=(2, 1024**3, 1024**3, 0.0)
            )
        )
        payload: dict[str, object] = {
            "schema": "verified-tooling-scheduler-request-v1",
            "runtime_root": str(self.parent),
            "limits": {
                "max_parallel": 1,
                "cpu_units": 2,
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
                "resources": ["target:/fixture/scratch-retirement"],
                "wait_seconds": 5,
                "timeout_seconds": 5,
            },
            "command": [sys.executable, "-B", "-c", "pass"],
        }
        retained = scheduler.run_request(payload)
        self.assertEqual(retained["status"], "passed", msg=str(retained))
        self.assertTrue((Path(str(retained["scratch"])) / "receipt.json").is_file())
        payload["retire_scratch"] = True
        for code in (0, 7):
            payload["command"] = [
                sys.executable,
                "-B",
                "-c",
                f"raise SystemExit({code})",
            ]
            receipt = scheduler.run_request(payload)
            self.assertEqual(receipt["status"], "passed" if code == 0 else "failed")
            scratch = Path(str(receipt["scratch"]))
            compact = scratch.parent / f"retired-{receipt['job_id']}.json"
            if scratch.exists():
                self.assertTrue((scratch / "receipt.json").is_file())
                self.assertFalse(compact.exists())
            else:
                self.assertEqual(json.loads(compact.read_bytes())["receipt"], receipt)
        request = payload["request"]
        assert isinstance(request, dict)
        request["timeout_seconds"] = 0.1
        payload["command"] = [sys.executable, "-B", "-c", "import time; time.sleep(2)"]
        timed = scheduler.run_request(payload)
        self.assertEqual(timed["status"], "timeout")
        timed_scratch = Path(str(timed["scratch"]))
        if timed_scratch.exists():
            self.assertTrue((timed_scratch / "receipt.json").is_file())
        else:
            compact = timed_scratch.parent / f"retired-{timed['job_id']}.json"
            self.assertEqual(json.loads(compact.read_bytes())["receipt"], timed)

    def test_dead_owner_recovery_holds_live_group_then_retires(self) -> None:
        from unittest.mock import patch
        from host_lease import scheduler

        (self.scratch / "receipt.json").unlink()
        entry: dict[str, object] = {
            **self.entry,
            "pid": 1234,
            "start": "fixture",
            "ticket": 1,
            "phase": "running",
            "group": 5678,
            "claims": {"cpu_units": 1, "memory_bytes": 1, "disk_bytes": 1},
            "resources": [],
        }
        state: dict[str, object] = {"entries": [entry]}
        with (
            patch.object(scheduler, "_cached_start_table", return_value={}),
            patch.object(scheduler, "_owner_state", return_value="dead"),
            patch.object(scheduler, "_group_absent", return_value=False),
        ):
            recover = cast(
                Callable[[Path, dict[str, object]], list[dict[str, object]]],
                getattr(scheduler, "_recover"),
            )
            recover(self.parent, state)
            self.assertEqual(state["entries"], [entry])
            self.assertTrue(self.scratch.exists())
        with (
            patch.object(scheduler, "_cached_start_table", return_value={}),
            patch.object(scheduler, "_owner_state", return_value="dead"),
            patch.object(scheduler, "_group_absent", return_value=True),
        ):
            recover = cast(
                Callable[[Path, dict[str, object]], list[dict[str, object]]],
                getattr(scheduler, "_recover"),
            )
            recover(self.parent, state)
            self.assertEqual(state["entries"], [])
            self.assertFalse(self.scratch.exists())
            compact = json.loads(
                (self.parent / ("retired-" + "1" * 32 + ".json")).read_bytes()
            )
            self.assertEqual(compact["receipt"]["status"], "abandoned")

    def test_no_descendant_attestation_never_retires(self) -> None:
        (self.scratch / "retirement-tree.json").unlink()
        self.assertFalse(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertTrue(self.scratch.exists())
        self.assertFalse((self.parent / ("retired-" + "1" * 32 + ".json")).exists())

    def test_fair_shard_includes_retirement_policy(self) -> None:
        from host_lease import profile, scheduler_request
        from host_lease.resources import resources
        from host_lease.shard import shard_id

        host = self.parent / "profile.json"
        limits = {
            "max_parallel": 1,
            "cpu_units": 2,
            "memory_bytes": 1024**3,
            "disk_bytes": 1024**3,
            "min_free_memory_bytes": 0,
            "min_free_disk_bytes": 0,
            "max_load_milli": 0,
        }
        host.write_text(
            json.dumps(
                {"schema": profile.PROFILE, "limits": limits, "legacy_lock": None}
            )
        )
        host.chmod(0o600)
        job: dict[str, object] = {
            "schema": profile.JOB,
            "profile": str(host),
            "source": "source",
            "scope": "scope",
            "features": [],
            "toolchain": "test",
            "request": {
                "cpu_units": 1,
                "memory_bytes": 1,
                "disk_bytes": 1,
                "resources": ["target:/fixture"],
                "wait_seconds": 1,
                "timeout_seconds": 1,
            },
            "command": ["true"],
        }
        ordinary = cast(dict[str, object], profile.expand(job))
        retired = cast(
            dict[str, object], profile.expand({**job, "retire_scratch": True})
        )
        self.assertNotEqual(shard_id(ordinary["shard"]), shard_id(retired["shard"]))
        scheduler_request.validate(retired, resources)
        with self.assertRaises(ValueError):
            scheduler_request.validate({**ordinary, "retire_scratch": True}, resources)

    def test_live_detached_child_never_authorizes_retirement(self) -> None:
        import sys
        import time
        from unittest.mock import patch
        from host_lease import scheduler
        from host_lease.platforms import supported

        if not supported(sys.platform):
            self.skipTest("unsupported scheduler platform")
        self.enterContext(
            patch.object(
                scheduler, "_available", return_value=(2, 1024**3, 1024**3, 0.0)
            )
        )
        ready, release, done = (
            self.parent / name for name in ("ready", "release", "done")
        )
        grandchild = (
            "import os,pathlib,time; "
            f"r=pathlib.Path({str(ready)!r}); q=pathlib.Path({str(release)!r}); d=pathlib.Path({str(done)!r}); "
            "r.write_text(str(os.getpid())); limit=time.monotonic()+3; "
            "exec('while not q.exists() and time.monotonic()<limit:\\n time.sleep(0.01)'); d.touch()"
        )
        launcher = (
            "import pathlib,subprocess,sys,time; "
            f"r=pathlib.Path({str(ready)!r}); "
            f"subprocess.Popen([sys.executable,'-B','-c',{grandchild!r}],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
            "limit=time.monotonic()+2; "
            "exec('while not r.exists() and time.monotonic()<limit:\\n time.sleep(0.01)')"
        )
        payload: dict[str, object] = {
            "schema": "verified-tooling-scheduler-request-v1",
            "runtime_root": str(self.parent),
            "limits": {
                "max_parallel": 1,
                "cpu_units": 2,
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
                "resources": ["target:/fixture/detached"],
                "wait_seconds": 5,
                "timeout_seconds": 5,
            },
            "command": [sys.executable, "-B", "-c", launcher],
            "retire_scratch": True,
        }
        try:
            result = scheduler.run_request(payload)
            self.assertTrue(ready.exists())
            scratch = Path(str(result["scratch"]))
            self.assertTrue(scratch.is_dir())
            self.assertFalse(
                (scratch.parent / f"retired-{result['job_id']}.json").exists()
            )
        finally:
            release.touch()
            deadline = time.monotonic() + 5
            while not done.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertTrue(done.exists())
        if sys.platform == "linux" and ready.exists():
            try:
                os.waitpid(int(ready.read_text()), 0)
            except ChildProcessError:
                pass

    def test_real_interruption_retains_or_publishes_attested_scratch(self) -> None:
        import signal
        import sys
        import time
        from host_lease.platforms import supported
        from process import python_process as process

        if not supported(sys.platform):
            self.skipTest("unsupported scheduler platform")
        ready = self.parent / "cancel-ready"
        code = "from host_lease import scheduler as s; s._available=lambda _: (2,1<<30,1<<30,0.0); s.main()"
        child = process.Popen(
            process.python_argv("source", "-c", code),
            stdin=process.PIPE,
            stdout=process.PIPE,
            stderr=process.PIPE,
            text=True,
            encoding="utf-8",
        )
        request = {
            "schema": "verified-tooling-scheduler-request-v1",
            "runtime_root": str(self.parent),
            "limits": {
                "max_parallel": 1,
                "cpu_units": 2,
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
                "resources": ["target:/fixture/cancel"],
                "wait_seconds": 5,
                "timeout_seconds": 5,
            },
            "command": [
                sys.executable,
                "-B",
                "-c",
                "from pathlib import Path;import sys,time;Path(sys.argv[1]).touch();time.sleep(10)",
                str(ready),
            ],
            "retire_scratch": True,
        }
        try:
            assert (
                child.stdin is not None
                and child.stdout is not None
                and child.stderr is not None
            )
            child.stdin.write(json.dumps(request))
            child.stdin.close()
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            os.kill(child.pid, signal.SIGTERM)
            child.wait(timeout=10)
            result = json.loads(child.stdout.read())
            self.assertEqual(result["status"], "interrupted")
            scratch = Path(result["scratch"])
            compact = scratch.parent / f"retired-{result['job_id']}.json"
            if sys.platform == "linux":
                self.assertFalse(scratch.exists())
                self.assertEqual(json.loads(compact.read_bytes())["receipt"], result)
            else:
                self.assertTrue((scratch / "receipt.json").is_file())
                self.assertFalse(compact.exists())
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

    def test_all_attested_terminal_outcomes_preserve_exact_compact_receipts(
        self,
    ) -> None:
        for index, (status, code) in enumerate(
            (
                ("passed", 0),
                ("failed", 9),
                ("timeout", None),
                ("interrupted", 143),
                ("abandoned", None),
            ),
            start=1,
        ):
            run = self.parent / f"run-terminal-{index}"
            run.mkdir(mode=0o700)
            entry: dict[str, object] = {
                "job_id": f"{index:032x}",
                "generation": "a" * 32,
                "scratch": str(run),
            }
            receipt = {
                "schema": "verified-tooling-scheduler-receipt-v1",
                **entry,
                "status": status,
                "exit_code": code,
            }
            retirement.mark(run, entry, atomic)
            retirement.attest(run, entry, atomic)
            atomic(run / "receipt.json", receipt)
            self.assertTrue(retirement.retire(run, entry, receipt, atomic))
            compact = self.parent / f"retired-{entry['job_id']}.json"
            self.assertEqual(json.loads(compact.read_bytes())["receipt"], receipt)
            self.assertFalse(run.exists())

    def test_dead_scheduler_finishes_published_partial_retirement(self) -> None:
        from unittest.mock import patch
        from host_lease import scheduler

        entry: dict[str, object] = {
            **self.entry,
            "pid": 1234,
            "start": "fixture",
            "ticket": 1,
            "phase": "completed",
            "group": 5678,
            "claims": {"cpu_units": 1, "memory_bytes": 1, "disk_bytes": 1},
            "resources": [],
        }
        compact = {
            "schema": "verified-tooling-scratch-retirement-v1",
            **self.entry,
            "descendants_retired": True,
            "receipt": self.receipt,
        }
        atomic(self.parent / ("retired-" + "1" * 32 + ".json"), compact)
        (self.scratch / "receipt.json").unlink()
        state: dict[str, object] = {"entries": [entry]}
        with (
            patch.object(scheduler, "_cached_start_table", return_value={}),
            patch.object(scheduler, "_owner_state", return_value="dead"),
            patch.object(scheduler, "_group_absent", return_value=True),
        ):
            recover = cast(
                Callable[[Path, dict[str, object]], list[dict[str, object]]],
                getattr(scheduler, "_recover"),
            )
            recover(self.parent, state)
        self.assertEqual(state["entries"], [])
        self.assertFalse(self.scratch.exists())

    def test_linux_isolated_entrypoint_retires_verified_tree(self) -> None:
        import sys
        from process import python_process as process

        if sys.platform != "linux":
            self.skipTest("exclusive Linux subreaper required")
        code = "from host_lease import scheduler as s; s._available=lambda _: (2,1<<30,1<<30,0.0); s.main()"
        request = {
            "schema": "verified-tooling-scheduler-request-v1",
            "runtime_root": str(self.parent),
            "limits": {
                "max_parallel": 1,
                "cpu_units": 2,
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
                "resources": ["target:/fixture/linux-isolated"],
                "wait_seconds": 5,
                "timeout_seconds": 5,
            },
            "command": [sys.executable, "-B", "-c", "pass"],
            "retire_scratch": True,
        }
        completed = process.run(
            process.python_argv("source", "-c", code),
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        receipt = json.loads(completed.stdout)
        self.assertEqual(receipt["status"], "passed")
        scratch = Path(receipt["scratch"])
        self.assertFalse(scratch.exists())
        compact = scratch.parent / f"retired-{receipt['job_id']}.json"
        self.assertEqual(json.loads(compact.read_bytes())["receipt"], receipt)

    def test_dead_completed_owner_with_live_group_remains_reserved(self) -> None:
        from unittest.mock import patch
        from host_lease import scheduler

        entry: dict[str, object] = {
            **self.entry,
            "pid": 1234,
            "start": "fixture",
            "ticket": 1,
            "phase": "completed",
            "group": 5678,
            "claims": {"cpu_units": 1, "memory_bytes": 1, "disk_bytes": 1},
            "resources": [],
        }
        state: dict[str, object] = {"entries": [entry]}
        with (
            patch.object(scheduler, "_cached_start_table", return_value={}),
            patch.object(scheduler, "_owner_state", return_value="dead"),
            patch.object(scheduler, "_group_absent", return_value=False),
        ):
            recover = cast(
                Callable[[Path, dict[str, object]], list[dict[str, object]]],
                getattr(scheduler, "_recover"),
            )
            recover(self.parent, state)
        self.assertEqual(state["entries"], [entry])
        self.assertTrue(self.scratch.exists())
        self.assertFalse((self.parent / ("retired-" + "1" * 32 + ".json")).exists())
