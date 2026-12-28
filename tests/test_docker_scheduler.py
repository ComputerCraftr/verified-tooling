# SPDX-License-Identifier: BSD-3-Clause
"""Scheduler reservation controls for exact engine-bound Docker jobs."""

import json
from pathlib import Path
import tempfile
import unittest
from typing import Any, cast
from unittest.mock import patch

from host_lease import scheduler


class DockerSchedulerTests(unittest.TestCase):
    def test_dead_owner_recovery_requires_verified_identity_and_terminal_engine(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            scratch = parent / "run"
            scratch.mkdir()
            entry: dict[str, object] = {
                "job_id": "a" * 32,
                "generation": "b" * 32,
                "phase": "uncertain",
                "group": 123,
                "scratch": str(scratch),
                "docker": {
                    "context": "ctx",
                    "engine_id": "engine",
                    "cid": "c" * 64,
                    "label": "b" * 32,
                },
            }
            state: dict[str, object] = {"entries": [entry]}
            with (
                patch.object(scheduler, "_entries", return_value=[entry]),
                patch.object(scheduler, "_cached_start_table", return_value={}),
                patch.object(scheduler, "_owner_state", return_value="dead"),
                patch.object(scheduler, "_group_absent", return_value=True),
                patch.object(scheduler, "observe", return_value="active"),
            ):
                self.assertEqual(getattr(scheduler, "_recover")(parent, state), [entry])
                self.assertFalse((scratch / "receipt.json").exists())
            with (
                patch.object(scheduler, "_entries", return_value=[entry]),
                patch.object(scheduler, "_cached_start_table", return_value={}),
                patch.object(scheduler, "_owner_state", return_value="dead"),
                patch.object(scheduler, "_group_absent", return_value=True),
                patch.object(scheduler, "observe", return_value="terminal"),
            ):
                self.assertEqual(getattr(scheduler, "_recover")(parent, state), [])
                self.assertEqual(
                    json.loads((scratch / "receipt.json").read_text())["status"],
                    "abandoned",
                )
                evidence = json.loads((scratch / "receipt.json").read_text())
                self.assertEqual(evidence["docker_observation"], "terminal")
                self.assertEqual(evidence["docker"]["cid"], "c" * 64)
            cast(dict[str, object], entry["docker"])["cid"] = None
            with (
                patch.object(scheduler, "_entries", return_value=[entry]),
                patch.object(scheduler, "_cached_start_table", return_value={}),
                patch.object(scheduler, "_owner_state", return_value="dead"),
                patch.object(scheduler, "_group_absent", return_value=True),
                patch.object(scheduler, "observe") as observer,
            ):
                self.assertEqual(getattr(scheduler, "_recover")(parent, state), [entry])
                observer.assert_not_called()

    def test_mode_owns_label_and_cid_and_holds_running_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            payload: dict[str, object] = {
                "schema": "verified-tooling-scheduler-request-v1",
                "runtime_root": directory,
                "limits": {
                    "max_parallel": 1,
                    "cpu_units": 1,
                    "memory_bytes": 1024,
                    "disk_bytes": 1024,
                    "min_free_memory_bytes": 0,
                    "min_free_disk_bytes": 0,
                    "max_load_milli": 0,
                },
                "request": {
                    "cpu_units": 1,
                    "memory_bytes": 1,
                    "disk_bytes": 1,
                    "resources": [],
                    "wait_seconds": 5,
                    "timeout_seconds": 5,
                },
                "command": ["docker", "--context", "ctx", "run", "image"],
                "docker": {"context": "ctx", "engine_id": "engine"},
            }

            def fake_run(command: list[str], **kwargs: Any) -> int:
                self.assertEqual(command[:4], ["docker", "--context", "ctx", "run"])
                self.assertIn("--label", command)
                Path(command[command.index("--cidfile") + 1]).write_text("c" * 64)
                kwargs["on_spawn"](123)
                return 0

            with (
                patch.object(scheduler.groups, "run_group", side_effect=fake_run),
                patch.object(scheduler, "observe", return_value="active"),
            ):
                receipt = scheduler.run_request(payload)
            self.assertEqual(receipt["status"], "unverified")
            state_path = next(Path(directory).glob("host-*/state.json"))
            entry = json.loads(state_path.read_text())["entries"][0]
            self.assertEqual(entry["phase"], "uncertain")
            self.assertEqual(entry["docker"]["cid"], "c" * 64)
            bad = dict(payload)
            bad["command"] = [
                "docker",
                "--context",
                "ctx",
                "run",
                "--cidfile=/tmp/other",
                "image",
            ]
            with self.assertRaises(ValueError):
                scheduler.run_request(bad)
