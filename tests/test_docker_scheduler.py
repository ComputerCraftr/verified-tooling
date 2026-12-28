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
            scratch = parent / "run-docker-recovery"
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
        self._assert_held("active", "passed")

    def test_changed_cid_cannot_replace_a_bound_container_on_timeout(self) -> None:
        self._assert_held("cid-changed", "timeout")

    def test_missing_cid_after_client_timeout_holds_reservation(self) -> None:
        self._assert_held("invalid-cidfile", "timeout")

    def test_timeout_requests_stop_and_waits_for_engine(self) -> None:
        self._assert_held("active", "timeout")
        self._assert_held("terminal", "timeout")

    def _assert_held(self, observation: str, status: str) -> None:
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
                path = Path(command[command.index("--cidfile") + 1])
                path.write_text("c" * 64)
                kwargs["on_spawn"](123)
                if status == "timeout":
                    kwargs["check"]()
                    if observation == "cid-changed":
                        path.write_text("d" * 64)
                    elif observation == "invalid-cidfile":
                        path.unlink()
                    raise TimeoutError
                return 0

            with (
                patch.object(scheduler.groups, "run_group", side_effect=fake_run),
                patch.object(
                    scheduler, "observe", side_effect=["active", "active", observation]
                ),
                patch.object(scheduler, "stop_owned", return_value=True) as stop,
            ):
                receipt = scheduler.run_request(payload)
            if status == "timeout" and observation in {"active", "terminal"}:
                stop.assert_called_once()
                self.assertEqual(stop.call_args.args[0].container_id, "c" * 64)
                if observation == "terminal":
                    self.assertEqual(receipt["status"], "timeout")
                    self.assertEqual(receipt["docker_observation"], "terminal")
                    self.assertFalse(
                        json.loads(
                            next(Path(directory).glob("host-*/state.json")).read_text()
                        )["entries"]
                    )
                    return
            else:
                stop.assert_not_called()
            self.assertEqual(receipt["status"], "unverified")
            self.assertEqual(receipt["client_status"], status)
            self.assertEqual(receipt["docker_observation"], observation)
            self.assertEqual(
                cast(dict[str, object], receipt["docker"])["cid"], "c" * 64
            )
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
