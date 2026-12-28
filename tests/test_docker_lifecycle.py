# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed controls for exact Docker identity observations."""

import json
import subprocess
import unittest
from unittest.mock import patch

from host_lease.docker_lifecycle import ContainerIdentity, observe, stop_owned


class DockerLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.identity = ContainerIdentity(
            "colima", "engine-1", "a" * 64, "run.id", "job-1"
        )
        self.data = json.dumps(
            [
                {
                    "Id": "a" * 64,
                    "Config": {"Labels": {"run.id": "job-1"}},
                    "State": {"Running": False, "Status": "exited"},
                }
            ]
        )

    def test_terminal_and_absent_require_same_engine_twice(self) -> None:
        with patch(
            "host_lease.docker_lifecycle.process.check_output",
            side_effect=["engine-1\n", "a" * 64 + "\n", self.data, "0\n", "engine-1\n"],
        ):
            self.assertEqual(observe(self.identity), "terminal")
        with patch(
            "host_lease.docker_lifecycle.process.check_output",
            side_effect=["engine-1\n", "", "engine-1\n"],
        ):
            self.assertEqual(observe(self.identity), "absent")
        with patch(
            "host_lease.docker_lifecycle.process.check_output",
            side_effect=["engine-1\n", "", "different\n"],
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_wrong_label_missing_engine_and_lost_cid_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            ContainerIdentity("colima", "engine-1", "", "run.id", "job-1")
        wrong = self.data.replace("job-1", "other")
        with patch(
            "host_lease.docker_lifecycle.process.check_output",
            side_effect=["engine-1\n", "a" * 64 + "\n", wrong],
        ):
            self.assertEqual(observe(self.identity), "unknown")
        with patch(
            "host_lease.docker_lifecycle.process.check_output",
            side_effect=subprocess.TimeoutExpired("docker", 1),
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_created_and_running_are_not_terminal(self) -> None:
        for status in ("created", "running", "paused", "restarting"):
            data = self.data.replace('"exited"', json.dumps(status))
            with patch(
                "host_lease.docker_lifecycle.process.check_output",
                side_effect=["engine-1\n", "a" * 64 + "\n", data, "engine-1\n"],
            ):
                self.assertEqual(observe(self.identity), "active")

    def test_only_bound_scheduler_run_can_be_stopped(self) -> None:
        bound = ContainerIdentity(
            "colima", "engine-1", "a" * 64, "verified-tooling.scheduler", "job-1"
        )
        with (
            patch(
                "host_lease.docker_lifecycle.observe",
                side_effect=["unknown", "terminal", "absent", "active"],
            ),
            patch(
                "host_lease.docker_lifecycle.process.check_output",
                return_value="a" * 64,
            ) as launch,
        ):
            self.assertFalse(stop_owned(self.identity))
            for _ in range(3):
                self.assertFalse(stop_owned(bound))
            launch.assert_not_called()
            self.assertTrue(stop_owned(bound))
            self.assertEqual(
                launch.call_args.args[0],
                [
                    "docker",
                    "--context",
                    "colima",
                    "container",
                    "stop",
                    "--timeout",
                    "2",
                    "a" * 64,
                ],
            )
