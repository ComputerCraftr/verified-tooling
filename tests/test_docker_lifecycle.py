# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed controls for exact Docker identity observations."""

import json
import subprocess
import unittest
from unittest.mock import patch

from host_lease.docker_lifecycle import ContainerIdentity, observe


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
