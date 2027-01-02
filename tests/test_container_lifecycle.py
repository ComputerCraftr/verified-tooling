# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed controls for exact Docker identity observations."""

import json
import subprocess
import unittest
from unittest.mock import patch

from process.container_lifecycle import (
    ContainerIdentity,
    observe,
    stop_owned,
    verify_terminal,
)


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

    def test_terminal_receipt_requires_exact_success_and_identity(self) -> None:
        cid = "a" * 64
        state: dict[str, object] = {
            "Running": False,
            "Status": "exited",
            "ExitCode": 0,
            "OOMKilled": False,
            "Error": "",
        }
        entry: dict[str, object] = {
            "Id": cid,
            "Config": {"Labels": {"run.id": "job-1", "purpose": "test"}},
            "State": state,
        }
        labels = {"run.id": "job-1", "purpose": "test"}
        verify_terminal(cid, labels, json.dumps([entry]), "0\n")
        for field, value in (
            ("Running", True),
            ("Status", "dead"),
            ("ExitCode", 1),
            ("ExitCode", False),
            ("OOMKilled", True),
            ("Error", "failed"),
        ):
            changed = entry | {"State": state | {field: value}}
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify_terminal(cid, labels, json.dumps([changed]), "0")
        for wrong_cid, wrong_labels, wait in (
            ("b" * 64, labels, "0"),
            (cid, {"run.id": "other"}, "0"),
            (cid, labels, "1"),
            (cid, {}, "0"),
        ):
            with self.assertRaises(ValueError):
                verify_terminal(wrong_cid, wrong_labels, json.dumps([entry]), wait)
        with self.assertRaises(ValueError):
            verify_terminal(cid, labels, '[{"Id":"x","Id":"y"}]', "0")

    def test_terminal_and_absent_require_same_engine_twice(self) -> None:
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1\n", "a" * 64 + "\n", self.data, "0\n", "engine-1\n"],
        ):
            self.assertEqual(observe(self.identity), "terminal")
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1\n", "", "engine-1\n"],
        ):
            self.assertEqual(observe(self.identity), "absent")
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1\n", "", "different\n"],
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_wrong_label_missing_engine_and_lost_cid_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            ContainerIdentity("colima", "engine-1", "", "run.id", "job-1")
        wrong = self.data.replace("job-1", "other")
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1\n", "a" * 64 + "\n", wrong],
        ):
            self.assertEqual(observe(self.identity), "unknown")
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=subprocess.TimeoutExpired("docker", 1),
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_created_and_running_are_not_terminal(self) -> None:
        for status in ("created", "running", "paused", "restarting"):
            data = self.data.replace('"exited"', json.dumps(status))
            with patch(
                "process.container_lifecycle.process.check_output",
                side_effect=["engine-1\n", "a" * 64 + "\n", data, "engine-1\n"],
            ):
                self.assertEqual(observe(self.identity), "active")

    def test_expected_label_is_explicit_and_not_scheduler_specific(self) -> None:
        with (
            patch(
                "process.container_lifecycle.observe", return_value="active"
            ) as check,
            patch(
                "process.container_lifecycle.process.check_output",
                return_value="a" * 64,
            ) as run,
        ):
            self.assertFalse(stop_owned(self.identity, expected_label_key="other"))
            check.assert_not_called()
            run.assert_not_called()
            self.assertTrue(stop_owned(self.identity, expected_label_key="run.id"))
            check.assert_called_once_with(self.identity)

    def test_terminal_exit_and_ambiguous_listing_are_unverified(self) -> None:
        for wait in ("-1", "256", "", "0\n1"):
            with (
                self.subTest(wait=wait),
                patch(
                    "process.container_lifecycle.process.check_output",
                    side_effect=["engine-1", "a" * 64, self.data, wait],
                ),
            ):
                self.assertEqual(observe(self.identity), "unknown")
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1", "a" * 64 + "\n" + "b" * 64],
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_engine_identity_change_after_active_is_unverified(self) -> None:
        active = self.data.replace('"exited"', '"running"')
        with patch(
            "process.container_lifecycle.process.check_output",
            side_effect=["engine-1", "a" * 64, active, "another-engine"],
        ):
            self.assertEqual(observe(self.identity), "unknown")

    def test_only_bound_scheduler_run_can_be_stopped(self) -> None:
        bound = ContainerIdentity(
            "colima", "engine-1", "a" * 64, "dispatch.scheduler", "job-1"
        )
        with (
            patch(
                "process.container_lifecycle.observe",
                side_effect=["unknown", "terminal", "absent", "active"],
            ),
            patch(
                "process.container_lifecycle.process.check_output",
                return_value="a" * 64,
            ) as launch,
        ):
            self.assertFalse(
                stop_owned(self.identity, expected_label_key="dispatch.scheduler")
            )
            for _ in range(3):
                self.assertFalse(
                    stop_owned(bound, expected_label_key="dispatch.scheduler")
                )
            launch.assert_not_called()
            self.assertTrue(stop_owned(bound, expected_label_key="dispatch.scheduler"))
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
