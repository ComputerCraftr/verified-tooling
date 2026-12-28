# SPDX-License-Identifier: BSD-3-Clause
"""Closed selected-plan and GitHub result controls."""

import json
import os
import unittest
from typing import cast

from ci_plan.verdict import SelectedPlan, evaluate, parse_needs, parse_plan
from process import python_process as process

REVISION = "1" * 40
PLAN_HASH = "2" * 64


class VerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.value: dict[str, object] = {
            "schema": "ci-selected-plan-v1",
            "revision": REVISION,
            "plan_sha256": PLAN_HASH,
            "mode": "full",
            "jobs": [
                {
                    "name": "select",
                    "kind": "selection",
                    "selected": True,
                    "omission": None,
                },
                {"name": "linux", "kind": "native", "selected": True, "omission": None},
                {
                    "name": "freebsd",
                    "kind": "platform",
                    "selected": True,
                    "omission": None,
                },
            ],
        }

    def plan(self) -> SelectedPlan:
        return parse_plan(
            json.dumps(self.value), revision=REVISION, plan_sha256=PLAN_HASH
        )

    def test_missing_selected_freebsd_fails(self) -> None:
        result = evaluate(self.plan(), {"select": "success", "linux": "success"})
        self.assertFalse(result.passed)
        self.assertIn("selected freebsd: missing", result.failures)
        for status in ("failure", "cancelled", "skipped"):
            self.assertFalse(
                evaluate(
                    self.plan(),
                    {"select": "success", "linux": "success", "freebsd": status},
                ).passed
            )

    def test_explicit_omission_passes_and_unexplained_omission_fails(self) -> None:
        jobs = cast(list[dict[str, object]], self.value["jobs"])
        jobs[2]["selected"] = False
        jobs[2]["omission"] = "Not selected for this authenticated scope"
        self.assertTrue(
            evaluate(self.plan(), {"select": "success", "linux": "success"}).passed
        )
        jobs[2]["omission"] = " "
        with self.assertRaises(ValueError):
            self.plan()

    def test_docs_plan_requires_selection_and_documentation(self) -> None:
        self.value["mode"] = "docs"
        self.value["jobs"] = [
            {"name": "select", "kind": "selection", "selected": True, "omission": None},
            {"name": "docs", "kind": "docs", "selected": True, "omission": None},
            {
                "name": "linux",
                "kind": "native",
                "selected": False,
                "omission": "documentation only",
            },
            {
                "name": "freebsd",
                "kind": "platform",
                "selected": False,
                "omission": "documentation only",
            },
        ]
        plan = self.plan()
        self.assertTrue(evaluate(plan, {"select": "success", "docs": "success"}).passed)
        self.assertFalse(evaluate(plan, {"docs": "success"}).passed)
        self.assertFalse(
            evaluate(plan, {"select": "success", "docs": "skipped"}).passed
        )
        self.assertFalse(
            evaluate(
                plan, {"select": "success", "docs": "success", "linux": "success"}
            ).passed
        )

    def test_needs_shape_duplicate_and_revision_checks(self) -> None:
        self.assertEqual(
            parse_needs('{"select":{"result":"success","outputs":{}}}'),
            {"select": "success"},
        )
        with self.assertRaises(ValueError):
            parse_needs('{"select":{"result":"success"},"select":{"result":"failure"}}')
        with self.assertRaises(ValueError):
            parse_plan(json.dumps(self.value), revision="3" * 40, plan_sha256=PLAN_HASH)
        self.assertFalse(
            evaluate(
                self.plan(),
                {
                    "select": "success",
                    "linux": "success",
                    "freebsd": "success",
                    "surprise": "success",
                },
            ).passed
        )

    def test_cli_fails_on_missing_selected_platform(self) -> None:
        env = dict(
            os.environ,
            CI_SELECTED_PLAN_JSON=json.dumps(self.value),
            CI_PLAN_SHA256=PLAN_HASH,
            CALLER_SHA=REVISION,
            CI_NEEDS_JSON=json.dumps(
                {"select": {"result": "success"}, "linux": {"result": "success"}}
            ),
        )
        result = process.run(
            process.python_argv("source", "-m", "ci_plan.verdict"),
            env=env,
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(json.loads(result.stdout)["passed"])

    def test_fixed_workflow_requires_every_declared_job(self) -> None:
        for status in ("success", "failure", "cancelled", "skipped", None):
            needs = {"quality": {"result": "success"}}
            if status is not None:
                needs["process"] = {"result": status}
            result = process.run(
                process.python_argv(
                    "source", "-m", "ci_plan.verdict", "--require", "quality", "process"
                ),
                env=dict(os.environ, CI_NEEDS_JSON=json.dumps(needs)),
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(result.returncode == 0, status == "success")
            self.assertEqual(json.loads(result.stdout)["passed"], status == "success")


if __name__ == "__main__":
    unittest.main()
