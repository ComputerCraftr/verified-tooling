# SPDX-License-Identifier: BSD-3-Clause
"""Attempt-bound plan preserves original selection identity."""

from dataclasses import asdict
from hashlib import sha256
import json
import unittest
from typing import Literal, TypedDict, cast

from ci_plan.landing import attempt_bound_plan
from ci_plan.verdict import JobSpec

WORKFLOW = b"""name: CI
"on": [push]
jobs:
  selection:
    runs-on: ubuntu-latest
    steps: [{run: echo selection}]
  test:
    name: Test ${{ matrix.os }}
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [linux, macos]
    steps: [{run: echo test}]
"""


class PlanInput(TypedDict):
    schema: str
    revision: str
    tree: str
    links: tuple[tuple[str, str], ...]
    workflow: bytes
    targets: dict[str, tuple[str, ...]]
    run_id: int
    attempt: int
    jobs: tuple[JobSpec, ...]
    mode: Literal["docs", "scoped", "full"]


class AttemptPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.args: PlanInput = dict(
            schema="pkthere-workflow-selection-v2",
            revision="1" * 40,
            tree="2" * 40,
            links=(("verified_tooling", "3" * 40),),
            workflow=WORKFLOW,
            targets={"selection": ("selection",), "test": ("Test linux", "Test macos")},
            run_id=17,
            attempt=2,
            jobs=(JobSpec("selection", "selection"), JobSpec("test", "platform")),
            mode="full",
        )

    def test_exact_canonical_parity_and_distinct_attempts(self) -> None:
        value = attempt_bound_plan(**self.args)
        body = {
            key: self.args[key]
            for key in (
                "schema",
                "revision",
                "tree",
                "links",
                "targets",
                "run_id",
                "attempt",
            )
        }
        body["workflow"] = sha256(WORKFLOW).hexdigest()
        expected = sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.assertEqual(value.plan_sha256, expected)
        for key, changed in (("run_id", 18), ("attempt", 3)):
            self.assertNotEqual(
                value.plan_sha256,
                attempt_bound_plan(
                    **cast(PlanInput, self.args | {key: changed})
                ).plan_sha256,
            )
        self.assertEqual(asdict(value)["revision"], "1" * 40)

    def test_refuses_missing_matrix_manifest_and_bad_attempt(self) -> None:
        for change in (
            {"targets": {"selection": ("selection",), "test": ("Test linux",)}},
            {"targets": {"selection": ("selection",)}},
            {"jobs": (JobSpec("selection", "selection"),)},
            {"links": ()},
            {"attempt": 0},
            {"run_id": True},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                attempt_bound_plan(**cast(PlanInput, self.args | change))
