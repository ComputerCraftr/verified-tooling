# SPDX-License-Identifier: BSD-3-Clause
"""An acquisition exception must never change hosted qualification."""

from dataclasses import replace
import hashlib
import unittest
from typing import Literal

from ci_plan.acceptance import CIRun, TargetReceipt, validate_targets
from ci_plan.landing import (
    AcquisitionEligibility,
    Execution,
    Lane,
    Observation,
    Landing,
    assess_landing,
    queued_macos_acquisition,
    progress_macos,
)
from ci_plan.plan import Identity
from ci_plan.verdict import JobSpec, selected_plan


class LandingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = Identity(
            "1" * 40,
            "2" * 40,
            (("tools", "3" * 40),),
            "macos",
            "15",
            "arm64",
            "native",
            (("rust", "1.101"),),
            "release",
            (),
            "bin",
            None,
            ".",
            "a" * 64,
        )
        self.plan = selected_plan(
            revision=self.source.revision,
            plan_sha256="4" * 64,
            mode="full",
            jobs=(JobSpec("selection", "selection"), JobSpec("cross", "platform")),
        )
        self.lane = Lane(self.source, "b" * 64, ("bin",), ("unit",))
        data = b"hosted"
        self.job = TargetReceipt(
            "cross",
            "mac",
            11,
            "cancelled",
            12,
            self.source.revision,
            self.plan.plan_sha256,
            hashlib.sha256(data).hexdigest(),
            data,
        )
        self.other = replace(self.job, job_id=14, status="success", target="other")
        self.observation = Observation(self.job, 0, 0, "runner_not_acquired")
        evidence = b"authenticated job transcript"
        self.good = Execution(
            self.lane,
            "local",
            "host",
            "id",
            replace(
                self.job,
                job_id=21,
                run_id=22,
                status="success",
                evidence=evidence,
                evidence_sha256=hashlib.sha256(evidence).hexdigest(),
            ),
        )
        self.required: dict[str, str] | None = {"quality": "success"}
        self.names: frozenset[str] | None = None
        self.results = {"selection": "success", "cross": "cancelled"}

    def decide(
        self, proof: Execution, observation: Observation | None = None
    ) -> Landing:
        return assess_landing(
            self.plan,
            self.results,
            CIRun(12, self.source.revision, (self.job, self.other)),
            {("cross", "mac"): self.lane, ("cross", "other"): self.lane},
            required_checks=self.required,
            authenticated_names=self.names,
            observe=lambda _: observation or self.observation,
            resolve=lambda _, _lane: proof,
        )

    def test_local_acquisition_executes_once_then_assesses_cancellation(self) -> None:
        saved: list[Execution] = []

        def execute(row: TargetReceipt, lane: Lane) -> Execution:
            self.assertEqual(row.status, "queued")
            self.assertEqual(lane, self.lane)
            saved.append(self.good)
            return self.good

        def drive(
            status: Literal["queued", "cancelled"], reason: str
        ) -> Execution | Landing:
            row = replace(self.job, status=status)
            return progress_macos(
                self.plan,
                {**self.results, "cross": status},
                CIRun(12, self.source.revision, (row, self.other)),
                {("cross", "mac"): self.lane, ("cross", "other"): self.lane},
                ("cross", "mac"),
                observe=lambda r: Observation(r, 0, 0, reason),
                lookup=lambda _r, _l: next(iter(saved), None),
                reserve_and_run=execute,
                required_checks=self.required,
                authenticated_names=self.names,
            )

        with self.assertRaises(ValueError):
            drive("cancelled", "runner_not_acquired")
        for _ in range(2):
            self.assertEqual(drive("queued", "queued_unassigned"), self.good)
        self.assertEqual(saved, [self.good])
        with self.assertRaises(ValueError):
            drive("cancelled", "operator_cancelled")
        self.assertIsInstance(drive("cancelled", "runner_not_acquired"), Landing)
        self.required = None
        with self.assertRaises(ValueError):
            drive("cancelled", "runner_not_acquired")

    def test_queued_mac_is_scheduling_advice_only_and_reuses_local_receipt(
        self,
    ) -> None:
        queued = replace(self.job, status="queued")
        observation = Observation(queued, 0, 0, "queued_unassigned")
        run = CIRun(12, self.source.revision, (queued, self.other))
        lanes = {("cross", "mac"): self.lane, ("cross", "other"): self.lane}

        def observe(_receipt: TargetReceipt) -> Observation:
            return observation

        def select(
            item: Observation, prior: Execution | None = None
        ) -> AcquisitionEligibility:
            return queued_macos_acquisition(
                self.plan,
                run,
                lanes,
                ("cross", "mac"),
                observe=lambda _: item,
                existing=lambda _, _lane: prior,
            )

        ready = select(observation)
        self.assertTrue(ready.should_schedule)
        reused = select(observation, self.good)
        self.assertFalse(reused.should_schedule)
        self.assertEqual(reused.existing, self.good)
        for bad in (
            replace(observation, runner_id=1),
            replace(observation, steps=1),
            replace(observation, reason="runner_not_acquired"),
            replace(observation, receipt=self.other),
        ):
            with self.assertRaises(ValueError):
                select(bad)
        for prior in (
            replace(self.good, origin="hosted"),
            replace(self.good, receipt=replace(self.good.receipt, evidence=b"bad")),
        ):
            with self.assertRaises(ValueError):
                select(observation, prior)

        def unknown(_receipt: TargetReceipt, _lane: Lane) -> Execution | None:
            raise RuntimeError("receipt store unavailable")

        with self.assertRaisesRegex(RuntimeError, "receipt store unavailable"):
            queued_macos_acquisition(
                self.plan,
                run,
                lanes,
                ("cross", "mac"),
                observe=observe,
                existing=unknown,
            )
        nonmac = replace(self.lane, identity=replace(self.source, platform="linux"))
        with self.assertRaises(ValueError):
            queued_macos_acquisition(
                self.plan,
                run,
                {("cross", "mac"): nonmac, ("cross", "other"): self.lane},
                ("cross", "mac"),
                observe=observe,
                existing=lambda _, _lane: None,
            )
        with self.assertRaises(ValueError):
            assess_landing(
                self.plan,
                self.results,
                run,
                lanes,
                required_checks={"quality": "success"},
                observe=observe,
                resolve=lambda _, _lane: self.good,
            )

    def test_local_or_other_run_preserves_hosted_failure(self) -> None:
        for execution in (self.good, replace(self.good, origin="hosted")):
            result = self.decide(execution)
            self.assertFalse(result.hosted.passed)
            self.assertEqual(result.substitutions, ((11, execution),))
            self.assertEqual(self.results["cross"], "cancelled")
        with self.assertRaises(ValueError):
            validate_targets(
                CIRun(12, self.source.revision, (self.job,)),
                self.source,
                self.plan.plan_sha256,
                {"cross": ("mac",)},
            )

    def test_never_substitute_a_started_cancelled_or_unrelated_job(self) -> None:
        o = self.observation
        for item in (
            replace(o, runner_id=2),
            replace(o, steps=1),
            replace(o, reason="timeout"),
            replace(o, receipt=self.other),
        ):
            with self.assertRaises(ValueError):
                self.decide(self.good, item)
        for status in ("failure", "skipped"):
            self.other = replace(self.other, status=status)
            with self.assertRaises(ValueError):
                self.decide(self.good)

    def test_configuration_inventory_and_evidence_are_exact(self) -> None:
        src = self.source
        for source in (
            replace(src, arch="other"),
            replace(src, tools=(("rust", "old"),)),
            replace(src, environment_digest="e" * 64),
            replace(src, tree="6" * 40),
            replace(src, links=(("tools", "7" * 40),)),
        ):
            with self.assertRaises(ValueError):
                self.decide(
                    replace(self.good, lane=replace(self.lane, identity=source))
                )
        r = self.good.receipt
        for bad in (
            replace(r, evidence=b"tampered"),
            replace(r, head_sha="8" * 40),
            replace(r, plan_sha256="9" * 64),
            replace(r, status="failure"),
            replace(r, target="other"),
        ):
            with self.assertRaises(ValueError):
                self.decide(replace(self.good, receipt=bad))
        for lane in (
            replace(self.lane, tests=()),
            replace(self.lane, targets=()),
            replace(self.lane, tests=("other",)),
            replace(self.lane, manifest_sha256="f" * 64),
        ):
            with self.assertRaises(ValueError):
                self.decide(replace(self.good, lane=lane))
        self.lane = replace(self.lane, tests=())
        with self.assertRaises(ValueError):
            self.decide(replace(self.good, lane=self.lane))

    def test_required_and_other_checks_are_mandatory(self) -> None:
        self.results["selection"] = "failure"
        with self.assertRaises(ValueError):
            self.decide(self.good)
        self.results["selection"] = "success"
        for checks in ({"cross": "cancelled"}, {"quality": "failure"}, {}):
            self.required = checks
            with self.assertRaises(ValueError):
                self.decide(self.good)

    def test_known_empty_branch_rules_are_distinct_from_unknown(self) -> None:
        self.required = None
        with self.assertRaises(ValueError):
            self.decide(self.good)
        self.required = {}
        self.names = frozenset({"required"})
        with self.assertRaises(ValueError):
            self.decide(self.good)
        self.names = frozenset()
        self.assertFalse(self.decide(self.good).hosted.passed)
