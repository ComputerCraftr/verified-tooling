# SPDX-License-Identifier: BSD-3-Clause
"""Separate local landing decision over authenticated inputs. Never writes CI status."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from hashlib import sha256
import importlib
import json
import re
from typing import Literal, cast

from .acceptance import CIRun, TargetReceipt, validate_target_inventory
from .plan import Identity
from .matrix_targets import workflow_targets
from .verdict import (
    JobSpec,
    SelectedPlan,
    Verdict,
    evaluate,
    parse_job_specs,
    selected_plan,
)


def _check_attempt_inputs(
    schema: str,
    revision: str,
    tree: str,
    links: tuple[tuple[str, str], ...],
    run_id: int,
    attempt: int,
) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,100}", schema):
        raise ValueError("invalid selection schema")
    if any(
        not re.fullmatch(r"[0-9a-f]{40}", item) or item == "0" * 40
        for item in (revision, tree)
    ):
        raise ValueError("invalid source identity")
    if type(run_id) is not int or type(attempt) is not int or min(run_id, attempt) < 1:
        raise ValueError("invalid selection run")
    if (
        not links
        or len({name for name, _ in links}) != len(links)
        or any(
            not name or not re.fullmatch(r"[0-9a-f]{40}", pin) or pin == "0" * 40
            for name, pin in links
        )
    ):
        raise ValueError("missing or invalid source manifest")


def attempt_bound_plan(
    *,
    schema: str,
    revision: str,
    tree: str,
    links: tuple[tuple[str, str], ...],
    workflow: bytes,
    targets: dict[str, tuple[str, ...]],
    run_id: int,
    attempt: int,
    jobs: tuple[JobSpec, ...],
    mode: Literal["docs", "scoped", "full"],
) -> SelectedPlan:
    """Bind a plan to authenticated inputs and the original hosted attempt.

    The caller authenticates source, workflow and expanded targets; this builder
    checks their internal completeness. Independent executions retain their own IDs.
    """
    _check_attempt_inputs(schema, revision, tree, links, run_id, attempt)
    specs = parse_job_specs([{"name": j.name, "kind": j.kind} for j in jobs])
    if specs != jobs:
        raise ValueError("ambiguous jobs")
    # The v2 wire hash does not include mode or job kinds. Accept only the
    # deterministic interpretation used by that schema, so the same hash
    # cannot describe different obligations.
    canonical = tuple(
        JobSpec(name, "selection" if name == "selection" else "platform")
        for name in sorted(job.name for job in jobs)
    )
    if mode != "full" or jobs != canonical:
        raise ValueError("unsupported attempt plan interpretation")
    prefix = (__package__ or "").rpartition(".")[0]
    preflight = importlib.import_module(
        f"{prefix}.git_support.workflow_preflight"
        if prefix
        else "git_support.workflow_preflight"
    )
    document = preflight.workflow_document(workflow)
    actual_jobs = document["jobs"]
    if not isinstance(actual_jobs, dict) or set(
        cast(dict[str, object], actual_jobs)
    ) != {job.name for job in jobs}:
        raise ValueError("incomplete workflow job manifest")
    if (
        targets.get("selection") != ("selection",)
        or workflow_targets(workflow, set(cast(dict[str, object], actual_jobs)))
        != targets
    ):
        raise ValueError("incomplete or changed workflow targets")
    body = json.dumps(
        {
            "schema": schema,
            "run_id": run_id,
            "attempt": attempt,
            "revision": revision,
            "tree": tree,
            "links": links,
            "workflow": sha256(workflow).hexdigest(),
            "targets": targets,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return selected_plan(
        revision=revision, plan_sha256=sha256(body).hexdigest(), mode=mode, jobs=jobs
    )


Key = tuple[str, str]


@dataclass(frozen=True)
class Lane:
    identity: Identity
    manifest_sha256: str
    targets: tuple[str, ...]
    tests: tuple[str, ...]


@dataclass(frozen=True)
class Observation:
    receipt: TargetReceipt
    runner_id: int
    steps: int
    reason: str


@dataclass(frozen=True)
class Execution:
    lane: Lane
    origin: Literal["local", "hosted"]
    host: str
    execution_id: str
    receipt: TargetReceipt


@dataclass(frozen=True)
class Landing:
    hosted: Verdict
    substitutions: tuple[tuple[int, Execution], ...]


@dataclass(frozen=True)
class AcquisitionEligibility:
    """Scheduling advice only, never an authenticated cancellation or verdict."""

    job_id: int
    lane: Lane
    existing: Execution | None

    @property
    def should_schedule(self) -> bool:
        return self.existing is None


def _inventory(names: tuple[str, ...]) -> None:
    if (
        not names
        or any(not name.strip() for name in names)
        or len(set(names)) != len(names)
    ):
        raise ValueError("empty or ambiguous coverage")


def _check_execution(original: TargetReceipt, lane: Lane, execution: Execution) -> None:
    item = execution.receipt
    if (
        execution.origin not in ("local", "hosted")
        or not execution.host.strip()
        or not execution.execution_id.strip()
    ):
        raise ValueError("missing execution provenance")
    if execution.origin == "hosted" and (
        item.run_id == original.run_id or item.job_id == original.job_id
    ):
        raise ValueError("expected an independent hosted run")
    if execution.lane != lane or item.status != "success":
        raise ValueError("execution differs from selected lane")
    _inventory(lane.tests)
    _inventory(lane.targets)
    validate_target_inventory(
        CIRun(item.run_id, original.head_sha, (item,)),
        lane.identity,
        original.plan_sha256,
        {original.job: (original.target,)},
    )


def _replacement(
    original: TargetReceipt,
    observation: Observation,
    lane: Lane,
    resolve: Callable[[TargetReceipt, Lane], Execution],
) -> Execution:
    if (
        original.status != "cancelled"
        or observation.receipt != original
        or observation.reason != "runner_not_acquired"
        or type(observation.runner_id) is not int
        or observation.runner_id != 0
        or type(observation.steps) is not int
        or observation.steps != 0
    ):
        raise ValueError("not an unstarted runner acquisition cancellation")
    execution = resolve(original, lane)
    _check_execution(original, lane, execution)
    return execution


def _source(plan: SelectedPlan, lanes: dict[Key, Lane]) -> Identity:
    identity = next(iter(lanes.values())).identity
    if not identity.links or identity.revision != plan.revision:
        raise ValueError("missing source or tooling pin")
    for lane in lanes.values():
        actual = lane.identity
        if (actual.revision, actual.tree, actual.links) != (
            identity.revision,
            identity.tree,
            identity.links,
        ):
            raise ValueError("mixed source identities")
        for digest in (lane.manifest_sha256, actual.environment_digest):
            if (
                len(digest) != 64
                or not digest.strip("0")
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                raise ValueError("invalid manifest or environment digest")
    return identity


def _validate_matrix(plan: SelectedPlan, run: CIRun, lanes: dict[Key, Lane]) -> None:
    selected = {
        j.name for j in plan.jobs if j.selected and j.kind in ("platform", "native")
    }
    if not selected or {k[0] for k in lanes} != selected:
        raise ValueError("incomplete platform selection")
    targets = {name: tuple(t for job, t in lanes if job == name) for name in selected}
    validate_target_inventory(run, _source(plan, lanes), plan.plan_sha256, targets)


def queued_macos_acquisition(
    plan: SelectedPlan,
    run: CIRun,
    lanes: dict[Key, Lane],
    key: Key,
    *,
    observe: Callable[[TargetReceipt], Observation],
    existing: Callable[[TargetReceipt, Lane], Execution | None],
) -> AcquisitionEligibility:
    """Advise scheduling only for an authenticated, unassigned queued Mac lane.

    Caller authenticates the plan, run, scheduler observation and any existing
    local result. A positive result is not a cancellation or a landing decision.
    Callback failure is not evidence of absence and must propagate.
    """
    _validate_matrix(plan, run, lanes)
    if key not in lanes:
        raise ValueError("unknown selected lane")
    lane = lanes[key]
    if lane.identity.platform not in ("macos", "darwin"):
        raise ValueError("expected a macOS lane")
    _inventory(lane.tests)
    _inventory(lane.targets)
    original = next(r for r in run.targets if (r.job, r.target) == key)
    observation = observe(original)
    if (
        original.status != "queued"
        or observation.receipt != original
        or observation.reason != "queued_unassigned"
        or type(observation.runner_id) is not int
        or observation.runner_id != 0
        or type(observation.steps) is not int
        or observation.steps != 0
    ):
        raise ValueError("not an unassigned queued runner")
    prior = existing(original, lane)
    if prior is not None:
        if prior.origin != "local":
            raise ValueError("expected an authenticated local execution")
        _check_execution(original, lane, prior)
    return AcquisitionEligibility(original.job_id, lane, prior)


def _check_other_jobs(plan: SelectedPlan, results: dict[str, str], run: CIRun) -> None:
    cancelled = {r.job for r in run.targets if r.status == "cancelled"}
    if any(r.status not in ("success", "cancelled") for r in run.targets):
        raise ValueError("selected target did not pass")
    if any(results.get(job) != "cancelled" for job in cancelled):
        raise ValueError("inconsistent matrix conclusion")
    remaining = {job: status for job, status in results.items() if job not in cancelled}
    unaffected = replace(
        plan, jobs=tuple(j for j in plan.jobs if j.name not in cancelled)
    )
    if not evaluate(unaffected, remaining).passed:
        raise ValueError("other unresolved CI obligations")


def assess_landing(
    plan: SelectedPlan,
    results: dict[str, str],
    run: CIRun,
    lanes: dict[Key, Lane],
    *,
    required_checks: dict[str, str] | None,
    authenticated_names: frozenset[str] | None = None,
    observe: Callable[[TargetReceipt], Observation],
    resolve: Callable[[TargetReceipt, Lane], Execution],
) -> Landing:
    """Caller authenticates workflow expansion, branch rules and original run.

    observe must read trusted scheduler metadata. resolve must authenticate the
    entire receipt and derive actual coverage from it, never echo the request.
    Local run/job IDs are positive identifiers in the local producer namespace.
    A return value permits local consideration only; any refusal raises.
    """
    # None means unknown. An empty result alone is not proof of no rules.
    if required_checks is None or (not required_checks and authenticated_names is None):
        raise ValueError("unknown branch requirements")
    if (
        authenticated_names is not None
        and frozenset(required_checks) != authenticated_names
    ):
        raise ValueError("incomplete branch check results")
    if any(not k.strip() or v != "success" for k, v in required_checks.items()):
        raise ValueError("missing or unsatisfied required checks")
    _validate_matrix(plan, run, lanes)
    hosted = evaluate(plan, results)
    _check_other_jobs(plan, results, run)
    replacements = tuple(
        (r.job_id, _replacement(r, observe(r), lanes[r.job, r.target], resolve))
        for r in run.targets
        if r.status == "cancelled"
    )
    if len({(e.origin, e.host, e.execution_id) for _, e in replacements}) != len(
        replacements
    ):
        raise ValueError("execution credited more than once")
    return Landing(hosted, replacements)


def progress_macos(
    plan: SelectedPlan,
    results: dict[str, str],
    run: CIRun,
    lanes: dict[Key, Lane],
    key: Key,
    *,
    observe: Callable[[TargetReceipt], Observation],
    lookup: Callable[[TargetReceipt, Lane], Execution | None],
    reserve_and_run: Callable[[TargetReceipt, Lane], Execution],
    required_checks: dict[str, str] | None,
    authenticated_names: frozenset[str] | None,
) -> Execution | Landing:
    """Drive one authenticated acquisition event or assess a terminal run.

    The local owner supplies a lease-backed executor which rechecks the live
    queue and receipt store under its lease. It selects only installed commands.
    A queued event can return execution evidence but never a landing.
    """
    _validate_matrix(plan, run, lanes)
    if key not in lanes or lanes[key].identity.platform not in ("macos", "darwin"):
        raise ValueError("unknown Mac target")
    row = next(r for r in run.targets if (r.job, r.target) == key)
    if row.status == "queued":
        eligible = queued_macos_acquisition(
            plan, run, lanes, key, observe=observe, existing=lookup
        )
        if eligible.existing is not None:
            return eligible.existing
        execution = reserve_and_run(row, eligible.lane)
        if execution.origin != "local":
            raise ValueError("expected a local Mac receipt")
        _check_execution(row, eligible.lane, execution)
        return execution

    def resolve(original: TargetReceipt, lane: Lane) -> Execution:
        if (original.job, original.target) != key:
            raise ValueError("unrelated cancellation")
        proof = lookup(original, lane)
        if proof is None or proof.origin != "local":
            raise ValueError("missing authenticated local receipt")
        return proof

    return assess_landing(
        plan,
        results,
        run,
        lanes,
        required_checks=required_checks,
        authenticated_names=authenticated_names,
        observe=observe,
        resolve=resolve,
    )
