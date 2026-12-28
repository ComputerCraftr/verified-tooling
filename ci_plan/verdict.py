# SPDX-License-Identifier: BSD-3-Clause
"""Evaluate a source-bound selected plan against actual upstream job results.

The caller must authenticate the selected plan and supply the real GitHub
`needs` context from an always-run job. This module cannot authenticate a
caller-provided JSON string or repair a caller that omits jobs from `needs`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import re
import sys
from typing import Literal, cast


@dataclass(frozen=True)
class Obligation:
    name: str
    kind: Literal["selection", "docs", "native", "platform"]
    selected: bool
    omission: str | None


@dataclass(frozen=True)
class JobSpec:
    name: str
    kind: Literal["selection", "docs", "native", "platform"]


def parse_job_specs(value: object) -> tuple[JobSpec, ...]:
    """Validate the authenticated caller's complete list of CI job identities."""
    if not isinstance(value, list):
        raise ValueError("invalid job specification count")
    values = cast(list[object], value)
    if not 2 <= len(values) <= 128:
        raise ValueError("invalid job specification count")
    jobs: list[JobSpec] = []
    for raw in values:
        entry = _object(raw, {"name", "kind"})
        name, kind = entry["name"], entry["kind"]
        if (
            not isinstance(name, str)
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,99}", name) is None
            or kind not in ("selection", "docs", "native", "platform")
        ):
            raise ValueError("invalid job specification")
        jobs.append(JobSpec(name, kind))
    if len({job.name for job in jobs}) != len(jobs):
        raise ValueError("duplicate job specification")
    if sum(
        job.name == "selection" and job.kind == "selection" for job in jobs
    ) != 1 or any(job.kind == "selection" and job.name != "selection" for job in jobs):
        raise ValueError("expected one selection job")
    if not any(job.kind in ("native", "platform") for job in jobs):
        raise ValueError("missing qualification job")
    return tuple(jobs)


@dataclass(frozen=True)
class SelectedPlan:
    revision: str
    plan_sha256: str
    mode: Literal["docs", "scoped", "full"]
    jobs: tuple[Obligation, ...]


@dataclass(frozen=True)
class Verdict:
    passed: bool
    failures: tuple[str, ...]


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected selected-plan object")
    result = cast(dict[str, object], value)
    if set(result) != fields:
        raise ValueError("invalid selected-plan fields")
    return result


def _load(data: str) -> object:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON field")
        return result

    if len(data.encode("utf-8")) > 1048576:
        raise ValueError("verdict input too large")
    return json.loads(data, object_pairs_hook=unique)


def parse_plan(data: str, *, revision: str, plan_sha256: str) -> SelectedPlan:
    """Require exact identities, explicit omission reasons and closed job kinds."""
    item = _object(_load(data), {"schema", "revision", "plan_sha256", "mode", "jobs"})
    if (
        item["schema"] != "ci-selected-plan-v1"
        or not re.fullmatch(r"[0-9a-f]{40}", revision)
        or not revision.strip("0")
        or not re.fullmatch(r"[0-9a-f]{64}", plan_sha256)
        or not plan_sha256.strip("0")
        or item["revision"] != revision
        or item["plan_sha256"] != plan_sha256
        or item["mode"] not in ("docs", "scoped", "full")
        or not isinstance(item["jobs"], list)
    ):
        raise ValueError("invalid selected-plan identity or mode")
    raw_jobs = cast(list[object], item["jobs"])
    if not 1 <= len(raw_jobs) <= 128:
        raise ValueError("invalid selected-plan job count")
    jobs: list[Obligation] = []
    for raw in raw_jobs:
        entry = _object(raw, {"name", "kind", "selected", "omission"})
        name, kind, selected, omission = (
            entry[k] for k in ("name", "kind", "selected", "omission")
        )
        if (
            not isinstance(name, str)
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,99}", name) is None
            or kind not in ("selection", "docs", "native", "platform")
            or type(selected) is not bool
            or (selected and omission is not None)
            or (
                not selected
                and (
                    not isinstance(omission, str)
                    or not omission.strip()
                    or len(omission) > 512
                )
            )
        ):
            raise ValueError("invalid job obligation")
        jobs.append(
            Obligation(
                name,
                kind,
                selected,
                cast(str | None, omission),
            )
        )
    if len({job.name for job in jobs}) != len(jobs):
        raise ValueError("duplicate job obligation")
    if sum(job.kind == "selection" and job.selected for job in jobs) != 1 or any(
        job.kind == "selection" and not job.selected for job in jobs
    ):
        raise ValueError("one selection job must be selected")
    mode: Literal["docs", "scoped", "full"]
    if item["mode"] == "docs":
        mode = "docs"
    elif item["mode"] == "scoped":
        mode = "scoped"
    else:
        mode = "full"
    if mode == "docs" and (
        not any(job.kind == "docs" and job.selected for job in jobs)
        or any(job.kind in ("native", "platform") and job.selected for job in jobs)
    ):
        raise ValueError("docs mode requires documentation only")
    if mode != "docs" and not any(
        job.kind in ("native", "platform") and job.selected for job in jobs
    ):
        raise ValueError("source plan lacks selected native or platform work")
    return SelectedPlan(revision, plan_sha256, mode, tuple(jobs))


def parse_needs(data: str) -> dict[str, str]:
    """Read GitHub's `needs` result values without accepting duplicate keys."""
    value = _load(data)
    if not isinstance(value, dict):
        raise ValueError("needs must be an object")
    results: dict[str, str] = {}
    for name, raw in cast(dict[str, object], value).items():
        if not isinstance(raw, dict):
            raise ValueError("invalid needs entry")
        entry = cast(dict[str, object], raw)
        status = entry.get("result")
        if status not in ("success", "failure", "cancelled", "skipped"):
            raise ValueError("invalid needs result")
        results[name] = status
    return results


def selected_plan(
    *,
    revision: str,
    plan_sha256: str,
    mode: Literal["docs", "scoped", "full"],
    jobs: tuple[JobSpec, ...],
) -> SelectedPlan:
    """Derive the closed selected-job receipt from authenticated job specs."""
    obligations: list[dict[str, object]] = []
    for job in jobs:
        selected = job.kind == "selection" or (
            job.kind == "docs" if mode == "docs" else job.kind in ("native", "platform")
        )
        obligations.append(
            {
                "name": job.name,
                "kind": job.kind,
                "selected": selected,
                "omission": None
                if selected
                else (
                    "documentation only" if mode == "docs" else "source qualification"
                ),
            }
        )
    return parse_plan(
        json.dumps(
            {
                "schema": "ci-selected-plan-v1",
                "revision": revision,
                "plan_sha256": plan_sha256,
                "mode": mode,
                "jobs": obligations,
            }
        ),
        revision=revision,
        plan_sha256=plan_sha256,
    )


def evaluate(plan: SelectedPlan, results: dict[str, str]) -> Verdict:
    """Require success for each selected job and explain every omitted job."""
    return _evaluate(plan.jobs, results)


def _evaluate(jobs: tuple[Obligation, ...], results: dict[str, str]) -> Verdict:
    failures: list[str] = []
    known = {job.name for job in jobs}
    failures.extend(
        f"unexpected result: {name}" for name in sorted(set(results) - known)
    )
    for job in jobs:
        status = results.get(job.name)
        if job.selected and status != "success":
            failures.append(f"selected {job.name}: {status or 'missing'}")
        elif not job.selected and status not in (None, "skipped"):
            failures.append(f"omitted {job.name} unexpectedly {status}")
    return Verdict(not failures, tuple(failures))


def main() -> None:
    results = parse_needs(os.environ["CI_NEEDS_JSON"])
    if sys.argv[1:] and sys.argv[1] == "--require":
        names = sys.argv[2:]
        if (
            not names
            or len(set(names)) != len(names)
            or any(not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]*", n) for n in names)
        ):
            raise ValueError("invalid fixed workflow obligations")
        verdict = _evaluate(
            tuple(Obligation(n, "platform", True, None) for n in names), results
        )
    elif sys.argv[1:]:
        raise ValueError("unknown verdict options")
    else:
        plan = parse_plan(
            os.environ["CI_SELECTED_PLAN_JSON"],
            revision=os.environ["CALLER_SHA"],
            plan_sha256=os.environ["CI_PLAN_SHA256"],
        )
        verdict = evaluate(plan, results)
    print(json.dumps(asdict(verdict), sort_keys=True))
    if not verdict.passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
