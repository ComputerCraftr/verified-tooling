# SPDX-License-Identifier: BSD-3-Clause
"""Bounded acceptance checks over caller-authenticated evidence and Git trees.

The caller authenticates CI job results, receipt contents and the plan source;
this validator cannot establish hosted-job provenance from arbitrary JSON.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, Literal, cast

from .matrix_targets import workflow_targets
from .reusable_targets import authenticated_reusable
from .plan import Identity
from .verdict import evaluate, parse_job_specs, parse_plan, selected_plan as derive_plan

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)


@dataclass(frozen=True)
class Predicate:
    name: str
    evidence_sha256: str


@dataclass(frozen=True)
class Receipt:
    name: str
    identity: Identity
    plan_sha256: str
    status: Literal["passed", "failed"]
    evidence: bytes


@dataclass(frozen=True)
class TargetReceipt:
    job: str
    target: str
    job_id: int
    status: Literal["success", "failure", "cancelled", "skipped", "queued"]
    run_id: int
    head_sha: str
    plan_sha256: str
    evidence_sha256: str
    evidence: bytes


@dataclass(frozen=True)
class CIRun:
    run_id: int
    head_sha: str
    targets: tuple[TargetReceipt, ...]


@dataclass(frozen=True)
class Removals:
    baseline: str
    baseline_links: tuple[str, ...]
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Accepted:
    revision: str
    tree: str
    main_revision: str
    predicates: tuple[str, ...]
    removed_paths: tuple[str, ...]


def _oid(value: str, *, sha256: bool = False) -> None:
    valid = len(value) == 64 if sha256 else len(value) in (40, 64)
    if not valid or re.fullmatch(r"[0-9a-f]+", value) is None or not value.strip("0"):
        raise ValueError("invalid Git identity or digest")


def _path(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or str(path) != value
        or any(part in (".", "..") for part in path.parts)
    ):
        raise ValueError("invalid removal path")
    return value


def _snapshot(
    root: Path, revision: str, links: tuple[str, ...], *, targets: tuple[str, ...] = ()
) -> Any:
    _oid(revision)
    if len(set(links)) != len(links):
        raise ValueError("duplicate Gitlink path")
    for name in links:
        _path(name)
    return inventory.snapshot_git(
        root,
        revision,
        targets=frozenset(targets),
        suffixes=(".py",),
        excluded_gitlinks=frozenset(links),
    )


def _paths(snapshot: Any) -> set[str]:
    return (
        {f.entry.path for f in snapshot.files}
        | {e.path for e in snapshot.excluded_files}
        | {e.path for e in snapshot.excluded_gitlinks}
    )


def _git(root: Path, *argv: str) -> str:
    return cast(
        str,
        process.check_output(
            ["git", *argv],
            cwd=root,
            env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
            text=True,
            timeout=30,
        ),
    ).strip()


def _ancestor(root: Path, older: str, newer: str) -> None:
    process.run(
        ["git", "merge-base", "--is-ancestor", older, newer],
        cwd=root,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        check=True,
        timeout=30,
    )


def source_snapshot(
    root: Path,
    identity: Identity,
    plan_path: str,
    plan_source: bytes,
    workflow_path: str,
    workflow_source: bytes,
) -> Any:
    if not plan_source or len(plan_source) > 1048576:
        raise ValueError("invalid plan source")
    selected_path = _path(plan_path)
    workflow_path = _path(workflow_path)
    if (
        selected_path == workflow_path
        or not workflow_source
        or len(workflow_source) > 1048576
    ):
        raise ValueError("invalid workflow source")
    current = _snapshot(
        root,
        identity.revision,
        tuple(name for name, _ in identity.links),
        targets=(selected_path, workflow_path),
    )
    if current.revision != identity.revision or tuple(
        sorted((e.path, e.oid) for e in current.excluded_gitlinks)
    ) != tuple(sorted(identity.links)):
        raise ValueError("source or Gitlink mismatch")
    if not any(
        f.entry.path == selected_path and f.data == plan_source for f in current.files
    ):
        raise ValueError("plan source does not match authenticated Git tree")
    if not any(
        f.entry.path == workflow_path and f.data == workflow_source
        for f in current.files
    ):
        raise ValueError("workflow source does not match authenticated Git tree")
    return current


def validate_target_inventory(
    ci_run: CIRun,
    identity: Identity,
    digest: str,
    required_targets: dict[str, tuple[str, ...]],
) -> None:
    if (
        type(ci_run.run_id) is not int
        or ci_run.run_id <= 0
        or ci_run.head_sha != identity.revision
    ):
        raise ValueError("invalid workflow run identity")
    jobs = {(receipt.job, receipt.target) for receipt in ci_run.targets}
    expected = {
        (job, target) for job, targets in required_targets.items() for target in targets
    }
    ids = [receipt.job_id for receipt in ci_run.targets]
    if (
        len(jobs) != len(ci_run.targets)
        or jobs != expected
        or any(type(job_id) is not int or job_id <= 0 for job_id in ids)
        or len(set(ids)) != len(ids)
    ):
        raise ValueError("missing, duplicate or unexpected CI target receipt")
    for target_receipt in ci_run.targets:
        _oid(target_receipt.evidence_sha256, sha256=True)
        if (
            type(target_receipt.run_id) is not int
            or target_receipt.run_id != ci_run.run_id
            or target_receipt.head_sha != ci_run.head_sha
            or target_receipt.plan_sha256 != digest
            or not target_receipt.evidence
            or len(target_receipt.evidence) > 1048576
            or hashlib.sha256(target_receipt.evidence).hexdigest()
            != target_receipt.evidence_sha256
        ):
            raise ValueError("invalid CI target receipt")


def validate_targets(
    ci_run: CIRun,
    identity: Identity,
    digest: str,
    required_targets: dict[str, tuple[str, ...]],
) -> None:
    validate_target_inventory(ci_run, identity, digest, required_targets)
    if any(target.status != "success" for target in ci_run.targets):
        raise ValueError("invalid CI target receipt")


def _coverage(
    root: Path,
    identity: Identity,
    plan_source: bytes,
    workflow_source: bytes,
    selected_plan: str,
    ci_results: dict[str, str],
    ci_run: CIRun,
) -> str:
    digest = hashlib.sha256(plan_source).hexdigest()
    plan = parse_plan(selected_plan, revision=identity.revision, plan_sha256=digest)

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate authenticated plan field")
        return result

    raw: object = json.loads(plan_source, object_pairs_hook=unique)
    if not isinstance(raw, dict):
        raise ValueError("invalid authenticated plan")
    job_specs = parse_job_specs(cast(dict[str, object], raw).get("jobs"))
    if plan != derive_plan(
        revision=identity.revision, plan_sha256=digest, mode="full", jobs=job_specs
    ):
        raise ValueError("selected jobs do not match the full authenticated plan")
    if not any(
        job.selected and job.kind in ("native", "platform") for job in plan.jobs
    ):
        raise ValueError("missing required CI coverage")
    required_jobs = {
        job.name
        for job in plan.jobs
        if job.selected and job.kind in ("native", "platform")
    }
    validate_targets(
        ci_run,
        identity,
        digest,
        workflow_targets(
            workflow_source,
            required_jobs,
            reusable=authenticated_reusable(
                root, identity, workflow_source, required_jobs
            ),
        ),
    )
    verdict = evaluate(plan, ci_results)
    if not verdict.passed:
        raise ValueError(f"CI obligations failed: {verdict.failures}")
    return digest


def _predicate_receipts(
    identity: Identity,
    digest: str,
    predicates: tuple[Predicate, ...],
    receipts: tuple[Receipt, ...],
) -> tuple[str, ...]:
    if not 1 <= len(predicates) <= 128 or len(receipts) != len(predicates):
        raise ValueError("missing or excessive predicate receipts")
    names = [p.name for p in predicates]
    if len(set(names)) != len(names) or any(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", n) is None for n in names
    ):
        raise ValueError("invalid or duplicate predicate")
    found = {receipt.name: receipt for receipt in receipts}
    if len(found) != len(receipts) or set(found) != set(names):
        raise ValueError("missing, duplicate or unexpected receipt")
    for predicate in predicates:
        _oid(predicate.evidence_sha256, sha256=True)
        receipt = found[predicate.name]
        if (
            receipt.identity != identity
            or receipt.plan_sha256 != digest
            or receipt.status != "passed"
            or not receipt.evidence
            or len(receipt.evidence) > 1048576
            or hashlib.sha256(receipt.evidence).hexdigest() != predicate.evidence_sha256
        ):
            raise ValueError(f"invalid receipt: {predicate.name}")
    return tuple(names)


def _removed(
    root: Path, identity: Identity, current: Any, main: Any, removals: Removals
) -> tuple[str, ...]:
    removed = tuple(_path(path) for path in removals.paths)
    if not removed or len(set(removed)) != len(removed):
        raise ValueError("missing or duplicate removal requirements")
    before = _snapshot(root, removals.baseline, removals.baseline_links)
    _ancestor(root, removals.baseline, identity.revision)
    old_paths, new_paths, main_paths = _paths(before), _paths(current), _paths(main)
    for path in removed:
        prefix = path + "/"
        if not any(
            item == path or item.startswith(prefix) for item in old_paths
        ) or any(
            item == path or item.startswith(prefix) for item in new_paths | main_paths
        ):
            raise ValueError(f"required old path not removed: {path}")
    return removed


def landed_removals(
    root: Path,
    identity: Identity,
    main_revision: str,
    current: Any,
    removals: Removals | None,
) -> tuple[str, ...]:
    if (
        _git(root, "rev-parse", "--verify", f"{identity.revision}^{{tree}}")
        != identity.tree
    ):
        raise ValueError("source tree mismatch")
    if (
        _git(root, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
        != main_revision
    ):
        raise ValueError("origin/main does not match the supplied revision")
    _ancestor(root, identity.revision, main_revision)
    main = _snapshot(root, main_revision, tuple(name for name, _ in identity.links))
    if tuple(sorted((e.path, e.oid) for e in main.excluded_gitlinks)) != tuple(
        sorted(identity.links)
    ):
        raise ValueError("origin/main Gitlink mismatch")
    removed = (
        _removed(root, identity, current, main, removals)
        if removals is not None
        else ()
    )
    if (
        _git(root, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
        != main_revision
    ):
        raise ValueError("origin/main changed during acceptance validation")
    return removed


def validate(
    root: Path,
    identity: Identity,
    *,
    main_revision: str,
    plan_path: str,
    plan_source: bytes,
    workflow_path: str,
    workflow_source: bytes,
    selected_plan: str,
    ci_results: dict[str, str],
    ci_run: CIRun,
    predicates: tuple[Predicate, ...],
    receipts: tuple[Receipt, ...],
    removals: Removals | None = None,
) -> Accepted:
    """Verify exact source, CI coverage, all predicate receipts and Git ancestry."""
    root = root.resolve(strict=True)
    if any(
        name in os.environ
        for name in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        )
    ):
        raise ValueError("Git repository overrides are unsupported")
    _oid(main_revision)
    current = source_snapshot(
        root, identity, plan_path, plan_source, workflow_path, workflow_source
    )
    digest = _coverage(
        root, identity, plan_source, workflow_source, selected_plan, ci_results, ci_run
    )
    names = _predicate_receipts(identity, digest, predicates, receipts)
    removed = landed_removals(root, identity, main_revision, current, removals)
    return Accepted(identity.revision, identity.tree, main_revision, names, removed)
