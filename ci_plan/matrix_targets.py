# SPDX-License-Identifier: BSD-3-Clause
"""Derive literal job display names from an authenticated workflow.

Only static matrix axes or include-only matrices are supported. Other GitHub
expression forms fail closed. Callers must authenticate the CI job API data;
these names do not establish runner hardware or execution by themselves.
"""

from __future__ import annotations

import importlib
import itertools
import math
import re
from typing import Any, cast

_prefix = (__package__ or "").rpartition(".")[0]
_preflight: Any = importlib.import_module(
    f"{_prefix}.git_support.workflow_preflight"
    if _prefix
    else "git_support.workflow_preflight"
)
_EXPR = re.compile(r"\$\{\{\s*matrix\.([A-Za-z_][A-Za-z_0-9]*)\s*\}\}")


def _include_rows(matrix: dict[str, object]) -> list[dict[str, object]]:
    rows = matrix["include"]
    if len(matrix) != 1 or not isinstance(rows, list) or not rows:
        raise ValueError("unsupported matrix include")
    raw_rows = cast(list[object], rows)
    if not all(
        isinstance(row, dict) and bool(cast(dict[object, object], row))
        for row in raw_rows
    ):
        raise ValueError("invalid matrix row")
    values = cast(list[dict[str, object]], rows)
    if any(set(row) != set(values[0]) for row in values):
        raise ValueError("inconsistent matrix rows")
    return values


def _axis_rows(matrix: dict[str, object]) -> list[dict[str, object]]:
    if "exclude" in matrix or not all(
        isinstance(v, list)
        and bool(cast(list[object], v))
        and len(cast(list[object], v)) <= 64
        for v in matrix.values()
    ):
        raise ValueError("unsupported matrix axes")
    keys = list(matrix)
    axes = cast(list[list[object]], list(matrix.values()))
    if any(len(set(map(str, axis))) != len(axis) for axis in axes):
        raise ValueError("duplicate matrix axis value")
    if math.prod(len(axis) for axis in axes) > 64:
        raise ValueError("matrix exceeds bound")
    return [dict(zip(keys, row, strict=True)) for row in itertools.product(*axes)]


def _rows(matrix: dict[str, object]) -> list[dict[str, str]]:
    if not matrix:
        raise ValueError("empty matrix")
    values = _include_rows(matrix) if "include" in matrix else _axis_rows(matrix)
    if len(values) > 64:
        raise ValueError("matrix exceeds bound")
    for row in values:
        if any(
            re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", k) is None
            or not isinstance(v, str)
            or not v
            or len(v) > 200
            or "${{" in v
            for k, v in row.items()
        ):
            raise ValueError("invalid literal matrix value")
    return cast(list[dict[str, str]], values)


def _job_rows(strategy: object) -> list[dict[str, str]]:
    if strategy is None:
        return [{}]
    if not isinstance(strategy, dict):
        raise ValueError("unsupported job strategy")
    fields = cast(dict[str, object], strategy)
    if not isinstance(fields.get("matrix"), dict):
        raise ValueError("unsupported job strategy")
    return _rows(cast(dict[str, object], fields["matrix"]))


def _expand_name(name: str, row: dict[str, str]) -> str:
    def substitute(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in row:
            raise ValueError("missing matrix name axis")
        return row[key]

    target = _EXPR.sub(substitute, name)
    if "${{" in target or "}}" in target or not target:
        raise ValueError("unsupported dynamic job name")
    return target


def _reusable_names(name: str, child_source: bytes) -> tuple[str, ...]:
    child_doc = _preflight.workflow_document(child_source)
    child_jobs = cast(dict[str, object], child_doc["jobs"])
    if not child_jobs:
        raise ValueError("invalid reusable workflow jobs")
    child_targets: dict[str, tuple[str, ...]] = {}
    for job, raw in sorted(child_jobs.items()):
        if not isinstance(raw, dict):
            raise ValueError("invalid reusable workflow job")
        entry = cast(dict[str, object], raw)
        if entry.get("uses") is not None:
            raise ValueError("nested reusable workflow is unsupported")
        child_targets[job] = _plain_job_targets(job, entry)
    if "${{" in name or "}}" in name:
        raise ValueError("dynamic reusable job name")
    return tuple(
        f"{name} / {child}" for targets in child_targets.values() for child in targets
    )


def _job_name(job: str, entry: dict[str, object]) -> str:
    name = entry.get("name", job)
    if not isinstance(name, str) or not name or len(name) > 500:
        raise ValueError("invalid job name")
    return name


def _plain_job_targets(job: str, entry: dict[str, object]) -> tuple[str, ...]:
    name = _job_name(job, entry)
    rows = _job_rows(entry.get("strategy"))
    rendered = [_expand_name(name, row) for row in rows]
    if len(set(rendered)) != len(rendered):
        raise ValueError("matrix job names are not distinct")
    return tuple(rendered)


def _job_targets(
    job: str, entry: dict[str, object], reusable: dict[str, bytes]
) -> tuple[str, ...]:
    uses = entry.get("uses")
    if uses is not None:
        if (
            job not in reusable
            or entry.get("strategy") is not None
            or not isinstance(uses, str)
        ):
            raise ValueError("unauthenticated or unsupported reusable workflow")
        return _reusable_names(_job_name(job, entry), reusable[job])
    if job in reusable:
        raise ValueError("unexpected reusable workflow source")
    return _plain_job_targets(job, entry)


def workflow_targets(
    source: bytes, required: set[str], *, reusable: dict[str, bytes] | None = None
) -> dict[str, tuple[str, ...]]:
    """Return exact expected display names for required jobs, or reject ambiguity."""
    if not source or len(source) > 1_048_576 or not required:
        raise ValueError("invalid workflow or required jobs")
    reusable = {} if reusable is None else reusable
    document = _preflight.workflow_document(source)
    jobs = cast(dict[str, object], document["jobs"])
    result: dict[str, tuple[str, ...]] = {}
    for job in sorted(required):
        entry = jobs.get(job)
        if not isinstance(entry, dict):
            raise ValueError(f"workflow lacks job: {job}")
        entry = cast(dict[str, object], entry)
        result[job] = _job_targets(job, entry, reusable)
    if len({target for targets in result.values() for target in targets}) != sum(
        map(len, result.values())
    ):
        raise ValueError("job names are not globally distinct")
    return result
