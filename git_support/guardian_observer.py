# SPDX-License-Identifier: BSD-3-Clause
"""Validate protected observations against separately authorized proof scope.

This module does not capture or authenticate observations. The caller must
obtain the scope from an independent authority and the observation from a
protected verifier, not from the proof process or its writable output.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import cast

from .proof_job import validate_receipt
from .source_revision import wire

LIMIT = 1 << 20
MAX_THEORIES = 8192
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.']*\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
OID = re.compile(r"[a-f0-9]{40}\Z")


@dataclass(frozen=True)
class SessionScope:
    name: str
    theories: tuple[str, ...]


@dataclass(frozen=True)
class Scope:
    request: bytes
    task: str
    generation: int
    runtime_sha256: str
    snapshot_sha256: str
    dependencies_sha256: str
    sessions: tuple[SessionScope, ...]


@dataclass(frozen=True)
class SessionObservation:
    name: str
    kernel_theories: tuple[str, ...]
    afp_theories: tuple[str, ...]
    kernel_exit: int
    afp_exit: int
    afp_findings: int
    kernel_capture_sha256: str
    afp_capture_sha256: str


@dataclass(frozen=True)
class Observation:
    request_sha256: str
    task: str
    generation: int
    runtime_sha256: str
    snapshot_sha256: str
    dependencies_sha256: str
    dependency_exit: int
    sessions: tuple[SessionObservation, ...]


@dataclass(frozen=True)
class Records:
    audit: bytes
    sessions: tuple[tuple[bytes, bytes], ...]
    report: bytes
    accepted: bytes


def _hash(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def _digest(value: str) -> bool:
    return SHA.fullmatch(value) is not None and value != "0" * 64


def _names(names: tuple[str, ...]) -> None:
    if (
        not names
        or len(names) > MAX_THEORIES
        or any(
            type(n) is not str or len(n) > 256 or NAME.fullmatch(n) is None
            for n in names
        )
        or len(set(names)) != len(names)
    ):
        raise ValueError("invalid theory inventory")


def _request(raw: bytes) -> tuple[dict[str, object], dict[str, str]]:
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("invalid request size")
    parsed: object = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("noncanonical request")
    request = cast(dict[str, object], parsed)
    if wire(request) != raw:
        raise ValueError("noncanonical request")
    if set(request) != {
        "source",
        "tree",
        "pin",
        "root",
        "base",
        "sessions",
        "scratch",
        "timeout",
        "session_timeout",
        "threads",
    }:
        raise ValueError("invalid request fields")
    ids = {k: request[k] for k in ("source", "tree", "pin")}
    if (
        any(type(v) is not str or OID.fullmatch(v) is None for v in ids.values())
        or type(request["base"]) is not str
        or OID.fullmatch(request["base"]) is None
        or any(
            type(request[k]) is not int or request[k] != v
            for k, v in (("threads", 4), ("session_timeout", 300), ("timeout", 680))
        )
        or any(
            not isinstance(request[k], str) or not str(request[k]).startswith("/")
            for k in ("root", "scratch")
        )
    ):
        raise ValueError("invalid request identity or policy")
    return request, cast(dict[str, str], ids)


def _scope(scope: Scope) -> tuple[dict[str, str], tuple[str, ...]]:
    request, ids = _request(scope.request)
    if (
        SHA.fullmatch(scope.task) is None
        or type(scope.generation) is not int
        or scope.generation <= 0
        or any(
            not _digest(v)
            for v in (
                scope.runtime_sha256,
                scope.snapshot_sha256,
                scope.dependencies_sha256,
            )
        )
    ):
        raise ValueError("invalid authorized identity")
    if not 0 < len(scope.sessions) <= 64:
        raise ValueError("invalid session scope")
    names = tuple(s.name for s in scope.sessions)
    _names(names)
    if (
        request["sessions"] != list(names)
        or sum(len(s.theories) for s in scope.sessions) > MAX_THEORIES
    ):
        raise ValueError("session inventory mismatch")
    for item in scope.sessions:
        _names(item.theories)
    return ids, names


def _verify_capture(scope: Scope, capture: Observation, names: tuple[str, ...]) -> None:
    if (
        capture.request_sha256 != _hash(scope.request)
        or capture.task != scope.task
        or type(capture.generation) is not int
        or capture.generation != scope.generation
        or capture.runtime_sha256 != scope.runtime_sha256
        or capture.snapshot_sha256 != scope.snapshot_sha256
        or capture.dependencies_sha256 != scope.dependencies_sha256
        or type(capture.dependency_exit) is not int
        or capture.dependency_exit != 0
        or len(capture.sessions) != len(names)
    ):
        raise ValueError("capture identity or dependency mismatch")


def _session(
    expected: SessionScope, actual: SessionObservation, common: dict[str, object]
) -> tuple[dict[str, object], tuple[bytes, bytes]]:
    if (
        actual.name != expected.name
        or actual.kernel_theories != expected.theories
        or actual.afp_theories != expected.theories
        or any(
            type(x) is not int or x != 0
            for x in (actual.kernel_exit, actual.afp_exit, actual.afp_findings)
        )
        or any(
            not _digest(x)
            for x in (actual.kernel_capture_sha256, actual.afp_capture_sha256)
        )
    ):
        raise ValueError("incomplete or mismatched session observation")
    row = dict(name=expected.name, theories=list(expected.theories))
    kernel = wire(
        {
            **common,
            "kind": "kernel",
            **row,
            "passed": True,
            "capture_sha256": actual.kernel_capture_sha256,
        }
    )
    afp = wire(
        {
            **common,
            "kind": "afp",
            **row,
            "passed": True,
            "capture_sha256": actual.afp_capture_sha256,
        }
    )
    return {**row, "kernel_sha256": _hash(kernel), "afp_sha256": _hash(afp)}, (
        kernel,
        afp,
    )


def observe(scope: Scope, capture: Observation) -> Records:
    """Compare separately trusted scope and protected capture; do not acquire either.

    The verifier must authenticate and retain the captured raw evidence itself.
    """
    ids, names = _scope(scope)
    _verify_capture(scope, capture, names)
    common: dict[str, object] = dict(
        task=scope.task, generation=scope.generation, request=_hash(scope.request)
    )
    audit = wire(
        {
            **common,
            "kind": "dependencies",
            "sessions": list(names),
            "passed": True,
            **ids,
            "runtime_sha256": capture.runtime_sha256,
            "snapshot_sha256": capture.snapshot_sha256,
            "dependencies_sha256": capture.dependencies_sha256,
        }
    )
    rows: list[dict[str, object]] = []
    records: list[tuple[bytes, bytes]] = []
    for expected, actual in zip(scope.sessions, capture.sessions, strict=True):
        row, record = _session(expected, actual, common)
        rows.append(row)
        records.append(record)
    report = wire(
        validate_receipt(
            {**ids, "sessions": rows, "dependency_audit_sha256": _hash(audit)},
            ids,
            names,
        )
    )
    accepted = wire({**common, "report": _hash(report)})
    return Records(audit, tuple(records), report, accepted)
