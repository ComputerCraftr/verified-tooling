# SPDX-License-Identifier: BSD-3-Clause
"""Non-root proof_job adapter. Only consume independently sealed observations."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import cast

from .portable import digest
from .proof_job import validate_receipt
from .source_revision import wire

_prefix = (__package__ or "").rpartition(".")[0]
service = importlib.import_module(
    f"{_prefix}.process.guardian_service" if _prefix else "process.guardian_service"
)
LIMIT = 1 << 20


def document(raw: bytes) -> dict[str, object]:
    value: object = json.loads(raw)
    if (
        not isinstance(value, dict)
        or wire(cast(dict[str, object], value)) != raw
        or len(raw) > LIMIT
    ):
        raise ValueError("noncanonical proof record")
    return cast(dict[str, object], value)


def artifact(path: Path) -> bytes:
    service.trusted(path, False)
    if path.stat().st_nlink != 1:
        raise ValueError("aliased verifier evidence")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ValueError("missing or oversized observation")
    return data


def _capture(value: object) -> str:
    if (
        type(value) is not str
        or not re.fullmatch("[0-9a-f]{64}", value)
        or value == "0" * 64
    ):
        raise ValueError("invalid verifier capture digest")
    return value


def _sessions(request: dict[str, object]) -> tuple[str, ...]:
    names = request.get("sessions")
    if (
        not isinstance(names, list)
        or not names
        or len(cast(list[object], names)) > 64
        or any(
            type(request.get(k)) is not int
            for k in ("threads", "session_timeout", "timeout")
        )
        or request.get("threads") != 4
        or request.get("session_timeout") != 300
        or request.get("timeout") != 680
    ):
        raise ValueError("wrong session policy")
    sessions = tuple(cast(list[str], names))
    if not all(
        type(n) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.']*", n) for n in sessions
    ) or len(set(sessions)) != len(sessions):
        raise ValueError("invalid session inventory")
    return sessions


def reconstruct(request: dict[str, object], folder: Path) -> dict[str, object]:
    """Rehash verifier-owned canonical records. Never open ML-selected paths."""
    identity = digest(wire(request))
    sessions = _sessions(request)
    ids = {k: str(request[k]) for k in ("source", "tree", "pin")}
    if not all(re.fullmatch("[0-9a-f]{40}", v) for v in ids.values()):
        raise ValueError("invalid source identity")
    seal = document(artifact(folder / "accepted"))
    task = seal.get("task")
    generation = seal.get("generation")
    if (
        type(task) is not str
        or not re.fullmatch("[0-9a-f]{64}", task)
        or type(generation) is not int
        or generation <= 0
    ):
        raise ValueError("missing verified generation")
    common = dict(task=task, generation=generation, request=identity)
    audit = artifact(folder / "audit")
    audit_doc = document(audit)
    seals = {
        key: _capture(audit_doc.get(key))
        for key in ("runtime_sha256", "snapshot_sha256", "dependencies_sha256")
    }
    if audit != wire(
        {
            **common,
            "kind": "dependencies",
            "sessions": list(sessions),
            "passed": True,
            **seals,
            **ids,
        }
    ):
        raise ValueError("dependency audit mismatch")
    rows: list[dict[str, object]] = []
    for index, name in enumerate(sessions):
        row: dict[str, object] = dict(name=name)
        for kind in ("kernel", "afp"):
            raw = artifact(folder / f"{index}.{kind}")
            observed = document(raw)
            theories = observed.get("theories")
            capture = _capture(observed.get("capture_sha256"))
            if raw != wire(
                {
                    **common,
                    "kind": kind,
                    "name": name,
                    "theories": theories,
                    "passed": True,
                    "capture_sha256": capture,
                }
            ) or (kind == "afp" and theories != row["theories"]):
                raise ValueError("inconsistent verifier evidence")
            row["theories"] = theories
            row[kind + "_sha256"] = digest(raw)
        rows.append(row)
    report = validate_receipt(
        dict(**ids, sessions=rows, dependency_audit_sha256=digest(audit)), ids, sessions
    )
    if seal != {**common, "report": digest(wire(report))}:
        raise ValueError("independent acceptance mismatch")
    return report


def _controller() -> None:
    if os.geteuid() == 0:
        raise PermissionError("controller only")


def execute(mode: str, raw: bytes) -> bytes:
    _controller()
    request = document(raw)
    if mode == "validate":
        expected = wire(request.pop("receipt"))
    elif mode == "run" and "receipt" not in request:
        expected = None
    else:
        raise ValueError("unexpected proof mode")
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
        raise ValueError("unexpected proof request")
    path: Path = service.STATE / "results" / digest(wire(request))
    if expected is None:
        if os.path.lexists(path):
            raise ValueError("preexisting proof result")
        until = time.monotonic() + 680
        service.submit(raw)
        while not (path / "accepted").exists():
            if time.monotonic() >= until:
                raise TimeoutError("verifier did not settle")
            time.sleep(0.1)
    result = wire(reconstruct(request, path))
    if expected is not None and result != expected:
        raise ValueError("validation differs from worker report")
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    sys.stdout.buffer.write(execute(sys.argv[1], sys.stdin.buffer.read(LIMIT + 1)))
