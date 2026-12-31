# SPDX-License-Identifier: BSD-3-Clause
"""Join protected JVM callbacks with the retired VT target and independent scope.

This is an in-process API for the trusted verifier. Never feed it job files,
stdout, controller messages or a self-declared retirement identifier.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import cast
from uuid import UUID

from .guardian_observer import (
    Observation,
    Scope,
    SessionObservation,
    SessionScope,
    SHA,
    observe,
)
from .source_revision import wire

LIMIT = 64 << 20


@dataclass(frozen=True)
class NativeCapture:
    observation: Observation
    dependencies: bytes
    sessions: tuple[tuple[bytes, bytes], ...]


def _array(value: object, size: int) -> list[object]:
    if not isinstance(value, list) or len(cast(list[object], value)) != size:
        raise ValueError("incomplete native record")
    return cast(list[object], value)


def _digest(raw: bytes) -> str:
    if type(raw) is not bytes or not 0 < len(raw) <= LIMIT:
        raise ValueError("invalid native capture size")
    return sha256(raw).hexdigest()


def _theories(expected: SessionScope, raw: object) -> tuple[str, ...]:
    theories: list[str] = []
    for item in _array(raw, len(expected.theories)):
        name, markup, messages, findings = _array(item, 4)
        if type(name) is not str or any(
            type(h) is not str or not SHA.fullmatch(h) or h == "0" * 64
            for h in (markup, messages)
        ):
            raise ValueError("missing finished-theory evidence")
        if findings != []:
            raise ValueError("mandatory AFP findings")
        theories.append(name)
    if tuple(theories) != expected.theories:
        raise ValueError("wrong native theory coverage")
    return tuple(theories)


def _session(
    scope: Scope,
    expected: SessionScope,
    frame: bytes,
    retirement: bytes,
    rules: tuple[str, ...],
) -> tuple[SessionObservation, bytes]:
    digest = _digest(frame)
    header, _, body = frame.partition(b"\n")
    tag, name, uuid, status, actual, afp_exit, count, rows = _array(json.loads(body), 8)
    if (
        tag != "isabelle-target-v1"
        or name != expected.name
        or type(uuid) is not str
        or not UUID(uuid).int
        or str(UUID(uuid)) != uuid
        or type(status) is not int
        or status != 0
        or type(afp_exit) is not int
        or afp_exit != 0
        or type(count) is not int
        or count != 0
        or actual != list(rules)
    ):
        raise ValueError("incomplete native session or mandatory bundle")
    binding = dict(
        session=name,
        build_uuid=uuid,
        task=scope.task,
        generation=scope.generation,
        request=_digest(scope.request),
        snapshot=scope.snapshot_sha256,
        runtime=scope.runtime_sha256,
        retirement_sha256=_digest(retirement),
    )
    if header + b"\n" != wire(binding):
        raise ValueError("stale or mismatched native execution")
    names = _theories(expected, rows)
    afp = wire(dict(**binding, mandatory=actual, findings=count, theories=rows))
    return SessionObservation(
        expected.name, names, names, status, afp_exit, count, digest, _digest(afp)
    ), afp


def _graph_theories(rows: list[object]) -> set[str]:
    names: list[str] = []
    for row in rows:
        name, imports = _array(row, 2)
        if type(name) is not str or not name or not isinstance(imports, list):
            raise ValueError("invalid theory graph")
        edges = cast(list[object], imports)
        if not all(type(edge) is str and edge for edge in edges) or edges != sorted(
            cast(list[str], edges)
        ):
            raise ValueError("invalid theory imports")
        names.append(name)
    if names != sorted(set(names)):
        raise ValueError("noncanonical theory graph")
    return set(names)


def _dependencies(scope: Scope, graph: bytes) -> None:
    tag, targets, closure = _array(json.loads(graph), 3)
    if (
        tag != "isabelle-dependencies-v1"
        or targets != [s.name for s in scope.sessions]
        or not isinstance(closure, list)
    ):
        raise ValueError("wrong dependency scope")
    if (
        json.dumps(
            [tag, targets, cast(list[object], closure)],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
        != graph
    ):
        raise ValueError("noncanonical native graph")
    requested = {s.name: set(s.theories) for s in scope.sessions}
    names: list[str] = []
    parents: set[str] = set()
    for item in cast(list[object], closure):
        name, imports, digest, theories = _array(item, 4)
        if (
            type(name) is not str
            or not isinstance(imports, list)
            or not isinstance(theories, list)
            or type(digest) is not str
            or not SHA.fullmatch(digest)
            or digest == "0" * 64
        ):
            raise ValueError("invalid session graph")
        resolved = _graph_theories(cast(list[object], theories))
        if not requested.get(name, set()).issubset(resolved):
            raise ValueError("incomplete session graph")
        for parent in cast(list[object], imports):
            if type(parent) is not str:
                raise ValueError("invalid parent")
            parents.add(parent)
        names.append(name)
    if names != sorted(set(names)) or not parents.union(
        s.name for s in scope.sessions
    ).issubset(names):
        raise ValueError("incomplete session graph")


def collect(
    scope: Scope,
    *,
    graph: bytes,
    dependency_exit: int,
    retirement: bytes,
    mandatory: tuple[str, ...],
    frames: tuple[bytes, ...],
) -> NativeCapture:
    """Consume only Target.finish frames for this single retired generation."""
    request = _digest(scope.request)
    dependency = _digest(graph)
    if (
        dependency != scope.dependencies_sha256
        or not retirement.startswith(request.encode() + b":")
        or not SHA.fullmatch(retirement[65:].decode("ascii"))
        or retirement[65:] == b"0" * 64
        or not mandatory
        or mandatory != tuple(sorted(set(mandatory)))
        or any(not rule for rule in mandatory)
    ):
        raise ValueError("unbound protected observation")
    _dependencies(scope, graph)
    sessions: list[SessionObservation] = []
    captures: list[tuple[bytes, bytes]] = []
    for expected, frame in zip(scope.sessions, frames, strict=True):
        observed, afp = _session(scope, expected, frame, retirement, mandatory)
        sessions.append(observed)
        captures.append((frame, afp))
    observation = Observation(
        request,
        scope.task,
        scope.generation,
        scope.runtime_sha256,
        scope.snapshot_sha256,
        dependency,
        dependency_exit,
        tuple(sessions),
    )
    observe(scope, observation)
    return NativeCapture(observation, graph, tuple(captures))
