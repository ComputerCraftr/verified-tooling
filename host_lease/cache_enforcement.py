# SPDX-License-Identifier: BSD-3-Clause
"""Lease-guarded retirement of explicitly attested single-file cache artifacts.

The authority is responsible for complete fresh identity/hold observations and
must synchronize every writer of that authority with this scheduler lease. The
caller must also exclude unregistered same-UID filesystem writers. This API
never recursively removes a directory or discovers historical caches.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import time

from .cache_inventory import (
    check_idle_locked,
    file_digest,
    inventory_locked,
    file_stamp,
    validate_resource,
)
from .cache_policy import CacheEntry, CacheIdentity, Policy, plan_admission
from .runtime import RuntimePaths
from .scheduler_lock import transaction
from .scheduler_storage import atomic


@dataclass(frozen=True)
class Authority:
    """A complete authority snapshot; revision must change on any relevant edit."""

    revision: str
    entries: tuple[CacheEntry, ...]
    current: CacheIdentity
    complete: bool
    artifacts: tuple[tuple[str, str, str, str, str], ...]


@dataclass(frozen=True)
class Artifact:
    """An authority-named reproducible file within one retired scheduler run."""

    key: str
    paths: RuntimePaths
    entry: dict[str, object]
    filename: str
    sha256: str


def _digest(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _snapshot(authority: Callable[[], Authority]) -> Authority:
    snapshot = authority()
    if (
        type(snapshot) is not Authority
        or not _digest(snapshot.revision)
        or snapshot.complete is not True
    ):
        raise ValueError("missing complete cache authority")
    return snapshot


def validate_artifact(artifact: Artifact, resource: Path) -> None:
    if (
        type(artifact) is not Artifact
        or artifact.paths.resource_dir != resource
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", artifact.filename)
        or artifact.filename
        in {
            ".",
            "..",
            "receipt.json",
            "retirement-intent.json",
            "retirement-tree.json",
            "stdout.log",
            "stderr.log",
        }
        or not _digest(artifact.sha256)
    ):
        raise ValueError("invalid cache artifact")
    validate_resource(artifact.paths)


def validate_file(artifact: Artifact) -> tuple[int, ...]:
    path = artifact.paths.run_dir / artifact.filename
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_dev != artifact.paths.run_dir.lstat().st_dev
        or info.st_size > 256 * 1024 * 1024
        or file_digest(path, info) != artifact.sha256
    ):
        raise ValueError("artifact does not match attestation")
    return file_stamp(info)


def _preflight(
    artifacts: tuple[Artifact, ...],
    snapshot: Authority,
    candidates: tuple[str, ...],
    lease: tuple[int, int],
) -> dict[str, tuple[int, ...]]:
    by_key = {entry.key: entry for entry in snapshot.entries}
    attestations = tuple(
        sorted(
            (
                item.key,
                str(item.paths.run_dir),
                str(item.entry.get("generation")),
                item.filename,
                item.sha256,
            )
            for item in artifacts
        )
    )
    if type(snapshot.artifacts) is not tuple or any(
        attestation not in snapshot.artifacts for attestation in attestations
    ):
        raise ValueError("artifact identity is not authenticated")
    if not set(item.key for item in artifacts) <= set(candidates):
        raise ValueError("artifacts not selected by current policy")
    stamps: dict[str, tuple[int, ...]] = {}
    for item in artifacts:
        check_idle_locked(item.paths, item.entry, lease)
        measured = inventory_locked(
            item.paths, item.entry, lease, 10000, 64, 256 * 1024 * 1024
        )
        if measured.allocated != by_key[item.key].allocated:
            raise ValueError("measured allocation differs from authority")
        stamps[item.key] = validate_file(item)
    return stamps


def retire_attested_files(
    artifacts: tuple[Artifact, ...],
    authority: Callable[[], Authority],
    policy: Policy,
    *,
    now_ns: int,
    requested: int,
    operation_id: str,
) -> dict[str, object]:
    """Recheck and retire exactly the selected files; retain durable outcomes.

    This is an explicit producer, not an automatic cache sweep. All artifacts
    must share a scheduler resource. Intent is durable before deletion; an
    interruption leaves that intent as a fail-closed recovery hold.
    """
    if not artifacts or len(artifacts) > 128 or not _digest(operation_id):
        raise ValueError("invalid cache retirement request")
    resource = artifacts[0].paths.resource_dir
    for item in artifacts:
        validate_artifact(item, resource)
    if (
        len({item.key for item in artifacts}) != len(artifacts)
        or len({(item.paths.run_dir, item.filename) for item in artifacts})
        != len(artifacts)
        or len({item.paths.run_dir for item in artifacts}) != len(artifacts)
    ):
        raise ValueError("duplicate cache artifact or run")
    active_path = resource / "cache-retirement-active.json"
    intent_path = resource / f"cache-intent-{operation_id}.json"
    outcome_path = resource / f"cache-outcome-{operation_id}.json"
    with transaction(resource, time.monotonic() + 5) as lease:
        if any(
            os.path.lexists(path) for path in (active_path, intent_path, outcome_path)
        ):
            raise ValueError("cache operation already exists")
        snapshot = _snapshot(authority)
        plan = plan_admission(
            snapshot.entries,
            policy,
            snapshot.current,
            now_ns=now_ns,
            requested=requested,
            complete=snapshot.complete,
        )
        stamps = _preflight(artifacts, snapshot, plan.candidates, lease)
        if _snapshot(authority) != snapshot:
            raise ValueError("cache authority changed before publication")
        intent: dict[str, object] = {
            "schema": "verified-cache-retirement-intent-v1",
            "operation": operation_id,
            "authority_revision": snapshot.revision,
            "decision_sha256": plan.class_sha256,
            "artifacts": [
                {
                    "key": item.key,
                    "scratch": str(item.paths.run_dir),
                    "generation": item.entry.get("generation"),
                    "filename": item.filename,
                    "sha256": item.sha256,
                }
                for item in artifacts
            ],
        }
        atomic(active_path, intent)
        atomic(intent_path, intent)
        outcomes: list[dict[str, object]] = []
        try:
            for item in artifacts:
                if _snapshot(authority) != snapshot:
                    raise ValueError("cache authority changed before mutation")
                check_idle_locked(item.paths, item.entry, lease)
                if validate_file(item) != stamps[item.key]:
                    raise ValueError("artifact changed before mutation")
                outcome: dict[str, object] = {"key": item.key, "status": "uncertain"}
                outcomes.append(outcome)
                (item.paths.run_dir / item.filename).unlink()
                directory = os.open(
                    item.paths.run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                after = inventory_locked(
                    item.paths, item.entry, lease, 10000, 64, 256 * 1024 * 1024
                )
                if os.path.lexists(item.paths.run_dir / item.filename):
                    raise ValueError("artifact remains after retirement")
                outcome.update(
                    status="absent",
                    after_class_sha256=after.class_sha256,
                    after_allocated=after.allocated,
                )
        finally:
            result: dict[str, object] = {
                "schema": "verified-cache-retirement-outcome-v1",
                "operation": operation_id,
                "authority_revision": snapshot.revision,
                "decision_sha256": plan.class_sha256,
                "outcomes": outcomes,
            }
            atomic(outcome_path, result)
        active_path.unlink()
        directory = os.open(resource, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return result
