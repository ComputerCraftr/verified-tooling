# SPDX-License-Identifier: BSD-3-Clause
"""Bounded, post-run inventory of explicitly owned local scheduler scratch.

This is observation only: no scanning of host-wide paths and no deletion.
The scheduler lock excludes registered conflicting claims while scanning; the
caller must exclude unrelated same-UID writers. Allocated bytes use st_blocks,
not logical file size. The result does not prove a cache identity or authorize
deletion, and must not be used after the observed state changes.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import socket
import time
from typing import cast

from .runtime import RuntimePaths, private_directory_identity
from .resources import resources, resources_conflict, stored_resources
from .scheduler_lock import require_settled_cache, transaction
from .scheduler_state import entries as scheduler_entries
from .scratch_retirement import completed_attestation


@dataclass(frozen=True)
class ScratchInventory:
    allocated: int
    logical: int
    files: int
    directories: int
    receipt_sha256: str
    class_sha256: str


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate scheduler state field")
    return result


def _state(path: Path, lock_identity: tuple[int, int]) -> dict[str, object]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > 16 * 1024 * 1024
        ):
            raise ValueError("unsafe scheduler state")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(16 * 1024 * 1024 + 1)
        visible = path.lstat()
        if (
            len(data) != info.st_size
            or not os.path.samestat(info, visible)
            or info.st_ctime_ns != visible.st_ctime_ns
        ):
            raise ValueError("scheduler state changed")
    finally:
        os.close(fd)
    raw: object = json.loads(data, object_pairs_hook=_unique)
    if not isinstance(raw, dict):
        raise ValueError("invalid scheduler state")
    state = cast(dict[str, object], raw)
    required = {"schema", "limits", "next_ticket", "entries", "lock_identity"}
    if (
        set(state) not in (required, required | {"profile"})
        or state.get("schema") != "verified-tooling-scheduler-state-v1"
        or state.get("lock_identity") != list(lock_identity)
        or not isinstance(state.get("entries"), list)
    ):
        raise ValueError("invalid scheduler state identity")
    if type(state.get("next_ticket")) is not int or cast(int, state["next_ticket"]) < 0:
        raise ValueError("invalid scheduler ticket")
    limits = state.get("limits")
    names = {
        "max_parallel",
        "cpu_units",
        "memory_bytes",
        "disk_bytes",
        "min_free_memory_bytes",
        "min_free_disk_bytes",
        "max_load_milli",
    }
    if not isinstance(limits, dict):
        raise ValueError("invalid scheduler limits")
    typed_limits = cast(dict[str, object], limits)
    if set(typed_limits) != names or any(
        type(value) is not int or value < 0 for value in typed_limits.values()
    ):
        raise ValueError("invalid scheduler limits")
    if typed_limits["max_parallel"] == 0 or typed_limits["cpu_units"] == 0:
        raise ValueError("invalid scheduler capacity")
    if "profile" in state and (
        not isinstance(state["profile"], str) or not state["profile"]
    ):
        raise ValueError("invalid scheduler profile")
    return state


def check_idle_locked(
    paths: RuntimePaths, entry: dict[str, object], lock_identity: tuple[int, int]
) -> tuple[tuple[int, int], dict[str, object]]:
    state = _state(paths.resource_dir / "state.json", lock_identity)
    own_resource = resources([f"target:{paths.run_dir}"])
    for other in scheduler_entries(state):
        if (
            other["scratch"] == str(paths.run_dir)
            or other["job_id"] == entry.get("job_id")
            or resources_conflict(own_resource, stored_resources(other["resources"]))
        ):
            raise ValueError("scratch is still owned by scheduler")
    receipt = completed_attestation(paths.run_dir, entry)
    return private_directory_identity(paths.run_dir), receipt


def validate_resource(paths: RuntimePaths) -> None:
    resource = paths.resource_dir
    private_directory_identity(resource)
    host = socket.gethostname()
    if not host:
        raise ValueError("host identity unavailable")
    host_hash = hashlib.sha256(host.encode("utf-8")).hexdigest()
    expected = f"host-{host_hash}-uid-{os.getuid()}-scheduler"
    private_directory_identity(resource.parent)
    if (
        resource.name != expected
        or paths.run_dir.parent != resource
        or not paths.run_dir.name.startswith("run-")
        or paths.owner_receipt != resource / "owner.json"
    ):
        raise ValueError("scratch is outside the owned scheduler resource")
    if (
        not (resource / "admission.lock").is_file()
        or not (resource / "admission.identity").is_file()
    ):
        raise ValueError("scheduler identity is missing")


def file_stamp(info: os.stat_result) -> tuple[int, ...]:
    blocks = getattr(info, "st_blocks", None)
    if type(blocks) is not int or blocks < 0:
        raise ValueError("allocated byte measurement unavailable")
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        blocks,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def file_digest(path: Path, expected: os.stat_result) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if file_stamp(os.fstat(fd)) != file_stamp(expected):
            raise ValueError("scratch file changed before reading")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            hasher = hashlib.sha256()
            remaining = expected.st_size
            while remaining:
                chunk = stream.read(min(65536, remaining))
                if not chunk:
                    raise ValueError("scratch file shortened during reading")
                hasher.update(chunk)
                remaining -= len(chunk)
            digest = hasher.hexdigest()
        if file_stamp(os.fstat(fd)) != file_stamp(expected):
            raise ValueError("scratch file changed during reading")
    finally:
        os.close(fd)
    return digest


def inventory_owned_scratch(
    paths: RuntimePaths,
    entry: dict[str, object],
    *,
    max_nodes: int,
    max_depth: int,
    max_read_bytes: int,
) -> ScratchInventory:
    """Inventory a quiescent attested run with explicit node, depth and read limits."""
    if (
        any(
            type(value) is not int or value < 0
            for value in (max_nodes, max_depth, max_read_bytes)
        )
        or not 1 <= max_nodes <= 100_000
        or max_depth > 128
        or max_read_bytes > 256 * 1024 * 1024
    ):
        raise ValueError("invalid scratch inventory bounds")
    validate_resource(paths)
    with transaction(paths.resource_dir, time.monotonic() + 5) as lock_identity:
        require_settled_cache(paths.resource_dir)
        return inventory_locked(
            paths, entry, lock_identity, max_nodes, max_depth, max_read_bytes
        )


def _append_children(
    path: Path, depth: int, pending: list[tuple[Path, int]], seen: int, limit: int
) -> None:
    with os.scandir(path) as items:
        for item in items:
            if seen + len(pending) + 1 >= limit:
                raise ValueError("scratch inventory bound exceeded")
            pending.append((Path(item.path), depth + 1))


def inventory_locked(
    paths: RuntimePaths,
    entry: dict[str, object],
    lock_identity: tuple[int, int],
    max_nodes: int,
    max_depth: int,
    max_read_bytes: int,
) -> ScratchInventory:
    run_identity, receipt = check_idle_locked(paths, entry, lock_identity)
    root = paths.run_dir
    root_info = root.lstat()
    records: list[tuple[str, tuple[int, ...], str | None]] = []
    pending = [(root, 0)]
    files = directories = logical = allocated = read_bytes = 0
    while pending:
        path, depth = pending.pop()
        if len(records) >= max_nodes or depth > max_depth:
            raise ValueError("scratch inventory bound exceeded")
        info = path.lstat()
        stamp = file_stamp(info)
        if (
            info.st_dev != root_info.st_dev
            or info.st_uid != os.getuid()
            or stat.S_ISLNK(info.st_mode)
        ):
            raise ValueError("foreign or linked scratch entry")
        digest = None
        if stat.S_ISDIR(info.st_mode):
            directories += 1
            _append_children(path, depth, pending, len(records), max_nodes)
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            files += 1
            logical += info.st_size
            read_bytes += info.st_size
            if read_bytes > max_read_bytes:
                raise ValueError("scratch read bound exceeded")
            digest = file_digest(path, info)
        else:
            raise ValueError("unsupported or hard-linked scratch entry")
        allocated += stamp[6] * 512
        records.append((str(path.relative_to(root)), stamp, digest))
    for name, stamp, _ in records:
        if file_stamp((root / name).lstat()) != stamp:
            raise ValueError("scratch changed during inventory")
    current_identity, current_receipt = check_idle_locked(paths, entry, lock_identity)
    if current_identity != run_identity or current_receipt != receipt:
        raise ValueError("scratch ownership changed during inventory")
    ordered = sorted(records, key=lambda row: row[0])
    digest = hashlib.sha256(
        json.dumps(ordered, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    receipt_digest = hashlib.sha256(
        json.dumps(
            receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
    return ScratchInventory(
        allocated, logical, files, directories, receipt_digest, digest
    )
