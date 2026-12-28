# SPDX-License-Identifier: BSD-3-Clause
"""Bind a locked Cargo archive to a completed owned scheduler run.

Caller authenticates the guest's actual toolchain observation, all holds and
exclusivity. This adapter proves source/lock/archive provenance, not that an
archive is inactive or safe to delete. Cache enforcement still rechecks these
facts under its lease before any removal.
"""

from collections.abc import Callable
from dataclasses import asdict
import hashlib
import importlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from host_lease.runtime import RuntimePaths
    from host_lease.cache_enforcement import Artifact, Authority
    from host_lease.cache_policy import CacheEntry, CacheIdentity, Holds

from .guest import authenticate_checkout
from .guest_cache import locked_archives
from .guest_identity import GuestIdentity
from .plan import Identity

_prefix = (__package__ or "").rpartition(".")[0]
_enforcement = importlib.import_module(
    f"{_prefix}.host_lease.cache_enforcement"
    if _prefix
    else "host_lease.cache_enforcement"
)
_inventory = importlib.import_module(
    f"{_prefix}.host_lease.cache_inventory" if _prefix else "host_lease.cache_inventory"
)
_policy = importlib.import_module(
    f"{_prefix}.host_lease.cache_policy" if _prefix else "host_lease.cache_policy"
)


def _hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()


def _identity(source: Identity, guest: GuestIdentity) -> "CacheIdentity":
    return cast(
        "CacheIdentity",
        _policy.CacheIdentity(
            source.revision,
            guest.lock_sha256,
            _hash(asdict(guest)),
            _hash((source.tree, source.links)),
            guest.target,
        ),
    )


def locked_crate(
    root: Path,
    source: Identity,
    guest: GuestIdentity,
    paths: "RuntimePaths",
    entry: dict[str, object],
    filename: str,
    key: str,
    holds: "Holds",
    *,
    last_used_ns: int,
) -> tuple["CacheEntry", "Artifact"]:
    """Produce a cache entry and artifact from a checked Cargo archive.

    The source checkout must be a clean externally pinned Git checkout. The
    scheduler run must already have terminal/descendant attestation. The
    caller remains the authority for guest identity, time and hold state.
    """
    authenticate_checkout(root, source)
    checksums: dict[str, str] = locked_archives(root / "Cargo.lock", guest)
    if filename not in checksums or Path(filename).name != filename:
        raise ValueError("archive absent from authenticated lockfile")
    expected = checksums[filename]
    artifact = _enforcement.Artifact(key, paths, entry, filename, expected)
    _enforcement.validate_artifact(artifact, paths.resource_dir)
    _enforcement.validate_file(artifact)
    measured = _inventory.inventory_owned_scratch(
        paths, entry, max_nodes=10000, max_depth=64, max_read_bytes=256 * 1024 * 1024
    )
    cache_identity = _identity(source, guest)
    cache_entry = _policy.CacheEntry(
        key, cache_identity, measured.allocated, last_used_ns, holds
    )
    authenticate_checkout(root, source)
    return cache_entry, artifact


def checked_authority(
    root: Path,
    source: Identity,
    guest: GuestIdentity,
    artifact: "Artifact",
    observe: Callable[[], "Authority"],
) -> Callable[[], "Authority"]:
    """Reauthenticate source, lock and file each time the authority is observed.

    The supplied observer must still authenticate and synchronize holds, current
    identity and revision with the scheduler lease. This adapter does not infer
    those facts from a Git checkout or claim immutable guest toolchain state.
    """

    def checked() -> "Authority":
        authenticate_checkout(root, source)
        checksums = locked_archives(root / "Cargo.lock", guest)
        if checksums.get(artifact.filename) != artifact.sha256:
            raise ValueError("locked archive changed")
        _enforcement.validate_artifact(artifact, artifact.paths.resource_dir)
        _enforcement.validate_file(artifact)
        snapshot = observe()
        matching = [entry for entry in snapshot.entries if entry.key == artifact.key]
        if len(matching) != 1 or matching[0].identity != _identity(source, guest):
            raise ValueError("cache authority identity differs from source provenance")
        return snapshot

    return checked
