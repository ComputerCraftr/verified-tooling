# SPDX-License-Identifier: BSD-3-Clause
"""Explicit guest dependency-cache session over caller-owned private paths."""

from pathlib import Path
from typing import Literal

from .guest_identity import observe_guest
from .platform_matrix import ArchiveReceipt, Platform, archive_key, transfer_archives


def transfer(
    platform: Platform,
    lock: Path,
    marker: Path,
    work: Path,
    incoming: Path,
    outgoing: Path,
    *,
    mode: Literal["identify", "stage", "restore"],
    target: str,
    profile: str,
    scope: str,
    dependency_sha256: str,
) -> str | ArchiveReceipt:
    """Identify or transfer archives using an exact pre-established marker.

    The caller owns all path parents exclusively and authorizes collection only
    after its trusted job succeeds. This API does not grant retirement authority.
    """
    identity = observe_guest(
        lock, target, profile, build_flags_sha256=dependency_sha256
    )
    key = archive_key(platform, identity, scope, dependency_sha256)
    if mode == "identify":
        with marker.open("x", encoding="ascii") as stream:
            stream.write(key)
        return key
    if mode not in ("stage", "restore"):
        raise ValueError("invalid guest cache operation")
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_size != len(key):
        raise ValueError("missing guest dependency marker")
    if marker.read_text(encoding="ascii") != key:
        raise ValueError("guest dependency identity changed")
    collect = mode == "stage"
    return transfer_archives(
        platform,
        identity,
        lock,
        work if collect else incoming,
        outgoing if collect else work,
        scope=scope,
        dependency_sha256=dependency_sha256,
        matched_key=None if collect else key,
        trusted_success=collect,
    )
