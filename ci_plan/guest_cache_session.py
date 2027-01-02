# SPDX-License-Identifier: BSD-3-Clause
"""Explicit guest dependency-cache session over caller-owned private paths."""

from dataclasses import replace
from pathlib import Path
import stat
import tempfile
from typing import Literal

from .guest_cache import archive_identity
from .guest_identity import observe_guest
from .platform_matrix import ArchiveReceipt, Platform, archive_key, transfer_archives


def verify_incoming(incoming: Path, *, cache_hit: bool) -> None:
    """Check the host's hit claim against the private guest exchange path.

    This does not authenticate cache content; the caller must still restore it
    through the bound archive verifier. The caller owns the parent directory.
    """
    if type(cache_hit) is not bool:
        raise ValueError("invalid guest cache state")
    try:
        mode = incoming.lstat().st_mode
    except FileNotFoundError:
        if cache_hit:
            raise ValueError("missing guest cache directory") from None
        return
    if not cache_hit or not stat.S_ISDIR(mode):
        raise ValueError("guest cache path disagrees with host")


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


def verify_copyback(
    platform: Platform,
    lock: Path,
    exchange: Path,
    *,
    scope: str,
    dependency_sha256: str,
    expected_key: str,
    build_flags_sha256: str,
) -> ArchiveReceipt:
    """Reopen only locked archives under the original host-authorized key before save."""
    if exchange.is_symlink() or exchange.resolve(strict=True) != exchange:
        raise ValueError("indirect archive exchange")
    manifest = exchange / "manifest.json"
    if (
        manifest.is_symlink()
        or not manifest.is_file()
        or manifest.stat().st_size > 1024 * 1024
    ):
        raise ValueError("invalid archive exchange manifest")
    identity = replace(
        archive_identity(exchange), build_flags_sha256=build_flags_sha256
    )
    if archive_key(platform, identity, scope, dependency_sha256) != expected_key:
        raise ValueError("guest archive copyback differs from staged key")
    with tempfile.TemporaryDirectory(prefix="verified-guest-copyback-") as tmp:
        return transfer_archives(
            platform,
            identity,
            lock,
            exchange,
            Path(tmp).resolve() / "verified",
            scope=scope,
            dependency_sha256=dependency_sha256,
            matched_key=expected_key,
        )
