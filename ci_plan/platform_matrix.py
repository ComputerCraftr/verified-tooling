# SPDX-License-Identifier: BSD-3-Clause
"""Static cross-platform rows. A guest is an execution OS, never a Linux result."""

from dataclasses import dataclass, replace
import hashlib
import re
from pathlib import Path
from typing import Literal

from .guest_cache import create_bundle, restore_bundle
from .guest_identity import GuestIdentity

# Each consumer declares its supported subset and actual toolchain obligations.
_HOSTS = {
    "linux": ("ubuntu-24.04", "x86_64", "native"),
    "macos": ("macos-latest", "aarch64", "native"),
    "windows": ("windows-latest", "x86_64", "native"),
    "freebsd": ("ubuntu-latest", "x86_64", "freebsd-vm"),
}


@dataclass(frozen=True)
class Platform:
    system: str
    release: str
    python: str
    toolchain: str
    lane: str

    def row(self) -> dict[str, str]:
        if self.system not in _HOSTS:
            raise ValueError("unsupported platform")
        runner, arch, mode = _HOSTS[self.system]
        if self.system == "freebsd":
            if not re.fullmatch(r"[1-9][0-9][.][0-9]+", self.release):
                raise ValueError("expected a pinned guest release")
        elif self.release != "host":
            raise ValueError("unexpected guest release")
        if not re.fullmatch(r"3[.]1[0-9]", self.python) or not all(
            re.fullmatch(r"[a-zA-Z0-9_.+-]+", s) for s in (self.toolchain, self.lane)
        ):
            raise ValueError("invalid platform metadata")
        return dict(
            os=self.system,
            release=self.release,
            runner=runner,
            arch=arch,
            mode=mode,
            python=self.python,
            toolchain=self.toolchain,
            lane=self.lane,
        )


def matrix(platforms: tuple[Platform, ...]) -> list[dict[str, str]]:
    if not platforms or len({(p.system, p.release) for p in platforms}) != len(
        platforms
    ):
        raise ValueError("empty or duplicate platform")
    return [p.row() for p in platforms]


@dataclass(frozen=True)
class ArchiveReceipt:
    key: str
    operation: Literal["restore", "collect"]
    files: int
    size: int


def archive_key(
    platform: Platform, guest: GuestIdentity, scope: str, dependency_sha256: str
) -> str:
    row = platform.row()
    if (
        row["mode"] != "freebsd-vm"
        or guest.system != "FreeBSD"
        or guest.architecture not in ("amd64", "x86_64")
        or guest.target != "x86_64-unknown-freebsd"
        or not re.match(re.escape(platform.python) + r"(?:[.\s]|$)", guest.python)
        or not re.fullmatch(
            re.escape(platform.release) + r"-RELEASE(?:-p[0-9]+)?", guest.release
        )
    ):
        raise ValueError("guest identity mismatch")
    if scope not in {"main", "validation"} or not re.fullmatch(
        "[0-9a-f]{64}", dependency_sha256
    ):
        raise ValueError("invalid dependency authority")
    payload = "\0".join(
        (
            scope,
            guest.cache_key(),
            dependency_sha256,
            platform.toolchain,
            platform.python,
        )
    )
    return "vt-archives-v1-" + hashlib.sha256(payload.encode()).hexdigest()


def transfer_archives(
    platform: Platform,
    guest: GuestIdentity,
    lock: Path,
    source: Path,
    destination: Path,
    *,
    scope: str,
    dependency_sha256: str,
    matched_key: str | None,
    trusted_success: bool = False,
) -> ArchiveReceipt:
    """Caller authenticates scope and success; never collect after failure or on PRs.

    None is an explicit cache miss. A reported hit is credited only after the
    exact matched key and the archive contents pass independent verification.
    """
    key = archive_key(platform, guest, scope, dependency_sha256)
    operation: Literal["collect", "restore"]
    if matched_key is None:
        if trusted_success is not True:
            raise ValueError("collection needs a trusted successful job")
        operation = "collect"
        transfer = create_bundle
    else:
        if matched_key != key:
            raise ValueError("inexact guest dependency cache hit")
        operation = "restore"
        transfer = restore_bundle
    # Bind the inner manifest too: relabelling an archive with another outer
    # cache key must not allow a different dependency or trust scope through.
    bound = replace(guest, build_flags_sha256=key.removeprefix("vt-archives-v1-"))
    count, size = transfer(lock, source, destination, bound, trusted_compiled=False)
    if count <= 0 or size <= 0:
        raise ValueError("empty dependency transfer")
    return ArchiveReceipt(key, operation, count, size)
