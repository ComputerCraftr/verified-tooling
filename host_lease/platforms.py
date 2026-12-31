# SPDX-License-Identifier: BSD-3-Clause
"""Canonical platform identities, separate from runtime capability checks.

The parsers describe supplied names; they do not establish toolchain, ABI or
kernel capabilities. Unknown names remain explicit rather than defaulting to
this host. A target triple is never completed using the host identity.
"""

from dataclasses import dataclass
import platform
import re
from typing import Literal

OperatingSystem = Literal["linux", "macos", "windows", "freebsd", "unknown"]
Architecture = Literal["x86_64", "x86", "aarch64", "arm", "riscv64", "unknown"]
Abi = Literal[
    "gnu", "gnueabi", "gnueabihf", "musl", "musleabi", "musleabihf", "msvc", "unknown"
]


@dataclass(frozen=True)
class HostIdentity:
    os: OperatingSystem
    arch: Architecture
    release: str | None
    abi: Abi


@dataclass(frozen=True)
class TargetIdentity:
    triple: str
    os: OperatingSystem
    arch: Architecture
    release: str | None
    abi: Abi


def supported(name: str) -> bool:
    """Retain the existing scheduler POSIX-platform selection unchanged."""
    return name in {"darwin", "linux", "freebsd"} or (
        name.startswith("freebsd") and name.removeprefix("freebsd").isdecimal()
    )


def native_python_os(name: str) -> OperatingSystem:
    """Classify exact sys.platform spellings without normalizing runner labels."""
    if name == "darwin":
        return "macos"
    if name in {"win32", "cygwin"}:
        return "windows"
    match = re.fullmatch(r"(linux|freebsd)(?:[0-9]+(?:\.[0-9]+)*)?", name)
    if match is None:
        return "unknown"
    return "linux" if match[1] == "linux" else "freebsd"


def canonical_os(name: str) -> OperatingSystem:
    """Normalize known Python, native and GitHub runner OS labels."""
    value = name.strip().lower()
    if value in {"linux", "ubuntu", "ubuntu-slim"} or re.fullmatch(
        r"ubuntu-(?:latest|[0-9]+(?:\.[0-9]+)?)(?:-arm)?", value
    ):
        return "linux"
    if (
        value in {"darwin", "macos", "macosx", "osx"}
        or re.fullmatch(r"darwin[0-9]+(?:\.[0-9]+)*", value)
        or re.fullmatch(r"xcode-[0-9]+", value)
        or re.fullmatch(
            r"macos-(?:latest|[0-9]+(?:\.[0-9]+)?)(?:-large|-xlarge|-intel)?", value
        )
    ):
        return "macos"
    if value in {"windows", "win32"} or re.fullmatch(
        r"windows-(?:latest|[0-9]+)(?:-vs[0-9]+)?(?:-arm)?", value
    ):
        return "windows"
    if value == "freebsd" or re.fullmatch(r"freebsd-?[0-9]+(?:\.[0-9]+)*", value):
        return "freebsd"
    return "unknown"


def canonical_arch(name: str) -> Architecture:
    """Normalize common native machine names and GitHub runner architectures."""
    value = name.strip().lower()
    if value in {"x86_64", "amd64", "x64"}:
        return "x86_64"
    if value in {"x86", "i386", "i486", "i586", "i686"}:
        return "x86"
    if value in {"aarch64", "arm64"}:
        return "aarch64"
    if value in {"arm", "armv6l", "armv7", "armv7l"}:
        return "arm"
    if value == "riscv64":
        return "riscv64"
    return "unknown"


def canonical_abi(name: str | None) -> Abi:
    """Recognize an explicitly supplied ABI, never infer it from an OS."""
    value = "" if name is None else name.strip().lower()
    if value == "gnu":
        return "gnu"
    if value == "gnueabi":
        return "gnueabi"
    if value == "gnueabihf":
        return "gnueabihf"
    if value == "musl":
        return "musl"
    if value == "musleabi":
        return "musleabi"
    if value == "musleabihf":
        return "musleabihf"
    if value == "msvc":
        return "msvc"
    return "unknown"


def host_identity(
    system: str, machine: str, release: str | None = None, *, abi: str | None = None
) -> HostIdentity:
    """Describe supplied host facts; absent release and ABI stay unknown."""
    return HostIdentity(
        canonical_os(system),
        canonical_arch(machine),
        release or None,
        canonical_abi(abi),
    )


def current_host() -> HostIdentity:
    """Read the current host names without guessing its compiler or libc ABI."""
    return host_identity(platform.system(), platform.machine(), platform.release())


def target_identity(triple: str) -> TargetIdentity:
    """Describe explicit components of a conventional target triple.

    A missing or unsupported component is unknown. This is a lexical identity,
    not validation that a compiler supports or actually used the target.
    """
    parts = triple.lower().split("-")
    if len(parts) not in (2, 3, 4) or any(not part for part in parts):
        return TargetIdentity(triple, "unknown", "unknown", None, "unknown")
    arch = canonical_arch(parts[0])
    if len(parts) == 2:
        system_name, abi_name = parts[1], None
    elif len(parts) == 3 and canonical_os(parts[1]) != "unknown":
        system_name, abi_name = parts[1], parts[2]
    else:
        system_name = parts[2]
        abi_name = parts[3] if len(parts) == 4 else None
    system = canonical_os(system_name)
    release = None
    versioned = re.fullmatch(r"(?:freebsd-?|darwin)([0-9]+(?:\.[0-9]+)*)", system_name)
    if versioned:
        release = versioned.group(1)
    abi = canonical_abi(abi_name)
    return TargetIdentity(triple, system, arch, release, abi)
