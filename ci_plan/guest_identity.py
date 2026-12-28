# SPDX-License-Identifier: BSD-3-Clause
"""Versioned dependency-cache identity, separate from source execution identity."""

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path


@dataclass(frozen=True)
class GuestIdentity:
    system: str
    release: str
    architecture: str
    target: str
    rustc: str
    cargo: str
    compiler: str
    python: str
    profile: str
    build_flags_sha256: str
    lock_sha256: str

    def __post_init__(self) -> None:
        for key, value in asdict(self).items():
            if not isinstance(value, str) or not value or "\0" in value:
                raise ValueError(f"missing guest identity: {key}")
        for value in (self.build_flags_sha256, self.lock_sha256):
            if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ValueError("invalid guest identity digest")

    def document(self) -> dict[str, object]:
        return {"schema": "verified-guest-cache-identity-v1", **asdict(self)}

    def cache_key(self) -> str:
        raw = json.dumps(
            self.document(), sort_keys=True, separators=(",", ":")
        ).encode()
        return "guest-deps-v1-" + hashlib.sha256(raw).hexdigest()


def lock_digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Cargo.lock must be a regular file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def observe_guest(
    lock: Path, target: str, profile: str, *, build_flags_sha256: str
) -> GuestIdentity:
    """Observe guest tools; caller supplies a digest of build flags and config."""
    import platform
    import importlib
    import sys

    prefix = (__package__ or "").rpartition(".")[0]
    process = importlib.import_module(
        f"{prefix}.process.python_process" if prefix else "process.python_process"
    )

    def version(*argv: str) -> str:
        result: str = process.check_output(
            list(argv), text=True, stderr=process.STDOUT, timeout=30
        )
        return result.strip()

    return GuestIdentity(
        platform.system(),
        platform.release(),
        platform.machine(),
        target,
        version("rustc", "-vV"),
        version("cargo", "-vV"),
        version("cc", "--version"),
        sys.version,
        profile,
        build_flags_sha256,
        lock_digest(lock),
    )
