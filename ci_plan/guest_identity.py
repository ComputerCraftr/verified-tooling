# SPDX-License-Identifier: BSD-3-Clause
"""Versioned dependency-cache identity, separate from source execution identity."""

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .plan import Identity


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


def _check_inputs(
    required: frozenset[str],
    exact: frozenset[str],
    suffixes: tuple[str, ...],
    basenames: tuple[str, ...],
    prefix_suffixes: tuple[tuple[str, str], ...],
) -> None:
    if not required:
        raise ValueError("required dependency inputs are missing")
    if not (exact or suffixes or basenames or prefix_suffixes):
        raise ValueError("empty dependency input selection")
    if any(not s.startswith(".") or "/" in s for s in suffixes):
        raise ValueError("invalid dependency suffix")
    if any(not name or "/" in name or not Path(name).suffix for name in basenames):
        raise ValueError("invalid dependency basename")
    for prefix, suffix in prefix_suffixes:
        if (
            not prefix
            or prefix.startswith("/")
            or ".." in Path(prefix).parts
            or not suffix.startswith(".")
            or "/" in suffix
        ):
            raise ValueError("invalid dependency prefix")


def dependency_input_digest(
    root: Path,
    source: "Identity",
    *,
    required: frozenset[str],
    exact: frozenset[str],
    suffixes: tuple[str, ...],
    basenames: tuple[str, ...] = (),
    prefix_suffixes: tuple[tuple[str, str], ...] = (),
) -> str:
    """Hash authenticated tracked build inputs and gitlinks, never checkout extras.

    Select exact paths, basenames, paths ending in a suffix, and files directly under
    a prefix with a given suffix. The caller defines required inputs and scope.
    The digest is compatible with the original FreeBSD input digest. Source
    authentication before and after the read rejects dirty or changed checkouts.
    """
    from .guest import authenticate_checkout, inventory

    _check_inputs(required, exact, suffixes, basenames, prefix_suffixes)
    root = root.resolve(strict=True)
    authenticate_checkout(root, source)
    selected_suffixes = tuple(
        set(suffixes)
        | {s for _, s in prefix_suffixes}
        | {Path(n).suffix for n in basenames}
    )
    snapshot = inventory.snapshot_git(
        root,
        source.revision,
        targets=exact | required,
        suffixes=selected_suffixes,
        excluded_gitlinks=frozenset(name for name, _ in source.links),
    )
    digest = hashlib.sha256()
    for item in sorted(snapshot.files, key=lambda f: os.fsencode(f.entry.path)):
        name = item.entry.path
        if (
            name not in exact
            and name not in required
            and not name.endswith(suffixes)
            and Path(name).name not in basenames
            and not any(
                name.startswith(prefix)
                and "/" not in name[len(prefix) :]
                and name.endswith(suffix)
                for prefix, suffix in prefix_suffixes
            )
        ):
            continue
        raw = os.fsencode(name)
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
        digest.update(bytes.fromhex(item.sha256))
    for name, oid in source.links:
        digest.update(
            b"160000 " + oid.encode("ascii") + b" 0\t" + os.fsencode(name) + b"\0"
        )
    authenticate_checkout(root, source)
    return digest.hexdigest()
