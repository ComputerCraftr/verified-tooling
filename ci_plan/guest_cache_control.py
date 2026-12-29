# SPDX-License-Identifier: BSD-3-Clause
"""Run a real, dependency-only FreeBSD guest cache round trip.

This is a self-contained local control, not evidence of a hosted cache hit.
The optional fetch is restricted to the committed Cargo.lock and never builds.
"""

import argparse
import importlib
import os
from pathlib import Path
import shutil
import sys
import tempfile

from .guest import source_identity
from .guest_cache import locked_archives, verify_archive
from .guest_identity import GuestIdentity, dependency_input_digest, observe_guest
from .platform_matrix import Platform, transfer_archives

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)


def _copy_locked(lock: Path, identity: GuestIdentity, cargo: Path, work: Path) -> str:
    checksums = locked_archives(lock, identity)
    for path in sorted((cargo / "registry/cache").glob("index.crates.io-*/*.crate")):
        if path.name not in checksums:
            continue
        verify_archive(path, checksums[path.name])
        target = work / "cargo/registry/cache" / path.parent.name / path.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        verify_archive(target, checksums[path.name])
        return path.name
    raise FileNotFoundError("no checksum-verified locked registry archive")


def roundtrip(
    lock: Path, identity: GuestIdentity, platform: Platform, cargo: Path, root: Path
) -> tuple[str, int]:
    """Exercise a miss, one locked archive collection, hit and scope refusal."""
    work, bundle, restored = (root / name for name in ("work", "bundle", "restored"))
    if any(path.exists() or path.is_symlink() for path in (work, bundle, restored)):
        raise ValueError("control paths must be absent")
    work.mkdir()
    name = _copy_locked(lock, identity, cargo, work)
    digest = identity.build_flags_sha256
    saved = transfer_archives(
        platform,
        identity,
        lock,
        work,
        bundle,
        scope="main",
        dependency_sha256=digest,
        matched_key=None,
        trusted_success=True,
    )
    try:
        transfer_archives(
            platform,
            identity,
            lock,
            bundle,
            restored,
            scope="validation",
            dependency_sha256=digest,
            matched_key=saved.key,
        )
    except ValueError:
        pass
    else:
        raise ValueError("substituted scope was accepted")
    if restored.exists():
        raise ValueError("scope refusal left a restore")
    hit = transfer_archives(
        platform,
        identity,
        lock,
        bundle,
        restored,
        scope="main",
        dependency_sha256=digest,
        matched_key=saved.key,
    )
    paths = [
        p.relative_to(restored).as_posix() for p in restored.rglob("*") if p.is_file()
    ]
    if hit.files != 1 or len(paths) != 1 or not paths[0].endswith("/" + name):
        raise ValueError("unexpected restored cache contents")
    return name, hit.size


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    source = source_identity(root, args.revision, frozenset())
    lock = root / "source_ast/rust_syn/Cargo.lock"
    manifest = root / "source_ast/rust_syn/Cargo.toml"
    digest = dependency_input_digest(
        root,
        source,
        required=frozenset(
            {lock.relative_to(root).as_posix(), manifest.relative_to(root).as_posix()}
        ),
        exact=frozenset({"source_ast/rust_syn/Cargo.lock"}),
        suffixes=(),
    )
    identity = observe_guest(
        lock, "x86_64-unknown-freebsd", "release", build_flags_sha256=digest
    )
    platform = Platform(
        "freebsd",
        "15.1",
        f"{sys.version_info.major}.{sys.version_info.minor}",
        "pkg",
        "process",
    )
    with tempfile.TemporaryDirectory(prefix="vt-guest-cache-control-") as temp:
        private = Path(temp)
        cargo = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
        try:
            name, size = roundtrip(lock, identity, platform, cargo, private)
        except FileNotFoundError:
            # Retry in a fresh directory after fetching only locked dependencies.
            shutil.rmtree(private / "work")
            cargo = private / "cargo-home"
            cargo.mkdir()
            process.run(
                ["cargo", "fetch", "--locked", "--manifest-path", str(manifest)],
                env=os.environ | {"CARGO_HOME": str(cargo)},
                check=True,
                timeout=180,
            )
            name, size = roundtrip(lock, identity, platform, cargo, private)
        source_identity(root, args.revision, frozenset())
    print(
        f"guest-cache-local-roundtrip: miss=confirmed collect=1 restore=1 scope-refusal=confirmed archive={name} bytes={size} lock_sha256={identity.lock_sha256} hosted-cache-hit=not-tested",
        flush=True,
    )


if __name__ == "__main__":
    main()
