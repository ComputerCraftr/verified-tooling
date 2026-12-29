# SPDX-License-Identifier: BSD-3-Clause
"""Bounded, source-free Cargo dependency cache transport.

Adapted from ASimpleLife `.github/scripts/guest_cache.py` (BSD-3-Clause).
Compiled outputs require a trusted cache source; hashes detect corruption, not
forgery. Cargo remains responsible for deciding whether a restored unit is fresh.
"""

from __future__ import annotations

import hashlib
import os
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import tomllib
from typing import cast

from .guest_identity import GuestIdentity, lock_digest

LIMIT = 256 * 1024 * 1024
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _regular(root: Path, path: Path) -> bool:
    return (
        path.is_relative_to(root)
        and path.is_file()
        and not any(
            item.is_symlink()
            for item in (path, *path.parents)
            if item.is_relative_to(root)
        )
    )


def verify_archive(archive: Path, expected: str) -> os.stat_result:
    """Authenticate one unlinked regular archive and return its observed identity."""
    before = archive.lstat()
    if (
        not _regular(archive.parent, archive)
        or before.st_nlink != 1
        or not 0 < before.st_size <= LIMIT
        or _digest(archive) != expected
    ):
        raise ValueError("archive differs from locked source")
    return before


def _roots(source: Path, destination: Path) -> tuple[Path, Path]:
    if source.is_symlink() or not source.is_dir() or destination.is_symlink():
        raise ValueError("invalid cache roots")
    source = source.resolve(strict=True)
    parent = destination.parent.resolve(strict=True)
    destination = parent / destination.name
    if (
        destination.exists()
        or source.is_relative_to(destination)
        or destination.is_relative_to(source)
    ):
        raise ValueError("cache destination exists or overlaps source")
    return source, destination


def _locked(lock: Path, identity: GuestIdentity) -> tuple[dict[str, str], set[str]]:
    if lock_digest(lock) != identity.lock_sha256:
        raise ValueError("Cargo.lock identity changed")
    with lock.open("rb") as stream:
        doc = tomllib.load(stream)
    rows = doc.get("package")
    if not isinstance(rows, list):
        raise ValueError("invalid Cargo.lock packages")
    archives: dict[str, str] = {}
    registry_names: set[str] = set()
    nonregistry_names: set[str] = set()
    for raw in cast(list[object], rows):
        if not isinstance(raw, dict):
            raise ValueError("invalid Cargo.lock package")
        row = cast(dict[str, object], raw)
        name, version, source = row.get("name"), row.get("version"), row.get("source")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError("invalid package name")
        if not isinstance(version, str) or not re.fullmatch(
            r"[A-Za-z0-9.+_-]+", version
        ):
            raise ValueError("invalid package version")
        if source != REGISTRY:
            nonregistry_names.add(name)
            continue
        checksum = row.get("checksum")
        if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError("invalid registry checksum")
        filename = f"{name}-{version}.crate"
        if filename in archives and archives[filename] != checksum:
            raise ValueError("ambiguous registry checksum")
        archives[filename] = checksum
        registry_names.add(name)
    return archives, registry_names - nonregistry_names


def locked_archives(lock: Path, identity: GuestIdentity) -> dict[str, str]:
    """Return the source-bound registry archive checksums from Cargo.lock."""
    if lock.is_symlink() or not lock.is_file() or lock.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("locked archive source exceeds bounds")
    archives, _ = _locked(lock, identity)
    return archives


def _groups(
    root: Path,
    archives: dict[str, str],
    libraries: set[str],
    compiled: bool,
    limit: int,
) -> list[list[Path]]:
    groups: list[list[Path]] = []
    for path in sorted(
        (root / "cargo/registry/cache").glob("index.crates.io-*/*.crate")
    ):
        if (
            re.fullmatch(r"index\.crates\.io-[a-f0-9]{16}", path.parent.name)
            and path.name in archives
        ):
            if not _regular(root, path) or path.stat().st_size > limit:
                raise ValueError(f"invalid locked archive: {path.name}")
            if _digest(path) != archives[path.name]:
                raise ValueError(f"invalid locked archive: {path.name}")
            groups.append([path])
    if not compiled:
        return groups
    release = root / "target/release"
    flat = release / ".fingerprint"
    folders = [*flat.glob("*"), *(release / "build").glob("*/*/fingerprint")]
    for folder in sorted(folders):
        if folder.parent == flat:
            name, _, suffix = folder.name.rpartition("-")
            outputs = release / "deps"
        else:
            name, suffix = folder.parent.parent.name, folder.parent.name
            outputs = folder.parent / "out"
        if name not in libraries or not re.fullmatch(r"[a-f0-9]{16}", suffix):
            continue
        lib = name.replace("-", "_")
        stem = f"{lib}-{suffix}"
        files = [
            folder / item
            for item in (
                "invoked.timestamp",
                f"dep-lib-{lib}",
                f"lib-{lib}",
                f"lib-{lib}.json",
            )
        ]
        files += [
            outputs / item
            for item in (f"lib{stem}.rlib", f"lib{stem}.rmeta", f"{stem}.d")
        ]
        if all(_regular(root, path) for path in files):
            groups.append(files)
    return groups


def create_bundle(
    lock: Path,
    source: Path,
    destination: Path,
    identity: GuestIdentity,
    *,
    trusted_compiled: bool,
    limit: int = LIMIT,
) -> tuple[int, int]:
    """Publish dependency files; the caller must exclusively own destination's parent."""
    if type(limit) is not int or not 0 < limit <= LIMIT:
        raise ValueError("invalid cache limit")
    if type(trusted_compiled) is not bool:
        raise ValueError("invalid cache trust")
    source, destination = _roots(source, destination)
    archives, libraries = _locked(lock, identity)
    groups = _groups(source, archives, libraries, trusted_compiled, limit)
    files: list[dict[str, object]] = []
    used = 0
    with tempfile.TemporaryDirectory(
        prefix=".guest-deps-", dir=destination.parent
    ) as temp:
        stage = Path(temp)
        for group in groups:
            sizes = [path.stat().st_size for path in group]
            size = sum(sizes)
            if size > limit - used:
                continue
            for path, expected_size in zip(group, sizes, strict=True):
                rel = path.relative_to(source)
                output = stage / rel
                output.parent.mkdir(parents=True, exist_ok=True)
                digest = _digest(path)
                shutil.copy2(path, output)
                if (
                    not _regular(stage, output)
                    or output.stat().st_size != expected_size
                    or _digest(output) != digest
                ):
                    raise ValueError("dependency changed while copying")
                files.append(
                    {
                        "path": rel.as_posix(),
                        "size": output.stat().st_size,
                        "sha256": digest,
                    }
                )
            used += size
        if not files:
            raise ValueError("empty guest dependency cache")
        manifest = {
            "schema": "verified-guest-dependencies-v1",
            "identity": identity.document(),
            "compiled": trusted_compiled,
            "files": files,
        }
        (stage / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        )
        if destination.exists() or destination.is_symlink():
            raise ValueError("cache destination appeared during transfer")
        stage.rename(destination)
    return len(files), used


def _read_manifest(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("invalid cache manifest")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate cache manifest field")
        return data

    data: object = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("invalid cache manifest")
    return cast(dict[str, object], data)


def archive_identity(source: Path) -> GuestIdentity:
    """Read the claimed identity only. Verify against the independently staged key."""
    raw = _read_manifest(source / "manifest.json").get("identity")
    if not isinstance(raw, dict):
        raise ValueError("missing archive identity")
    fields = dict(cast(dict[str, object], raw))
    if fields.pop("schema", None) != "verified-guest-cache-identity-v1":
        raise ValueError("invalid archive identity")
    try:
        return GuestIdentity(**cast(dict[str, str], fields))
    except TypeError as error:
        raise ValueError("invalid archive identity fields") from error


def _manifest(
    path: Path, identity: GuestIdentity, trusted_compiled: bool
) -> list[dict[str, object]]:
    doc = _read_manifest(path)
    if (
        set(doc) != {"schema", "identity", "compiled", "files"}
        or doc["schema"] != "verified-guest-dependencies-v1"
        or doc["identity"] != identity.document()
        or type(doc["compiled"]) is not bool
        or (doc["compiled"] and not trusted_compiled)
    ):
        raise ValueError("cache identity or trust mismatch")
    rows = doc["files"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("empty cache manifest")
    result: list[dict[str, object]] = []
    for raw in cast(list[object], rows):
        if not isinstance(raw, dict):
            raise ValueError("invalid cache record")
        row = cast(dict[str, object], raw)
        if (
            set(row) != {"path", "size", "sha256"}
            or not isinstance(row["path"], str)
            or type(row["size"]) is not int
            or row["size"] < 0
            or not isinstance(row["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
        ):
            raise ValueError("invalid cache record")
        result.append(row)
    return result


def restore_bundle(
    lock: Path,
    source: Path,
    destination: Path,
    identity: GuestIdentity,
    *,
    trusted_compiled: bool,
    limit: int = LIMIT,
) -> tuple[int, int]:
    """Verify before publishing; the caller must exclusively own destination's parent."""
    if type(limit) is not int or not 0 < limit <= LIMIT:
        raise ValueError("invalid cache limit")
    if type(trusted_compiled) is not bool:
        raise ValueError("invalid cache trust")
    source, destination = _roots(source, destination)
    archives, libraries = _locked(lock, identity)
    rows = _manifest(source / "manifest.json", identity, trusted_compiled)
    names: dict[str, dict[str, object]] = {}
    used = 0
    for row in rows:
        name = cast(str, row["path"])
        rel = PurePosixPath(name)
        if (
            rel.is_absolute()
            or str(rel) != name
            or any(part in ("", ".", "..") for part in name.split("/"))
            or name in names
        ):
            raise ValueError("invalid cache path")
        path = source / name
        size = cast(int, row["size"])
        used += size
        if (
            used > limit
            or not _regular(source, path)
            or path.stat().st_size != size
            or _digest(path) != row["sha256"]
        ):
            raise ValueError("cache file mismatch")
        names[name] = row
    actual: set[str] = set()
    for path in source.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("unsupported cache entry")
        if path.is_file() and path != source / "manifest.json":
            actual.add(path.relative_to(source).as_posix())
    if actual != set(names):
        raise ValueError("cache contains unlisted files")
    allowed = {
        p.relative_to(source).as_posix()
        for group in _groups(source, archives, libraries, trusted_compiled, limit)
        for p in group
    }
    if allowed != set(names):
        raise ValueError("cache contains non-dependency files")
    with tempfile.TemporaryDirectory(
        prefix=".guest-restore-", dir=destination.parent
    ) as temp:
        stage = Path(temp)
        for name, row in names.items():
            output = stage / name
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / name, output)
            if _digest(output) != row["sha256"]:
                raise ValueError("cache changed while restoring")
        if destination.exists() or destination.is_symlink():
            raise ValueError("cache destination appeared during transfer")
        stage.rename(destination)
    return len(names), used
