# SPDX-License-Identifier: BSD-3-Clause
"""Bounded observations of a locked offline Cargo dependency graph.

Package-tree hashes and Cargo's reported graph are not a complete build-input
closure: build scripts, proc macros, rustc, linkers and other processes may
read undeclared files or change state. The caller must reserve the checkout and
input trees against concurrent modification; this module is not a sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
from pathlib import Path
import tomllib
from typing import cast

from .cargo_producer import FileIdentity, environment_identity, file_identity

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)

MAX_FILES = 100_000
MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_METADATA = 32 * 1024 * 1024


@dataclass(frozen=True)
class Package:
    identity: str
    name: str
    version: str
    source: str | None
    manifest: str
    targets: tuple[tuple[str, tuple[str, ...], str], ...]


@dataclass(frozen=True)
class Observation:
    lock: FileIdentity
    metadata_sha256: str
    packages: tuple[Package, ...]
    inputs: tuple[FileIdentity, ...]
    cargo: FileIdentity
    rustc: FileIdentity
    cargo_version: str
    rustc_version: str
    environment_sha256: str
    limitations: str = (
        "reported-package-trees-only; undeclared-reads-and-toolchain-closure-unverified"
    )


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("invalid metadata object")
    mapping = cast(dict[object, object], value)
    if not all(isinstance(key, str) for key in mapping):
        raise ValueError("invalid metadata object")
    return cast(dict[str, object], mapping)


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("invalid metadata list")
    return cast(list[object], value)


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid metadata string")
    return value


def _package(raw: object) -> Package:
    item = _object(raw)
    source = item.get("source")
    if source is not None:
        source = _text(source)
    manifest = Path(_text(item.get("manifest_path")))
    if (
        not manifest.is_absolute()
        or manifest.resolve(strict=True) != manifest
        or not manifest.is_file()
    ):
        raise ValueError("noncanonical package manifest")
    targets: list[tuple[str, tuple[str, ...], str]] = []
    for raw_target in _list(item.get("targets")):
        target = _object(raw_target)
        kind = tuple(_text(value) for value in _list(target.get("kind")))
        path = Path(_text(target.get("src_path")))
        if (
            not kind
            or not path.is_absolute()
            or path.resolve(strict=True) != path
            or not path.is_file()
            or not path.is_relative_to(manifest.parent)
        ):
            raise ValueError("invalid package target source")
        targets.append((_text(target.get("name")), kind, str(path)))
    if not targets:
        raise ValueError("package targets missing")
    return Package(
        _text(item.get("id")),
        _text(item.get("name")),
        _text(item.get("version")),
        source,
        str(manifest),
        tuple(sorted(targets)),
    )


def _raise_scan_error(error: OSError) -> None:
    raise error


def _package_paths(roots: tuple[Path, ...]) -> set[Path]:
    paths: set[Path] = set()
    for root in roots:
        for directory, dirs, names in os.walk(
            root, onerror=_raise_scan_error, followlinks=False
        ):
            base = Path(directory)
            # Repository bookkeeping is not claimed as build input. Any build
            # relying on it needs separate observation and is not qualified.
            if base == root and ".git" in dirs:
                dirs.remove(".git")
            for name in (*dirs, *names):
                path = base / name
                if path.is_symlink():
                    raise ValueError("linked package source is unsupported")
            for name in names:
                path = base / name
                if not path.is_file():
                    raise ValueError("nonregular package input")
                paths.add(path)
                if len(paths) > MAX_FILES:
                    raise ValueError("package file limit exceeded")
    return paths


def _package_tree(roots: tuple[Path, ...]) -> tuple[FileIdentity, ...]:
    paths = _package_paths(roots)
    total = 0
    result: list[FileIdentity] = []
    for path in sorted(paths):
        total += path.stat().st_size
        if total > MAX_BYTES:
            raise ValueError("package byte limit exceeded")
        result.append(file_identity(path))
    if not result:
        raise ValueError("empty package sources")
    return tuple(result)


def _resolved_packages(raw: bytes, root: Path, lock_path: Path) -> tuple[Package, ...]:
    data = _object(json.loads(raw))
    if (
        data.get("version") != 1
        or Path(_text(data.get("workspace_root"))).resolve(strict=True) != root
    ):
        raise ValueError("Cargo metadata workspace mismatch")
    packages = tuple(
        sorted(
            (_package(item) for item in _list(data.get("packages"))),
            key=lambda item: item.identity,
        )
    )
    ids = [item.identity for item in packages]
    known = set(ids)
    if not ids or len(ids) != len(known):
        raise ValueError("empty or duplicate Cargo packages")
    resolve = _object(data.get("resolve"))
    nodes = [_object(item) for item in _list(resolve.get("nodes"))]
    node_ids = [_text(item.get("id")) for item in nodes]
    if len(node_ids) != len(set(node_ids)) or set(node_ids) != known:
        raise ValueError("Cargo resolved graph is incomplete")
    for node in nodes:
        if any(_text(dep) not in known for dep in _list(node.get("dependencies"))):
            raise ValueError("unknown resolved Cargo dependency")
    lock_data = tomllib.loads(lock_path.read_text())
    locked = {
        (item.get("name"), item.get("version"), item.get("source"))
        for item in lock_data.get("package", [])
    }
    if any((item.name, item.version, item.source) not in locked for item in packages):
        raise ValueError("resolved package is absent from Cargo.lock")
    return packages


def observe(
    root: Path, cargo: Path, rustc: Path, environment: tuple[tuple[str, str], ...]
) -> Observation:
    """Observe all Cargo-reported resolved package trees, without declaring closure."""
    env_id = environment_identity(environment)
    root = root.resolve(strict=True)
    if not cargo.is_absolute() or not rustc.is_absolute():
        raise ValueError("tool paths must be absolute")
    cargo_target = cargo.resolve(strict=True)
    rustc_target = rustc.resolve(strict=True)
    lock_path = root / "Cargo.lock"
    lock = file_identity(lock_path)
    cargo_before, rustc_before = (
        file_identity(cargo_target),
        file_identity(rustc_target),
    )
    env = dict(environment)
    proc = process
    raw = proc.check_output(
        [str(cargo), "metadata", "--locked", "--offline", "--format-version=1"],
        cwd=root,
        env=env,
        timeout=120,
    )
    if not isinstance(raw, bytes) or len(raw) > MAX_METADATA:
        raise ValueError("Cargo metadata too large or invalid")
    packages = _resolved_packages(raw, root, lock_path)
    roots = tuple(sorted({Path(item.manifest).parent for item in packages}))
    inputs = _package_tree(roots)
    cargo_version = proc.check_output(
        [str(cargo), "-Vv"], cwd=root, env=env, text=True, timeout=30
    ).strip()
    rustc_version = proc.check_output(
        [str(rustc), "-vV"], cwd=root, env=env, text=True, timeout=30
    ).strip()
    if (
        not cargo_version
        or not rustc_version
        or file_identity(lock_path) != lock
        or cargo.resolve(strict=True) != cargo_target
        or rustc.resolve(strict=True) != rustc_target
        or file_identity(cargo_target) != cargo_before
        or file_identity(rustc_target) != rustc_before
    ):
        raise ValueError("Cargo observation changed")
    if _package_tree(roots) != inputs:
        raise ValueError("Cargo package inputs changed during observation")
    return Observation(
        lock,
        hashlib.sha256(raw).hexdigest(),
        packages,
        inputs,
        cargo_before,
        rustc_before,
        cargo_version,
        rustc_version,
        cast(str, env_id["sha256"]),
    )
