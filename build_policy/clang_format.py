# SPDX-License-Identifier: BSD-3-Clause
"""Canonical Life-derived formatting for explicitly selected C and C++ files."""

import hashlib
import importlib
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast

from . import clang_safeguards

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)

SUFFIXES = frozenset(
    {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".c.in", ".h.in"}
)


@dataclass(frozen=True)
class FormatReceipt:
    revision: str
    paths: tuple[str, ...]
    source_sha256: str
    formatter_sha256: str
    preset_sha256: str
    version: str


def _source_name(path: str) -> str:
    name = PurePosixPath(path)
    if (
        not path
        or "\\" in path
        or name.is_absolute()
        or str(name) != path
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        raise ValueError("unsupported C or C++ source path")
    if not any(path.endswith(suffix) for suffix in SUFFIXES):
        raise ValueError("unsupported C or C++ source path")
    return name.name[:-3] if path.endswith((".c.in", ".h.in")) else name.name


def _hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def format_preset(profile: str = "default") -> Path:
    """Return an absolute repository preset. Profiles never accept a user path."""
    directory = Path(__file__).resolve().parent / "presets"
    if profile == "llvm80":
        directory /= "llvm80"
    elif profile != "default":
        raise ValueError("unknown clang-format profile")
    path = directory / ".clang-format"
    if path.resolve(strict=True) != path:
        raise ValueError("linked clang-format preset")
    return path


def format_source(
    path: str, data: bytes, *, clang_format: Path, profile: str = "default"
) -> bytes:
    """Format bytes with the pinned repository preset, ignoring local styles."""
    name = _source_name(path)
    executable = clang_format.resolve(strict=True)
    style = format_preset(profile)
    result = process.run(
        [str(executable), f"--style=file:{style}", f"--assume-filename={name}"],
        input=data,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return cast(bytes, result.stdout)


def _check_index(root: Path, revision: str) -> None:
    patterns = ["*" + suffix for suffix in sorted(SUFFIXES)]
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    index = process.run(
        [
            "git",
            "--no-replace-objects",
            "diff",
            "--cached",
            "--quiet",
            revision,
            "--",
            *patterns,
        ],
        cwd=root,
        env=env,
        timeout=30,
    )
    if index.returncode != 0:
        raise ValueError("staged C source inventory differs from pinned commit")


def check_snapshot(
    root: Path,
    *,
    revision: str,
    excluded_gitlinks: frozenset[str],
    clang_format: Path,
    expected_version: str,
    profile: str = "default",
) -> FormatReceipt:
    """Check every tracked selected Git blob and its exact checkout bytes."""
    prefix = (__package__ or "").rpartition(".")[0]
    inventory = importlib.import_module(
        f"{prefix}.source_ast.git_inventory" if prefix else "source_ast.git_inventory"
    )
    root = root.resolve(strict=True)
    executable = clang_format.resolve(strict=True)
    preset = format_preset(profile)
    formatter_hash, preset_hash = _hash(executable), _hash(preset)
    version: str = process.check_output(
        [str(executable), "--version"], text=True, timeout=30
    )
    version = version.strip()
    if not expected_version or version != expected_version:
        raise ValueError(f"expected {expected_version}; found {version}")
    snapshot = inventory.snapshot_git(
        root,
        revision,
        suffixes=tuple(sorted(SUFFIXES)),
        excluded_gitlinks=excluded_gitlinks,
    )
    if not snapshot.files:
        raise ValueError("C source inventory is empty")
    selected = tuple(item.entry.path for item in snapshot.files)
    clang_safeguards.check_ignored(root, selected)
    clang_safeguards.check_format_config(root, selected)
    for item in snapshot.files:
        clang_safeguards.check_format_content(item.data)
    _check_index(root, snapshot.revision)
    aggregate = hashlib.sha256()
    paths: list[str] = []
    for item in snapshot.files:
        name: str = item.entry.path
        _source_name(name)
        path = root / name
        if (
            path.resolve(strict=True) != path
            or not path.is_file()
            or path.read_bytes() != item.data
        ):
            raise ValueError(f"missing, linked or changed tracked C source: {name}")
        if (
            format_source(name, item.data, clang_format=executable, profile=profile)
            != item.data
        ):
            raise ValueError(f"C formatting differs: {name}")
        encoded = name.encode("utf-8")
        aggregate.update(len(encoded).to_bytes(8, "big"))
        aggregate.update(encoded)
        aggregate.update(bytes.fromhex(item.sha256))
        paths.append(name)
    if _hash(executable) != formatter_hash or _hash(preset) != preset_hash:
        raise ValueError("formatter or preset changed during checking")
    for item in snapshot.files:
        path = root / item.entry.path
        if path.resolve(strict=True) != path or path.read_bytes() != item.data:
            raise ValueError("tracked C source changed during checking")
    _check_index(root, snapshot.revision)
    clang_safeguards.check_ignored(root, selected)
    clang_safeguards.check_format_config(root, selected)
    again = inventory.snapshot_git(
        root,
        revision,
        suffixes=tuple(sorted(SUFFIXES)),
        excluded_gitlinks=excluded_gitlinks,
    )
    if again != snapshot:
        raise ValueError("Git source snapshot changed during checking")
    return FormatReceipt(
        snapshot.revision,
        tuple(paths),
        aggregate.hexdigest(),
        formatter_hash,
        preset_hash,
        version,
    )
