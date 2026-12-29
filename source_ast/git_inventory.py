# SPDX-License-Identifier: BSD-3-Clause
"""Authenticated, explicit-scope immutable Git tree inputs for adapters."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import hashlib
import importlib
import os
from pathlib import Path
from typing import Any

_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
_process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
_snapshot: Any = importlib.import_module(
    f"{_prefix}.git_support.git_snapshot" if _prefix else "git_support.git_snapshot"
)


@dataclass(frozen=True)
class GitEntry:
    path: str
    mode: str
    oid: str


@dataclass(frozen=True)
class GitFile:
    entry: GitEntry
    sha256: str
    data: bytes


@dataclass(frozen=True)
class GitInventory:
    revision: str
    tree: str
    files: tuple[GitFile, ...]
    excluded_files: tuple[GitEntry, ...]
    excluded_gitlinks: tuple[GitEntry, ...]


def snapshot_git(
    root: Path,
    revision: str,
    *,
    targets: frozenset[str] = frozenset(),
    suffixes: tuple[str, ...] = (),
    excluded_gitlinks: frozenset[str] = frozenset(),
    max_object_bytes: int = 16 * 1024 * 1024,
    max_total_bytes: int = 256 * 1024 * 1024,
) -> GitInventory:
    """Pin a commit and retrieve selected regular files in one bounded batch.

    Every excluded Gitlink must be named explicitly and is reported with its
    object ID. Other unselected entries are also reported. No worktree bytes or
    submodule contents are used; targets are exact Git tree paths, plus any files matching declared suffixes.
    """
    root = root.resolve(strict=True)
    if (
        not revision
        or revision.startswith("-")
        or not (targets or suffixes)
        or any(not s.startswith(".") or "/" in s for s in suffixes)
    ):
        raise ValueError("revision and exact targets are required")
    if any(
        name in os.environ
        for name in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        )
    ):
        raise ValueError("Git repository or object overrides are unsupported")
    env = os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}
    checkout: str = _process.check_output(
        ["git", "rev-parse", "--show-toplevel"], cwd=root, env=env, text=True
    ).strip()
    if Path(checkout).resolve() != root:
        raise ValueError("repository must be the Git checkout root")
    commit: str = _process.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        cwd=root,
        env=env,
        text=True,
    ).strip()
    raw: bytes = _process.check_output(
        ["git", "ls-tree", "-r", "-z", commit], cwd=root, env=env
    )
    selected, skipped, links = _partition(raw, targets, suffixes, excluded_gitlinks)
    blobs: list[bytes] = _snapshot.read_objects(
        root,
        [e.oid for e in selected],
        "blob",
        max_object_bytes=max_object_bytes,
        max_total_bytes=max_total_bytes,
    )
    files = tuple(
        GitFile(e, hashlib.sha256(data).hexdigest(), data)
        for e, data in zip(selected, blobs, strict=True)
    )
    tree: str = _process.check_output(
        ["git", "rev-parse", "--verify", f"{commit}^{{tree}}"],
        cwd=root,
        env=env,
        text=True,
    ).strip()
    return GitInventory(commit, tree, files, tuple(skipped), tuple(links))


def _partition(
    raw: bytes,
    targets: frozenset[str],
    suffixes: tuple[str, ...],
    excluded_gitlinks: frozenset[str],
) -> tuple[list[GitEntry], list[GitEntry], list[GitEntry]]:
    selected: list[GitEntry] = []
    skipped: list[GitEntry] = []
    links: list[GitEntry] = []
    for entry, kind in _tree_entries(raw):
        path = entry.path
        mode = entry.mode
        if mode == "160000":
            if kind != b"commit" or path not in excluded_gitlinks or path in targets:
                raise ValueError("gitlink requires explicit exclusion")
            links.append(entry)
        elif path in targets or path.endswith(suffixes):
            if mode not in ("100644", "100755") or kind != b"blob":
                raise ValueError("target must be a regular Git blob")
            selected.append(entry)
        else:
            skipped.append(entry)
    if not set(targets) <= {e.path for e in selected} or {e.path for e in links} != set(
        excluded_gitlinks
    ):
        raise ValueError("target or excluded gitlink not present")
    return selected, skipped, links


def _tree_entries(raw: bytes) -> Iterator[tuple[GitEntry, bytes]]:
    if raw and not raw.endswith(b"\0"):
        raise ValueError("unterminated Git tree")
    seen: set[str] = set()
    for line in raw.split(b"\0"):
        if not line:
            continue
        header, separator, name = line.partition(b"\t")
        fields = header.split(b" ")
        if not separator or len(fields) != 3:
            raise ValueError("malformed Git entry")
        mode, kind, oid = fields
        path = os.fsdecode(name)
        if not path or path in seen:
            raise ValueError("empty or duplicate Git path")
        seen.add(path)
        entry = GitEntry(path, mode.decode("ascii"), oid.decode("ascii"))
        yield entry, kind
