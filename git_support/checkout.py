# SPDX-License-Identifier: BSD-3-Clause
"""Authenticate a clean checkout without loading workflow or build dependencies."""

import importlib
import os
from pathlib import Path

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)


def git_environment() -> dict[str, str]:
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    return env


def git_bytes(root: Path, *args: str) -> bytes:
    result: bytes = process.check_output(
        ["git", "--no-replace-objects", *args],
        cwd=root,
        env=git_environment(),
        timeout=30,
    )
    return result


def require_clean(root: Path, revision: str) -> None:
    """Reject reassigned roots, hidden entries, and dirty submodules."""
    top = git_bytes(root, "rev-parse", "--show-toplevel").removesuffix(b"\n")
    if Path(os.fsdecode(top)).resolve(strict=True) != root.resolve(strict=True):
        raise ValueError("checkout root mismatch")
    if (
        git_bytes(root, "rev-parse", "--verify", "HEAD^{commit}")
        .strip()
        .decode("ascii")
        != revision
    ):
        raise ValueError("checkout commit mismatch")
    if git_bytes(
        root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ):
        raise ValueError("expected clean checkout, found dirty or untracked files")
    flags = git_bytes(root, "ls-files", "-v", "-z")
    if any(not entry.startswith(b"H ") for entry in flags.split(b"\0") if entry):
        raise ValueError("checkout hides tracked changes")
