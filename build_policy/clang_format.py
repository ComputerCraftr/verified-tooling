# SPDX-License-Identifier: BSD-3-Clause
"""Canonical Life-derived formatting for explicitly selected C and C++ files."""

import importlib
from pathlib import Path
from typing import Any, cast

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)

SUFFIXES = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp"})


def format_source(path: str, data: bytes, *, clang_format: Path) -> bytes:
    """Format bytes with the pinned repository preset, ignoring local styles."""
    name = Path(path)
    if (
        name.is_absolute()
        or not name.name
        or ".." in name.parts
        or name.suffix not in SUFFIXES
    ):
        raise ValueError("unsupported C or C++ source path")
    executable = clang_format.resolve(strict=True)
    style = Path(__file__).resolve().parent / "presets" / ".clang-format"
    result = process.run(
        [str(executable), f"--style=file:{style}", f"--assume-filename={name.name}"],
        input=data,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return cast(bytes, result.stdout)
