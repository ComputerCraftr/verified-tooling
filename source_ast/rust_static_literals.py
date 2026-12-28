# SPDX-License-Identifier: BSD-3-Clause
"""Validate source-bound syn raw literal facts and enforce a fixture path contract.

The caller authenticates the adapter executable and report origin. Size is a
syntactic proxy: this module does not infer that arbitrary text is a program.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import PurePosixPath
from typing import cast


@dataclass(frozen=True)
class RawLiteral:
    start: int
    end: int
    kind: str
    content_bytes: int
    content_lines: int
    inside_tokens: bool


def parse_report(path: str, source: bytes, report: object) -> tuple[RawLiteral, ...]:
    if not isinstance(report, dict):
        raise ValueError("invalid raw literal report")
    value = cast(dict[str, object], report)
    if set(value) != {
        "schema",
        "source_path",
        "source_sha256",
        "source_bytes",
        "literals",
    }:
        raise ValueError("invalid raw literal report fields")
    if (
        value["schema"] != "rust-raw-literals-v1"
        or value["source_path"] != path
        or value["source_sha256"] != hashlib.sha256(source).hexdigest()
        or type(value["source_bytes"]) is not int
        or value["source_bytes"] != len(source)
        or not isinstance(value["literals"], list)
    ):
        raise ValueError("raw literal source identity mismatch")
    records: list[RawLiteral] = []
    previous = 0
    for item in cast(list[object], value["literals"]):
        if not isinstance(item, dict):
            raise ValueError("invalid literal fact")
        fact = cast(dict[str, object], item)
        if set(fact) != {
            "start_byte",
            "end_byte",
            "kind",
            "content_bytes",
            "content_lines",
            "inside_tokens",
        }:
            raise ValueError("invalid literal fact fields")
        start, end, size, lines = (
            fact[k]
            for k in ("start_byte", "end_byte", "content_bytes", "content_lines")
        )
        kind, inside = fact["kind"], fact["inside_tokens"]
        if (
            any(type(n) is not int for n in (start, end, size, lines))
            or not isinstance(kind, str)
            or type(inside) is not bool
        ):
            raise ValueError("invalid literal fact types")
        start, end, size, lines = cast(
            tuple[int, int, int, int], (start, end, size, lines)
        )
        prefixes = {"string": b"r", "byte-string": b"br", "c-string": b"cr"}
        if (
            kind not in prefixes
            or not 0 <= previous <= start < end <= len(source)
            or not 0 <= size <= end - start
            or not (lines == 0 if size == 0 else 1 <= lines <= size + 1)
            or not source[start:end].startswith(prefixes[kind])
        ):
            raise ValueError("invalid literal span or kind")
        records.append(RawLiteral(start, end, kind, size, lines, inside))
        previous = end
    return tuple(records)


def oversized(
    literals: tuple[RawLiteral, ...], *, max_bytes: int, max_lines: int
) -> tuple[RawLiteral, ...]:
    """Use explicit caller-selected thresholds; exact boundary is permitted."""
    if (
        type(max_bytes) is not int
        or type(max_lines) is not int
        or min(max_bytes, max_lines) < 1
    ):
        raise ValueError("invalid inline thresholds")
    return tuple(
        item
        for item in literals
        if item.content_bytes > max_bytes or item.content_lines > max_lines
    )


def fixture_path(owner: str, requested: str, tracked: frozenset[str]) -> str:
    """Allow only an adjacent fixtures file with a typed .fixture extension."""
    owner_path = PurePosixPath(owner)
    name = PurePosixPath(requested)
    if (
        owner_path.is_absolute()
        or str(owner_path) != owner
        or ".." in owner_path.parts
        or not owner.endswith(".rs")
        or "\\" in owner
        or name.is_absolute()
        or str(name) != requested
        or len(name.parts) != 2
        or name.parts[0] != "fixtures"
        or not name.name.endswith(
            (".c.fixture", ".rs.fixture", ".thy.fixture", ".py.fixture")
        )
        or "\\" in requested
    ):
        raise ValueError("invalid adjacent fixture path")
    target = str(owner_path.parent / name)
    if target not in tracked:
        raise ValueError("fixture is not tracked in the authorized tree")
    return target
