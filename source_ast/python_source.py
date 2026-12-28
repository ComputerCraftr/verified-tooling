# SPDX-License-Identifier: BSD-3-Clause
"""Python stdlib AST adapter with source-bound UTF-8 byte spans."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from dataclasses import dataclass
import io
import sys
from typing import cast
import tokenize

from .shared_provenance import Node, Provenance, build_provenance


@dataclass
class _Entry:
    path: tuple[str, ...]
    role: str
    node: ast.AST
    start: int | None
    end: int | None
    children: list[_Entry]


def child_roles(node: ast.AST) -> Iterator[tuple[str, ast.AST]]:
    """Native occurrence roles shared by provenance and structural adapters."""
    for field, value in ast.iter_fields(node):
        if isinstance(value, ast.AST):
            yield field, value
        elif isinstance(value, list):
            for index, item in enumerate(cast(list[object], value)):
                if isinstance(item, ast.AST):
                    yield f"{field}[{index}]", item


def parse_source(name: str, source: bytes) -> tuple[ast.Module, Provenance]:
    """Parse UTF-8 Python and describe each AST occurrence with byte spans.

    Nodes with no position use their children's bounds or a zero-width parent
    anchor. Parent spans expand to contain decorators and other children.
    """
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    if encoding not in ("utf-8", "utf-8-sig"):
        raise ValueError("Python source must declare UTF-8 encoding")
    text = source.decode("utf-8-sig")
    tree = ast.parse(text, filename=name, mode="exec")
    lines = source.splitlines(keepends=True)
    starts: list[int] = []
    offset = 0
    for line in lines:
        starts.append(offset)
        offset += len(line)
    bom = 3 if source.startswith(b"\xef\xbb\xbf") else 0

    def location(line: object, column: object) -> int:
        if type(line) is not int or type(column) is not int:
            raise ValueError("invalid Python AST location")
        if not 1 <= line <= len(lines) or column < 0:
            raise ValueError("Python AST location outside source")
        prefix = bom if line == 1 else 0
        result = starts[line - 1] + prefix + column
        if result > starts[line - 1] + len(lines[line - 1]):
            raise ValueError("Python AST column outside source line")
        return result

    def entry_for(node: ast.AST, path: tuple[str, ...], role: str) -> _Entry:
        attributes = (
            getattr(node, "lineno", None),
            getattr(node, "col_offset", None),
            getattr(node, "end_lineno", None),
            getattr(node, "end_col_offset", None),
        )
        if all(value is None for value in attributes):
            start = end = None
        elif any(value is None for value in attributes):
            raise ValueError("partial Python AST location")
        else:
            start = location(attributes[0], attributes[1])
            end = location(attributes[2], attributes[3])
            if start > end:
                raise ValueError("reversed Python AST location")
        return _Entry(path, role, node, start, end, [])

    root = entry_for(tree, ("root",), "root")
    nodes = _anchored_nodes(root, entry_for, len(source))
    version = f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    provenance = build_provenance(
        name,
        source,
        language="python",
        adapter="python-stdlib-ast",
        adapter_version=version,
        tokens=(),
        nodes=tuple(nodes),
    )
    return tree, provenance


def _anchored_nodes(
    root: _Entry,
    entry_for: Callable[[ast.AST, tuple[str, ...], str], _Entry],
    size: int,
) -> list[Node]:
    """Expand parents bottom-up, then give synthetic children a parent anchor."""
    ordered = [root]
    for entry in ordered:
        entry.children = [
            entry_for(child, (*entry.path, role), role)
            for role, child in child_roles(entry.node)
        ]
        ordered.extend(entry.children)
    for entry in reversed(ordered):
        _contain_children(entry)
    root.start, root.end = 0, size
    nodes: list[Node] = []
    for entry in ordered:
        if entry.start is None or entry.end is None:
            raise ValueError("missing parent anchor")
        nodes.append(
            Node(
                entry.path,
                type(entry.node).__name__,
                entry.role,
                entry.start,
                entry.end,
            )
        )
        for child in entry.children:
            if child.start is None:
                child.start = child.end = entry.start

    return nodes


def _contain_children(entry: _Entry) -> None:
    """Decorators and synthetic containers can extend the parent's native span."""
    for child in entry.children:
        if child.start is not None and child.end is not None:
            entry.start = (
                child.start if entry.start is None else min(entry.start, child.start)
            )
            entry.end = child.end if entry.end is None else max(entry.end, child.end)
