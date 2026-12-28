# SPDX-License-Identifier: BSD-3-Clause
"""Python stdlib AST adapter with source-bound UTF-8 byte spans."""

from __future__ import annotations

import ast
from collections.abc import Iterator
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

    def collect(node: ast.AST, path: tuple[str, ...], role: str) -> _Entry:
        children = [
            collect(child, (*path, role_name), role_name)
            for role_name, child in child_roles(node)
        ]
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
        for child in children:
            if child.start is not None and child.end is not None:
                start = child.start if start is None else min(start, child.start)
                end = child.end if end is None else max(end, child.end)
        return _Entry(path, role, node, start, end, children)

    root = collect(tree, ("root",), "root")
    root.start, root.end = 0, len(source)
    nodes: list[Node] = []

    def emit(entry: _Entry, anchor: int) -> None:
        start = anchor if entry.start is None else entry.start
        end = start if entry.end is None else entry.end
        nodes.append(
            Node(entry.path, type(entry.node).__name__, entry.role, start, end)
        )
        for child in entry.children:
            emit(child, start)

    emit(root, 0)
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
