# SPDX-License-Identifier: BSD-3-Clause
"""Adapter-neutral token and typed-AST provenance; this is not a parser."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
from typing import Literal


@dataclass(frozen=True)
class Token:
    kind: str
    start: int
    end: int


@dataclass(frozen=True)
class Node:
    path: tuple[str, ...]
    kind: str
    role: str
    start: int
    end: int


@dataclass(frozen=True)
class Provenance:
    source_path: str
    source_sha256: str
    source_bytes: int
    language: str
    adapter: str
    adapter_version: str
    tokens: tuple[Token, ...]
    nodes: tuple[Node, ...]

    def json_bytes(self) -> bytes:
        """Stable versioned bytes for identical source and typed adapter output."""
        payload = {
            "schema": "typed-source-provenance-v1",
            "source": {
                "path": self.source_path,
                "sha256": self.source_sha256,
                "bytes": self.source_bytes,
            },
            "language": self.language,
            "adapter": {"name": self.adapter, "version": self.adapter_version},
            "tokens": [
                {"kind": t.kind, "start": t.start, "end": t.end} for t in self.tokens
            ],
            "nodes": [
                {
                    "path": list(n.path),
                    "kind": n.kind,
                    "role": n.role,
                    "start": n.start,
                    "end": n.end,
                }
                for n in self.nodes
            ],
        }
        return (
            json.dumps(
                payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
            )
            + "\n"
        ).encode("ascii")


def _instance(value: object, expected: type[object]) -> bool:
    """Adapter inputs can come from untyped external clients."""
    return isinstance(value, expected)


def build_provenance(
    source_path: str,
    source: bytes,
    *,
    language: str,
    adapter: str,
    adapter_version: str,
    tokens: tuple[Token, ...],
    nodes: tuple[Node, ...],
    syntax: Literal["tree"] = "tree",
) -> Provenance:
    """Validate adapter-supplied byte spans and canonicalize ordered evidence."""
    if not _instance(source_path, str) or not _instance(source, bytes):
        raise ValueError("source path and bytes have invalid types")
    path = PurePosixPath(source_path)
    if (
        not source_path
        or "\\" in source_path
        or path.is_absolute()
        or any(p in (".", "..") for p in source_path.split("/"))
        or str(path) != source_path
    ):
        raise ValueError("source path must be normalized and relative")
    if syntax != "tree" or any(
        not _instance(value, str) or not value
        for value in (language, adapter, adapter_version)
    ):
        raise ValueError("missing adapter identity or unsupported syntax model")

    ordered_tokens = _checked_tokens(tokens, len(source))
    ordered_nodes = _checked_nodes(nodes, len(source))
    return Provenance(
        source_path,
        hashlib.sha256(source).hexdigest(),
        len(source),
        language,
        adapter,
        adapter_version,
        ordered_tokens,
        ordered_nodes,
    )


def _span(start: int, end: int, size: int) -> None:
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= size:
        raise ValueError("invalid source byte span")


def _checked_tokens(tokens: tuple[Token, ...], size: int) -> tuple[Token, ...]:
    if any(
        not _instance(t, Token)
        or not _instance(t.kind, str)
        or type(t.start) is not int
        or type(t.end) is not int
        for t in tokens
    ):
        raise ValueError("invalid token types")
    ordered_tokens = tuple(sorted(tokens, key=lambda t: (t.start, t.end, t.kind)))
    last_end = 0
    for token in ordered_tokens:
        _span(token.start, token.end, size)
        if not token.kind or token.start == token.end or token.start < last_end:
            raise ValueError("invalid or overlapping token")
        last_end = token.end

    return ordered_tokens


def _checked_nodes(nodes: tuple[Node, ...], size: int) -> tuple[Node, ...]:
    if any(
        not _instance(n, Node)
        or not _instance(n.path, tuple)
        or any(not _instance(p, str) for p in n.path)
        or not _instance(n.kind, str)
        or not _instance(n.role, str)
        or type(n.start) is not int
        or type(n.end) is not int
        for n in nodes
    ):
        raise ValueError("invalid AST node types")
    ordered_nodes = tuple(sorted(nodes, key=lambda n: n.path))
    by_path: dict[tuple[str, ...], Node] = {}
    for node in ordered_nodes:
        _span(node.start, node.end, size)
        if (
            not node.path
            or node.path[0] != "root"
            or any(not p for p in node.path)
            or not node.kind
            or not node.role
            or node.path in by_path
        ):
            raise ValueError("invalid or duplicate AST node")
        if len(node.path) > 1:
            parent = by_path.get(node.path[:-1])
            if parent is None or not (
                parent.start <= node.start <= node.end <= parent.end
            ):
                raise ValueError("missing or non-containing AST parent")
        by_path[node.path] = node
    root = by_path.get(("root",))
    if root is None or (root.start, root.end) != (0, size):
        raise ValueError("missing or incomplete AST root")
    return ordered_nodes
