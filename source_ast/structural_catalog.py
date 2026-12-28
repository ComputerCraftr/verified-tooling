# SPDX-License-Identifier: BSD-3-Clause
"""Source-bound typed structural facts; no parser or semantic assumptions."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import re
from typing import Literal

from .shared_provenance import Provenance, build_provenance

FactKind = Literal[
    "function",
    "field",
    "wildcard",
    "cognitive",
    "ownership",
    "ignored",
    "test_mutator",
    "unresolved",
]
_KINDS = frozenset(
    {
        "function",
        "field",
        "wildcard",
        "cognitive",
        "ownership",
        "ignored",
        "test_mutator",
        "unresolved",
    }
)


@dataclass(frozen=True)
class AdapterFact:
    """One adapter-extracted fact, anchored to a typed occurrence.

    `field` anchors its enclosing owner and uses a distinct label for each
    field; `cognitive` anchors its function and gives the adapter's score.
    Other labels are descriptive and are not interpreted as semantic proof.
    """

    kind: FactKind
    node_path: tuple[str, ...]
    label: str
    value: int = 0


@dataclass(frozen=True)
class Limits:
    file_lines: int = 1000
    function_lines: int = 300
    fields: int = 24
    cognitive: int = 25
    depth: int | None = None
    fanout: int | None = None
    span_bytes: int | None = None
    typed_field_nodes: int | None = None
    inclusive: bool = True


@dataclass(frozen=True)
class Finding:
    metric: str
    node_path: tuple[str, ...]
    observed: int
    limit: int
    label: str = ""


@dataclass(frozen=True)
class Catalog:
    provenance: Provenance
    capabilities: frozenset[str]
    facts: tuple[AdapterFact, ...]
    findings: tuple[Finding, ...]
    unsupported: tuple[str, ...]


def _instance(value: object, expected: type[object]) -> bool:
    return isinstance(value, expected)


def physical_lines(data: bytes) -> int:
    """Count CR, LF and CRLF lines; an empty file has zero physical lines."""
    return (
        data.count(b"\n")
        + data.count(b"\r")
        - data.count(b"\r\n")
        + (1 if data and data[-1] not in (10, 13) else 0)
    )


def catalog(
    source: bytes,
    provenance: Provenance,
    *,
    facts: tuple[AdapterFact, ...] = (),
    capabilities: frozenset[str] = frozenset(),
    limits: Limits = Limits(),
) -> Catalog:
    """Validate source/spans and assess only the explicitly supplied facts.

    All numerical maxima are inclusive by default. An absent capability is
    reported unsupported, not interpreted as absence of violations. Adapter
    capability and cognitive definitions remain caller-supplied assertions.
    """
    if (
        hashlib.sha256(source).hexdigest() != provenance.source_sha256
        or len(source) != provenance.source_bytes
    ):
        raise ValueError("source does not match provenance")
    checked = build_provenance(
        provenance.source_path,
        source,
        language=provenance.language,
        adapter=provenance.adapter,
        adapter_version=provenance.adapter_version,
        tokens=provenance.tokens,
        nodes=provenance.nodes,
    )
    if checked != provenance:
        raise ValueError("invalid or noncanonical provenance")
    _check_limits(limits)
    nodes = {n.path: n for n in provenance.nodes}
    _check_facts(facts, capabilities, set(nodes))
    result: list[Finding] = []

    def record(
        metric: str,
        path: tuple[str, ...],
        value: int,
        limit: int | None,
        label: str = "",
    ) -> None:
        if limit is not None and (
            value > limit if limits.inclusive else value >= limit
        ):
            result.append(Finding(metric, path, value, limit, label))

    record("file_lines", ("root",), physical_lines(source), limits.file_lines)
    children: Counter[tuple[str, ...]] = Counter()
    field_nodes: Counter[tuple[tuple[str, ...], str]] = Counter()
    for node in provenance.nodes:
        record("depth", node.path, len(node.path) - 1, limits.depth)
        record("span_bytes", node.path, node.end - node.start, limits.span_bytes)
        if len(node.path) > 1:
            parent = node.path[:-1]
            children[parent] += 1
            match = re.fullmatch(r"(.+)\[[0-9]+\]", node.role)
            if match:
                field_nodes[parent, match.group(1)] += 1
    for path, count in children.items():
        record("fanout", path, count, limits.fanout)
    for (path, field), count in field_nodes.items():
        record("typed_field_nodes", path, count, limits.typed_field_nodes, field)
    for fact in facts:
        if fact.kind == "function":
            node = nodes[fact.node_path]
            record(
                "function_lines",
                node.path,
                physical_lines(source[node.start : node.end]),
                limits.function_lines,
                fact.label,
            )
        elif fact.kind == "wildcard":
            result.append(Finding("wildcard", fact.node_path, 1, 0, fact.label))
        elif fact.kind == "cognitive":
            record(
                "cognitive", fact.node_path, fact.value, limits.cognitive, fact.label
            )
    field_counts = Counter(f.node_path for f in facts if f.kind == "field")
    for path, count in field_counts.items():
        record("fields", path, count, limits.fields)
    required = {"function", "field", "wildcard", "cognitive"}
    return Catalog(
        provenance,
        capabilities,
        tuple(facts),
        tuple(result),
        tuple(sorted(required - capabilities)),
    )


def _check_limits(limits: Limits) -> None:
    numbers = (
        limits.file_lines,
        limits.function_lines,
        limits.fields,
        limits.cognitive,
        limits.depth,
        limits.fanout,
        limits.span_bytes,
        limits.typed_field_nodes,
    )
    if type(limits.inclusive) is not bool or any(
        v is not None and (type(v) is not int or v < 0) for v in numbers
    ):
        raise ValueError("invalid limits")


def _check_facts(
    facts: tuple[AdapterFact, ...],
    capabilities: frozenset[str],
    nodes: set[tuple[str, ...]],
) -> None:
    if not capabilities <= _KINDS:
        raise ValueError("unknown fact capability")
    seen: set[tuple[str, tuple[str, ...], str]] = set()
    for fact in facts:
        if (
            not _instance(fact, AdapterFact)
            or fact.kind not in capabilities
            or fact.node_path not in nodes
            or not _instance(fact.label, str)
            or not fact.label
            or type(fact.value) is not int
            or fact.value < 0
        ):
            raise ValueError("invalid or undeclared adapter fact")
        key = (fact.kind, fact.node_path, fact.label)
        if key in seen:
            raise ValueError("duplicate adapter fact")
        seen.add(key)
    functions = {f.node_path for f in facts if f.kind == "function"}
    cognitive = [f for f in facts if f.kind == "cognitive"]
    if "cognitive" in capabilities and (
        "function" not in capabilities
        or Counter(f.node_path for f in cognitive) != Counter(functions)
    ):
        raise ValueError("cognitive facts must cover each function exactly once")
