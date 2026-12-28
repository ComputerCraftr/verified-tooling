# SPDX-License-Identifier: BSD-3-Clause
"""Bounded causal views of source-bound Rust observations, not lifecycle proofs.

Edges are only the syn adapter's same-file resolved calls. Unknown calls, macros,
receiver types, aliases, conditional compilation and implicit Drop remain unknown;
no path establishes execution, lock ordering, resource release or their absence.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import importlib
from typing import cast

from .rust_effects import EffectFact, RustEffectReport
from .rust_syn_report import local_call_cycles


@dataclass(frozen=True)
class CausalFact:
    path: tuple[str, ...]
    fact: EffectFact


@dataclass(frozen=True)
class UnresolvedCall:
    path: tuple[str, ...]
    syntax: str


@dataclass(frozen=True)
class EffectReachability:
    source_path: str
    source_sha256: str
    entry: str
    facts: tuple[CausalFact, ...]
    unresolved_calls: tuple[UnresolvedCall, ...]
    unowned_facts: tuple[EffectFact, ...]
    unsupported_items: int
    unresolved_value_paths: int
    unresolved_type_paths: int
    unresolved_attribute_contexts: int
    opaque_callables: int


@dataclass(frozen=True)
class EffectGraph:
    """Single-source graph; callers must retain the parsed report's provenance."""

    report: RustEffectReport
    edges: tuple[tuple[str, tuple[str, ...]], ...]
    components: tuple[tuple[str, ...], ...]

    def reach(self, entry: str) -> EffectReachability:
        edges = dict(self.edges)
        if entry not in edges:
            raise ValueError("unknown Rust callable")
        parents = _shortest_parents(edges, entry)
        records = {item.identity: item for item in self.report.callables.callables}
        facts = tuple(
            CausalFact(_path(parents, fact.callable), fact)
            for fact in self.report.facts
            if fact.callable is not None and fact.callable in parents
        )
        unresolved = tuple(
            UnresolvedCall(_path(parents, owner), syntax)
            for owner in parents
            for syntax in records[owner].unresolved_calls
        )
        source = self.report.callables
        return EffectReachability(
            source.source_path,
            source.source_sha256,
            entry,
            facts,
            unresolved,
            tuple(fact for fact in self.report.facts if fact.callable is None),
            source.unsupported_items,
            source.unresolved_value_paths,
            source.unresolved_type_paths,
            source.unresolved_attribute_contexts,
            source.opaque_callables,
        )


def _shortest_parents(
    edges: dict[str, tuple[str, ...]], entry: str
) -> dict[str, str | None]:
    parents: dict[str, str | None] = {entry: None}
    pending = deque([entry])
    while pending:
        owner = pending.popleft()
        for target in edges[owner]:
            if target not in parents:
                parents[target] = owner
                pending.append(target)
    return parents


def _path(parents: dict[str, str | None], owner: str) -> tuple[str, ...]:
    result: list[str] = []
    current: str | None = owner
    while current is not None:
        result.append(current)
        current = parents[current]
    result.reverse()
    return tuple(result)


def effect_graph(report: RustEffectReport) -> EffectGraph:
    """Build a closed v4/v5 producer graph and retain every unknown observation."""
    # The existing validator rejects missing vertices and nonuniform producer versions.
    local_call_cycles(report.callables)
    edges = {r.identity: r.resolved_calls for r in report.callables.callables}
    prefix = (__package__ or "").rpartition(".")[0]
    module = importlib.import_module(
        f"{prefix}.algorithms.graph_scc" if prefix else "algorithms.graph_scc"
    )
    components = cast(
        tuple[tuple[str, ...], ...], module.strongly_connected_components(edges)
    )
    return EffectGraph(report, tuple(edges.items()), components)
