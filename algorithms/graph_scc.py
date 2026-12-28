# SPDX-License-Identifier: BSD-3-Clause
"""Iterative linear-time strongly connected components for finite graphs."""

from collections import deque
from collections.abc import Hashable, Iterable, Iterator, Mapping
from typing import TypeVar

Vertex = TypeVar("Vertex", bound=Hashable)


def _closed_edges(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> dict[Vertex, tuple[Vertex, ...]]:
    """Read each edge iterable once and preserve the declared key identities."""
    canonical = {node: node for node in adjacency}
    edges: dict[Vertex, tuple[Vertex, ...]] = {}
    for node in canonical:
        targets: list[Vertex] = []
        for target in adjacency[node]:
            try:
                targets.append(canonical[target])
            except TypeError as error:
                raise ValueError("edge target is not hashable") from error
            except KeyError as error:
                raise ValueError("edge target is not a declared vertex") from error
        edges[node] = tuple(targets)
    return edges


def _finish_component(
    node: Vertex,
    indices: Mapping[Vertex, int],
    low: Mapping[Vertex, int],
    active: set[Vertex],
    members: list[Vertex],
) -> tuple[Vertex, ...] | None:
    if low[node] != indices[node]:
        return None
    group: list[Vertex] = []
    while True:
        member = members.pop()
        active.remove(member)
        group.append(member)
        if member is node:
            group.reverse()
            return tuple(group)


def _tarjan(
    edges: Mapping[Vertex, tuple[Vertex, ...]],
) -> tuple[tuple[Vertex, ...], ...]:
    indices: dict[Vertex, int] = {}
    low: dict[Vertex, int] = {}
    active: set[Vertex] = set()
    members: list[Vertex] = []
    result: list[tuple[Vertex, ...]] = []
    for start in edges:
        if start in indices:
            continue
        indices[start] = low[start] = len(indices)
        members.append(start)
        active.add(start)
        stack: list[tuple[Vertex, Iterator[Vertex]]] = [(start, iter(edges[start]))]
        while stack:
            node, pending = stack[-1]
            try:
                target = next(pending)
            except StopIteration:
                stack.pop()
                group = _finish_component(node, indices, low, active, members)
                if group is not None:
                    result.append(group)
                if stack:
                    parent = stack[-1][0]
                    low[parent] = min(low[parent], low[node])
                continue
            if target not in indices:
                indices[target] = low[target] = len(indices)
                members.append(target)
                active.add(target)
                stack.append((target, iter(edges[target])))
            elif target in active:
                low[node] = min(low[node], indices[target])
    result.reverse()
    return tuple(result)


def strongly_connected_components(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> tuple[tuple[Vertex, ...], ...]:
    """Return components in traversal order for a closed graph of hashable keys.

    Every edge target must be a declared key. The graph follows Python mapping
    equality and hashing semantics; results use the declared key objects. Each
    vertex and edge is visited a constant number of times. The partition and its
    traversal order are deterministic for fixed mapping and edge iteration order;
    tuple order is not canonical and need not match prior implementations. No
    recursion is used.
    """
    return _tarjan(_closed_edges(adjacency))


def cyclic_components(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> tuple[tuple[Vertex, ...], ...]:
    """Return mutual cycles and singletons with self-edges from a closed graph.

    Edge iterables are materialized once, including when supplied as generators.
    """
    edges = _closed_edges(adjacency)
    return tuple(
        group
        for group in _tarjan(edges)
        if len(group) > 1 or (len(group) == 1 and group[0] in edges[group[0]])
    )


def _cycle_from(
    start: Vertex, group: tuple[Vertex, ...], edges: Mapping[Vertex, tuple[Vertex, ...]]
) -> tuple[Vertex, ...]:
    allowed = set(group)
    seen = {start}
    parents: dict[Vertex, Vertex] = {}
    stack: list[tuple[Vertex, Iterator[Vertex]]] = [(start, iter(edges[start]))]
    while stack:
        node, pending = stack[-1]
        try:
            target = next(pending)
        except StopIteration:
            stack.pop()
            continue
        if target is start:
            path = [node]
            while path[-1] is not start:
                path.append(parents[path[-1]])
            path.reverse()
            return (*path, start)
        if target in allowed and target not in seen:
            parents[target] = node
            seen.add(target)
            stack.append((target, iter(edges[target])))
    raise RuntimeError("cyclic component has no closed path")


def cycle_witness(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> tuple[Vertex, ...] | None:
    """Return one closed directed cycle as actual edges, or None for a DAG.

    The first and last objects are the same declared key. A witness is a cycle,
    not necessarily a path through every vertex in its strongly connected group.
    Edge iterables are consumed once and vertices need not have a total order.
    """
    edges = _closed_edges(adjacency)
    for group in _tarjan(edges):
        if len(group) > 1 or (len(group) == 1 and group[0] in edges[group[0]]):
            return _cycle_from(group[0], group, edges)
    return None


def causal_cycle_witness(
    adjacency: Mapping[Vertex, Iterable[Vertex]], origin: Vertex
) -> tuple[tuple[Vertex, ...], tuple[Vertex, ...]] | None:
    """Return an origin-to-cycle prefix and an edge-valid closed cycle.

    The prefix includes the declared origin and ends at the cycle's first node.
    A missing origin or an undeclared edge is refused. None means no cycle is
    reachable from the origin, even if a disconnected component is cyclic.
    """
    edges = _closed_edges(adjacency)
    canonical = {node: node for node in edges}
    try:
        root = canonical[origin]
    except (KeyError, TypeError) as error:
        raise ValueError("origin is not a declared vertex") from error
    cyclic: dict[Vertex, tuple[Vertex, ...]] = {}
    for group in _tarjan(edges):
        if len(group) > 1 or (len(group) == 1 and group[0] in edges[group[0]]):
            for node in group:
                cyclic[node] = group
    parents: dict[Vertex, Vertex] = {}
    seen = {root}
    queue = deque([root])
    while queue:
        node = queue.popleft()
        if node in cyclic:
            path = [node]
            while path[-1] is not root:
                path.append(parents[path[-1]])
            path.reverse()
            return tuple(path), _cycle_from(node, cyclic[node], edges)
        for target in edges[node]:
            if target not in seen:
                seen.add(target)
                parents[target] = node
                queue.append(target)
    return None
