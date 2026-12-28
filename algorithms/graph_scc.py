# SPDX-License-Identifier: BSD-3-Clause
"""Iterative linear-time strongly connected components for finite graphs."""

from collections.abc import Hashable, Iterable, Iterator, Mapping
from typing import TypeVar


Vertex = TypeVar("Vertex", bound=Hashable)


def strongly_connected_components(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> tuple[tuple[Vertex, ...], ...]:
    """Return components in traversal order for a closed graph of hashable keys.

    Every edge target must be a declared key. The graph follows Python mapping
    equality and hashing semantics; vertices may include None or an empty string.
    Each vertex and edge is visited a constant number of times. Iteration order
    follows the caller's mapping and edge iterables; no recursion is used.
    """
    vertices = tuple(adjacency)
    edges = {node: tuple(adjacency[node]) for node in vertices}
    reverse: dict[Vertex, list[Vertex]] = {node: [] for node in vertices}
    for node in vertices:
        for target in edges[node]:
            try:
                present = target in reverse
            except TypeError as error:
                raise ValueError("edge target is not hashable") from error
            if not present:
                raise ValueError("edge target is not a declared vertex")
            reverse[target].append(node)
    return _collect_components(_finishing_order(edges), reverse)


def cyclic_components(
    adjacency: Mapping[Vertex, Iterable[Vertex]],
) -> tuple[tuple[Vertex, ...], ...]:
    """Return mutual cycles and singletons with self-edges from a closed graph.

    Edge iterables are materialized once, including when supplied as generators.
    """
    edges = {node: tuple(targets) for node, targets in adjacency.items()}
    components = strongly_connected_components(edges)
    result: list[tuple[Vertex, ...]] = []
    for group in components:
        if len(group) > 1:
            result.append(group)
        elif len(group) == 1:
            node = next(iter(group))
            if node in edges[node]:
                result.append(group)
    return tuple(result)


def _finishing_order(edges: Mapping[Vertex, tuple[Vertex, ...]]) -> list[Vertex]:
    seen: set[Vertex] = set()
    order: list[Vertex] = []
    for start in edges:
        if start in seen:
            continue
        seen.add(start)
        stack: list[tuple[Vertex, Iterator[Vertex]]] = [(start, iter(edges[start]))]
        while stack:
            node, pending = stack[-1]
            try:
                next_target = next(pending)
            except StopIteration:
                order.append(node)
                stack.pop()
                continue
            if next_target not in seen:
                seen.add(next_target)
                stack.append((next_target, iter(edges[next_target])))
    return order


def _collect_components(
    order: list[Vertex], reverse: Mapping[Vertex, list[Vertex]]
) -> tuple[tuple[Vertex, ...], ...]:
    assigned: set[Vertex] = set()
    components: list[tuple[Vertex, ...]] = []
    for start in reversed(order):
        if start in assigned:
            continue
        assigned.add(start)
        todo = [start]
        group: list[Vertex] = []
        while todo:
            node = todo.pop()
            group.append(node)
            for target in reverse[node]:
                if target not in assigned:
                    assigned.add(target)
                    todo.append(target)
        components.append(tuple(group))
    return tuple(components)
