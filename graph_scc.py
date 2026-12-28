# SPDX-License-Identifier: BSD-3-Clause
"""Iterative linear-time strongly connected components for finite graphs."""

from collections.abc import Iterable, Mapping


def _valid_vertex(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def strongly_connected_components(
    adjacency: Mapping[str, Iterable[str]],
) -> tuple[tuple[str, ...], ...]:
    """Return components in traversal order; every target must be declared.

    Each vertex and edge is visited a constant number of times. Iteration order
    follows the caller's mapping and edge iterables; no recursion is used.
    """
    vertices = tuple(adjacency)
    if any(not _valid_vertex(node) for node in vertices):
        raise ValueError("vertices must be nonempty strings")
    edges = {node: tuple(adjacency[node]) for node in vertices}
    reverse: dict[str, list[str]] = {node: [] for node in vertices}
    for node in vertices:
        for target in edges[node]:
            if not _valid_vertex(target) or target not in reverse:
                raise ValueError("edge target is not a declared vertex")
            reverse[target].append(node)
    seen: set[str] = set()
    order: list[str] = []
    for start in vertices:
        if start in seen:
            continue
        seen.add(start)
        stack = [(start, iter(edges[start]))]
        while stack:
            node, pending = stack[-1]
            next_target = next(pending, None)
            if next_target is None:
                order.append(node)
                stack.pop()
            elif next_target not in seen:
                seen.add(next_target)
                stack.append((next_target, iter(edges[next_target])))
    assigned: set[str] = set()
    components: list[tuple[str, ...]] = []
    for start in reversed(order):
        if start in assigned:
            continue
        assigned.add(start)
        todo = [start]
        group: list[str] = []
        while todo:
            node = todo.pop()
            group.append(node)
            for target in reverse[node]:
                if target not in assigned:
                    assigned.add(target)
                    todo.append(target)
        components.append(tuple(group))
    return tuple(components)
