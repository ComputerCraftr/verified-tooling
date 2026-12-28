# SPDX-License-Identifier: BSD-3-Clause
from collections.abc import Hashable
import unittest

from typing import Any, cast

from algorithms.graph_scc import cyclic_components, strongly_connected_components


class StrongComponentsTests(unittest.TestCase):
    def test_direct_and_mutual_cycles(self) -> None:
        graph = {"self": ["self"], "a": ["b"], "b": ["a", "tail"], "tail": []}
        components = {
            frozenset(group) for group in strongly_connected_components(graph)
        }
        self.assertEqual(
            components,
            {frozenset({"self"}), frozenset({"a", "b"}), frozenset({"tail"})},
        )

    def test_cyclic_components_distinguish_self_edges_and_one_shot_inputs(self) -> None:
        graph = {
            None: iter([None]),
            "a": iter(["b"]),
            "b": iter(["a", "tail"]),
            "tail": iter([]),
        }
        self.assertEqual(
            {frozenset(group) for group in cyclic_components(graph)},
            {frozenset({None}), frozenset({"a", "b"})},
        )
        with self.assertRaises(ValueError):
            cyclic_components({"a": iter(["missing"])})

    def test_against_independent_reachability(self) -> None:
        nodes = ("a", "b", "c", "d")
        for bits in range(0, 1 << 16, 97):
            graph = {
                n: [m for j, m in enumerate(nodes) if bits & (1 << (4 * i + j))]
                for i, n in enumerate(nodes)
            }
            expected = _by_reachability(graph)
            self.assertEqual(
                {frozenset(group) for group in strongly_connected_components(graph)},
                expected,
            )

    def test_long_chain_never_uses_recursion(self) -> None:
        graph = {str(i): [str(i + 1)] if i < 19999 else [] for i in range(20000)}
        self.assertEqual(len(strongly_connected_components(graph)), 20000)

    def test_closed_graph_and_hashable_vertices(self) -> None:
        with self.assertRaises(ValueError):
            strongly_connected_components({"a": ["missing"]})
        self.assertEqual(strongly_connected_components({}), ())
        self.assertEqual(strongly_connected_components({"": []}), (("",),))
        graph: dict[Hashable, list[Hashable]] = {
            None: [("node", 1)],
            ("node", 1): [None, 17],
            17: [17],
        }
        self.assertEqual(
            {frozenset(group) for group in strongly_connected_components(graph)},
            {frozenset({None, ("node", 1)}), frozenset({17})},
        )
        with self.assertRaisesRegex(ValueError, "not hashable"):
            strongly_connected_components(cast(Any, {"a": [["unhashable"]]}))


def _by_reachability(graph: dict[str, list[str]]) -> set[frozenset[str]]:
    nodes = tuple(graph)
    reach = {n: {n, *graph[n]} for n in nodes}
    for k in nodes:
        for i in nodes:
            if k in reach[i]:
                reach[i].update(reach[k])
    return {
        frozenset(j for j in nodes if j in reach[i] and i in reach[j]) for i in nodes
    }


if __name__ == "__main__":
    unittest.main()
