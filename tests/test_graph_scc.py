# SPDX-License-Identifier: BSD-3-Clause
from collections.abc import Hashable
import unittest

from typing import Any, TypeVar, cast

from algorithms.graph_scc import (
    causal_cycle_witness,
    cycle_witness,
    cyclic_components,
    strongly_connected_components,
)

TestVertex = TypeVar("TestVertex", bound=Hashable)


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

    def test_exhaustive_four_vertex_partitions_and_cycle_witnesses(self) -> None:
        nodes = (0, 1, 2, 3)
        for bits in range(1 << 16):
            graph = {
                node: [
                    target
                    for j, target in enumerate(nodes)
                    if bits & (1 << (4 * i + j))
                ]
                for i, node in enumerate(nodes)
            }
            expected = _by_reachability(graph)
            actual = {
                frozenset(group) for group in strongly_connected_components(graph)
            }
            self.assertEqual(actual, expected, msg=f"graph mask {bits}")
            cyclic = any(
                len(group) > 1 or next(iter(group)) in graph[next(iter(group))]
                for group in expected
            )
            witness = cycle_witness(graph)
            self.assertEqual(witness is not None, cyclic, msg=f"graph mask {bits}")
            if witness is not None:
                self.assertIs(witness[0], witness[-1])
                self.assertTrue(
                    all(
                        right in graph[left]
                        for left, right in zip(witness, witness[1:])
                    )
                )

    def test_declared_key_identity_and_nonreflexive_keys(self) -> None:
        class Label:
            def __hash__(self) -> int:
                return 1

            def __eq__(self, other: object) -> bool:
                return isinstance(other, Label)

        original, alias = Label(), Label()
        groups = strongly_connected_components({original: [alias]})
        witness = cycle_witness({original: iter([alias])})
        self.assertIs(groups[0][0], original)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertIs(witness[0], original)
        self.assertIs(witness[1], original)
        key = float("nan")
        self.assertIs(strongly_connected_components({key: [key]})[0][0], key)
        loop = cycle_witness({key: [key]})
        self.assertIsNotNone(loop)
        assert loop is not None
        self.assertIs(loop[0], key)
        self.assertIs(loop[1], key)

    def test_deep_cycle_witness_is_real_and_stack_safe(self) -> None:
        count = 20000
        graph = {i: [i + 1] if i + 1 < count else [0] for i in range(count)}
        witness = cycle_witness(graph)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(len(witness), count + 1)
        self.assertEqual(witness[0], witness[-1])
        self.assertTrue(
            all(right in graph[left] for left, right in zip(witness, witness[1:]))
        )

    def test_causal_witness_contains_a_real_prefix_and_closed_cycle(self) -> None:
        graph = {
            "entry": ["a"],
            "a": ["b"],
            "b": ["c"],
            "c": ["b"],
            "isolated": ["isolated"],
        }
        witness = causal_cycle_witness(graph, "entry")
        self.assertEqual(witness, (("entry", "a", "b"), ("b", "c", "b")))
        self.assertIsNone(
            causal_cycle_witness({"entry": [], "other": ["other"]}, "entry")
        )
        self.assertEqual(
            causal_cycle_witness({None: [None]}, None), ((None,), (None, None))
        )
        with self.assertRaises(ValueError):
            causal_cycle_witness({"entry": []}, "missing")
        with self.assertRaises(ValueError):
            causal_cycle_witness({"entry": ["missing"]}, "entry")
        self.assertEqual(
            causal_cycle_witness({"entry": iter(["entry"])}, "entry"),
            (("entry",), ("entry", "entry")),
        )

    def test_causal_witness_exhaustive_three_vertex_graphs(self) -> None:
        nodes = (0, 1, 2)
        for bits in range(1 << 9):
            graph = {
                node: [
                    target
                    for j, target in enumerate(nodes)
                    if bits & (1 << (3 * i + j))
                ]
                for i, node in enumerate(nodes)
            }
            groups = _by_reachability(graph)
            cyclic = {
                node
                for group in groups
                if len(group) > 1 or next(iter(group)) in graph[next(iter(group))]
                for node in group
            }
            for origin in nodes:
                self._assert_causal(graph, origin, cyclic, bits)

    def _assert_causal(
        self, graph: dict[int, list[int]], origin: int, cyclic: set[int], bits: int
    ) -> None:
        reached = _reachable(graph, origin)
        witness = causal_cycle_witness(graph, origin)
        self.assertEqual(
            witness is not None,
            bool(reached & cyclic),
            msg=f"graph mask {bits}, origin {origin}",
        )
        if witness is not None:
            prefix, cycle = witness
            self.assertEqual((prefix[0], prefix[-1]), (origin, cycle[0]))
            self.assertEqual(cycle[0], cycle[-1])
            self.assertTrue(
                all(right in graph[left] for left, right in zip(prefix, prefix[1:]))
            )
            self.assertTrue(
                all(right in graph[left] for left, right in zip(cycle, cycle[1:]))
            )

    def test_deep_causal_prefix_never_uses_recursion(self) -> None:
        count = 20000
        graph = {i: [i + 1] if i + 1 < count else [i] for i in range(count)}
        witness = causal_cycle_witness(graph, 0)
        self.assertIsNotNone(witness)
        assert witness is not None
        prefix, cycle = witness
        self.assertEqual(len(prefix), count)
        self.assertEqual(cycle, (count - 1, count - 1))
        self.assertTrue(
            all(right in graph[left] for left, right in zip(prefix, prefix[1:]))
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


def _reachable(graph: dict[int, list[int]], origin: int) -> set[int]:
    reached = {origin}
    todo = [origin]
    while todo:
        for target in graph[todo.pop()]:
            if target not in reached:
                reached.add(target)
                todo.append(target)
    return reached


def _by_reachability(
    graph: dict[TestVertex, list[TestVertex]],
) -> set[frozenset[TestVertex]]:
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
