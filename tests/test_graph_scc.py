# SPDX-License-Identifier: BSD-3-Clause
import unittest

from graph_scc import strongly_connected_components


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

    def test_long_chain_never_uses_recursion(self) -> None:
        graph = {str(i): [str(i + 1)] if i < 19999 else [] for i in range(20000)}
        self.assertEqual(len(strongly_connected_components(graph)), 20000)

    def test_dangling_and_empty_vertices_refuse(self) -> None:
        with self.assertRaises(ValueError):
            strongly_connected_components({"a": ["missing"]})
        with self.assertRaises(ValueError):
            strongly_connected_components({"": []})
        self.assertEqual(strongly_connected_components({}), ())


if __name__ == "__main__":
    unittest.main()
