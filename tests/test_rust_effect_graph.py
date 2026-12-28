# SPDX-License-Identifier: BSD-3-Clause
"""Graph consumer controls; actual syn observations are tested separately."""

from dataclasses import replace
import unittest

from source_ast.rust_effect_graph import effect_graph
from tests import test_rust_effects


class EffectGraphTests(unittest.TestCase):
    def test_shortest_paths_cycles_and_unknowns(self) -> None:
        fixture = test_rust_effects.RustEffectReportTests()
        fixture.setUp()
        report = fixture.parse()
        original = report.callables.callables[0]
        a = replace(original, identity="a", resolved_calls=("b", "c"))
        b = replace(original, identity="b", resolved_calls=("d",))
        c = replace(original, identity="c", resolved_calls=("d",))
        d = replace(
            original, identity="d", resolved_calls=("a",), unresolved_calls=("dynamic",)
        )
        source = replace(report.callables, callables=(a, b, c, d), unresolved_calls=1)
        fact = replace(report.facts[0], callable="d")
        unowned = replace(fact, callable=None)
        graph = effect_graph(replace(report, callables=source, facts=(fact, unowned)))
        self.assertEqual(set(graph.components[0]), {"a", "b", "c", "d"})
        result = graph.reach("a")
        self.assertEqual(result.facts[0].path, ("a", "b", "d"))
        self.assertEqual(result.unresolved_calls[0].path, ("a", "b", "d"))
        self.assertEqual(result.unresolved_calls[0].syntax, "dynamic")
        self.assertEqual(result.unowned_facts, (unowned,))
        self.assertEqual(result.facts[0].fact.certainty, "unknown")
        self.assertEqual(result.source_sha256, source.source_sha256)
        with self.assertRaises(ValueError):
            graph.reach("missing")

    def test_missing_target_is_rejected(self) -> None:
        fixture = test_rust_effects.RustEffectReportTests()
        fixture.setUp()
        report = fixture.parse()
        item = replace(report.callables.callables[0], resolved_calls=("absent",))
        with self.assertRaises(ValueError):
            effect_graph(
                replace(report, callables=replace(report.callables, callables=(item,)))
            )


if __name__ == "__main__":
    unittest.main()
