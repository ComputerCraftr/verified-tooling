# SPDX-License-Identifier: BSD-3-Clause
"""Schema and provenance controls independent of the Rust compiler."""

import hashlib
import copy
import json
import unittest
from dataclasses import replace
from typing import cast

from source_ast.rust_effect_graph import effect_graph
from source_ast.rust_effects import RustEffectReport, parse_effect_report
from source_ast.rust_syn_report import local_call_cycles, parse_report
from proof_import.rust_syn import callable_provenance, selected_callable_provenance


class RustEffectReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = b"fn f(){x.lock();}"
        self.identity = "src/a.rs::f@0"
        self.report: dict[str, object] = {
            "schema": "rust-effects-v1",
            "callable_report": {
                "schema": "typed-callables-v1",
                "source_path": "src/a.rs",
                "source_sha256": hashlib.sha256(self.source).hexdigest(),
                "source_bytes": len(self.source),
                "callables": [
                    {
                        "identity": self.identity,
                        "language": "rust",
                        "adapter": "syn",
                        "adapter_version": "5",
                        "source_path": "src/a.rs",
                        "qualified_name": "f",
                        "start_byte": 0,
                        "end_byte": len(self.source),
                        "scope_key": "scope",
                        "configuration": [],
                        "signature": "fn f()",
                        "body": "{}",
                        "normalization": "exact",
                        "resolved_calls": [],
                        "unresolved_calls": [],
                    }
                ],
                "unsupported_items": 0,
                "unresolved_calls": 0,
                "unresolved_value_paths": 0,
                "unresolved_type_paths": 0,
                "unresolved_attribute_contexts": 0,
                "opaque_callables": 1,
            },
            "facts": [
                {
                    "callable": self.identity,
                    "kind": "unknown-method",
                    "certainty": "unknown",
                    "start_byte": 7,
                    "end_byte": 15,
                    "syntax": "x.lock()",
                    "qualified_path": None,
                    "receiver": "x",
                    "method": "lock",
                    "enclosing_binding": None,
                    "lexical_scope_end": len(self.source),
                    "drop_argument": None,
                }
            ],
            "aliases": [],
        }

    def parse(self) -> RustEffectReport:
        return parse_effect_report(json.dumps(self.report).encode(), self.source)

    def test_observation_and_scope(self) -> None:
        fact = self.parse().facts[0]
        self.assertEqual(
            (fact.receiver, fact.lexical_scope_end), ("x", len(self.source))
        )

    def test_rejects_forged_certainty_and_source(self) -> None:
        facts = cast(list[dict[str, object]], self.report["facts"])
        facts[0]["certainty"] = "definite"
        with self.assertRaises(ValueError):
            self.parse()
        with self.assertRaises(ValueError):
            parse_effect_report(json.dumps(self.report).encode(), self.source + b" ")

    def test_rejects_duplicate_fields(self) -> None:
        raw = (
            json.dumps(self.report)
            .encode()
            .replace(
                b'"rust-effects-v1"',
                b'"rust-effects-v1", "schema": "rust-effects-v1"',
                1,
            )
        )
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_effect_report(raw, self.source)

    def test_cycle_policy_accepts_uniform_v4_and_v5(self) -> None:
        """Retain the historical test ID while enforcing the new v5-only policy."""
        report = self.parse().callables
        self.assertEqual(local_call_cycles(report).cycles, ())
        old = replace(report.callables[0], adapter_version="4")
        with self.assertRaisesRegex(ValueError, "unsupported or mixed"):
            local_call_cycles(replace(report, callables=(old,)))
        with self.assertRaisesRegex(ValueError, "unsupported or mixed"):
            local_call_cycles(replace(report, callables=(report.callables[0], old)))
        with self.assertRaisesRegex(ValueError, "unknown adapter"):
            local_call_cycles(replace(report, callables=()))

    def test_exact_source_v4_and_mixed_reports_refuse_every_boundary(self) -> None:
        envelope = cast(dict[str, object], self.report["callable_report"])
        records = cast(list[dict[str, object]], envelope["callables"])
        records[0]["normalization"] = "alpha"
        envelope["opaque_callables"] = 0
        valid = json.dumps(envelope).encode()
        self.assertEqual(parse_report(valid, self.source).producer_version, "5")
        self.assertEqual(callable_provenance(valid, self.source).adapter_version, "5")
        self.assertEqual(
            selected_callable_provenance(valid, self.source, self.identity).identity,
            self.identity,
        )
        for mixed in (False, True):
            bad = copy.deepcopy(envelope)
            bad_records = cast(list[dict[str, object]], bad["callables"])
            if mixed:
                other = copy.deepcopy(bad_records[0])
                other["identity"] = "src/a.rs::other@0"
                bad_records.append(other)
            bad_records[-1]["adapter_version"] = "4"
            raw = json.dumps(bad).encode()
            effect = {**self.report, "callable_report": bad}
            for action in (
                lambda: parse_report(raw, self.source),
                lambda: parse_effect_report(json.dumps(effect).encode(), self.source),
                lambda: callable_provenance(raw, self.source),
                lambda: selected_callable_provenance(raw, self.source, self.identity),
            ):
                with (
                    self.subTest(mixed=mixed),
                    self.assertRaisesRegex(ValueError, "unsupported or mixed"),
                ):
                    action()

    def test_empty_module_is_unversioned_and_semantic_consumers_refuse(self) -> None:
        source = b"mod external;"
        envelope = cast(
            dict[str, object], copy.deepcopy(self.report["callable_report"])
        )
        envelope.update(
            source_sha256=hashlib.sha256(source).hexdigest(),
            source_bytes=len(source),
            callables=[],
            unsupported_items=1,
            opaque_callables=0,
        )
        raw = json.dumps(envelope).encode()
        report = parse_report(raw, source)
        self.assertIsNone(report.producer_version)
        self.assertEqual(report.unsupported_items, 1)
        effect = parse_effect_report(
            json.dumps(
                {**self.report, "callable_report": envelope, "facts": [], "aliases": []}
            ).encode(),
            source,
        )
        self.assertIsNone(effect.callables.producer_version)
        with self.assertRaisesRegex(ValueError, "unknown adapter"):
            effect_graph(effect)
        with self.assertRaisesRegex(ValueError, "missing or unresolved"):
            callable_provenance(raw, source)
        with self.assertRaises(ValueError):
            selected_callable_provenance(raw, source, self.identity)

    def test_shortest_paths_cycles_and_unknowns(self) -> None:
        report = self.parse()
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
        report = self.parse()
        item = replace(report.callables.callables[0], resolved_calls=("absent",))
        with self.assertRaises(ValueError):
            effect_graph(
                replace(report, callables=replace(report.callables, callables=(item,)))
            )


if __name__ == "__main__":
    unittest.main()
