# SPDX-License-Identifier: BSD-3-Clause
"""Cross-language controls for actual syn output and the shared policy."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from process import python_process as subprocess
import tempfile
import unittest

from source_ast.clone_policy import group_candidates
from source_ast.rust_effects import parse_effect_report
from source_ast.rust_effect_graph import effect_graph
from source_ast.rust_syn_report import local_call_cycles, parse_report


class RustSynAdapterTests(unittest.TestCase):
    def binary(self) -> Path:
        path = os.environ.get("VERIFIED_TOOLING_RUST_CLONE_BIN")
        if path is None:
            self.skipTest(
                "set VERIFIED_TOOLING_RUST_CLONE_BIN to the built syn adapter"
            )
        binary = Path(path)
        self.assertTrue(binary.is_file(), "configured syn adapter is absent")
        return binary

    def test_batch_matches_independent_single_file_and_refuses_bad_records(
        self,
    ) -> None:
        binary = self.binary()
        requests = [
            {
                "path": "src/a.rs",
                "scope": "first",
                "source": "fn a(){}",
                "mode": "callables",
            },
            {
                "path": "src/b.rs",
                "scope": "second",
                "source": "fn b(){a()}",
                "mode": "effects",
            },
        ]
        expected: list[object] = []
        for request in requests:
            command = [str(binary)]
            if request["mode"] == "effects":
                command.append("--effects")
            command.extend([request["path"], request["scope"]])
            single = subprocess.run(
                command,
                input=request["source"].encode(),
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(
                single.returncode, 0, single.stderr.decode(errors="replace")
            )
            expected.append(json.loads(single.stdout))
        lines = [json.dumps(request).encode() + b"\n" for request in requests]
        for count in (1, 2):
            result = subprocess.run(
                [str(binary), "--batch-jsonl"],
                input=b"".join(lines[:count]),
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(
                result.returncode, 0, result.stderr.decode(errors="replace")
            )
            result_data = json.loads(result.stdout)
            self.assertEqual(result_data["schema"], "rust-syn-batch-v1")
            self.assertEqual(
                [entry["report"] for entry in result_data["records"]], expected[:count]
            )
        for bad in (
            b"".join(lines)[:-1],
            lines[0] + lines[0],
            lines[0] + b"{bad}\n",
            lines[0] + b"\n",
            lines[0] + json.dumps({**requests[1], "source": "fn {"}).encode() + b"\n",
        ):
            result = subprocess.run(
                [str(binary), "--batch-jsonl"],
                input=bad,
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")

    def test_real_syn_records_feed_shared_candidate_policy(self) -> None:
        binary = self.binary()
        source = (
            'const LABEL:&str="café"; '
            "fn a(x:u8)->u8 { let y=x+2; y } "
            "fn b(q:u8)->u8 { let r=q+2; r } "
            "fn c(q:u8)->u8 { let r=q+3; r } "
            'fn d(x:u8) { println!("{}", x); target(x); } '
            "fn target(x:u8) { let _ = x; }"
        ).encode()
        with tempfile.TemporaryDirectory(prefix="verified-rust-clone-") as temporary:
            compiled = subprocess.run(
                [
                    "rustc",
                    "--edition=2021",
                    "--crate-type=lib",
                    "--emit=metadata",
                    "-o",
                    str(Path(temporary) / "fixture.rmeta"),
                    "-",
                ],
                input=source,
                capture_output=True,
                timeout=20,
            )
            self.assertEqual(
                compiled.returncode, 0, compiled.stderr.decode(errors="replace")
            )
        result = subprocess.run(
            [str(binary), "src/example.rs", "engine"],
            input=source,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = parse_report(result.stdout, source)
        self.assertEqual(report.source_sha256, hashlib.sha256(source).hexdigest())
        self.assertEqual(report.source_bytes, len(source))
        self.assertEqual(report.unsupported_items, 0)
        self.assertEqual(report.unresolved_calls, 2)
        records = report.callables
        with self.assertRaises(ValueError):
            parse_report(result.stdout, source + b" ")
        for record in records:
            self.assertTrue(
                source[record.start_byte : record.end_byte].startswith(b"fn ")
            )
        groups = group_candidates(records)
        self.assertEqual(len(groups), 1)
        self.assertEqual(
            {record.qualified_name for record in groups[0].records}, {"a", "b"}
        )
        self.assertEqual(
            next(
                record for record in records if record.qualified_name == "d"
            ).normalization,
            "exact",
        )

    def test_external_module_is_reported(self) -> None:
        result = subprocess.run(
            [str(self.binary()), "src/external.rs", "engine"],
            input=b"mod external;",
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = parse_report(result.stdout, b"mod external;")
        self.assertEqual(report.unsupported_items, 1)
        self.assertIsNone(report.producer_version)
        with self.assertRaisesRegex(ValueError, "unknown adapter"):
            local_call_cycles(report)

    def test_effect_observations_bind_source_and_preserve_unknowns(self) -> None:
        source = (
            b"use std::sync::Mutex as M; fn f(m:&M<()>, p:*mut u8, l:std::alloc::Layout){"
            b"let _guard=m.lock(); unsafe {std::alloc::realloc(p,l,8); } "
            b"std::mem::drop(m); custom::realloc(); }"
        )
        result = subprocess.run(
            [str(self.binary()), "--effects", "src/effects.rs", "engine"],
            input=source,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = parse_effect_report(result.stdout, source)
        self.assertTrue(
            any(
                f.kind == "reallocate" and f.certainty == "potential"
                for f in report.facts
            )
        )
        self.assertTrue(
            any(
                f.kind == "unknown-method"
                and f.method == "lock"
                and f.receiver == "m"
                and f.enclosing_binding == "_guard"
                and f.lexical_scope_end is not None
                for f in report.facts
            )
        )
        self.assertTrue(
            any(
                f.kind == "explicit-drop" and f.drop_argument == "m"
                for f in report.facts
            )
        )
        self.assertTrue(
            any(
                f.kind == "unknown-call" and f.qualified_path == "custom::realloc"
                for f in report.facts
            )
        )
        self.assertEqual(report.aliases[0].binding, "M")
        with self.assertRaises(ValueError):
            parse_effect_report(result.stdout, source + b" ")
        altered = json.loads(result.stdout)
        altered["facts"][0]["certainty"] = "definite"
        with self.assertRaises(ValueError):
            parse_effect_report(json.dumps(altered).encode(), source)

    def test_effect_graph_real_callers_alias_shadow_cfg_and_drop(self) -> None:
        source = (
            b"fn entry(){middle()} fn middle(){leaf()} "
            b"fn leaf(){let x=String::new(); std::mem::drop(x);} "
            b"fn shadow(middle:fn()){middle()} "
            b"#[cfg(any())] fn disabled(){leaf()} "
            b"mod aliased { use super::leaf as renamed; fn caller(){renamed()} }"
        )
        result = subprocess.run(
            [str(self.binary()), "--effects", "src/graph.rs", "engine"],
            input=source,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = parse_effect_report(result.stdout, source)
        names = {
            record.qualified_name: record.identity
            for record in report.callables.callables
        }
        graph = effect_graph(report)
        reach = graph.reach(names["entry"])
        self.assertTrue(
            any(
                item.path == (names["entry"], names["middle"], names["leaf"])
                and item.fact.kind == "scope-exit"
                for item in reach.facts
            )
        )
        self.assertTrue(any(item.fact.kind == "explicit-drop" for item in reach.facts))
        self.assertTrue(graph.reach(names["shadow"]).unresolved_calls)
        self.assertTrue(graph.reach(names["disabled"]).unresolved_calls)
        self.assertTrue(graph.reach(names["aliased::caller"]).unresolved_calls)
        self.assertTrue(report.aliases)

    def test_real_local_cycles_and_uncertain_calls(self) -> None:
        source = (
            b"fn direct(n:u8){if n>0 {direct(n-1)}} "
            b"fn a(){b()} fn b(){a()} fn leaf(){} "
            b"fn ga<T>(n:u8){if n>0 {gb::<T>(n-1)}} "
            b"fn gb<T>(n:u8){if n>0 {self::ga::<T>(n-1)}} "
            b"fn dynamic(f:fn()){f()} "
            b"#[cfg(any())] fn off_a(){off_b()} "
            b"#[cfg(any())] fn off_b(){off_a()}"
        )
        with tempfile.TemporaryDirectory(prefix="verified-rust-calls-") as temporary:
            compiled = subprocess.run(
                [
                    "rustc",
                    "--edition=2021",
                    "--crate-type=lib",
                    "--emit=metadata",
                    "-o",
                    str(Path(temporary) / "fixture.rmeta"),
                    "-",
                ],
                input=source,
                capture_output=True,
                timeout=20,
            )
            self.assertEqual(
                compiled.returncode, 0, compiled.stderr.decode(errors="replace")
            )
        result = subprocess.run(
            [str(self.binary()), "src/calls.rs", "engine"],
            input=source,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        report = parse_report(result.stdout, source)
        by_id = {record.identity: record.qualified_name for record in report.callables}
        cycles = local_call_cycles(report)
        self.assertEqual(
            {
                frozenset(by_id[identity] for identity in group)
                for group in cycles.cycles
            },
            {frozenset({"direct"}), frozenset({"a", "b"}), frozenset({"ga", "gb"})},
        )
        self.assertGreaterEqual(cycles.unresolved_calls, 3)

    def test_malformed_rust_is_refused(self) -> None:
        result = subprocess.run(
            [str(self.binary()), "src/bad.rs", "engine"],
            input=b"fn {",
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Rust parse failed", result.stderr)


if __name__ == "__main__":
    unittest.main()
