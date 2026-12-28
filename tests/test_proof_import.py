# SPDX-License-Identifier: BSD-3-Clause
"""Actual syn and Clang structural-source staging controls."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import unittest
from typing import TypedDict, cast

from process import python_process as process
from proof_import.projections import (
    Requirement,
    bind_semantics,
    typed_term,
    digest,
    stage,
    verify_receipt,
)
from proof_import.rust_syn import callable_provenance, selected_callable_provenance
from source_ast.clang_structure import extract_clang_nodes
from source_ast.shared_provenance import build_provenance
from proof_import.types import Provenance

RUST = b"fn sample() -> u8 { 3 }\n"
CPP = b"int sample() { return 3; }\n"
TEMPLATE = b'theory Native_Rust_Import imports Main begin\n{{PROJECTIONS}}\nlemma imported_bytes: "imp_sample = [102, 110, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 45, 62, 32, 117, 56, 32, 123, 32, 51, 32, 125]"\n  by (simp add: imp_sample_def)\nlemma imported_kind: "imp_sample_kind = [82, 117, 115, 116, 67, 97, 108, 108, 97, 98, 108, 101]"\n  by (simp add: imp_sample_kind_def)\nend\n'


class Options(TypedDict):
    expected_source_path: str
    expected_source_sha256: str
    expected_language: str
    expected_adapter: str
    expected_adapter_version: str
    expected_template_sha256: str
    requirements: tuple[Requirement, ...]
    selected: tuple[str, ...]


def expected(
    provenance: Provenance, source: bytes, template: bytes, kind: str, role: str
) -> Options:
    node = next(
        item for item in provenance.nodes if item.kind == kind and item.role == role
    )
    content = source[node.start : node.end]
    spec = Requirement(
        "imp_sample",
        node.path,
        kind,
        role,
        digest(content),
        digest(typed_term("imp_sample", content, node.kind)),
    )
    return {
        "expected_source_path": provenance.source_path,
        "expected_source_sha256": digest(source),
        "expected_language": provenance.language,
        "expected_adapter": provenance.adapter,
        "expected_adapter_version": provenance.adapter_version,
        "expected_template_sha256": digest(template),
        "requirements": (spec,),
        "selected": ("imp_sample",),
    }


class ImportTests(unittest.TestCase):
    def rust_report(self) -> bytes:
        binary = os.environ.get("VERIFIED_TOOLING_RUST_CLONE_BIN")
        if not binary:
            self.skipTest(
                "set VERIFIED_TOOLING_RUST_CLONE_BIN to the authenticated syn adapter"
            )
        output = process.run(
            [binary, "src/example.rs", "fixture"],
            input=RUST,
            capture_output=True,
            timeout=10,
            check=True,
        )
        return output.stdout

    def test_actual_syn_fixture_and_strict_contract(self) -> None:
        raw = self.rust_report()
        prov = callable_provenance(raw, RUST)
        opts = expected(prov, RUST, TEMPLATE, "RustCallable", "callable")
        result = stage(RUST, prov, TEMPLATE, **opts)
        verify_receipt(result, result.receipt, result.theory)
        semantic = b'definition example :: nat where "example = 3"\n'
        semantic_template = b"theory Example imports Main begin\n{{SOURCE_PROJECTIONS}}\n{{SEMANTIC_PROJECTION}}\nend\n"
        bound = bind_semantics(
            result,
            semantic,
            semantic_template,
            expected_source_receipt_sha256=digest(result.receipt),
            expected_semantic_sha256=digest(semantic),
            expected_template_sha256=digest(semantic_template),
        )
        verify_receipt(bound, bound.receipt, bound.theory)
        self.assertIn(semantic, bound.theory)
        with self.assertRaises(ValueError):
            bind_semantics(
                result,
                semantic + b" ",
                semantic_template,
                expected_source_receipt_sha256=digest(result.receipt),
                expected_semantic_sha256=digest(semantic),
                expected_template_sha256=digest(semantic_template),
            )
        self.assertFalse(json.loads(result.receipt)["proofChecked"])
        self.assertEqual(
            result.theory,
            (
                Path(__file__).parent / "fixtures/proof_import/Native_Rust_Import.thy"
            ).read_bytes(),
        )
        for override in (
            {"expected_source_path": "src/other.rs"},
            {"expected_source_sha256": "0" * 64},
            {"expected_adapter_version": "wrong"},
            {"expected_template_sha256": "0" * 64},
            {"selected": ()},
            {"selected": ("imp_sample", "unknown")},
            {"selected": ("imp_sample", "imp_sample")},
            {"requirements": (replace(opts["requirements"][0], kind="unknown"),)},
            {"requirements": (replace(opts["requirements"][0], term_sha256="0" * 64),)},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                stage(RUST, prov, TEMPLATE, **cast(Options, opts | override))
        with self.assertRaises(ValueError):
            verify_receipt(result, result.receipt + b" ", result.theory)
        with self.assertRaises(ValueError):
            verify_receipt(result, result.receipt, result.theory + b" ")
        report = json.loads(raw)
        report["unsupported_items"] = 1
        with self.assertRaises(ValueError):
            callable_provenance(json.dumps(report).encode(), RUST)
        with self.assertRaises(ValueError):
            callable_provenance(
                raw.replace(b'"schema":', b'"schema":"extra","schema":', 1), RUST
            )

    def test_explicit_callable_scope_preserves_other_unknowns(self) -> None:
        binary = os.environ.get("VERIFIED_TOOLING_RUST_CLONE_BIN")
        if not binary:
            self.skipTest("set VERIFIED_TOOLING_RUST_CLONE_BIN")
        source = b"fn ignored() { noisy!() } fn target(x:usize) -> usize { x % 8 }"
        out = process.run(
            [binary, "src/scope.rs", "fixture"],
            input=source,
            capture_output=True,
            timeout=10,
            check=True,
        )
        parsed = json.loads(out.stdout)
        identity = next(
            record["identity"]
            for record in parsed["callables"]
            if record["qualified_name"] == "target"
        )
        scoped = selected_callable_provenance(out.stdout, source, identity)
        self.assertEqual(scoped.identity, identity)
        self.assertGreater(scoped.other_unresolved_calls, 0)
        self.assertGreater(scoped.other_opaque_callables, 0)
        with self.assertRaises(ValueError):
            callable_provenance(out.stdout, source)
        with self.assertRaises(ValueError):
            selected_callable_provenance(out.stdout, source, "missing")

    def test_actual_clang_nodes_bind_cpp_source(self) -> None:
        clang = os.environ.get("VERIFIED_CLANG") or shutil.which("clang")
        if clang is None:
            self.skipTest("clang is unavailable")
        result = process.run(
            [
                clang,
                "-x",
                "c++",
                "-std=c++20",
                "-nostdinc",
                "-nostdinc++",
                "-fsyntax-only",
                "-Xclang",
                "-ast-dump=json",
                "-",
            ],
            input=CPP,
            capture_output=True,
            timeout=20,
            check=True,
        )
        nodes, _facts = extract_clang_nodes(CPP, json.loads(result.stdout))
        binary_sha = hashlib.sha256(Path(clang).read_bytes()).hexdigest()
        prov = build_provenance(
            "src/example.cpp",
            CPP,
            language="c++",
            adapter="clang-json-ast",
            adapter_version=binary_sha,
            tokens=(),
            nodes=nodes,
        )
        values = ", ".join(str(value) for value in CPP.rstrip(b"\n"))
        template = (
            b"theory Native_Clang_Import imports Main begin\n{{PROJECTIONS}}\n"
            + f'lemma imported_cpp_bytes: "imp_sample = [{values}]"\n  by (simp add: imp_sample_def)\nlemma imported_cpp_kind: "imp_sample_kind = [70, 117, 110, 99, 116, 105, 111, 110, 68, 101, 99, 108]"\n  by (simp add: imp_sample_kind_def)\nend\n'.encode()
        )
        node = next(node for node in nodes if node.kind == "FunctionDecl")
        opts = expected(prov, CPP, template, "FunctionDecl", node.role)
        staged = stage(CPP, prov, template, **opts)
        verify_receipt(staged, staged.receipt, staged.theory)
        self.assertIn(b"definition imp_sample", staged.theory)
        self.assertEqual(
            staged.theory,
            (
                Path(__file__).parent / "fixtures/proof_import/Native_Clang_Import.thy"
            ).read_bytes(),
        )
        with self.assertRaises(ValueError):
            stage(CPP + b" ", prov, template, **opts)


if __name__ == "__main__":
    unittest.main()
