# SPDX-License-Identifier: BSD-3-Clause
"""Clang controls; native cases require an externally serialized tool pair."""

import os
from pathlib import Path
import unittest

from source_ast.clang_structure import (
    enforce_native,
    extract_clang_nodes,
    inspect_source,
)


class ClangStructureTests(unittest.TestCase):
    def test_unsupported_preprocessor_is_rejected_before_tool_execution(self) -> None:
        for data in (b"#include <x>", b"%:include <x>", b"??=include <x>"):
            with self.assertRaises(ValueError):
                inspect_source(
                    "x.cpp",
                    data,
                    clang=Path("missing-clang"),
                    clang_tidy=Path("missing-tidy"),
                )

    def test_native_node_kinds_distinguish_named_and_namespace_using(self) -> None:
        tree: object = {
            "kind": "TranslationUnitDecl",
            "inner": [
                {
                    "kind": "UsingDecl",
                    "range": {
                        "begin": {"offset": 0},
                        "end": {"offset": 1, "tokLen": 1},
                    },
                },
                {
                    "kind": "UsingDirectiveDecl",
                    "range": {
                        "begin": {"offset": 2},
                        "end": {"offset": 3, "tokLen": 1},
                    },
                },
            ],
        }
        _, facts = extract_clang_nodes(b"abcd", tree)
        self.assertEqual([fact.kind for fact in facts], ["wildcard"])

    def test_untrusted_macro_location_is_refused(self) -> None:
        tree: object = {
            "kind": "TranslationUnitDecl",
            "inner": [
                {
                    "kind": "FunctionDecl",
                    "range": {"begin": {"spellingLoc": None}, "end": None},
                }
            ],
        }
        with self.assertRaises(ValueError):
            extract_clang_nodes(b"x", tree)

    def test_ranges_expand_in_postorder_without_absorbing_siblings(self) -> None:
        def at(kind: str, offset: int, *children: object) -> dict[str, object]:
            loc = {"offset": offset, "tokLen": 1}
            return {
                "kind": kind,
                "range": {"begin": loc, "end": loc},
                "inner": list(children),
            }

        tree = {
            "kind": "TranslationUnitDecl",
            "inner": [
                at(
                    "CompoundStmt",
                    3,
                    at("ReturnStmt", 2, at("IntegerLiteral", 1)),
                    at("NullStmt", 5),
                ),
                at("UsingShadowDecl", 7, at("IntegerLiteral", 8)),
            ],
        }
        nodes, _ = extract_clang_nodes(b"0123456789", tree)
        self.assertEqual(
            [(n.kind, n.start, n.end) for n in nodes],
            [
                ("IntegerLiteral", 1, 2),
                ("ReturnStmt", 1, 3),
                ("NullStmt", 5, 6),
                ("CompoundStmt", 1, 6),
                ("UsingShadowDecl", 7, 8),
                ("TranslationUnitDecl", 0, 10),
            ],
        )

    @unittest.skipUnless(
        os.environ.get("VERIFIED_CLANG") and os.environ.get("VERIFIED_CLANG_TIDY"),
        "native tools and external host lock required",
    )
    def test_native_namespace_fields_functions_and_tidy_threshold(self) -> None:
        clang = Path(os.environ["VERIFIED_CLANG"])
        tidy = Path(os.environ["VERIFIED_CLANG_TIDY"])
        source = b"namespace A { struct Box { int x; long y; int f(int q) { if (q) return x; return 0; } }; }\nusing A::Box;\nusing namespace A;\n"
        result = inspect_source(
            "tests/fixture.cpp", source, clang=clang, clang_tidy=tidy
        )
        self.assertEqual(
            len([f for f in result.catalog.facts if f.kind == "wildcard"]), 1
        )
        with self.assertRaisesRegex(ValueError, "namespace imports"):
            enforce_native(result)
        self.assertEqual(len([f for f in result.catalog.facts if f.kind == "field"]), 2)
        self.assertEqual(
            len([f for f in result.catalog.facts if f.kind == "function"]), 1
        )
        self.assertIn("cognitive", result.catalog.unsupported)
        self.assertEqual(
            result.tidy_returncode, 0, result.tidy_stdout + result.tidy_stderr
        )
        for count in (25, 26):
            source = (
                b"int f(int x) {\n" + b" if (x) x--;\n" * count + b" return x;\n}\n"
            )
            result = inspect_source("fixture.cpp", source, clang=clang, clang_tidy=tidy)
            self.assertEqual(
                result.tidy_returncode != 0,
                count > 25,
                result.tidy_stdout + result.tidy_stderr,
            )
            if count <= 25:
                enforce_native(result)
            else:
                with self.assertRaisesRegex(ValueError, "complexity"):
                    enforce_native(result)
                self.assertIn(
                    "readability-function-cognitive-complexity",
                    result.tidy_stdout + result.tidy_stderr,
                )
        with self.assertRaises(ValueError):
            inspect_source(
                "fixture.cpp", b"#include <vector>\n", clang=clang, clang_tidy=tidy
            )
