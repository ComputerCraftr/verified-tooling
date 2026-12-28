# SPDX-License-Identifier: BSD-3-Clause
"""Source authority, size boundaries and fixture routing controls."""

import hashlib
import unittest

from source_ast.rust_static_literals import fixture_path, oversized, parse_report


class RustStaticLiteralTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = b'const A: &str = r#"abc"#;\n'
        start = self.source.index(b"r#")
        self.report: dict[str, object] = {
            "schema": "rust-raw-literals-v1",
            "source_path": "tests/a.rs",
            "source_sha256": hashlib.sha256(self.source).hexdigest(),
            "source_bytes": len(self.source),
            "literals": [
                {
                    "start_byte": start,
                    "end_byte": start + len(b'r#"abc"#'),
                    "kind": "string",
                    "content_bytes": 3,
                    "content_lines": 1,
                    "inside_tokens": False,
                }
            ],
        }

    def test_identity_and_inclusive_boundaries(self) -> None:
        items = parse_report("tests/a.rs", self.source, self.report)
        self.assertEqual(oversized(items, max_bytes=3, max_lines=1), ())
        self.assertEqual(oversized(items, max_bytes=2, max_lines=1), items)
        for altered in (
            {**self.report, "source_sha256": "0" * 64},
            {**self.report, "source_bytes": True},
            {**self.report, "source_path": "tests/b.rs"},
        ):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                parse_report("tests/a.rs", self.source, altered)
        with self.assertRaises(ValueError):
            oversized(items, max_bytes=0, max_lines=1)
        malformed = dict(self.report)
        facts = self.report["literals"]
        assert isinstance(facts, list) and isinstance(facts[0], dict)
        malformed["literals"] = [{**facts[0], "content_bytes": 999}]
        with self.assertRaises(ValueError):
            parse_report("tests/a.rs", self.source, malformed)

    def test_fixture_contract(self) -> None:
        tracked = frozenset(
            {
                "tests/fixtures/example.c.fixture",
                "tests/fixtures/example.rs.fixture",
                "tests/fixtures/example.thy.fixture",
                "tests/fixtures/example.py.fixture",
            }
        )
        for suffix in ("c", "rs", "thy", "py"):
            self.assertEqual(
                fixture_path(
                    "tests/a.rs", f"fixtures/example.{suffix}.fixture", tracked
                ),
                f"tests/fixtures/example.{suffix}.fixture",
            )
        with self.assertRaises(ValueError):
            fixture_path("tests\\bad.rs", "fixtures/example.py.fixture", tracked)
        for bad in (
            "../outside.c.fixture",
            "/tmp/a.c.fixture",
            "fixtures/nested/a.c.fixture",
            "fixtures/no.txt",
            "fixtures/missing.c.fixture",
            "fixtures\\example.c.fixture",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fixture_path("tests/a.rs", bad, tracked)
