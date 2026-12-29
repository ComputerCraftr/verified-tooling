# SPDX-License-Identifier: BSD-3-Clause
"""Tracked fixture classifications require source-bound typed include facts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from process import python_process as process
from quality import entry, fixture_policy as policy

MANIFEST = b"""version = 1
[[rule]]
prefix = "tests/proof/"
suffix = ".thy.fixture"
language = "isabelle"
role = "snippet"
evidence = "rust-include-str"
[[rule]]
prefix = "tests/proof/"
suffix = ".rs.fixture"
language = "rust"
role = "negative"
evidence = "rust-include-str"
"""
SOURCE = b'const A: &str = include_str!("fixtures/a.thy.fixture");\n'


def report(
    source: bytes = SOURCE, includes: list[str] | None = None
) -> dict[str, object]:
    return {
        "schema": "rust-fixture-includes-v1",
        "source_path": "tests/proof/check.rs",
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "source_bytes": len(source),
        "includes": ["fixtures/a.thy.fixture", "fixtures/b.rs.fixture"]
        if includes is None
        else includes,
    }


class FixturePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.files = {
            "fixture-policy.toml": MANIFEST,
            "tests/proof/check.rs": SOURCE,
            "tests/proof/fixtures/a.thy.fixture": b"lemma fragment",
            "tests/proof/fixtures/b.rs.fixture": b"fn malformed(",
        }

    def test_manifest_removal_cannot_hide_tracked_fixtures(self) -> None:
        with self.assertRaisesRegex(ValueError, "require fixture-policy"):
            entry.require_fixture_policy({"tests/fixture.rs.fixture"}, set())
        entry.require_fixture_policy(
            {"tests/fixture.rs.fixture"}, {"fixture-policy.toml"}
        )
        entry.require_fixture_policy({"src/main.rs"}, set())
        self.assertIn(".fixture", entry.SOURCE_SUFFIXES)
        self.assertIn(".c.in", entry.SOURCE_SUFFIXES)
        self.assertIn(".bf", entry.SOURCE_SUFFIXES)

    def test_native_template_and_brainfuck_line_limits(self) -> None:
        python = SimpleNamespace(
            entry=SimpleNamespace(path="src/example.py"), data=b"x = 1\n"
        )
        for suffix in (".c.in", ".bf"):
            accepted = SimpleNamespace(
                entry=SimpleNamespace(path="src/example" + suffix), data=b"x\n" * 1000
            )
            entry.parse_selection((python, accepted), set(), None)
            rejected = SimpleNamespace(
                entry=SimpleNamespace(path="src/example" + suffix), data=b"x\n" * 1001
            )
            with self.assertRaisesRegex(ValueError, "exceeds"):
                entry.parse_selection((python, rejected), set(), None)

    def test_cargo_target_is_temporary_unless_explicitly_supplied(self) -> None:
        observed: list[Path] = []

        def run(
            _files: object, _shapes: object, target: Path
        ) -> tuple[list[object], list[object]]:
            self.assertTrue(target.is_dir())
            observed.append(target)
            return [report()], []

        with (
            patch.dict(os.environ, {"CARGO_TARGET_DIR": ""}),
            patch("quality.fixture_policy._run_reports", side_effect=run),
        ):
            self.assertEqual(policy.validate(self.files), 2)
        self.assertFalse(observed[0].exists())
        with (
            patch.dict(os.environ, {"CARGO_TARGET_DIR": str(Path.cwd())}),
            patch("quality.fixture_policy._run_reports", side_effect=run),
        ):
            self.assertEqual(policy.validate(self.files), 2)
        self.assertEqual(observed[1], Path.cwd().resolve())

    def test_classified_snippets_and_negative_sources_need_consumer(self) -> None:
        self.assertEqual(policy.validate_reports(self.files, [report()], []), 2)
        with self.assertRaisesRegex(ValueError, "lack Rust inclusion"):
            policy.validate_reports(
                self.files, [report(includes=["fixtures/a.thy.fixture"])], []
            )
        with self.assertRaisesRegex(ValueError, "source identity"):
            policy.validate_reports(self.files, [report(b"different")], [])
        with self.assertRaisesRegex(ValueError, "missing Rust consumer"):
            policy.validate_reports(self.files, [], [])
        with self.assertRaisesRegex(ValueError, "consumer identity"):
            policy.validate_reports(self.files, [report(), report()], [])

    def test_untyped_unclassified_overlapping_and_valid_source_refused(self) -> None:
        self.files["tests/proof/fixtures/untyped.fixture"] = b"x"
        with self.assertRaisesRegex(ValueError, "exactly one"):
            policy.validate_reports(self.files, [report()], [])
        del self.files["tests/proof/fixtures/untyped.fixture"]
        extra = b"""\n[[rule]]\nprefix = "tests/proof/fixtures/"\nsuffix = ".rs.fixture"\nlanguage = "rust"\nrole = "negative"\nevidence = "rust-include-str"\n"""
        self.files["fixture-policy.toml"] = MANIFEST + extra
        with self.assertRaisesRegex(ValueError, "exactly one"):
            policy.validate_reports(self.files, [report()], [])
        self.files["fixture-policy.toml"] = MANIFEST.replace(
            b'role = "negative"', b'role = "source"'
        )
        with self.assertRaisesRegex(ValueError, "classification"):
            policy.validate_reports(self.files, [report()], [])

    def test_include_path_escape_and_forged_or_duplicate_facts_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "escapes"):
            policy.consume(
                self.files, [report(includes=["../../../outside.rs.fixture"])]
            )
        with self.assertRaisesRegex(ValueError, "include facts"):
            policy.consume(
                self.files, [report(includes=["fixtures/a.thy.fixture"] * 2)]
            )
        bad = report()
        bad["source_path"] = "tests/unknown.rs"
        with self.assertRaisesRegex(ValueError, "identity"):
            policy.consume(self.files, [bad])

    def test_top_level_main_rejected_for_snippet_but_negative_allowed(self) -> None:
        path = "tests/proof/fixtures/b.rs.fixture"
        self.files[path] = b"fn main() {}"
        shape: dict[str, object] = {
            "schema": "rust-fixture-shape-v1",
            "source_path": path,
            "source_sha256": hashlib.sha256(self.files[path]).hexdigest(),
            "source_bytes": len(self.files[path]),
            "parseable": True,
            "top_level_main": True,
        }
        self.assertEqual(policy.validate_reports(self.files, [report()], []), 2)
        self.files["fixture-policy.toml"] = MANIFEST.replace(
            b'role = "negative"', b'role = "snippet"'
        )
        with self.assertRaisesRegex(ValueError, "standalone Rust main"):
            policy.validate_reports(self.files, [report()], [shape])
        with self.assertRaisesRegex(ValueError, "missing Rust fixture shape"):
            policy.validate_reports(self.files, [report()], [])

    def test_actual_syn_literal_include_and_concat_controls(self) -> None:
        name = os.environ.get("VERIFIED_TOOLING_RUST_CLONE_BIN")
        if name is None:
            self.skipTest("built syn adapter not configured")
        source = """// include_str!("fixtures/comment.rs.fixture")
            const A: &str = include_str!("fixtures/a.thy.fixture");
            const B: &str = concat!(include_str!("fixtures/b.rs.fixture"), "suffix");
            fn exercise() {
                assert_eq!(include_str!("fixtures/c.rs.fixture"), "x");
                assert!(matches!(call(include_str!("fixtures/d.rs.fixture")), Err(reason) if reason == "bad"));
            }
            macro_rules! fake { () => { include_str!("fixtures/hidden.rs.fixture") } }
        """
        request = (
            json.dumps(
                {
                    "path": "tests/proof/check.rs",
                    "scope": "fixture-policy",
                    "source": source,
                    "mode": "fixture-includes",
                }
            ).encode()
            + b"\n"
        )
        result = process.run(
            [str(Path(name)), "--batch-jsonl"],
            input=request,
            capture_output=True,
            check=True,
            timeout=20,
        )
        records = json.loads(result.stdout)["records"]
        self.assertEqual(
            records[0]["report"]["includes"],
            [
                "fixtures/a.thy.fixture",
                "fixtures/b.rs.fixture",
                "fixtures/c.rs.fixture",
                "fixtures/d.rs.fixture",
            ],
        )
        raw = source.encode()
        files = dict(self.files, **{"tests/proof/check.rs": raw})
        self.assertEqual(policy.validate_reports(files, [records[0]["report"]], []), 2)
