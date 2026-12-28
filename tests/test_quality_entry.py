# SPDX-License-Identifier: BSD-3-Clause
"""Negative controls for committed quality coverage."""

from pathlib import Path
import tempfile
import unittest
from quality import entry, python_quality
from source_ast.git_inventory import GitEntry, GitFile


class CoverageTests(unittest.TestCase):
    def test_zero_exit_with_partial_or_malformed_coverage_fails(self) -> None:
        for action, output in (
            ("format", "1 file already formatted"),
            ("lint", ""),
            ("inventory", "a.py\na.py\n"),
            ("types", "Success: no issues found in 0 source files"),
            ("inventory", "a.py\nc.py\n"),
        ):
            with self.subTest(action=action), self.assertRaises(ValueError):
                python_quality.verify_output_summary(action, output, ["a.py", "b.py"])

    def test_no_empty_plan_or_expired_exceptions(self) -> None:
        with self.assertRaises(ValueError):
            entry.parse_selection((), set(), None)
        with self.assertRaises(ValueError):
            entry.baseline_entries(
                b'{"owner":"test","expires":"2001-01-01","reason":"test","entries":["a"]}'
            )

    def test_stale_checkout_refused_even_when_paths_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            f = GitFile(GitEntry("a.py", "100644", "a" * 40), "b" * 64, b"x=1")
            (root / "a.py").write_bytes(b"x=2")
            with self.assertRaisesRegex(ValueError, "stale"):
                entry.verify_checkout(root, (f,))
