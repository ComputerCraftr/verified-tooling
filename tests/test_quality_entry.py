# SPDX-License-Identifier: BSD-3-Clause
"""Negative controls for committed quality coverage."""

from pathlib import Path
import tempfile
import unittest
from quality import entry, python_quality
from git_support.checkout import git_bytes
from source_ast.git_inventory import snapshot_git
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

    def test_current_tree_includes_reused_path_and_refuses_omission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            git_bytes(root, "init", "-q", "-b", "main")
            git_bytes(root, "config", "user.name", "Test")
            git_bytes(root, "config", "user.email", "test@example.invalid")
            (root / "base.py").write_text("x = 1\n")
            git_bytes(root, "add", ".")
            git_bytes(root, "commit", "-qm", "base")
            git_bytes(root, "switch", "-qc", "retired")
            (root / "shared.py").write_text("unused = True\n")
            git_bytes(root, "add", ".")
            git_bytes(root, "commit", "-qm", "unrelated")
            git_bytes(root, "switch", "-q", "main")
            (root / "shared.py").write_text("current = 2\n")
            git_bytes(root, "add", ".")
            git_bytes(root, "commit", "-qm", "current")
            snapshot = snapshot_git(root, "HEAD", suffixes=entry.SOURCE_SUFFIXES)
            names, _ = entry.parse_selection(snapshot.files, set(), None)
            self.assertEqual(entry.python_scope(snapshot, names)["included"], 2)
            with self.assertRaisesRegex(ValueError, "incomplete"):
                entry.python_scope(snapshot, ["base.py"])
            partial = snapshot_git(root, "HEAD", targets=frozenset({"base.py"}))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                entry.python_scope(partial, ["base.py"])
