# SPDX-License-Identifier: BSD-3-Clause
"""Real pinned Git snapshot and clang-format controls."""

from pathlib import Path
import os
import tempfile
import unittest
from typing import TypedDict

from build_policy.clang_format import check_snapshot, format_preset, format_source
from process import python_process as process


class Options(TypedDict):
    revision: str
    excluded_gitlinks: frozenset[str]
    clang_format: Path
    expected_version: str


class ClangSnapshotTests(unittest.TestCase):
    def test_git_bytes_coverage_and_refusals(self) -> None:
        binary = os.environ.get("VERIFIED_CLANG_FORMAT")
        if not binary:
            self.skipTest("set VERIFIED_CLANG_FORMAT to the pinned executable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for command in (
                ["git", "init", "-q"],
                ["git", "config", "user.name", "Test"],
                ["git", "config", "user.email", "test@example.invalid"],
            ):
                process.run(command, cwd=root, check=True, timeout=10)
            (root / "a.c.in").write_bytes(b"int value;\n")
            (root / "b.h.in").write_bytes(b"#pragma once\n")
            (root / "untracked.c").write_bytes(b"int  ignored;\n")
            process.run(
                ["git", "add", "a.c.in", "b.h.in"], cwd=root, check=True, timeout=10
            )
            process.run(
                ["git", "commit", "-qm", "fixture"], cwd=root, check=True, timeout=10
            )
            opts: Options = {
                "revision": "HEAD",
                "excluded_gitlinks": frozenset(),
                "clang_format": Path(binary),
                "expected_version": "clang-format version 21.1.8",
            }
            result = check_snapshot(root, **opts)
            self.assertEqual(result.paths, ("a.c.in", "b.h.in"))
            self.assertEqual(len(result.source_sha256), 64)
            wrapped = check_snapshot(root, profile="llvm80", **opts)
            self.assertNotEqual(wrapped.preset_sha256, result.preset_sha256)
            self.assertEqual(wrapped.source_sha256, result.source_sha256)
            source = b"void named_function(int first_argument, int second_argument, int third_argument, int fourth_argument);\n"
            self.assertEqual(
                format_source("a.cpp", source, clang_format=Path(binary)), source
            )
            shorter = format_source(
                "a.cpp", source, clang_format=Path(binary), profile="llvm80"
            )
            self.assertGreater(len(shorter.splitlines()), 1)
            self.assertLessEqual(max(map(len, shorter.splitlines())), 80)
            with self.assertRaisesRegex(ValueError, "unknown"):
                format_preset("../local")
            wrong: Options = opts.copy()
            wrong["expected_version"] = "wrong"
            with self.assertRaises(ValueError):
                check_snapshot(root, **wrong)
            (root / "a.c.in").write_bytes(b"int  value;\n")
            with self.assertRaisesRegex(ValueError, "changed"):
                check_snapshot(root, **opts)
            (root / "a.c.in").unlink()
            (root / "a.c.in").symlink_to(root / "b.h.in")
            with self.assertRaises(ValueError):
                check_snapshot(root, **opts)
            (root / "a.c.in").unlink()
            (root / "a.c.in").write_bytes(b"int value;\n")
            (root / "new.c").write_bytes(b"int extra;\n")
            process.run(["git", "add", "new.c"], cwd=root, check=True, timeout=10)
            with self.assertRaisesRegex(ValueError, "staged"):
                check_snapshot(root, **opts)
            process.run(
                ["git", "reset", "-q", "HEAD", "--", "new.c"],
                cwd=root,
                check=True,
                timeout=10,
            )
            (root / "a.c.in").write_bytes(b"int  value;\n")
            process.run(["git", "add", "a.c.in"], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "unformatted"],
                cwd=root,
                check=True,
                timeout=10,
            )
            with self.assertRaisesRegex(ValueError, "formatting differs"):
                check_snapshot(root, **opts)
            process.run(
                ["git", "rm", "-q", "a.c.in", "b.h.in"],
                cwd=root,
                check=True,
                timeout=10,
            )
            process.run(
                ["git", "commit", "-qm", "empty source set"],
                cwd=root,
                check=True,
                timeout=10,
            )
            with self.assertRaisesRegex(ValueError, "inventory is empty"):
                check_snapshot(root, **opts)


if __name__ == "__main__":
    unittest.main()
