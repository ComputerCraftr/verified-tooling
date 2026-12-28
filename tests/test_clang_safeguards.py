# SPDX-License-Identifier: BSD-3-Clause
"""Scoped C-format safety controls on real Git repositories."""

from pathlib import Path
import shutil
import tempfile
import unittest

from build_policy import clang_format, clang_safeguards
from process import python_process


class ClangSafeguardTests(unittest.TestCase):
    def test_scoped_ignore_and_format_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            python_process.run(["git", "init", "-q", str(root)], check=True)
            (root / "nested").mkdir()
            (root / "elsewhere").mkdir()
            (root / "elsewhere/.clang-format-ignore").write_text("*\n")
            (root / ".gitignore").write_text("elsewhere/*\n")
            (root / ".clang-format").write_text("DisableFormat: false # enabled\n")
            names = ("nested/source.c.in",)
            clang_safeguards.check_ignored(root, names)
            clang_safeguards.check_format_config(root, names)
            (root / "nested/.clang-format").write_text("DisableFormat: true\n")
            with self.assertRaisesRegex(ValueError, "disabling"):
                clang_safeguards.check_format_config(root, names)
            (root / "nested/.clang-format").write_text("DisableFormat: unknown\n")
            with self.assertRaisesRegex(ValueError, "disabling"):
                clang_safeguards.check_format_config(root, names)
            (root / "nested/.clang-format").write_text("DisableFormat: false\n")
            clang_safeguards.check_format_config(root, names)
            for ambiguous in (
                "DisableFormat: false\nDisableFormat: true\n",
                "- not-a-mapping\n",
                "x: &a false\nDisableFormat: *a\n",
                "DisableFormat: 'false'\n",
            ):
                (root / "nested/.clang-format").write_text(ambiguous)
                with self.subTest(config=ambiguous), self.assertRaises(ValueError):
                    clang_safeguards.check_format_config(root, names)
            (root / "nested/.clang-format").write_text("DisableFormat: false\n")
            (root / "nested/.clang-format-ignore").write_text("*\n")
            with self.assertRaisesRegex(ValueError, "ignore"):
                clang_safeguards.check_format_config(root, names)
            (root / ".gitignore").write_text("nested/*.c.in\n")
            with self.assertRaisesRegex(ValueError, "ignored"):
                clang_safeguards.check_ignored(root, names)

    def test_real_format_entry_enforces_safeguards(self) -> None:
        binary = shutil.which("clang-format")
        self.assertIsNotNone(binary)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            python_process.run(["git", "init", "-q", str(root)], check=True)
            (root / "sample.c.in").write_bytes(b"int value;\n")
            python_process.run(["git", "add", "sample.c.in"], cwd=root, check=True)
            python_process.run(
                [
                    "git",
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-qm",
                    "fixture",
                ],
                cwd=root,
                check=True,
            )

            def check() -> clang_format.FormatReceipt:
                return clang_format.check_snapshot(
                    root,
                    revision="HEAD",
                    excluded_gitlinks=frozenset(),
                    clang_format=Path(str(binary)),
                    expected_version="clang-format version 21.1.8",
                )

            self.assertEqual(check().paths, ("sample.c.in",))
            (root / ".clang-format").write_text(
                '"DisableFormat": false\n---\nLanguage: Cpp\nDisableFormat: false\n'
            )
            self.assertEqual(check().paths, ("sample.c.in",))
            (root / ".clang-format").write_text("DisableFormat: true\n")
            with self.assertRaisesRegex(ValueError, "disabling"):
                check()
            (root / ".clang-format").unlink()
            (root / ".gitignore").write_text("sample.c.in\n")
            with self.assertRaisesRegex(ValueError, "ignored"):
                check()
            (root / ".gitignore").unlink()
            (root / "sample.c.in").write_bytes(b"// clang-format off\nint value;\n")
            python_process.run(["git", "add", "sample.c.in"], cwd=root, check=True)
            python_process.run(
                [
                    "git",
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-qm",
                    "marker",
                ],
                cwd=root,
                check=True,
            )
            with self.assertRaisesRegex(ValueError, "suppression"):
                check()

    def test_format_markers_and_path_escape_are_refused(self) -> None:
        clang_safeguards.check_format_content(b"int x;\n")
        for marker in (b"// clang-format off\n", b"/* CLANG-FORMAT ON */\n"):
            with (
                self.subTest(marker=marker),
                self.assertRaisesRegex(ValueError, "suppression"),
            ):
                clang_safeguards.check_format_content(marker)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with self.assertRaisesRegex(ValueError, "invalid"):
                clang_safeguards.check_ignored(root, ("../outside.c",))


if __name__ == "__main__":
    unittest.main()
