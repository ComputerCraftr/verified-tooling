# SPDX-License-Identifier: BSD-3-Clause
"""Canonical configuration and format invocation controls."""

from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from build_policy import clang_format, rust_quality


class NativePresetsTests(unittest.TestCase):
    def test_format_uses_explicit_preset_and_rejects_other_files(self) -> None:
        with patch.object(clang_format.process, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"int x;\n")
            self.assertEqual(
                clang_format.format_source(
                    "src/test.c", b"int  x;", clang_format=Path(__file__)
                ),
                b"int x;\n",
            )
            command = run.call_args.args[0]
            self.assertIn("--style=file:", command[1])
            self.assertEqual(command[2], "--assume-filename=test.c")
            clang_format.format_source(
                "src/demo.c.in", b"", clang_format=Path(__file__)
            )
            self.assertEqual(run.call_args.args[0][2], "--assume-filename=demo.c")
            clang_format.format_source(
                "include/demo.h.in", b"", clang_format=Path(__file__)
            )
            self.assertEqual(run.call_args.args[0][2], "--assume-filename=demo.h")
        for path in ("../evil.c", "/tmp/evil.cpp", "file.py"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                clang_format.format_source(path, b"", clang_format=Path(__file__))

    def test_canonical_clippy_preset_and_override_refusal(self) -> None:
        preset = Path(rust_quality.__file__).parent / "presets" / "clippy.toml"
        self.assertEqual(preset.read_text(), "cognitive-complexity-threshold = 25\n")
        with self.assertRaises(ValueError):
            rust_quality.check_environment({"CLIPPY_CONF_DIR": "/other"})
