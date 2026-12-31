# SPDX-License-Identifier: BSD-3-Clause
"""Run from a quality environment with the consumer's pinned tools installed."""

from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from process import python_process as process
from quality import python_quality as quality


class QualityTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        process.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.source = self.root / ".hidden" / "nested file.py"
        self.source.parent.mkdir()
        self.source.write_text("answer: int = 42\n")
        for config in ("mypy.ini", "ruff.toml", "pyrightconfig.json"):
            shutil.copy(Path(quality.__file__).parents[1] / config, self.root)
        process.run(["git", "add", "."], cwd=self.root, check=True)

    def test_structural_gate_shares_the_quality_parse(self) -> None:
        with patch.object(
            quality.source, "parse_source", wraps=quality.source.parse_source
        ) as parse:
            with patch.object(quality, "check"):
                quality.run(self.root, structure=True)
            self.assertEqual(parse.call_count, 1)
        for text, expected in (
            ("from math import *\n", "wildcard"),
            ("def branch(x):\n" + "    if x: return x\n" * 26, "cognitive"),
            ("#\r\n" * 1001, "file_lines"),
        ):
            with self.subTest(expected=expected):
                self.source.write_bytes(text.encode())
                with self.assertRaisesRegex(ValueError, "nested file.py " + expected):
                    quality.run(self.root, structure=True)

    def test_pyright_uses_the_running_quality_environment(self) -> None:
        self.source.write_text("import yaml\nanswer: str = yaml.__version__\n")
        quality.check_pyright(
            self.root, self.root / "pyrightconfig.json", [".hidden/nested file.py"]
        )

    def test_inventory_and_overrides(self) -> None:
        (self.root / "untracked.py").touch()
        self.assertEqual(quality.tracked_python(self.root), [".hidden/nested file.py"])
        for name, bad in (
            ("mypy.ini", "[mypy]\nstrict=True\nignore_errors=True\n"),
            ("ruff.toml", '[lint]\nignore=["F401"]\n'),
            (
                "pyrightconfig.json",
                '{"typeCheckingMode":"strict","reportUnknownParameterType":"none"}',
            ),
        ):
            with self.subTest(config=name):
                path = self.root / name
                old = path.read_bytes()
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    quality.configs(self.root)
                path.write_bytes(old)

    def test_same_paths_for_each_tool_and_stop_on_failure(self) -> None:
        files = ["nested/a.py", "nested/b b.py"]
        with patch.object(quality.process, "run") as launch:
            launch.return_value.stdout = '{"version":"1.1.414","generalDiagnostics":[],"summary":{"filesAnalyzed":2,"errorCount":0,"warningCount":0,"informationCount":0,"timeInSec":0.1}}'
            quality.check(self.root, files)
            self.assertEqual(launch.call_count, 4)
            for call in launch.call_args_list:
                self.assertEqual(
                    call.args[0][-2:], [str(self.root / name) for name in files]
                )
                self.assertTrue(call.kwargs["check"])
            launch.return_value.stdout = '{"version":"1.1.414","generalDiagnostics":[],"summary":{"filesAnalyzed":0,"errorCount":0,"warningCount":0,"informationCount":0,"timeInSec":0.1}}'
            with self.assertRaisesRegex(ValueError, "coverage mismatch"):
                quality.check(self.root, files)
            launch.reset_mock()
            launch.side_effect = process.CalledProcessError(1, "ruff")
            with self.assertRaises(process.CalledProcessError):
                quality.check(self.root, files)
            self.assertEqual(launch.call_count, 1)

    def test_real_quality_cli(self) -> None:
        for text, diagnostic in (
            ("answer: int = 42\n", None),
            ("answer=42\n", "unformatted:"),
            ("import os\n", "F401"),
            ("def identity(x):\n    return x\n", "no-untyped-def"),
            (
                "def count(items: object) -> int:\n    if isinstance(items, list):\n        return len(items)\n    return 0\n",
                "reportUnknown",
            ),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.source.write_text(text)
                result = process.run(
                    process.python_argv(
                        "source", "-m", "quality.python_quality", str(self.root)
                    ),
                    cwd=Path(quality.__file__).resolve().parents[1],
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                output = result.stdout + result.stderr
                if diagnostic is None:
                    self.assertEqual(result.returncode, 0, output)
                else:
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn(diagnostic, output)
