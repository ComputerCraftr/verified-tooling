# SPDX-License-Identifier: BSD-3-Clause
"""Run from a quality environment with the consumer's pinned tools installed."""

from pathlib import Path
import shutil
import tempfile
import unittest

import python_process as process
import python_quality as quality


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
            shutil.copy(Path(quality.__file__).parent / config, self.root)
        process.run(["git", "add", "."], cwd=self.root, check=True)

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

    def test_real_quality_cli(self) -> None:
        for text, diagnostic in (
            ("answer: int = 42\n", None),
            ("answer=42\n", "Would reformat"),
            ("import os\n", "F401"),
            ("def identity(x):\n    return x\n", "no-untyped-def"),
            (
                "def first(xs: list[int]) -> int:\n    return xs[0]\n\n\nvalues = []  # type: ignore[var-annotated]\nfirst(values)\n",
                "reportUnknown",
            ),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.source.write_text(text)
                result = process.run(
                    process.python_argv(
                        "source", str(Path(quality.__file__).resolve()), str(self.root)
                    ),
                    cwd=self.root,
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
