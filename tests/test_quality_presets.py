# SPDX-License-Identifier: BSD-3-Clause
import json
from pathlib import Path
import tempfile
import tomllib
import unittest

from quality import presets


class Presets(unittest.TestCase):
    def test_reject_local_copies_preserve_packaging(self) -> None:
        project = (
            b'[project]\nname="example"\n[tool.pytest.ini_options]\ntestpaths=["tests"]'
        )
        presets.guard({"pyproject.toml"}, project)
        for name in (
            "ruff.toml",
            "mypy.ini",
            "pyrightconfig.json",
            "src/.clang-tidy",
            "_clang-format",
            "clippy.toml",
        ):
            with self.assertRaises(ValueError):
                presets.guard({name}, project)
        for name in ("ruff", "pyright", "mypy"):
            with self.assertRaises(ValueError):
                presets.guard(set(), f"[tool.{name}]".encode())

    def test_consumer_overlays_only_strengthen_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / "src").mkdir()
            config = root / presets.MANIFEST
            config.write_text(
                'version=1\nfollow_untyped=["z3"]\nimport_roots=["src"]\nextend_select=["I","B"]\npython_version="3.11"',
                "utf8",
            )
            with presets.configured(root) as (ruff, mypy, pyright):
                self.assertEqual(
                    tomllib.loads(ruff.read_text("utf8"))["lint"]["extend-select"],
                    ["I", "B"],
                )
                self.assertIn("strict = True", mypy.read_text("utf8"))
                self.assertIn("[mypy-z3.*]", mypy.read_text("utf8"))
                self.assertEqual(
                    json.loads(pyright.read_bytes())["typeCheckingMode"], "strict"
                )
            self.assertFalse(mypy.parent.exists())
            for item in (
                'ignore=["F"]',
                'import_roots=["../src"]',
                'follow_untyped=["*"]',
                'extend_select=["-F"]',
            ):
                config.write_text("version=1\n" + item, "utf8")
                with self.assertRaises(ValueError), presets.configured(root):
                    self.fail("unsafe metadata accepted")
