# SPDX-License-Identifier: BSD-3-Clause
"""Real child controls for bounded source-selected unittest execution."""

import hashlib
import importlib.metadata
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from git_support import portable_unittest as adapter


class PortableUnittestTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        area = Path(tmp.name).resolve()
        self.root = area / "source"
        self.root.mkdir()
        self.scratch = area / "scratch"
        self.scratch.mkdir(mode=0o700)
        package = self.root / "sample"
        package.mkdir()
        (package / "__init__.py").write_text("")
        self.source = package / "test_example.py"
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n def test_one(self): self.assertTrue(True)\n"
        )
        ids = ["sample.test_example.Sample.test_one"]
        self.selection: dict[str, object] = {
            "modules": ["sample.test_example"],
            "python": f"{sys.version_info.major}.{sys.version_info.minor}",
            "dependency": "PyYAML==" + importlib.metadata.version("PyYAML"),
            "interpreter": sys.executable,
            "ids_sha256": hashlib.sha256(
                json.dumps(ids, separators=(",", ":")).encode()
            ).hexdigest(),
            "expected_count": 1,
        }

    def test_real_case_and_tampered_receipt(self) -> None:
        output = adapter.run(self.root, self.scratch, self.selection)
        adapter.validate(self.root, self.selection, output)
        with self.assertRaises(ValueError):
            adapter.validate(self.root, self.selection, output + b" ")
        self.assertFalse(list(self.scratch.iterdir()))

    def test_skipped_case_fails(self) -> None:
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n @unittest.skip('x')\n def test_one(self): pass\n"
        )
        with self.assertRaises(ValueError):
            adapter.run(self.root, self.scratch, self.selection)

    def test_missing_source_case_fails(self) -> None:
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n def test_other(self): pass\n"
        )
        with self.assertRaises(ValueError):
            adapter.run(self.root, self.scratch, self.selection)

    def test_failed_case_and_bad_dependency_refuse(self) -> None:
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n def test_one(self): self.fail()\n"
        )
        with self.assertRaises(ValueError):
            adapter.run(self.root, self.scratch, self.selection)
        self.selection["dependency"] = "PyYAML==0.0.0"
        with self.assertRaises(ValueError):
            adapter.run(self.root, self.scratch, self.selection)

    def test_revision_inventory_extends_but_never_drops_baseline(self) -> None:
        def git(*args: str) -> str:
            return subprocess.check_output(
                ["git", "-C", str(self.root), *args], text=True
            ).strip()

        git("init", "-q")
        git("add", ".")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "baseline",
        )
        anchor = git("rev-parse", "HEAD")
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n"
            " def test_one(self): pass\n def test_two(self): pass\n"
        )
        options = adapter.source_options(self.root, self.root, anchor, self.selection)
        self.assertEqual(options["expected_count"], 2)
        git("add", ".")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "new",
        )
        self.assertEqual(
            options,
            adapter.source_git_options(
                self.root, anchor, git("rev-parse", "HEAD"), self.selection
            ),
        )
        output = adapter.run(self.root, self.scratch, options)
        adapter.validate(self.root, options, output)
        forged = json.loads(output)
        forged["ids"][0] = "sample.fake.Spoof.test_one"
        with self.assertRaises(ValueError):
            adapter.validate(
                self.root,
                options,
                json.dumps(forged, sort_keys=True, separators=(",", ":")).encode(),
            )
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n def test_two(self): pass\n"
        )
        with self.assertRaisesRegex(ValueError, "removed"):
            adapter.source_options(self.root, self.root, anchor, self.selection)
        git("add", ".")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "remove",
        )
        with self.assertRaisesRegex(ValueError, "removed"):
            adapter.source_git_options(
                self.root, anchor, git("rev-parse", "HEAD"), self.selection
            )
        with self.assertRaisesRegex(ValueError, "baseline inventory"):
            adapter.source_git_options(
                self.root, anchor, anchor, self.selection | {"ids_sha256": "0" * 64}
            )
        self.source.write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n"
            " def test_one(self): pass\n def test_one(self): pass\n"
        )
        with self.assertRaises(ValueError):
            adapter.source_options(self.root, self.root, anchor, self.selection)
