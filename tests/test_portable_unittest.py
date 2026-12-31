# SPDX-License-Identifier: BSD-3-Clause
"""Real child controls for bounded source-selected unittest execution."""

import hashlib
import importlib.metadata
import json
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
