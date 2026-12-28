# SPDX-License-Identifier: BSD-3-Clause
"""A nested consumer need not put the tooling checkout on sys.path."""

from pathlib import Path
import shutil
import tempfile
import unittest

from process import python_process as process


class ClangPackageTests(unittest.TestCase):
    def test_nested_consumer_uses_shared_process_package(self) -> None:
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="clang consumer ") as tmp:
            checkout = Path(tmp) / "verified_tooling"
            for package in ("process", "source_ast"):
                shutil.copytree(
                    source / package,
                    checkout / package,
                    ignore=shutil.ignore_patterns("__pycache__"),
                )
            code = "from verified_tooling.source_ast import clang_structure; from verified_tooling.process import python_process; assert clang_structure._process is python_process"
            process.run(
                process.python_argv("source", "-c", code),
                cwd=tmp,
                check=True,
                timeout=30,
            )
