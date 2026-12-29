# SPDX-License-Identifier: BSD-3-Clause
"""The guest cache producer uses package-local donor modules in consumers."""

from pathlib import Path
import shutil
import tempfile
import unittest
from process import python_process as process


class CachePackageTests(unittest.TestCase):
    def test_nested_package_imports(self) -> None:
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="cache consumer ") as temp:
            checkout = Path(temp) / "verified_tooling"
            for name in (
                "ci_plan",
                "process",
                "source_ast",
                "git_support",
                "algorithms",
                "quality",
            ):
                shutil.copytree(
                    source / name,
                    checkout / name,
                    ignore=shutil.ignore_patterns("__pycache__"),
                )
            code = """
from verified_tooling.ci_plan import guest_cache_retirement as g
from verified_tooling.ci_plan import guest_cache as archives
from verified_tooling.quality import entry
from verified_tooling.source_ast import teardown_guard
assert g.verify_archive is archives.verify_archive
assert g.locked_archives is archives.locked_archives
assert entry._adapter("teardown_guard") is teardown_guard
"""
            process.run(
                process.python_argv("source", "-c", code),
                cwd=temp,
                check=True,
                timeout=30,
            )
