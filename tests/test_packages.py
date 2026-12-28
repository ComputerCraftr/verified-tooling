# SPDX-License-Identifier: BSD-3-Clause
"""Exercise imports from an actual nested checkout without donor-root sys.path."""

from pathlib import Path
import shutil
import tempfile
import unittest

from process import python_process as process


class ConsumerImports(unittest.TestCase):
    def test_checkout_with_spaces_and_no_top_level_donor_modules(self) -> None:
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="consumer with spaces ") as work:
            checkout = Path(work) / "verified_tooling"
            for package in (
                "algorithms",
                "git_support",
                "process",
                "quality",
                "source_ast",
            ):
                shutil.copytree(
                    source / package,
                    checkout / package,
                    ignore=shutil.ignore_patterns("__pycache__"),
                )
            code = """
from verified_tooling.git_support import git_snapshot
from verified_tooling.process import python_process, process_group
from verified_tooling.quality import python_quality
from verified_tooling.source_ast import clone_policy, git_inventory
assert git_snapshot.process is python_process
assert python_quality.process is python_process
assert python_quality.source.__name__ == "verified_tooling.source_ast.python_source"
assert process_group.__package__ == "verified_tooling.process"
"""
            process.run(
                process.python_argv("source", "-c", code),
                cwd=work,
                check=True,
                timeout=30,
            )
            self.assertFalse(list(checkout.rglob("*.pyc")))
