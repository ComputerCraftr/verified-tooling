# SPDX-License-Identifier: BSD-3-Clause
"""Run the planner on a real local crate with no external dependencies."""

from contextlib import chdir
from pathlib import Path
import tempfile
import unittest

from ci_plan import focused
from ci_plan.libtest import passing_libtest_summary
from process import python_process as process


class Focused(unittest.TestCase):
    def test_compiled_inventory_and_dirty_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            Path("Cargo.toml").write_text(
                '[package]\nname="gate"\nversion="0.1.0"\nedition="2021"\n[lib]\npath="lib.rs"\n'
            )
            Path(".gitignore").write_text("/target/\n")
            source = Path("lib.rs")
            source.write_text("#[test] fn alpha() {}\n#[test] fn beta() {}\n")
            for argv in (
                ["git", "init", "-q"],
                ["cargo", "generate-lockfile", "--offline"],
                ["git", "add", "."],
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-qm",
                    "test: add fixtures",
                ],
            ):
                process.run(argv, check=True)
            commands = [
                ["cargo", "test", "--locked", "--lib", case, "--", "--nocapture"]
                for case in ("alpha", "beta")
            ]
            observed: list[str] = []

            def run(cmd: list[str]) -> object:
                result = process.run(cmd, check=True, capture_output=True, text=True)
                summaries = [
                    line
                    for line in result.stdout.splitlines()
                    if line.startswith("test result:")
                ]
                self.assertEqual(len(summaries), 1)
                self.assertTrue(passing_libtest_summary(summaries[0]))
                observed.append(cmd[4])
                return result

            outcomes = focused.run_focused(commands, links=frozenset(), run=run)
            self.assertEqual([r.status for r in outcomes], ["passed", "passed"])
            with self.assertRaisesRegex(ValueError, "Repeated"):
                focused.run_focused(commands * 2, links=frozenset(), run=run)
            source.write_text("")
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                focused.run_focused(commands, links=frozenset(), run=run)
            self.assertEqual(observed, ["alpha", "beta"])
