# SPDX-License-Identifier: BSD-3-Clause
"""Portable driver controls; the mocked runner does not execute Isabelle."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from isabelle_format import check
import python_process as process


@unittest.skipUnless(shutil.which("git"), "Git is required")
class CheckerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repo = Path(self.directory.name)
        self.git("init", "-q")
        (self.repo / "Example.thy").write_text(
            "theory Example imports Pure begin end\n"
        )
        (self.repo / "Helper.ML").write_text("val x = 1;\n")
        self.git("add", "--all")
        self.git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        )
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args: str) -> str:
        return process.check_output(["git", "-C", str(self.repo), *args], text=True)

    def test_inventory_pin_and_added_sources(self) -> None:
        (self.repo / "Example.thy").write_text(
            "theory  Example imports Pure begin end\n"
        )
        (self.repo / "ROOT").write_text("session Example = Pure +\n")
        (self.repo / "untracked.thy").write_text("not inspected\n")
        self.git("add", "ROOT")
        seen: list[tuple[str, str]] = []

        def runner(command: list[str], **kwargs: object) -> None:
            self.assertEqual(
                command[:4], ["isabelle-fixture", "ML_process", "-l", "Pure"]
            )
            env = kwargs["env"]
            assert isinstance(env, dict)
            directory = Path(env["LIFE_ISABELLE_COMPARE"])
            jobs = (directory / "jobs").read_text().splitlines()
            self.assertEqual(jobs, ["0 outer", "1 ml", "2 outer"])
            seen.extend(
                (
                    (directory / f"{i}.old").read_text(),
                    (directory / f"{i}.new").read_text(),
                )
                for i in range(3)
            )

        with patch("isabelle_format.check.process.run", side_effect=runner):
            report = check.check(self.repo, self.base, "isabelle-fixture")
        self.assertEqual(
            (report.revision, report.compared, report.added), (self.base, 2, ("ROOT",))
        )
        self.assertNotEqual(*seen[0])
        self.assertEqual(*seen[2])

    def test_missing_baseline_and_changed_during_run_fail(self) -> None:
        self.git("rm", "-q", "Helper.ML")
        with self.assertRaisesRegex(ValueError, "baseline Isabelle sources missing"):
            check.check(self.repo, self.base, "isabelle-fixture")
        self.git("restore", "--staged", "--worktree", "Helper.ML")

        def mutate(*_args: object, **_kwargs: object) -> None:
            (self.repo / "Example.thy").write_text("changed during run")

        with patch("isabelle_format.check.process.run", side_effect=mutate):
            with self.assertRaisesRegex(ValueError, "changed during comparison"):
                check.check(self.repo, self.base, "isabelle-fixture")

    def test_inventory_change_during_run_fails(self) -> None:
        def change_inventory(*_args: object, **_kwargs: object) -> None:
            (self.repo / "Added.thy").write_text(
                "theory Added imports Pure begin end\n"
            )
            self.git("add", "Added.thy")

        with patch("isabelle_format.check.process.run", side_effect=change_inventory):
            with self.assertRaisesRegex(
                ValueError, "inventory changed during comparison"
            ):
                check.check(self.repo, self.base, "isabelle-fixture")

    def test_checkout_root_is_required(self) -> None:
        nested = self.repo / "nested"
        nested.mkdir()
        with self.assertRaisesRegex(ValueError, "Git checkout root"):
            check.check(nested, self.base, "isabelle-fixture")

    @unittest.skipIf(os.name == "nt", "symlink creation may require privileges")
    def test_tracked_symlink_is_refused(self) -> None:
        (self.repo / "Example.thy").unlink()
        (self.repo / "Example.thy").symlink_to(self.repo / "Helper.ML")
        with self.assertRaisesRegex(ValueError, "unsafe tracked source"):
            check.check(self.repo, self.base, "isabelle-fixture")


if __name__ == "__main__":
    unittest.main()
