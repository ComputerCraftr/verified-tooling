# SPDX-License-Identifier: BSD-3-Clause
"""Portable driver controls; the mocked runner does not execute Isabelle."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from isabelle_format import check
from process import python_process as process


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

        def runner(_isabelle: str, _root: Path, directory: Path) -> None:
            jobs = (directory / "jobs").read_text().splitlines()
            self.assertEqual(jobs, ["0 outer", "1 ml", "2 outer"])
            seen.extend(
                (
                    (directory / f"{i}.old").read_text(),
                    (directory / f"{i}.new").read_text(),
                )
                for i in range(3)
            )

        with patch("isabelle_format.check.run_lexer", side_effect=runner):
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

        with patch("isabelle_format.check.run_lexer", side_effect=mutate):
            with self.assertRaisesRegex(ValueError, "changed during comparison"):
                check.check(self.repo, self.base, "isabelle-fixture")

    def test_inventory_change_during_run_fails(self) -> None:
        def change_inventory(*_args: object, **_kwargs: object) -> None:
            (self.repo / "Added.thy").write_text(
                "theory Added imports Pure begin end\n"
            )
            self.git("add", "Added.thy")

        with patch("isabelle_format.check.run_lexer", side_effect=change_inventory):
            with self.assertRaisesRegex(
                ValueError, "inventory changed during comparison"
            ):
                check.check(self.repo, self.base, "isabelle-fixture")

    def test_mode_and_replaced_inode_are_refused(self) -> None:
        file = self.repo / "Example.thy"
        file.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "mode"):
            check.check(self.repo, self.base, "isabelle-fixture")
        file.chmod(0o644)

        def replace(*_args: object, **_kwargs: object) -> None:
            content = file.read_bytes()
            file.unlink()
            file.write_bytes(content)

        with patch("isabelle_format.check.run_lexer", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "changed during comparison"):
                check.check(self.repo, self.base, "isabelle-fixture")

    def test_nul_inventory_names_and_constant_git_processes(self) -> None:
        strange = self.repo / "line\nwith\ttab.thy"
        strange.write_text("theory Test imports Pure begin end\n")
        self.git("add", strange.name)
        with patch("isabelle_format.check.run_lexer"):
            report = check.check(self.repo, self.base, "fixture")
        self.assertIn(strange.name, report.added)
        for count in (1, 100, 1000):
            with self.subTest(count=count):
                folder = self.repo / "batch"
                folder.mkdir(exist_ok=True)
                for i in range(count):
                    (folder / f"T{i}.thy").write_text(
                        "theory T imports Pure begin end\n"
                    )
                self.git("add", "batch")
                real_run, real_output = process.run, process.check_output
                with (
                    patch("isabelle_format.check.run_lexer"),
                    patch.object(process, "run", wraps=real_run) as run,
                    patch.object(process, "check_output", wraps=real_output) as output,
                ):
                    check.check(self.repo, self.base, "fixture")
                self.assertEqual(run.call_count, 2)
                self.assertEqual(output.call_count, 5)

    def test_gitlink_is_refused(self) -> None:
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.base},nested")
        with self.assertRaisesRegex(ValueError, "gitlink"):
            check.check(self.repo, self.base, "fixture")

    def test_bounded_read_retry_and_persistent_instability(self) -> None:
        stable = (b"x", (1, 2, 3))
        with patch(
            "isabelle_format.check._read_source_once",
            side_effect=[check.SnapshotChanged("race"), stable],
        ) as read:
            self.assertEqual(
                check.read_source(self.repo, "Example.thy", "100644"), stable
            )
            self.assertEqual(read.call_count, 2)
        with patch(
            "isabelle_format.check._read_source_once",
            side_effect=check.SnapshotChanged("race"),
        ) as read:
            with self.assertRaises(check.SnapshotChanged):
                check.read_source(self.repo, "Example.thy", "100644")
            self.assertEqual(read.call_count, 2)

    def test_symlinked_ancestor_is_refused(self) -> None:
        directory = self.repo / "real"
        directory.mkdir()
        (directory / "X.thy").write_text("x")
        (self.repo / "alias").symlink_to(directory, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "unsafe tracked source"):
            check.read_source(self.repo, "alias/X.thy", "100644")

    def test_sha256_repository_if_supported(self) -> None:
        repo = self.repo / "sha256repo"
        result = process.run(
            ["git", "init", "-q", "--object-format=sha256", str(repo)],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            self.skipTest("Git lacks SHA-256 support")
        (repo / "X.thy").write_text("theory X imports Pure begin end\n")
        process.run(["git", "-C", str(repo), "add", "X.thy"], check=True)
        process.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.test",
                "commit",
                "-qm",
                "fixture",
            ],
            check=True,
        )
        with patch("isabelle_format.check.run_lexer"):
            report = check.check(repo, "HEAD", "fixture")
        self.assertEqual(len(report.revision), 64)
        self.assertEqual(report.compared, 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_fifo_source_is_refused_without_blocking(self) -> None:
        file = self.repo / "Example.thy"
        file.unlink()
        os.mkfifo(file)
        with self.assertRaisesRegex(ValueError, "unsafe tracked source"):
            check.check(self.repo, self.base, "fixture")

    def _install_verified_dependency(self) -> tuple[Path, str]:
        child_temp = tempfile.TemporaryDirectory()
        self.addCleanup(child_temp.cleanup)
        source = Path(child_temp.name)
        process.run(["git", "init", "-q", str(source)], check=True)
        (source / "Dependency.ML").write_text("val answer = 42;\n")
        process.run(["git", "-C", str(source), "add", "--all"], check=True)
        process.run(
            [
                "git",
                "-C",
                str(source),
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.test",
                "commit",
                "-qm",
                "child",
            ],
            check=True,
        )
        self.git(
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            str(source),
            "verified_tooling",
        )
        self.git(
            "config",
            "-f",
            ".gitmodules",
            "submodule.verified_tooling.url",
            "https://github.com/ComputerCraftr/verified-tooling.git",
        )
        self.git("add", ".gitmodules", "verified_tooling")
        return self.repo / "verified_tooling", self.git(
            "-C", "verified_tooling", "rev-parse", "HEAD"
        ).strip()

    def test_verified_dependency_is_scoped_and_clean(self) -> None:
        child, oid = self._install_verified_dependency()

        def check_scopes(_isabelle: str, _root: Path, directory: Path) -> None:
            self.assertEqual(
                (directory / "jobs").read_text().splitlines(),
                ["0 outer", "1 ml", "2 ml"],
            )
            self.assertEqual((directory / "2.old").read_text(), "val answer = 42;\n")
            self.assertEqual(
                (directory / "2.old").read_bytes(), (directory / "2.new").read_bytes()
            )

        with patch("isabelle_format.check.run_lexer", side_effect=check_scopes):
            report = check.check(self.repo, self.base, "fixture")
        self.assertEqual(
            [(d.path, d.revision, d.sources) for d in report.dependencies],
            [("verified_tooling", oid, 1)],
        )
        self.assertEqual(report.compared, 2)
        (child / "untracked").write_text("x")
        with self.assertRaisesRegex(ValueError, "dirty or has untracked"):
            check.check(self.repo, self.base, "fixture")
        (child / "untracked").unlink()
        (child / "Dependency.ML").write_text("val answer = 0;\n")
        with self.assertRaisesRegex(ValueError, "dirty or has untracked"):
            check.check(self.repo, self.base, "fixture")

    def test_verified_dependency_rejects_url_head_and_nested(self) -> None:
        child, oid = self._install_verified_dependency()
        self.git(
            "config",
            "-f",
            ".gitmodules",
            "submodule.verified_tooling.url",
            "https://example.invalid/wrong.git",
        )
        self.git("add", ".gitmodules")
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            check.check(self.repo, self.base, "fixture")
        self.git(
            "config",
            "-f",
            ".gitmodules",
            "submodule.verified_tooling.url",
            "https://github.com/ComputerCraftr/verified-tooling.git",
        )
        self.git("add", ".gitmodules")
        process.run(
            [
                "git",
                "-C",
                str(child),
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.test",
                "commit",
                "--allow-empty",
                "-qm",
                "new",
            ],
            check=True,
        )
        with self.assertRaisesRegex(ValueError, "HEAD does not match"):
            check.check(self.repo, self.base, "fixture")
        process.run(
            ["git", "-C", str(child), "checkout", "-q", "--detach", oid], check=True
        )
        process.run(
            [
                "git",
                "-C",
                str(child),
                "update-index",
                "--add",
                "--cacheinfo",
                f"160000,{oid},nested",
            ],
            check=True,
        )
        with self.assertRaisesRegex(ValueError, "dirty or has untracked|gitlink"):
            check.check(self.repo, self.base, "fixture")

    def test_verified_dependency_rejects_clean_nested_gitlink(self) -> None:
        child, oid = self._install_verified_dependency()
        process.run(
            [
                "git",
                "-C",
                str(child),
                "update-index",
                "--add",
                "--cacheinfo",
                f"160000,{oid},nested",
            ],
            check=True,
        )
        process.run(
            [
                "git",
                "-C",
                str(child),
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.test",
                "commit",
                "-qm",
                "nested",
            ],
            check=True,
        )
        self.git("add", "verified_tooling")
        with self.assertRaisesRegex(ValueError, "gitlink|dirty or has untracked"):
            check.check(self.repo, self.base, "fixture")

    def test_verified_dependency_rejects_unstaged_modules_and_hidden_entries(
        self,
    ) -> None:
        child, _ = self._install_verified_dependency()
        (self.repo / ".gitmodules").write_text(
            '[submodule "verified_tooling"]\n path = verified_tooling\n url = https://example.invalid\n'
        )
        with self.assertRaisesRegex(ValueError, "differs from staged"):
            check.check(self.repo, self.base, "fixture")
        self.git("checkout", "--", ".gitmodules")
        process.run(
            [
                "git",
                "-C",
                str(child),
                "update-index",
                "--assume-unchanged",
                "Dependency.ML",
            ],
            check=True,
        )
        with self.assertRaisesRegex(ValueError, "hidden or skipped"):
            check.check(self.repo, self.base, "fixture")

    def test_verified_dependency_rechecked_after_lexer(self) -> None:
        child, _ = self._install_verified_dependency()

        def change(*_args: object, **_kwargs: object) -> None:
            (child / "new-file").write_text("x")

        with patch("isabelle_format.check.run_lexer", side_effect=change):
            with self.assertRaisesRegex(ValueError, "dirty or has untracked"):
                check.check(self.repo, self.base, "fixture")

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
