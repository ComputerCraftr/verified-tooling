# SPDX-License-Identifier: BSD-3-Clause
"""Git snapshot controls; native Isabelle is deliberately mocked."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from isabelle_format import multi_check
import python_process as process


class MultiCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        (self.root / "ROOT").write_text("session X = HOL + theories A\n")
        (self.root / "A.thy").write_text("theory A imports Main begin end\n")
        (self.root / "Helper.ML").write_text("val x = 1\n")
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.test",
            "commit",
            "-qm",
            "fixture",
        )

    def git(self, *args: str) -> None:
        process.run(
            ["git", "-C", str(self.root), *args], check=True, stdout=process.DEVNULL
        )

    def test_staged_authenticated_snapshots_include_ml(self) -> None:
        (self.root / "A.thy").write_text("theory  A imports Main begin end\n")

        def dynamic(
            _exe: str,
            _repo: Path,
            old: Path,
            new: Path,
            dirs: list[str],
            sessions: list[str],
        ) -> None:
            self.assertEqual(
                (old / "A.thy").read_text(), "theory A imports Main begin end\n"
            )
            self.assertNotEqual(
                (old / "A.thy").read_bytes(), (new / "A.thy").read_bytes()
            )
            self.assertEqual(
                (old / "Helper.ML").read_bytes(), (new / "Helper.ML").read_bytes()
            )
            self.assertEqual((dirs, sessions), (["."], ["X"]))

        with (
            patch.object(multi_check.common, "_run_lexer") as lexical,
            patch.object(multi_check, "_run_dynamic", side_effect=dynamic),
        ):
            revision = multi_check.check(self.root, "HEAD", "fixture", ["."], ["X"])
        self.assertEqual(len(revision), 40)
        lexical.assert_called_once()

    def test_unsafe_session_selection_refuses_before_native_execution(self) -> None:
        for path in (
            "/absolute",
            "../escape",
            "$HOME/escape",
            "~/escape",
            "a\\b",
            "a,b",
        ):
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(ValueError, "session directory"),
            ):
                multi_check.check(self.root, "HEAD", "fixture", [path], ["X"])
        with self.assertRaisesRegex(ValueError, "session names"):
            multi_check.check(self.root, "HEAD", "fixture", ["."], ["X", "X"])

    def test_inventory_and_mutation_refuse(self) -> None:
        (self.root / "Extra.thy").write_text("x")
        self.git("add", "Extra.thy")
        with self.assertRaisesRegex(ValueError, "identical tracked source inventories"):
            multi_check.check(self.root, "HEAD", "fixture", ["."], ["X"])
        self.git("reset", "-q", "--", "Extra.thy")

        def mutate(*_args: object) -> None:
            (self.root / "A.thy").write_text("changed")

        with (
            patch.object(multi_check.common, "_run_lexer"),
            patch.object(multi_check, "_run_dynamic", side_effect=mutate),
        ):
            with self.assertRaisesRegex(ValueError, "source changed"):
                multi_check.check(self.root, "HEAD", "fixture", ["."], ["X"])


if __name__ == "__main__":
    unittest.main()
