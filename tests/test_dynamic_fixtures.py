# SPDX-License-Identifier: BSD-3-Clause
"""Portable fixture-driver controls; these do not execute Isabelle."""

from pathlib import Path
import unittest
from unittest.mock import patch

from isabelle_format import dynamic_fixtures
import python_process as process


class DynamicFixtureTests(unittest.TestCase):
    def test_expected_cases_and_diagnostics(self) -> None:
        names = []

        def fake_run(
            command: list[str], **kwargs: object
        ) -> process.CompletedProcess[str]:
            self.assertEqual(command[1], "scala")
            self.assertEqual(command[-2:], ["Dynamic_Fixture", "mycommand"])
            old, target = Path(command[3]), Path(command[4])
            self.assertEqual((old / "Parent.thy").read_text(), dynamic_fixtures.PARENT)
            self.assertEqual((old / "Child.thy").read_text(), dynamic_fixtures.CHILD)
            self.assertTrue(kwargs["timeout"] == 150)
            name = target.name
            names.append(name)
            expected = {
                "new": (0, "Matched 2 dynamically resolved theories"),
                "bad-command": (1, "theory tokens/spans changed"),
                "bad-quote": (1, "theory tokens/spans changed"),
                "bad-root": (1, "ROOT structure changed"),
                "bad-parent": (1, "theory tokens/spans changed"),
                "missing-parent": (1, "Cannot load theory file"),
            }
            code, text = expected[name]
            return process.CompletedProcess(command, code, stdout=text)

        with patch.object(dynamic_fixtures.process, "run", side_effect=fake_run):
            dynamic_fixtures.run("isabelle-fixture")
        self.assertEqual(
            names,
            [
                "new",
                "bad-command",
                "bad-quote",
                "bad-root",
                "bad-parent",
                "missing-parent",
            ],
        )

    def test_unexpected_failure_is_not_accepted(self) -> None:
        def fail(
            command: list[str], **_kwargs: object
        ) -> process.CompletedProcess[str]:
            return process.CompletedProcess(command, 1, stdout="compiler error")

        with patch.object(dynamic_fixtures.process, "run", side_effect=fail):
            with self.assertRaisesRegex(ValueError, "new: unexpected result"):
                dynamic_fixtures.run("isabelle-fixture")


if __name__ == "__main__":
    unittest.main()
