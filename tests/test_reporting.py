# SPDX-License-Identifier: BSD-3-Clause
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from process import reporting


class Reporting(unittest.TestCase):
    def test_injected_commands_and_property_delimiters(self) -> None:
        stream = StringIO()
        with redirect_stdout(stream):
            reporting.emit(
                reporting.Diagnostic(
                    "a:,b", "x%0A\r\n::error::bad", file="a,b:c", line=2
                )
            )
            reporting.excerpt("x" * 100000 + "\r::stop-commands::t\n##[error]bad")
        lines = stream.getvalue().splitlines()
        self.assertEqual(
            lines[0],
            "::error title=a%3A%2Cb,file=a%2Cb%3Ac,line=2::x%250A%0D%0A::error::bad",
        )
        self.assertTrue(all("::" not in s and "##[" not in s for s in lines[1:]))
        self.assertLess(len(stream.getvalue()), 66000)

    def test_group_closes_without_swallowing_failure(self) -> None:
        stream = StringIO()
        with (
            redirect_stdout(stream),
            self.assertRaisesRegex(RuntimeError, "failed"),
            reporting.group("a\n::endgroup::"),
        ):
            raise RuntimeError("failed")
        self.assertEqual(
            stream.getvalue().splitlines(),
            ["::group::a%0A::endgroup::", "::endgroup::"],
        )

    def test_action_files_reject_extra_records(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out"
            with patch.dict(os.environ, GITHUB_OUTPUT=str(path)):
                reporting.append_action_file("GITHUB_OUTPUT", "name=valid")
                for line in ("x=1\ny=2", "x<<END", "x<<END=bad", "x=\r", "x=\0"):
                    with self.assertRaises(ValueError):
                        reporting.append_action_file("GITHUB_OUTPUT", line)
                self.assertEqual(path.read_text("utf8"), "name=valid\n")
