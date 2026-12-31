# SPDX-License-Identifier: BSD-3-Clause
from contextlib import redirect_stdout
from io import StringIO
import os
import re
from types import FunctionType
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

    def test_failure_site_only_reports_approved_innermost_basename(self) -> None:
        def inner() -> None:
            raise ValueError("private command and path")

        try:
            inner()
        except ValueError as error:
            self.assertEqual(
                reporting.failure_site(
                    error, allowed_sources=frozenset({"test_reporting.py"})
                ),
                f" at test_reporting.py:{inner.__code__.co_firstlineno + 1}",
            )
            self.assertEqual(
                reporting.failure_site(error, allowed_sources=frozenset({"other.py"})),
                "",
            )
            for invalid in (
                "../secret.py",
                "workspace.py\n::error::oops",
                "\x1b[31mworkspace.py",
            ):
                with self.assertRaises(ValueError):
                    reporting.failure_site(error, allowed_sources=frozenset({invalid}))
        else:
            self.fail("fixture did not raise")
        colored = FunctionType(
            inner.__code__.replace(co_filename="\x1b[31mworkspace.py"), globals()
        )
        try:
            colored()
        except ValueError as error:
            self.assertEqual(
                reporting.failure_site(
                    error, allowed_sources=frozenset({"workspace.py"})
                ),
                "",
            )
        else:
            self.fail("colored fixture did not raise")

    def test_first_failure_selection_is_bounded_and_inert(self) -> None:
        def identify(line: str) -> str | None:
            match = re.fullmatch(
                r"test ([A-Za-z0-9_][A-Za-z0-9_:/.[\]-]*) \.\.\. FAILED", line
            )
            return match[1] if match else None

        failure = reporting.select_failure(
            "header\n::error::injected\ntest suite/case[1]::part-2 ... FAILED\n"
            + "after\n"
            + "z" * 70000
            + "\ntest later::case ... FAILED\n",
            identify,
        )
        self.assertIsNotNone(failure)
        assert failure is not None
        self.assertEqual(failure.line_number, 3)
        self.assertEqual(failure.identifier, "suite/case[1]::part-2")
        self.assertEqual(failure.context[:2], ("header", "%3A%3Aerror%3A%3Ainjected"))
        self.assertTrue(
            all(len(line) <= 768 and "::" not in line for line in failure.context)
        )
        deep = reporting.select_failure(
            "\n" * 70000 + "test later::name ... FAILED\n", identify
        )
        assert deep is not None
        self.assertEqual((deep.line_number, deep.identifier), (70001, "later::name"))
        duplicate = "test first::name ... FAILED\ntest first::name ... FAILED\n"
        repeated = reporting.select_failure(duplicate, identify)
        assert repeated is not None
        self.assertEqual(repeated.identifier, "first::name")
        for text in (
            "test \x1b[31mbad ... FAILED",
            "test ::error::oops ... FAILED",
            "test bad%0A ... FAILED",
            "test no-result ... ok",
        ):
            self.assertIsNone(reporting.select_failure(text, identify))
        for invalid in (
            "",
            "::error::oops",
            "<script>",
            "name\n::error::oops",
            "\x1b[31mname",
        ):
            with self.assertRaises(ValueError):
                reporting.select_failure("line", lambda _: invalid)
        for before in (-1, 9, True):
            with self.assertRaises(ValueError):
                reporting.select_failure("line", identify, before=before)

    def test_action_files_reject_extra_records(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out"
            with patch.dict(os.environ, GITHUB_OUTPUT=str(path)):
                reporting.append_action_file("GITHUB_OUTPUT", "name=valid")
                for line in ("x=1\ny=2", "x<<END", "x<<END=bad", "x=\r", "x=\0"):
                    with self.assertRaises(ValueError):
                        reporting.append_action_file("GITHUB_OUTPUT", line)
                self.assertEqual(path.read_text("utf8"), "name=valid\n")

    def test_priority_overlap_late_and_colored_markers(self) -> None:
        lines = [str(i) for i in range(70)]
        lines[1] = "secondary"
        lines[34] = "\x1b[31merr\x1b[0mor: one"
        lines[36] = "error: two"
        lines[40] = "::notice::unsafe"
        markers: tuple[reporting.Marker, ...] = (
            re.compile("^error:"),
            lambda line: line == "secondary",
        )
        choice = reporting.failure_context("\r\n".join(lines), markers)
        self.assertEqual((choice.priority, choice.headline), (0, "error: one"))
        self.assertEqual(
            (choice.lines[0], choice.lines[-1], len(choice.lines)), ("28", "44", 17)
        )
        self.assertIn("%3A%3Anotice%3A%3Aunsafe", choice.lines)
        long = reporting.failure_context("x" * 70000 + "error", (re.compile("error$"),))
        self.assertEqual(long.lines, ("x" * 2000 + "… [line truncated in console]",))

    def test_bounded_windows_fallback_and_summaries(self) -> None:
        always = (re.compile("."),)
        lines = [str(i) for i in range(500)]
        text = "\n".join(lines)
        self.assertEqual(
            reporting.failure_context(text, always).lines, tuple(lines[:48])
        )
        self.assertEqual(
            len(reporting.failure_context(text, (re.compile("0$"),)).lines), 160
        )
        self.assertEqual(
            reporting.failure_context(text, (re.compile("missing"),)).lines,
            tuple(lines[-40:]),
        )
        self.assertEqual(reporting.failure_context("", ()).lines, ())
        self.assertEqual(
            reporting.success_summaries(text, lambda line: line.isdigit()),
            tuple(lines[-20:]),
        )
