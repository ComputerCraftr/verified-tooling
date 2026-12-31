# SPDX-License-Identifier: BSD-3-Clause
"""Bounded cooperative commands and a closed, local toolchain."""

from pathlib import Path
import json
import os
import unittest
from unittest.mock import patch
from quality import pyright_runtime as runtime


class RuntimeTests(unittest.TestCase):
    def test_no_fallback_installer(self) -> None:
        with patch("quality.pyright_runtime.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "install Node"):
                runtime.resolve()
        with patch.object(runtime.process, "check_output", return_value="v26.0.0"):
            with self.assertRaisesRegex(ValueError, "expected Node"):
                runtime.resolve()

    def test_bounded_turns_and_explicit_environment(self) -> None:
        config = Path(__file__).resolve().parents[1] / "pyrightconfig.json"
        files = [str(config.parent / f"test {n}.py") for n in range(401)]
        with patch.dict(
            os.environ,
            {"NODE_OPTIONS": "--version", "PYRIGHT_PYTHON_FORCE_VERSION": "latest"},
        ):
            installed = runtime.resolve()
            turns = list(runtime.batches(installed, config, files))
            self.assertNotIn("NODE_OPTIONS", turns[0].environment())
            self.assertNotIn("PYRIGHT_PYTHON_FORCE_VERSION", turns[0].environment())
        self.assertEqual([len(t.files) for t in turns], [200, 200, 1])
        self.assertEqual([p for t in turns for p in t.files], files)
        for t in turns:
            self.assertIn("--max-old-space-size=2048", t.argv)
            self.assertEqual(t.argv[-len(t.files) :], t.files)
        with self.assertRaises(ValueError):
            list(runtime.batches(installed, config, files, maximum=201))
        with self.assertRaises(ValueError):
            list(runtime.batches(installed, config, files + files))

    def test_report_counts_and_elapsed_time(self) -> None:
        batch = runtime.Batch((), ("/source.py",))
        summary: dict[str, object] = dict(
            filesAnalyzed=1,
            errorCount=0,
            warningCount=0,
            informationCount=0,
            timeInSec=0,
        )

        def check(rows: list[object], **updates: object) -> None:
            batch.validate(
                json.dumps(
                    dict(
                        version=runtime.PYRIGHT,
                        generalDiagnostics=rows,
                        summary=summary | updates,
                    )
                )
            )

        check([])
        check(
            [{"severity": "warning"}, {"severity": "information"}],
            warningCount=1,
            informationCount=1,
            timeInSec=0.25,
        )
        for elapsed in (-1, True, None, "0", float("nan"), float("inf")):
            with (
                self.subTest(elapsed=elapsed),
                self.assertRaisesRegex(ValueError, "timeInSec"),
            ):
                check([], timeInSec=elapsed)
        for field in ("errorCount", "warningCount", "informationCount"):
            for value in (False, 1, -1, 0.0, None):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaises(ValueError),
                ):
                    check([], **{field: value})
        for severity in ("error", "warning", "information", "other"):
            with self.subTest(severity=severity), self.assertRaises(ValueError):
                check([{"severity": severity}])
        with self.assertRaisesRegex(ValueError, "reported errors"):
            check([{"severity": "error"}], errorCount=1)
