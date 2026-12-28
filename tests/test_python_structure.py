# SPDX-License-Identifier: BSD-3-Clause
import unittest

from source_ast.python_structure import inspect_source


class StructuralTests(unittest.TestCase):
    def test_wildcard_in_test_and_named_import_control(self) -> None:
        report = inspect_source(
            "tests/test_x.py", b"from .abc import *\nfrom abc import name as renamed\n"
        )
        self.assertEqual(
            [(item.metric, item.label) for item in report.findings],
            [("wildcard", ".abc")],
        )

    def test_function_lines_and_class_fields_are_separate(self) -> None:
        for extra in (0, 1):
            data = (
                "class Record:\r\n"
                + "".join(f"    f{i}: int\r\n" for i in range(24 + extra))
                + "def task():\r\n"
                + "    run()\r\n" * (299 + extra)
            )
            report = inspect_source("fixture.py", data.encode())
            self.assertEqual(
                {item.metric for item in report.findings},
                {"function_lines", "fields"} if extra else set(),
            )

    def test_nesting_short_circuit_and_isolated_lambda(self) -> None:
        report = inspect_source(
            "x.py",
            b"""def f(a,b,c):
    if a and b and c:
        while b: pass
    elif c: return lambda: 1 if a else 2
    else: pass
""",
        )
        self.assertEqual(
            {f.label: f.value for f in report.facts if f.kind == "cognitive"},
            {"f": 6, "<lambda>": 1},
        )

    def test_complexity_boundary(self) -> None:
        for count in (25, 26):
            report = inspect_source(
                "x.py", b"def f(x):\n" + b"    if x: return x\n" * count
            )
            self.assertEqual(
                [item.metric for item in report.findings],
                ["cognitive"] if count > 25 else [],
            )
