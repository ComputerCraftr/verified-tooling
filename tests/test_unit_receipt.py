# SPDX-License-Identifier: BSD-3-Clause
"""Positive and fail-closed controls for pytest JUnit receipts."""

import hashlib
import json
import unittest

from ci_plan.unit_receipt import verify


class UnitReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.selectors = ("tests/alpha.py", "tests/beta.py")
        self.cases = (
            '<testcase classname="tests.alpha" name="test_first" time="0.01"/>'
            '<testcase classname="tests.beta.TestClass" name="test_second[one]" time="0.02"/>'
        )

    def document(self, cases: str, *, tests: int = 2, failures: int = 0) -> bytes:
        return (
            f'<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" '
            f'tests="{tests}" errors="0" failures="{failures}" skipped="0" time="1.0">'
            f"{cases}</testsuite></testsuites>"
        ).encode()

    def test_valid_pytest_and_order_independent_digest(self) -> None:
        expected = hashlib.sha256(
            json.dumps(
                [
                    ("tests.alpha", "test_first"),
                    ("tests.beta.TestClass", "test_second[one]"),
                ],
                separators=(",", ":"),
            ).encode("ascii")
        ).hexdigest()
        self.assertEqual(verify(self.document(self.cases), self.selectors, 2), expected)
        self.assertEqual(
            verify(self.document(self.cases), tuple(reversed(self.selectors)), 2),
            expected,
        )

    def test_suite_and_case_properties_cannot_hide_status(self) -> None:
        props = '<properties><property name="node" value="test_example"/></properties>'
        raw = self.document(
            props
            + self.cases.replace(
                'time="0.01"/>', 'time="0.01">' + props + "</testcase>"
            )
        )
        self.assertEqual(
            verify(raw, self.selectors, 2),
            verify(self.document(self.cases), self.selectors, 2),
        )
        with self.assertRaises(ValueError):
            verify(
                raw.replace(b"</properties>", b"<skipped/></properties>"),
                self.selectors,
                2,
            )

    def test_rejects_missing_duplicate_extra_and_inconsistent_results(self) -> None:
        mutations = [
            self.document(self.cases, tests=3),
            self.document(self.cases, failures=1),
            self.document(
                self.cases.replace(
                    'name="test_first"', 'status="failed" name="test_first"'
                )
            ),
            self.document(self.cases).replace(
                b"<testsuite name=", b'<testsuite disabled="1" name='
            ),
            self.document(self.cases.replace("tests.beta.TestClass", "tests.alpha")),
            self.document(
                self.cases.replace("test_second[one]", "test_first").replace(
                    "tests.beta.TestClass", "tests.alpha"
                )
            ),
            self.document(self.cases.replace("tests.beta.TestClass", "tests.gamma")),
            self.document(
                self.cases.replace(
                    'name="test_first" time="0.01"/>',
                    'name="test_first"><skipped/></testcase>',
                )
            ),
            self.document(
                self.cases.replace(
                    'name="test_first" time="0.01"/>',
                    'name="test_first"><failure/></testcase>',
                )
            ),
            self.document(
                self.cases.replace(
                    'name="test_first" time="0.01"/>',
                    'name="test_first"><error/></testcase>',
                )
            ),
            b"<testsuites>",
            b'<!DOCTYPE x [<!ENTITY x "y">]><testsuites/>',
        ]
        for data in mutations:
            with self.subTest(data=data), self.assertRaises(ValueError):
                verify(data, self.selectors, 2)

    def test_rejects_bad_selection_and_wrong_expected(self) -> None:
        data = self.document(self.cases)
        for selectors, count in (
            ((), 2),
            (("../alpha.py",), 2),
            (("tests/alpha.py", "tests/alpha.py"), 2),
            (self.selectors, 1),
            (self.selectors, 0),
        ):
            with (
                self.subTest(selectors=selectors, count=count),
                self.assertRaises(ValueError),
            ):
                verify(data, selectors, count)
