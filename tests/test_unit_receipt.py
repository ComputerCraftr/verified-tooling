# SPDX-License-Identifier: BSD-3-Clause
"""Positive and fail-closed controls for pytest JUnit receipts."""

import hashlib
import json
import unittest

from ci_plan.unit_receipt import Collection, failure_site, verify, verify_collection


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

    def test_failure_site_is_diagnostic_only(self) -> None:
        case = '<testcase classname="tests.alpha" name="test_a[::error::]"><failure>private</failure></testcase>'
        report = self.document(case, tests=1, failures=1)
        self.assertEqual(
            failure_site(report, self.selectors), "failure in tests.alpha.test_a"
        )
        with self.assertRaises(ValueError):
            verify(report, self.selectors, 1)
        for changed in (
            case.replace("tests.alpha", "tests.other"),
            case.replace("test_a", "test::error"),
        ):
            self.assertEqual(
                failure_site(self.document(changed), self.selectors),
                "no selected failed case reported",
            )
        with self.assertRaises(ValueError):
            failure_site(b"<!DOCTYPE x><x/>", self.selectors)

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

    def test_source_bound_collection_and_anchor(self) -> None:
        from xml.etree import ElementTree as xml

        paths = ("tests/alpha.py",)
        names = ["test_old", "test_new[1/2]"]
        nodes = [paths[0] + "::" + n for n in names]
        source, tree = "a" * 40, "b" * 40
        suite = xml.Element(
            "testsuite", tests="2", failures="0", skipped="0", errors="0"
        )
        props = xml.SubElement(suite, "properties")
        for stage in ("before", "after"):
            for key, value in (("commit", source), ("tree", tree), ("dirty", "false")):
                xml.SubElement(
                    props, "property", name=f"pkg_git_{key}_{stage}", value=value
                )
        xml.SubElement(
            props, "property", name="pkg_test_manifest", value=json.dumps(nodes)
        )
        for name, node in zip(names, nodes, strict=True):
            case = xml.SubElement(suite, "testcase", classname="tests.alpha", name=name)
            xml.SubElement(
                xml.SubElement(case, "properties"),
                "property",
                name="pkg_nodeid",
                value=node,
            )
        data = xml.tostring(suite)
        baseline = hashlib.sha256(b'[["tests.alpha","test_old"]]').hexdigest()
        policy = Collection("pkg", "f" * 64, baseline)
        anchor = {(paths[0], names[0])}
        self.assertEqual(
            verify_collection(data, paths, policy, source, tree, anchor)[2], 2
        )
        for bad in (
            data.replace(b"test_old", b"test_removed"),
            data.replace(b"test_new[1/2]", b"unexpected", 1),
            data.replace(b"test_new[1/2]", b"test_old"),
            data.replace(b"false", b"true"),
            data.replace(tree.encode(), source.encode(), 1),
            data.replace(b"pkg_nodeid", b"missing"),
            data.replace(b'skipped="0"', b'skipped="1"'),
            data.replace(b'tests="2"', b'tests="0"'),
        ):
            with self.assertRaises(ValueError):
                verify_collection(bad, paths, policy, source, tree, anchor)

    def test_typed_worker_case_and_class_parameter_ownership(self) -> None:
        from ci_plan.unit_receipt import parse_suite

        node = "tests/beta.py::TestClass::test_second[x::y]"
        cases = f'<testcase classname="tests.beta.TestClass" name="test_second[x::y]" time="0.2"><properties><property name="id" value="{node}"/></properties></testcase>'
        doc = self.document(cases, tests=1)
        selected = ("tests/beta.py",)
        report = parse_suite(doc, selected, "id", (node,))
        self.assertEqual(report.cases[0].node_id, node)
        self.assertEqual(report.cases[0].seconds, 0.2)
        self.assertIn(b"TestClass", report.cases[0].xml)
        for bad in (
            doc.replace(b'0.2"', b'nan"'),
            doc.replace(b'1.0">', b'-1">'),
            doc.replace(b"tests.beta.TestClass", b"tests.beta.Bad"),
            doc.replace(
                b"</properties>", b'<property name="id" value="other"/></properties>'
            ),
            doc.replace(b'0.2"', b'1e9999"'),
            doc.replace(b'0.2"', b'inf"'),
            doc.decode().encode("utf-16"),
        ):
            with self.assertRaises(ValueError):
                parse_suite(bad, selected, "id", (node,))
        with self.assertRaises(ValueError):
            parse_suite(doc, selected, "id", (node + "stale",))

    def test_manifest_inventory_and_wrapped_selection(self) -> None:
        from ci_plan.unit_receipt import parse_suite

        node = "tests/alpha.py::test_first"
        raw = self.document(
            f'<properties><property name="inventory" value="[&quot;{node}&quot;]"/></properties><testcase classname="tests.alpha" name="test_first" time="0"><properties><property name="id" value="{node}"/></properties></testcase>',
            tests=1,
        )
        selectors = ("tests/alpha.py",)
        report = parse_suite(
            raw,
            selectors,
            "id",
            None,
            manifest_property="inventory",
            require_wrapper=True,
            required=(node,),
        )
        self.assertEqual(report.manifest, (node,))
        self.assertTrue(report.wrapped)
        for bad in (
            raw.replace(b"<testsuites>", b"").replace(b"</testsuites>", b""),
            raw.replace(b"&quot;]", b"&quot;,&quot;other&quot;]"),
            raw.replace(b"<properties>", b"<properties/><properties>", 1),
        ):
            with self.assertRaises(ValueError):
                parse_suite(
                    bad,
                    selectors,
                    "id",
                    None,
                    manifest_property="inventory",
                    require_wrapper=True,
                )
        with self.assertRaises(ValueError):
            parse_suite(
                raw,
                selectors,
                "id",
                None,
                manifest_property="inventory",
                required=("missing",),
            )

    def test_manifest_derives_selectors_without_weakening_explicit_checks(self) -> None:
        from ci_plan.unit_receipt import parse_suite

        nodes = ("tests/beta.py::test_second", "tests/alpha.py::test_first")
        manifest = json.dumps(nodes).replace('"', "&quot;")
        props = (
            f'<properties><property name="inventory" value="{manifest}"/></properties>'
        )
        cases = "".join(
            f'<testcase classname="{module}" name="{name}" time="0">'
            f'<properties><property name="id" value="{node}"/></properties></testcase>'
            for node, module, name in (
                (nodes[0], "tests.beta", "test_second"),
                (nodes[1], "tests.alpha", "test_first"),
            )
        )
        raw = self.document(props + cases)
        report = parse_suite(raw, None, "id", None, manifest_property="inventory")
        self.assertEqual(report.manifest, nodes)
        self.assertEqual(tuple(case.node_id for case in report.cases), nodes)
        for replacement in (
            [],
            [nodes[0], nodes[0]],
            ["../bad.py::test_bad"],
            ["tests/beta.py"],
            [1],
        ):
            bad_manifest = json.dumps(replacement).replace('"', "&quot;")
            bad = raw.replace(manifest.encode(), bad_manifest.encode())
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                parse_suite(bad, None, "id", None, manifest_property="inventory")
        with self.assertRaises(ValueError):
            parse_suite(raw, None, "id", nodes)
        with self.assertRaises(ValueError):
            parse_suite(
                raw, ("tests/alpha.py",), "id", None, manifest_property="inventory"
            )
        with self.assertRaises(ValueError):
            parse_suite(raw, None, "id", (nodes[0],), manifest_property="inventory")
