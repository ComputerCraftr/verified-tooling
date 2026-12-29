# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed verification of bounded pytest JUnit execution receipts."""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET

MAX_BYTES = 16 * 1024 * 1024
MAX_CASES = 100_000
_SELECTOR = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*(?:/[A-Za-z_][A-Za-z0-9_-]*)*\.py\Z")


def _selectors(selectors: tuple[str, ...]) -> tuple[str, ...]:
    if not selectors or len(selectors) > MAX_CASES:
        raise ValueError("empty or oversized selector list")
    if any(type(s) is not str or not _SELECTOR.fullmatch(s) for s in selectors):
        raise ValueError("invalid pytest source selector")
    modules = tuple(s[:-3].replace("/", ".") for s in selectors)
    if len(set(modules)) != len(modules):
        raise ValueError("duplicate selectors")
    return modules


def _count(element: ET.Element, key: str, *, required: bool) -> int | None:
    value = element.get(key)
    if value is None and not required:
        return None
    if value is None or re.fullmatch(r"0|[1-9][0-9]{0,8}", value) is None:
        raise ValueError(f"invalid JUnit {key}")
    return int(value)


def _clean_output(element: ET.Element) -> bool:
    if element.tag == "properties":
        return (
            not element.attrib
            and not (element.text or "").strip()
            and all(
                child.tag == "property"
                and not len(child)
                and set(child.attrib) == {"name", "value"}
                and bool(child.attrib["name"])
                and not (child.text or "").strip()
                and not (child.tail or "").strip()
                for child in element
            )
        )
    return element.tag in ("system-out", "system-err") and len(element) == 0


def _case(case: ET.Element, modules: tuple[str, ...]) -> tuple[str, str, str]:
    classname = case.get("classname")
    name = case.get("name")
    if not classname or not name or len(classname) > 4096 or len(name) > 4096:
        raise ValueError("missing or oversized JUnit case identity")
    if any(ord(c) < 32 for c in classname + name):
        raise ValueError("control character in JUnit case identity")
    matches = [m for m in modules if classname == m or classname.startswith(m + ".")]
    if len(matches) != 1:
        raise ValueError("unexpected or ambiguous JUnit case")
    if any(key in case.attrib for key in ("status", "result", "outcome")):
        raise ValueError("unsupported JUnit case terminal status")
    if (case.text and case.text.strip()) or any(
        not _clean_output(child) or (child.tail and child.tail.strip())
        for child in case
    ):
        raise ValueError("failed, skipped, or unsupported JUnit case")
    return classname, name, matches[0]


def _suite(suite: ET.Element, modules: tuple[str, ...]) -> list[tuple[str, str, str]]:
    if suite.tag != "testsuite":
        raise ValueError("unexpected JUnit suite element")
    count = _count(suite, "tests", required=True)
    disabled = _count(suite, "disabled", required=False)
    if disabled not in (None, 0):
        raise ValueError("JUnit suite contains disabled tests")
    if any(
        _count(suite, key, required=True) != 0
        for key in ("errors", "failures", "skipped")
    ):
        raise ValueError("JUnit suite contains unsuccessful tests")
    cases: list[tuple[str, str, str]] = []
    for child in suite:
        if child.tag == "testcase":
            cases.append(_case(child, modules))
        elif not _clean_output(child):
            raise ValueError("unsupported JUnit suite content")
    if count != len(cases):
        raise ValueError("JUnit suite count mismatch")
    return cases


def verify(data: bytes, selectors: tuple[str, ...], expected: int) -> str:
    """Verify every selected pytest file has only successful, unique cases.

    The caller independently authenticates the selected source inventory and
    expected test count. The digest is over sorted JSON pairs, not test output.
    """
    modules = _selectors(selectors)
    if type(expected) is not int or not 0 < expected <= MAX_CASES:
        raise ValueError("invalid expected case count")
    if type(data) is not bytes or len(data) > MAX_BYTES or b"<!" in data:
        raise ValueError("invalid or unsafe JUnit XML")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError) as exc:
        raise ValueError("malformed JUnit XML") from exc
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites" and len(root) > 0:
        suites = list(root)
    else:
        raise ValueError("missing JUnit suites")
    cases = [case for suite in suites for case in _suite(suite, modules)]
    identities = [(cls, name) for cls, name, _ in cases]
    if len(cases) != expected or len(set(identities)) != len(cases):
        raise ValueError("JUnit count or case identity mismatch")
    if {module for _, _, module in cases} != set(modules):
        raise ValueError("selector has no successful case")
    if root.tag == "testsuites":
        for key, actual in (
            ("tests", expected),
            ("errors", 0),
            ("failures", 0),
            ("skipped", 0),
        ):
            value = _count(root, key, required=False)
            if value is not None and value != actual:
                raise ValueError("JUnit aggregate count mismatch")
    canonical = json.dumps(sorted(identities), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()
