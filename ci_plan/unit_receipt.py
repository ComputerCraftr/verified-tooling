# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed verification of bounded pytest JUnit execution receipts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import cast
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


def _suites(data: bytes) -> tuple[ET.Element, list[ET.Element]]:
    if (
        type(data) is not bytes
        or len(data) > MAX_BYTES
        or b"<!" in data
        or b"\x00" in data
    ):
        raise ValueError("invalid or unsafe JUnit XML")
    try:
        root = ET.fromstring(data.decode("utf-8"))
    except (ET.ParseError, ValueError) as exc:
        raise ValueError("malformed JUnit XML") from exc
    if any(
        (e.text or "").strip() or (e.tail or "").strip()
        for e in root.iter()
        if e.tag in {"testsuites", "testsuite"}
    ) or any((e.tail or "").strip() for e in root.iter()):
        raise ValueError("unsupported JUnit trailing text")
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites" and len(root) > 0:
        suites = list(root)
    else:
        raise ValueError("missing JUnit suites")
    return root, suites


def failure_site(data: bytes, selectors: tuple[str, ...]) -> str:
    """Describe the first selected failure without echoing parameters or child logs."""
    _, suites = _suites(data)
    modules = _selectors(selectors)
    for suite in suites:
        for case in suite.findall("testcase"):
            module = case.get("classname", "")
            name = case.get("name", "").partition("[")[0]
            if module not in modules or not re.fullmatch(
                r"test[A-Za-z0-9_]{0,180}", name
            ):
                continue
            for tag in ("failure", "error", "skipped"):
                if case.find(tag) is not None:
                    return f"{tag} in {module[:240]}.{name}"
    return "no selected failed case reported"


def _identity_digest(identities: list[tuple[str, str]]) -> str:
    canonical = json.dumps(sorted(identities), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def verify(data: bytes, selectors: tuple[str, ...], expected: int) -> str:
    """Verify the exact fixed case count and all selected modules."""
    if type(expected) is not int or not 0 < expected <= MAX_CASES:
        raise ValueError("invalid expected case count")
    root, suites = _suites(data)
    return _verify(root, suites, selectors, expected)


def _verify(
    root: ET.Element,
    suites: list[ET.Element],
    selectors: tuple[str, ...],
    expected: int,
) -> str:
    modules = _selectors(selectors)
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
    return _identity_digest(identities)


@dataclass(frozen=True)
class Collection:
    prefix: str
    collector_sha256: str
    anchor_cases: str


def _property(element: ET.Element, name: str) -> str:
    values = [
        p.get("value")
        for p in element.findall("./properties/property")
        if p.get("name") == name
    ]
    if len(values) != 1 or not values[0]:
        raise ValueError(f"missing or duplicate collection property {name}")
    return values[0]


def _manifest(suite: ET.Element, prefix: str, source: str, tree: str) -> set[str]:
    for stage in ("before", "after"):
        for key, value in (("commit", source), ("tree", tree), ("dirty", "false")):
            if _property(suite, f"{prefix}_git_{key}_{stage}") != value:
                raise ValueError("stale or dirty collection")
    raw: object = json.loads(_property(suite, prefix + "_test_manifest"))
    if not isinstance(raw, list) or not 0 < len(cast(list[object], raw)) <= MAX_CASES:
        raise ValueError("empty or invalid collection")
    nodes = cast(list[str], raw)
    if any(type(node) is not str or not node for node in nodes) or len(
        set(nodes)
    ) != len(nodes):
        raise ValueError("duplicate or invalid collection identity")
    return set(nodes)


def verify_collection(
    data: bytes,
    selectors: tuple[str, ...],
    policy: Collection,
    source: str,
    tree: str,
    anchor: set[tuple[str, str]],
) -> tuple[str, str, int]:
    """Bind the pre-execution collection and every individual terminal identity."""
    root, suites = _suites(data)
    if len(suites) != 1:
        raise ValueError("expected one authoritative collection")
    suite = suites[0]
    nodes = _manifest(suite, policy.prefix, source, tree)
    cases = _verify(root, suites, selectors, len(nodes))
    files = dict(zip(selectors, _selectors(selectors), strict=True))
    retained: list[tuple[str, str]] = []
    remaining = nodes.copy()
    for case in suite.findall("testcase"):
        node, file, name = _node(case, files, policy.prefix + "_nodeid")
        if node not in remaining:
            raise ValueError("unexpected or duplicate node identity")
        remaining.remove(node)
        if (file, name.partition("[")[0]) in anchor:
            retained.append((case.attrib["classname"], name))
    if remaining or not retained or _identity_digest(retained) != policy.anchor_cases:
        raise ValueError("missing or changed baseline cases require review")
    canonical = json.dumps(sorted(nodes), separators=(",", ":")).encode("ascii")
    return cases, hashlib.sha256(canonical).hexdigest(), len(nodes)


@dataclass(frozen=True)
class PassedCase:
    node_id: str
    seconds: float
    xml: bytes


@dataclass(frozen=True)
class PassedSuite:
    properties: tuple[tuple[str, str], ...]
    cases: tuple[PassedCase, ...]
    seconds: float
    identities_sha256: str
    wrapped: bool
    manifest: tuple[str, ...]


def _seconds(element: ET.Element) -> float:
    value = element.get("time", "")
    if len(value) > 64 or not re.fullmatch(
        r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", value
    ):
        raise ValueError("invalid JUnit duration")
    result = float(value)
    if not 0 <= result < float("inf"):
        raise ValueError("nonfinite JUnit duration")
    return result


def _properties(element: ET.Element) -> dict[str, str]:
    pairs = [
        (p.attrib["name"], p.attrib["value"])
        for p in element.findall("./properties/property")
    ]
    props = dict(pairs)
    if len(props) != len(pairs) or len(element.findall("properties")) > 1:
        raise ValueError("ambiguous JUnit properties")
    return props


def _node(case: ET.Element, files: dict[str, str], key: str) -> tuple[str, str, str]:
    module, name = case.attrib["classname"], case.attrib["name"]
    node = _property(case, key)
    file, separator, rest = node.partition("::")
    if not separator or file not in files or not rest.endswith(name):
        raise ValueError("unexpected node path")
    owner = rest.removesuffix(name)
    if owner and not re.fullmatch(r"(?:[A-Za-z_][A-Za-z_0-9]*::)+", owner):
        raise ValueError("invalid test owner")
    expected = files[file] + ("." + owner[:-2].replace("::", ".") if owner else "")
    if module != expected:
        raise ValueError("node owner mismatch")
    return node, file, name


def _collection(
    suite: ET.Element,
    manifest_property: str | None,
    expected_nodes: tuple[str, ...] | None,
) -> tuple[str, ...]:
    """Validate collection identity before deriving any selector paths."""
    if manifest_property is not None:
        raw: object = json.loads(_property(suite, manifest_property))
        if not isinstance(raw, list) or not all(
            isinstance(n, str) and n for n in cast(list[object], raw)
        ):
            raise ValueError("invalid test collection")
        manifest = tuple(cast(list[str], raw))
        if expected_nodes is not None and (
            len(expected_nodes) != len(manifest) or set(expected_nodes) != set(manifest)
        ):
            raise ValueError("collection differs from independent selection")
        expected_nodes = manifest
    if (
        expected_nodes is None
        or not 0 < len(expected_nodes) <= MAX_CASES
        or len(set(expected_nodes)) != len(expected_nodes)
    ):
        raise ValueError("one complete collection required")
    return expected_nodes


def parse_suite(
    data: bytes,
    selectors: tuple[str, ...] | None,
    node_property: str,
    expected_nodes: tuple[str, ...] | None,
    *,
    manifest_property: str | None = None,
    require_wrapper: bool = False,
    required: tuple[str, ...] = (),
) -> PassedSuite:
    """Require one passing worker report covering the independent exact collection."""
    root, suites = _suites(data)
    wrapped = root.tag == "testsuites"
    if len(suites) != 1 or (require_wrapper and not wrapped):
        raise ValueError("expected one wrapped worker suite")
    expected_nodes = _collection(suites[0], manifest_property, expected_nodes)
    if selectors is None:
        if manifest_property is None:
            raise ValueError("manifest required to derive selectors")
        selectors = tuple(
            dict.fromkeys(node.partition("::")[0] for node in expected_nodes)
        )
    suite = suites[0]
    identity = _verify(root, suites, selectors, len(expected_nodes))
    files = dict(zip(selectors, _selectors(selectors), strict=True))
    pending = set(expected_nodes)
    if not pending.issuperset(required) or len(required) != len(set(required)):
        raise ValueError("missing or duplicate required selectors")
    cases: list[PassedCase] = []
    for case in suite.findall("testcase"):
        _properties(case)
        node, _, _ = _node(case, files, node_property)
        if node not in pending:
            raise ValueError("unexpected or duplicate scoped test")
        pending.remove(node)
        cases.append(
            PassedCase(node, _seconds(case), ET.tostring(case, encoding="utf-8"))
        )
    if pending:
        raise ValueError("missing collected tests")
    return PassedSuite(
        tuple(_properties(suite).items()),
        tuple(cases),
        _seconds(suite),
        identity,
        wrapped,
        expected_nodes,
    )
