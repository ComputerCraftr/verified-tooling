# SPDX-License-Identifier: BSD-3-Clause
"""Source-derived, Git-authenticated unittest inventory and result receipts."""

from __future__ import annotations

import ast
from collections import Counter
import hashlib
import importlib
import json
from pathlib import Path
import unittest
from typing import Any, TypedDict, cast

from .ci_coverage import git

_prefix = (__package__ or "").rpartition(".")[0]
git_inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)

INVENTORY = "process/test_inventory.json"


def snapshot_git(
    root: Path,
    revision: str,
    *,
    targets: frozenset[str] = frozenset(),
    suffixes: tuple[str, ...] = (),
) -> Any:
    """Only the pinned transport is external. Older reference trees lack it."""
    path = "ci_plan/dispatch"
    tree = git(
        root, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"
    )
    entry = git(root, "ls-tree", tree, "--", path)
    links: frozenset[str] = (
        frozenset({path}) if entry.startswith("160000 commit ") else frozenset()
    )
    return git_inventory.snapshot_git(
        root, tree, targets=targets, suffixes=suffixes, excluded_gitlinks=links
    )


class FileInventory(TypedDict):
    sha256: str
    cases: list[str]


class Inventory(TypedDict):
    schema: str
    files: dict[str, FileInventory]


def cases(path: str, data: bytes) -> list[str]:
    tree = ast.parse(data, filename=path)
    if any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == "load_tests"
        for node in tree.body
    ):
        raise ValueError(f"custom discovery is unsupported: {path}")
    module = Path(path).stem
    found: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        if not any(
            isinstance(base, ast.Attribute)
            and isinstance(base.value, ast.Name)
            and base.value.id == "unittest"
            and base.attr == "TestCase"
            for base in node.bases
        ):
            continue
        for member in node.body:
            if isinstance(
                member, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and member.name.startswith("test"):
                found.append(f"{module}.{node.name}.{member.name}")
    if len(found) != len(set(found)):
        raise ValueError(f"duplicate source test: {path}")
    return sorted(found)


def inventory(files: dict[str, bytes]) -> Inventory:
    entries: dict[str, FileInventory] = {}
    ids: set[str] = set()
    for path, data in sorted(files.items()):
        names = cases(path, data)
        if ids.intersection(names):
            raise ValueError("duplicate test ID across files")
        ids.update(names)
        entries[path] = {"sha256": hashlib.sha256(data).hexdigest(), "cases": names}
    if not ids:
        raise ValueError("empty test inventory")
    return {"schema": "verified-process-test-inventory-v1", "files": entries}


def _verified_inputs(
    root: Path, paths: set[str], snapshot: Any | None
) -> dict[str, bytes]:
    sources = frozenset(
        paths
        | {
            INVENTORY,
            "process/process_checks.py",
            "process/test_inventory.py",
            "process/ci_coverage.py",
        }
    )
    if snapshot is None:
        snapshot = snapshot_git(root, "HEAD", targets=sources)
    if snapshot is None:
        raise ValueError("missing Git snapshot")
    data = {
        item.entry.path: item.data
        for item in snapshot.files
        if item.entry.path in sources
    }
    if set(data) != set(sources):
        raise ValueError("snapshot is missing authenticated test sources")
    for name, raw in data.items():
        path = root / name
        if (
            path.resolve(strict=True) != path
            or not path.is_file()
            or path.read_bytes() != raw
        ):
            raise ValueError(f"changed or linked test source: {name}")
    return data


def authenticate(
    root: Path,
    paths: set[str],
    reference: str | None = None,
    *,
    reference_prefixes: tuple[str, ...] = (),
    complete: bool = False,
    snapshot: Any | None = None,
) -> set[str]:
    """Authenticate selected files and committed inventory against the Git tree."""
    data = _verified_inputs(root, paths, snapshot)
    raw_stored: object = json.loads(data[INVENTORY])
    if not isinstance(raw_stored, dict):
        raise ValueError("malformed committed test inventory")
    stored = cast(dict[str, object], raw_stored)
    if stored.get("schema") != "verified-process-test-inventory-v1" or not isinstance(
        stored.get("files"), dict
    ):
        raise ValueError("malformed committed test inventory")
    actual = inventory({name: data[name] for name in paths})
    expected = cast(dict[str, FileInventory], stored["files"])
    if complete and set(expected) != paths:
        raise ValueError("committed inventory paths do not match HEAD")
    if any(expected.get(name) != actual["files"][name] for name in paths):
        raise ValueError("test inventory does not match selected source")
    if reference is not None:
        prior = snapshot_git(root, reference, suffixes=(".py",))
        old_sources = {
            item.entry.path: item.data
            for item in prior.files
            if item.entry.path in paths
            or item.entry.path.startswith(reference_prefixes)
        }
        if set(old_sources) - paths:
            raise ValueError("removed reference test source")
        for name, raw in old_sources.items():
            if not set(cases(name, raw)) <= set(actual["files"][name]["cases"]):
                raise ValueError(f"removed reference test cases: {name}")
    return {case for item in actual["files"].values() for case in item["cases"]}


class RecordingResult(unittest.TextTestResult):
    """Record actual starts and terminal outcomes independently of discovery."""

    def __init__(self, stream: Any, descriptions: bool, verbosity: int) -> None:
        super().__init__(stream, descriptions, verbosity)
        self.starts: Counter[str] = Counter()
        self.outcomes: Counter[str] = Counter()

    def startTest(self, test: unittest.case.TestCase) -> None:
        self.starts[test.id()] += 1
        super().startTest(test)

    def addSuccess(self, test: unittest.case.TestCase) -> None:
        self.outcomes[test.id()] += 1
        super().addSuccess(test)

    def addSkip(self, test: unittest.case.TestCase, reason: str) -> None:
        self.outcomes[test.id()] += 1
        super().addSkip(test, reason)

    def verify(self, expected: set[str]) -> None:
        actual = Counter({name: 1 for name in expected})
        if (
            self.starts != actual
            or self.outcomes != actual
            or self.testsRun != len(expected)
        ):
            raise SystemExit(
                "test start/outcome receipt does not match authenticated inventory"
            )
