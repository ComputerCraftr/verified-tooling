# SPDX-License-Identifier: BSD-3-Clause
"""Source-derived, Git-authenticated unittest inventory and result receipts."""

from __future__ import annotations

import ast
from collections import Counter
import hashlib
import importlib
import json
import os
from pathlib import Path
import unittest
from typing import Any, TypedDict, cast

from .ci_coverage import git
from . import python_process as process

_prefix = (__package__ or "").rpartition(".")[0]
git_inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)

INVENTORY = "process/test_inventory.json"

# Reviewed source/removed-ID digests for this exact historical commit only.
RETIREMENT_REFERENCE = "9a7f3f574cfc0edb8999743e38022c4cf67254d8"
RETIREMENTS: dict[str, tuple[str, str]] = {
    "clients/tests/test_clients.py": (
        "064417c9840dd31648683589d7d4a8cfd84c08e4c122c53ef16dbf76ce63370a",
        "62041a3f3ebf1ba232cf153c68c8e7826775e007a6ca961e902324fc967833b5",
    ),
    "tests/test_acceptance_claim.py": (
        "8c29fb14eaa29f4f9f90d59fd3654c4b140e00b5e92e7953732e000cd968efae",
        "0e6b9b1b7d646ccad89e5883db862f35be924450bed51daab7cb980800590897",
    ),
    "tests/test_cache_enforcement.py": (
        "d883634dfe0cf9353b8f65840e088dc07580077ade2fee07c8f66a2e81aedace",
        "074d54ec20580cfac90950d8faf92c452fe5e1e213a5b2a25e4260d061aea449",
    ),
    "tests/test_cache_inventory.py": (
        "2c277ab98df92717cca8e2f0bc55c4d486a6362845e9fafc1fde82019680f705",
        "a40af7d3d972b663e5c073eadabf19f624d9138f54409547189fc73844b226c3",
    ),
    "tests/test_cache_policy.py": (
        "8633d1fdd6e54ea2f1faca26a6cd4250b3402047a451d26586443ba338c72d4c",
        "1d817fb89fe4618bd809f476c003096b3d7eeb742f368bbd31f57cc907109aaf",
    ),
    "tests/test_docker_lifecycle.py": (
        "8ca815d86fc3dd2f5759cba1b4fee7a1c3bc05cfa0aa041a3e36df0703a8811c",
        "ac449a8b14e062eb508bbb6d56903e72a658ca1e98b107caf6f8ef14fbfa1dd2",
    ),
    "tests/test_docker_scheduler.py": (
        "26797bbaab05f90f5c8a1a3023e1048a78465fc568047e89b71f657958a450db",
        "c7e3532331eb5fd38b8fbc35752b24f59886a7a5b63fe9c1a5fe8c79491e1c89",
    ),
    "tests/test_executor.py": (
        "d991f965102171434dbf65a918c58dc2d9e2c2b67c1b08c000c69b17a89a0e96",
        "b17a55ba6e4daeb27694bd04cbc8123e6d59a473daa156582b15f7fbe7c4e078",
    ),
    "tests/test_host_lease.py": (
        "700cafc2a66e95b6f9ae6fefe421771a515323d0cafcc8cb6f6d17c3da2281b7",
        "e3d5f87751fa70237b74683b41d284cdc548f086492262402b7ed39c27764f9d",
    ),
    "tests/test_host_requeue.py": (
        "23f375a58bf0e385eea66a56d4e7626c881a97908ba9467037b6f24d28c3125d",
        "9b7f416f0d1c1f081d2963b0f150ea38a9acc428e8fc8fe8d4325d46c3f723f7",
    ),
    "tests/test_host_runtime.py": (
        "6e05bad481f11560149c21aed278a67e3e4e0ee3aa5a97b742397f12e3d939d5",
        "43b23dd105617b3f2c6ce0384c873aa218b2c1010f0059a94167363d9a437550",
    ),
    "tests/test_host_scheduler.py": (
        "ce863cb954b5fba4f4ec6975856854bf1eb8c5b789d454d02333ab3c72ae77f2",
        "7fbf72f692f476f7b5e5ea719f485028e78335fc6f4cf2095480d2df0c772af3",
    ),
    "tests/test_host_shard.py": (
        "be3fddabbeec2ab5f7b372646cabb847dcb920b577ed5ad5a36e3e4d3855ee08",
        "0a983ccd787c0e2cbbc8196a39d17becd2e4f46156085b6e2206b7e61954d611",
    ),
    "tests/test_legacy_bridge.py": (
        "1ef3a17f48eadfbef0c641e78f934bbd13b069a61ec148600857a69125a43fa2",
        "a45bfa2c66627adba14d913cd3e1e4200ff7e997060040a6bd72a902991684ed",
    ),
    "tests/test_receipt_launchd.py": (
        "254e26de5a63af0a4137ec00669852ae789d7b6e80c0bd6d9731e01ff2dda151",
        "86e8c26acff3a4dca1f14110d16112ae37ceb7e8a7164b35b121bcf4c9b7beb6",
    ),
    "tests/test_scratch_retirement.py": (
        "12c38e5e51877ba96e7851b55ab55bee3668e6a85214be6ca1e5c5610d420041",
        "d38838c133abe49f1a5cb373d5094baba9dedd5419dd7dff2c33ca87029bbd35",
    ),
    "tests/test_work_queue.py": (
        "61bfb74dd1aedaea6fcf0c74e0e472df0b8237618e9da681564953061c3e17b6",
        "5088e9198d7ae623ede743a3d05e56b3dd999d4655a1d7438975e2dab70e13e7",
    ),
}


def snapshot_git(
    root: Path,
    revision: str,
    *,
    targets: frozenset[str] = frozenset(),
    suffixes: tuple[str, ...] = (),
) -> Any:
    """Only the pinned transport is external. Older reference trees lack it."""
    tree = git(
        root, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"
    )
    raw: bytes = process.check_output(
        ["git", "--no-replace-objects", "ls-tree", "-r", "-z", tree],
        cwd=root,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        timeout=60,
    )
    if raw and not raw.endswith(b"\0"):
        raise ValueError("unterminated reference tree")
    links = frozenset(
        os.fsdecode(line.partition(b"\t")[2])
        for line in raw.split(b"\0")
        if line.startswith(b"160000 commit ") and b"\t" in line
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


def _case_import(node: ast.stmt) -> set[str]:
    if (
        isinstance(node, ast.ImportFrom)
        and node.level == 0
        and node.module == "unittest"
    ):
        return {
            name.asname or name.name for name in node.names if name.name == "TestCase"
        }
    return set()


def _test_base(base: ast.expr, direct: set[str]) -> bool:
    if isinstance(base, ast.Name):
        return base.id in direct
    return (
        isinstance(base, ast.Attribute)
        and isinstance(base.value, ast.Name)
        and base.value.id == "unittest"
        and base.attr == "TestCase"
    )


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
    direct: set[str] = set()
    for node in tree.body:
        direct.update(_case_import(node))
        if not isinstance(node, ast.ClassDef):
            continue
        if not any(_test_base(base, direct) for base in node.bases):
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


def reviewed_retirement(
    revision: str,
    path: str,
    source: bytes,
    removed: set[str],
) -> bool:
    if revision != RETIREMENT_REFERENCE or path not in RETIREMENTS or not removed:
        return False
    source_hash, cases_hash = RETIREMENTS[path]
    actual_cases = hashlib.sha256(
        ("\n".join(sorted(removed)) + "\n").encode()
    ).hexdigest()
    return (
        hashlib.sha256(source).hexdigest() == source_hash and actual_cases == cases_hash
    )


def _check_reference(
    root: Path,
    reference: str,
    reference_prefixes: tuple[str, ...],
    selected: dict[str, FileInventory],
) -> None:
    """Refuse loss of a reference test unless its exact retirement was reviewed."""
    paths = set(selected)
    prior = snapshot_git(root, reference, suffixes=(".py",))
    old_sources = {
        item.entry.path: item.data
        for item in prior.files
        if item.entry.path in paths or item.entry.path.startswith(reference_prefixes)
    }
    for name, raw in old_sources.items():
        prior_cases = set(cases(name, raw))
        present: set[str] = set(selected[name]["cases"]) if name in paths else set()
        removed = prior_cases - present
        if removed and not (
            reference == prior.revision
            and reviewed_retirement(reference, name, raw, removed)
        ):
            if name not in paths:
                raise ValueError("removed reference test source")
            raise ValueError(f"removed reference test cases: {name}")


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
        _check_reference(root, reference, reference_prefixes, actual["files"])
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
