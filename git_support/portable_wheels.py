# SPDX-License-Identifier: BSD-3-Clause
"""Validate a protected installed-wheel execution capsule.

The operator-owned launcher must independently authenticate helper execution,
wheel bytes, installed environments and scratch ownership before creating this
capsule. Candidate-controlled JSON or JUnit alone is not proof of provenance.
"""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import cast

from .checkout import git_bytes, require_clean
from .source_revision import oid, wire

_prefix = (__package__ or "").rpartition(".")[0]
_unit = importlib.import_module(
    f"{_prefix}.ci_plan.unit_receipt" if _prefix else "ci_plan.unit_receipt"
)
LIMIT = 1 << 20
HEX = re.compile(r"[a-f0-9]{64}\Z")
SELECTOR = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_-]*/)+test_[A-Za-z0-9_-]+\.py\Z")


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return cast(dict[str, object], value)


def _digest(value: object) -> str:
    if not isinstance(value, str) or not HEX.fullmatch(value) or value == "0" * 64:
        raise ValueError("invalid evidence digest")
    return value


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("expected list")
    items = cast(list[object], value)
    if (
        not items
        or len(items) > 10000
        or any(type(x) is not str or not x or len(x) > 4096 for x in items)
    ):
        raise ValueError("invalid inventory")
    strings = tuple(cast(list[str], items))
    if len(strings) != len(set(strings)):
        raise ValueError("duplicate inventory")
    return strings


def validate_options(options: dict[str, object]) -> None:
    """Check only an operator-selected fixed test scope and fixed limits."""
    if set(options) != {
        "selectors",
        "expected_ids",
        "python",
        "timeout",
        "command_timeout",
        "extensions",
        "property_prefix",
    }:
        raise ValueError("unexpected wheel profile")
    selectors = _strings(options["selectors"])
    nodes = _strings(options["expected_ids"])
    extensions = _strings(options["extensions"])
    if (
        len(selectors) > 32
        or any(SELECTOR.fullmatch(s) is None for s in selectors)
        or any(not any(n.startswith(s + "::") for s in selectors) for n in nodes)
        or list(nodes) != sorted(nodes)
        or any(
            not any(n.endswith("[" + mode + "]") for n in nodes)
            for mode in ("native", "pure")
        )
        or any(re.fullmatch(r"_[A-Za-z][A-Za-z0-9_]*", x) is None for x in extensions)
        or not isinstance(options["python"], str)
        or re.fullmatch(r"3\.\d{1,2}", options["python"]) is None
        or not isinstance(options["property_prefix"], str)
        or re.fullmatch(r"[a-z_]{1,64}", options["property_prefix"]) is None
        or type(options["timeout"]) is not int
        or not 0 < options["timeout"] <= 86400
        or type(options["command_timeout"]) is not int
        or not 0 < options["command_timeout"] <= options["timeout"]
    ):
        raise ValueError("invalid wheel profile")


def _json(raw: str) -> dict[str, object]:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    return _object(json.loads(raw, object_pairs_hook=pairs))


def _source(root: Path, ids: dict[str, str]) -> None:
    require_clean(root, ids["source"])
    if git_bytes(root, "rev-parse", "HEAD^{tree}").decode().strip() != ids["tree"]:
        raise ValueError("wrong source tree")
    link = git_bytes(root, "ls-tree", "HEAD", "--", "verified_tooling").decode().strip()
    if link != f"160000 commit {ids['pin']}\tverified_tooling":
        raise ValueError("wrong tooling pin")
    require_clean(root / "verified_tooling", ids["pin"])


def _wheel(
    role: str,
    report: object,
    raw: str,
    expected_extensions: tuple[str, ...],
    pair: object,
) -> str:
    row = _object(report)
    if set(row) != {
        "wheel_sha256",
        "verification_sha256",
        "installed_python",
        "extensions",
    }:
        raise ValueError("invalid wheel record")
    if hashlib.sha256(raw.encode()).hexdigest() != _digest(row["verification_sha256"]):
        raise ValueError("wheel verification changed")
    verification = _json(raw)
    wheel_hash = _digest(row["wheel_sha256"])
    if verification.get("wheel_sha256") != wheel_hash:
        raise ValueError("wheel digest mismatch")
    path = row["installed_python"]
    if not isinstance(path, str):
        raise ValueError("invalid installed interpreter")
    relative = PurePosixPath(path)
    recorded = verification.get("installed_python")
    if (
        relative.is_absolute()
        or str(relative) != path
        or ".." in relative.parts
        or not relative.parts
        or not isinstance(recorded, str)
        or not recorded.startswith("/")
        or not recorded.endswith("/" + path)
    ):
        raise ValueError("installed interpreter mismatch")
    extensions = row["extensions"]
    if not isinstance(extensions, list) or any(
        not isinstance(x, str) or not x for x in cast(list[object], extensions)
    ):
        raise ValueError("invalid extension inventory")
    if extensions != (list(expected_extensions) if role == "native" else []):
        raise ValueError("wrong wheel role")
    packaged = _object(pair)
    identity = packaged.get("file_identity")
    wheel_name = verification.get("wheel")
    if (
        set(packaged) != {"path", "sha256", "file_identity", "extensions"}
        or packaged["sha256"] != wheel_hash
        or packaged["extensions"] != extensions
        or packaged["file_identity"] != verification.get("wheel_file_identity")
        or not isinstance(identity, list)
        or len(cast(list[object], identity)) != 3
        or any(type(x) is not int or x < 0 for x in cast(list[object], identity))
        or not isinstance(packaged["path"], str)
        or not packaged["path"]
        or not isinstance(wheel_name, str)
        or not wheel_name.endswith(".whl")
        or Path(packaged["path"]).name != wheel_name
    ):
        raise ValueError("package guard mismatch")
    return wheel_hash


def _manifest(raw: str, ids: dict[str, str]) -> dict[str, object]:
    data = _json(raw)
    expected = {
        "git_commit": ids["source"],
        "git_tree": ids["tree"],
        "git_object_format": "sha1",
        "git_dirty": False,
    }
    if (
        data.get("git_source_before") != expected
        or data.get("git_source_after") != expected
        or data.get("git_identity_unchanged") is not True
        or data.get("outcome") != "completed"
    ):
        raise ValueError("manifest source or outcome mismatch")
    steps = data.get("steps")
    if not isinstance(steps, list):
        raise ValueError("missing package steps")
    expected_steps = (
        ("package-native", "completed"),
        ("package-pure", "completed"),
        ("native-source-stage", "completed"),
        ("unit", "completed"),
        ("unit-evidence", "validated"),
        ("installed-wheel-pair", "completed"),
    )
    selected = [_object(item) for item in cast(list[object], steps)]
    if [(item.get("name"), item.get("outcome")) for item in selected] != list(
        expected_steps
    ):
        raise ValueError("missing or reordered package and test steps")
    return selected[-1]


def validate(root: Path, options: dict[str, object], evidence: bytes) -> None:
    """Verify one exact protected capsule; do not authenticate its producer."""
    profile = {k: v for k, v in options.items() if k not in {"source", "tree", "pin"}}
    validate_options(profile)
    if set(options) != set(profile) | {"source", "tree", "pin"}:
        raise ValueError("missing source identity")
    ids = {name: oid(str(options[name])) for name in ("source", "tree", "pin")}
    if not 0 < len(evidence) <= LIMIT:
        raise ValueError("invalid capsule size")
    capsule = _json(evidence.decode("utf-8"))
    if wire(capsule) != evidence or set(capsule) != {
        "report",
        "junit",
        "manifest",
        "native",
        "pure",
    }:
        raise ValueError("noncanonical capsule")
    report = _object(capsule["report"])
    if (
        set(report)
        != {
            "source",
            "tree",
            "pin",
            "selectors",
            "nodes",
            "abi",
            "manifest_sha256",
            "junit_sha256",
            "native",
            "pure",
        }
        or any(report[k] != v for k, v in ids.items())
        or report["selectors"] != profile["selectors"]
        or report["nodes"] != profile["expected_ids"]
        or not isinstance(report["abi"], str)
        or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", report["abi"]) is None
        or not report["abi"].startswith(
            "cpython-" + str(profile["python"]).replace(".", "")
        )
    ):
        raise ValueError("wheel report scope mismatch")
    texts = {key: capsule[key] for key in ("junit", "manifest", "native", "pure")}
    if any(not isinstance(value, str) for value in texts.values()):
        raise ValueError("invalid capsule records")
    junit, manifest, native, pure = (
        cast(str, texts[k]) for k in ("junit", "manifest", "native", "pure")
    )
    if hashlib.sha256(junit.encode()).hexdigest() != _digest(
        report["junit_sha256"]
    ) or hashlib.sha256(manifest.encode()).hexdigest() != _digest(
        report["manifest_sha256"]
    ):
        raise ValueError("capsule digest mismatch")
    pair = _manifest(manifest, ids)
    extensions = _strings(profile["extensions"])
    if _wheel(
        "native", report["native"], native, extensions, pair.get("native_wheel")
    ) == _wheel("pure", report["pure"], pure, extensions, pair.get("pure_wheel")):
        raise ValueError("wheel roles share an artifact")
    prefix = str(profile["property_prefix"])
    _unit.parse_suite(
        junit.encode(),
        _strings(profile["selectors"]),
        prefix + "_nodeid",
        _strings(profile["expected_ids"]),
        manifest_property=prefix + "_test_manifest",
        require_wrapper=True,
    )
    _source(root, ids)
