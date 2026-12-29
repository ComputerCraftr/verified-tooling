# SPDX-License-Identifier: BSD-3-Clause
"""Validate one exact VT quality JSON object against independent expectations.

Input is the JSON receipt itself, not a log. The expected digest, source,
inventory and tool versions must come from an independent trusted authority.
The expected tree and total and Python entry counts must be derived independently
from the named Git revision; total entries includes separately listed Gitlinks.
This validates receipt structure and binding; it does not authenticate the
producer or establish that the reported checks actually ran.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Any, Literal, cast

MAX_BYTES = 1_048_576
_FIELDS = {
    "schema",
    "audit",
    "revision",
    "tools",
    "pending_native",
    "rust",
    "clang",
    "excluded_gitlinks",
    "selected",
    "inventory_sha256",
    "ast_sha256",
    "python_files",
    "callables",
    "resolved",
    "unresolved",
    "exceptions",
}


@dataclass(frozen=True)
class Expected:
    receipt_sha256: str
    revision: str
    tree: str
    total_entries: int
    python_files: int
    inventory_sha256: str
    ast_sha256: str
    tools: dict[str, str]
    links: dict[str, str]
    rust_mode: Literal["none", "adapter", "production"] = "none"
    rust_toolchain: str | None = None
    rust_manifest: str | None = None
    clang_plan_sha256: str | None = None


def _digest(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and re.fullmatch(r"[0-9a-f]+", value) is not None
        and bool(value.strip("0"))
    )


def _pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(rows)
    if len(result) != len(rows):
        raise ValueError("duplicate JSON field")
    return result


def _string_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise ValueError("nonempty string map required")
    values = cast(dict[object, object], value)
    if any(
        not isinstance(k, str) or not k or not isinstance(v, str) or not v
        for k, v in values.items()
    ):
        raise ValueError("invalid string map")
    return cast(dict[str, str], values)


def _relative(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = PurePosixPath(value)
    return (
        not path.is_absolute()
        and str(path) == value
        and all(part not in (".", "..") for part in path.parts)
    )


def _rust(value: object, expected: Expected) -> None:
    if expected.rust_mode == "none":
        if (
            value is not None
            or expected.rust_toolchain is not None
            or expected.rust_manifest is not None
        ):
            raise ValueError("unexpected Rust scope")
        return
    if not isinstance(value, dict):
        raise ValueError("Rust scope mismatch")
    fields = cast(dict[str, Any], value)
    if (
        set(fields) != {"manifest", "toolchain", "mode", "passing"}
        or expected.rust_mode not in ("adapter", "production")
        or not expected.rust_toolchain
        or not _relative(expected.rust_manifest)
        or fields["manifest"] != expected.rust_manifest
        or fields["toolchain"] != expected.rust_toolchain
        or fields["mode"] != expected.rust_mode
        or not isinstance(fields["passing"], dict)
    ):
        raise ValueError("Rust scope mismatch")
    counts = cast(dict[str, object], fields["passing"])
    expected_keys = (
        {"default", "all_features"}
        if expected.rust_mode == "production"
        else {"default"}
    )
    if set(counts) != expected_keys or any(
        type(n) is not int or n <= 0 for n in counts.values()
    ):
        raise ValueError("missing Rust test coverage")


def _clang(value: object, expected: Expected) -> None:
    if expected.clang_plan_sha256 is None:
        if value is not None:
            raise ValueError("unexpected Clang scope")
        return
    if not _digest(expected.clang_plan_sha256, 64) or not isinstance(value, dict):
        raise ValueError("Clang plan mismatch")
    clang = cast(dict[str, Any], value)
    if (
        clang.get("plan_sha256") != expected.clang_plan_sha256
        or clang.get("revision") != expected.revision
        or not isinstance(clang.get("target"), str)
        or not clang["target"]
        or not isinstance(clang.get("selected_sha256"), list)
        or not clang["selected_sha256"]
        or not isinstance(clang.get("jobs"), list)
        or not clang["jobs"]
    ):
        raise ValueError("Clang plan or selected targets mismatch")


def _audit(raw: object, count: int, expected: Expected) -> None:
    if not isinstance(raw, dict):
        raise ValueError("missing audit")
    data = cast(dict[str, Any], raw)
    if set(data) != {
        "tree",
        "scope",
        "eligible",
        "included",
        "excluded",
        "deferred",
        "reasons",
    }:
        raise ValueError("invalid audit fields")
    reasons = data["reasons"]
    if not isinstance(reasons, dict) or set(cast(dict[str, object], reasons)) != {
        "non_python",
        "separate_gitlink",
    }:
        raise ValueError("missing exclusion reasons")
    totals = cast(dict[str, int], reasons)
    values = [data[k] for k in ("eligible", "included", "excluded", "deferred")]
    if any(type(v) is not int or v < 0 for v in [*values, *totals.values()]):
        raise ValueError("invalid audit counts")
    if (
        data["tree"] != expected.tree
        or data["scope"] != "tracked-python-and-stubs"
        or totals["separate_gitlink"] != len(expected.links)
        or count != expected.python_files
        or count + data["excluded"] != expected.total_entries
        or values != [count, count, sum(totals.values()), 0]
    ):
        raise ValueError("incomplete audit")


def validate(raw: bytes, expected: Expected) -> dict[str, object]:
    """Fail closed unless a bounded receipt matches every independent expectation."""
    if (
        not raw
        or len(raw) > MAX_BYTES
        or not _digest(expected.receipt_sha256, 64)
        or hashlib.sha256(raw).hexdigest() != expected.receipt_sha256
    ):
        raise ValueError("receipt digest mismatch or invalid size")
    if (
        not _digest(expected.revision, 40)
        or not _digest(expected.tree, 40)
        or type(expected.total_entries) is not int
        or type(expected.python_files) is not int
        or not 0 < expected.python_files <= expected.total_entries
        or not _digest(expected.inventory_sha256, 64)
        or not _digest(expected.ast_sha256, 64)
    ):
        raise ValueError("invalid expected identity")
    if set(_string_map(expected.tools)) != {"mypy", "pyright", "ruff"}:
        raise ValueError("missing required quality tool identities")
    if any(not _relative(k) or not _digest(v, 40) for k, v in expected.links.items()):
        raise ValueError("invalid expected gitlinks")
    raw_item: object = json.loads(raw, object_pairs_hook=_pairs)
    if not isinstance(raw_item, dict):
        raise ValueError("invalid quality receipt schema")
    item = cast(dict[str, Any], raw_item)
    if set(item) != _FIELDS or item["schema"] != "vt-quality-v2":
        raise ValueError("invalid quality receipt schema")
    if (
        item["revision"] != expected.revision
        or item["inventory_sha256"] != expected.inventory_sha256
        or item["ast_sha256"] != expected.ast_sha256
        or item["tools"] != expected.tools
        or item["excluded_gitlinks"] != expected.links
        or item["pending_native"] != {}
    ):
        raise ValueError("quality identity, tools or pending scope mismatch")
    for name in (
        "selected",
        "python_files",
        "callables",
        "resolved",
        "unresolved",
        "exceptions",
    ):
        if type(item[name]) is not int or item[name] < (
            1 if name in ("selected", "python_files") else 0
        ):
            raise ValueError("invalid quality coverage count")
    if item["python_files"] > item["selected"]:
        raise ValueError("Python coverage exceeds selected inventory")
    _audit(item["audit"], item["python_files"], expected)
    _rust(item["rust"], expected)
    _clang(item["clang"], expected)
    return {
        "schema": "vt-quality-verified-v1",
        "revision": expected.revision,
        "receipt_sha256": expected.receipt_sha256,
        "inventory_sha256": expected.inventory_sha256,
        "selected": item["selected"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--total-entries", required=True, type=int)
    parser.add_argument("--python-files", required=True, type=int)
    parser.add_argument("--inventory-sha256", required=True)
    parser.add_argument("--ast-sha256", required=True)
    parser.add_argument("--tools-json", required=True)
    parser.add_argument("--links-json", default="{}")
    parser.add_argument(
        "--rust-mode", choices=("none", "adapter", "production"), default="none"
    )
    parser.add_argument("--rust-toolchain")
    parser.add_argument("--rust-manifest")
    parser.add_argument("--clang-plan-sha256")
    args = parser.parse_args()
    if args.file:
        with args.file.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    else:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    expected = Expected(
        args.receipt_sha256,
        args.revision,
        args.tree,
        args.total_entries,
        args.python_files,
        args.inventory_sha256,
        args.ast_sha256,
        json.loads(args.tools_json, object_pairs_hook=_pairs),
        json.loads(args.links_json, object_pairs_hook=_pairs),
        args.rust_mode,
        args.rust_toolchain,
        args.rust_manifest,
        args.clang_plan_sha256,
    )
    print(json.dumps(validate(raw, expected), sort_keys=True))


if __name__ == "__main__":
    main()
