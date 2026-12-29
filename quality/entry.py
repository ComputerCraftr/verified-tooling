# SPDX-License-Identifier: BSD-3-Clause
"""vt-quality: committed Python and Rust policy and cross-language source limits."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable
from datetime import date
import hashlib
import importlib
from importlib.metadata import version
import json
import tomllib
from pathlib import Path
from typing import Any, Protocol, cast

from . import presets, pyright_runtime, python_quality as quality


class TeardownException(Protocol):
    """Read-only reviewed exception supplied across the adapter boundary."""

    @property
    def identity(self) -> str: ...

    @property
    def source_sha256(self) -> str: ...

    @property
    def reason(self) -> str: ...


def _adapter(name: str) -> Any:
    prefix = (__package__ or "").rpartition(".")[0]
    return importlib.import_module(".".join(filter(None, (prefix, "source_ast", name))))


SOURCE_SUFFIXES = (
    ".py",
    ".pyi",
    ".rs",
    ".c",
    ".cpp",
    ".cc",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".ML",
    ".thy",
    ".md",
    ".fixture",
    ".c.in",
    ".bf",
)
_PINS = {"ruff": "0.17.8", "mypy": "2.5.0", "pyright": pyright_runtime.PYRIGHT}


def verify_generation(root: Path, snapshot: Any) -> None:
    prefix = (__package__ or "").rpartition(".")[0]
    checkout = importlib.import_module(
        ".".join(filter(None, (prefix, "git_support", "checkout")))
    )
    checkout.require_clean(root, snapshot.revision)
    for link in snapshot.excluded_gitlinks:
        target = root / link.path
        if target.resolve(strict=True) != target:
            raise ValueError("linked quality dependency")
        checkout.require_clean(target, link.oid)
    verify_checkout(root, snapshot.files)


def verify_checkout(root: Path, files: tuple[Any, ...]) -> None:
    for f in files:
        path = root / f.entry.path
        if (
            path.resolve(strict=True) != path
            or not path.is_file()
            or path.read_bytes() != f.data
        ):
            raise ValueError(f"stale or linked quality input: {path}")


def baseline_entries(raw: bytes) -> set[str]:
    parsed: object = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("malformed quality baseline")
    data = cast(dict[str, object], parsed)
    if (
        set(data) != {"owner", "expires", "reason", "entries"}
        or not isinstance(data["owner"], str)
        or not data["owner"].strip()
        or not isinstance(data["reason"], str)
        or not data["reason"].strip()
    ):
        raise ValueError("malformed quality baseline")
    if (
        not isinstance(data["expires"], str)
        or date.fromisoformat(data["expires"]) <= date.today()
    ):
        raise ValueError("expired quality baseline")
    if not isinstance(data["entries"], list):
        raise ValueError("missing quality exceptions")
    rows: list[str] = []
    for row in cast(list[object], data["entries"]):
        if not isinstance(row, str):
            raise ValueError("invalid quality exception")
        rows.append(row)
    if not rows or sorted(set(rows)) != rows:
        raise ValueError("invalid quality exceptions")
    return set(rows)


def _exceptions(path: str, data: bytes, tree: ast.Module, receipt: Any) -> set[str]:
    report = _adapter("python_structure").inspect_parsed(data, tree, receipt)
    nodes = {node.path: node for node in receipt.nodes}
    result: set[str] = set()
    for finding in report.findings:
        if finding.metric not in {"function_lines", "cognitive"}:
            raise ValueError(f"{path}: {finding}")
        node = nodes[finding.node_path]
        digest = hashlib.sha256(data[node.start : node.end]).hexdigest()
        key = f"{path} {finding.label} {finding.metric} {finding.observed} {digest}"
        if key in result:
            raise ValueError(f"ambiguous exception: {key}")
        result.add(key)
    return result


def parse_selection(
    files: tuple[Any, ...],
    expected: set[str],
    visit: Callable[[str, ast.Module], None] | None,
    teardown_exceptions: tuple[TeardownException, ...] = (),
) -> tuple[list[str], dict[str, object]]:
    parsed: dict[str, tuple[bytes, ast.Module]] = {}
    observed: set[str] = set()
    digest = hashlib.sha256()
    lines = _adapter("structural_catalog").physical_lines
    for f in files:
        path, data = f.entry.path, f.data
        limit = {"README.md": 120, "docs/index.md": 150}.get(path, 1000)
        if lines(data) > limit:
            raise ValueError(f"{path} exceeds {limit} physical lines")
        if not path.endswith((".py", ".pyi")):
            continue
        tree, receipt = quality.source.parse_source(path, data)
        digest.update(receipt.json_bytes())
        observed.update(_exceptions(path, data, tree, receipt))
        if visit:
            visit(path, tree)
        parsed[path] = (data, tree)
    if not parsed or observed != expected:
        raise ValueError(
            f"empty Python selection or mismatched quality exceptions: {sorted(observed ^ expected)}"
        )
    clones = _adapter("python_clones")
    inventory = clones.analyze_parsed(parsed)
    clones.enforce(inventory)
    teardown_duplicates = _adapter("teardown_guard").duplicates(
        inventory, teardown_exceptions
    )
    if teardown_duplicates:
        raise ValueError(f"duplicate local teardown runners: {teardown_duplicates}")
    return list(parsed), dict(
        ast_sha256=digest.hexdigest(),
        python_files=len(parsed),
        callables=len(inventory.records),
        resolved=len(inventory.graph.edges),
        unresolved=len(inventory.graph.unresolved),
        exceptions=len(observed),
    )


def _check_python(
    root: Path, snapshot: Any, names: list[str], shared: bool, python_only: bool
) -> dict[str, str]:
    pending: dict[str, str] = {}
    if shared:
        tracked = {f.entry.path: f.data for f in snapshot.files}
        if presets.MANIFEST not in tracked or "verified_tooling" not in {
            link.path for link in snapshot.excluded_gitlinks
        }:
            raise ValueError("unbound quality presets")
        if not python_only and "pending_native" in tomllib.loads(
            tracked[presets.MANIFEST].decode()
        ):
            raise ValueError(
                "remove pending native migration before native qualification"
            )
        pending = presets.guard(
            set(tracked) | {e.path for e in snapshot.excluded_files},
            tracked.get("pyproject.toml", b""),
            python_only=tracked if python_only else None,
        )
        with presets.configured(root) as configs:
            quality.check(root, names, verify_output=True, settings=configs)
    else:
        quality.check(root, names, verify_output=True)
    return pending


def _quality_targets(
    root: Path, shared: bool, baseline: str | None, rust_manifest: str | None
) -> set[str]:
    if shared:
        targets = {presets.MANIFEST}
        targets.update(
            name
            for name in (".clang-format", ".clang-tidy", ".clangd")
            if (root / name).exists()
        )
        if (root / "pyproject.toml").exists():
            targets.add("pyproject.toml")
    else:
        targets = {p.relative_to(root).as_posix() for p in quality.configs(root)}
    if (root / "fixture-policy.toml").exists():
        targets.add("fixture-policy.toml")
    if baseline:
        targets.add(baseline)
    if rust_manifest:
        targets.add(rust_manifest)
    return targets


def require_fixture_policy(paths: set[str], targets: set[str]) -> None:
    """Do not allow removing the fixture manifest to hide tracked fixtures."""
    if "fixture-policy.toml" not in targets and any(
        path.endswith(".fixture") for path in paths
    ):
        raise ValueError("tracked fixtures require fixture-policy.toml")


def python_scope(snapshot: Any, examined: list[str]) -> dict[str, object]:
    """Compare completed Python checks with the entire pinned tree partition."""
    paths = [item.entry.path for item in snapshot.files]
    paths.extend(item.path for item in snapshot.excluded_files)
    eligible = {path for path in paths if path.endswith((".py", ".pyi"))}
    if not eligible or len(examined) != len(eligible) or set(examined) != eligible:
        raise ValueError("incomplete Python audit coverage")
    links = len(snapshot.excluded_gitlinks)
    other = len(paths) - len(eligible)
    return dict(
        tree=snapshot.tree,
        scope="tracked-python-and-stubs",
        eligible=len(eligible),
        included=len(examined),
        excluded=other + links,
        reasons={"non_python": other, "separate_gitlink": links},
        deferred=0,
    )


def run(
    root: Path,
    *,
    links: frozenset[str] = frozenset(),
    baseline: str | None = None,
    visit: Callable[[str, ast.Module], None] | None = None,
    rust_manifest: str | None = None,
    rust_mode: str = "production",
    teardown_exceptions: tuple[TeardownException, ...] = (),
    clang_plan: Path | None = None,
    clang_plan_sha256: str | None = None,
) -> list[str]:
    root = root.resolve(strict=True)
    pins = {name: version(name) for name in _PINS}
    if pins != _PINS:
        raise ValueError(f"quality version mismatch: {pins}")
    shared = root / "verified_tooling" == presets.DONOR
    targets = _quality_targets(root, shared, baseline, rust_manifest)
    snapshot = _adapter("git_inventory").snapshot_git(
        root,
        "HEAD",
        targets=frozenset(targets),
        suffixes=SOURCE_SUFFIXES,
        excluded_gitlinks=links,
    )
    verify_generation(root, snapshot)
    require_fixture_policy({item.entry.path for item in snapshot.files}, targets)
    expected: set[str] = (
        baseline_entries((root / baseline).read_bytes()) if baseline else set()
    )
    names, counts = parse_selection(
        snapshot.files, expected, visit, teardown_exceptions
    )
    if "fixture-policy.toml" in targets:
        from . import fixture_policy

        counts["fixture_count"] = fixture_policy.validate(
            {item.entry.path: item.data for item in snapshot.files}
        )
    pending = _check_python(
        root, snapshot, names, shared, clang_plan is None and rust_manifest is None
    )
    verify_generation(root, snapshot)
    native = None
    if rust_manifest is not None:
        from . import rust

        if rust_manifest not in {f.entry.path for f in snapshot.files}:
            raise ValueError("Rust manifest outside tracked inventory")
        native = rust.run(root, rust_manifest, rust_mode)
        verify_generation(root, snapshot)
    clang = None
    if (clang_plan is None) != (clang_plan_sha256 is None):
        raise ValueError("clang plan requires an independent expected SHA-256")
    if clang_plan is not None and clang_plan_sha256 is not None:
        prefix = (__package__ or "").rpartition(".")[0]
        module = importlib.import_module(
            ".".join(filter(None, (prefix, "build_policy", "clang_tidy_quality")))
        )
        clang = module.run(
            root, snapshot.revision, links, clang_plan, clang_plan_sha256
        )
        verify_generation(root, snapshot)
    ids = [(f.entry.path, f.entry.mode, f.sha256) for f in snapshot.files]
    print(
        json.dumps(
            dict(
                schema="vt-quality-v2",
                audit=python_scope(snapshot, names),
                revision=snapshot.revision,
                tools=pins,
                pending_native=pending,
                rust=native,
                clang=clang,
                excluded_gitlinks={e.path: e.oid for e in snapshot.excluded_gitlinks},
                selected=len(ids),
                inventory_sha256=hashlib.sha256(json.dumps(ids).encode()).hexdigest(),
                **counts,
            ),
            sort_keys=True,
        )
    )
    return names


def main() -> None:
    parser = argparse.ArgumentParser(prog="vt-quality", description=__doc__)
    parser.add_argument("--baseline")
    parser.add_argument("--gitlink", action="append", default=[])
    parser.add_argument("--rust-manifest")
    parser.add_argument("--clang-plan", type=Path)
    parser.add_argument("--clang-plan-sha256")
    parser.add_argument(
        "--rust-mode", choices=("adapter", "production"), default="production"
    )
    args = parser.parse_args()
    run(
        Path.cwd(),
        links=frozenset(args.gitlink),
        baseline=args.baseline,
        rust_manifest=args.rust_manifest,
        rust_mode=args.rust_mode,
        clang_plan=args.clang_plan,
        clang_plan_sha256=args.clang_plan_sha256,
    )
