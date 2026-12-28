# SPDX-License-Identifier: BSD-3-Clause
"""Conservative Git-diff scope hints; declarations are not dependency proofs."""

from __future__ import annotations

from dataclasses import dataclass
import importlib
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import Any, Literal, cast

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
snapshot: Any = importlib.import_module(
    f"{_prefix}.git_support.git_snapshot" if _prefix else "git_support.git_snapshot"
)
inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)


@dataclass(frozen=True)
class ScopePolicy:
    documentation: bool
    owners: tuple[tuple[str, str], ...]
    dependencies: tuple[tuple[str, str], ...]
    platforms: tuple[str, ...]


@dataclass(frozen=True)
class Selection:
    mode: Literal["full", "scoped", "docs"]
    reason: str
    affected: tuple[str, ...]
    platforms: tuple[str, ...]


def _text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or not value.isascii()
    ):
        raise ValueError("expected bounded ASCII identifier")
    return value


def _path(value: object) -> str:
    text = _text(value)
    raw = text.removesuffix("/")
    parsed = PurePosixPath(raw)
    if (
        not raw
        or parsed.is_absolute()
        or str(parsed) != raw
        or any(part in {".", ".."} for part in parsed.parts)
    ):
        raise ValueError("invalid ownership path")
    return text


def _domain(value: object) -> str:
    result = _text(value)
    if any(not (c.isalnum() or c in "_-") for c in result):
        raise ValueError("invalid domain")
    return result


def parse_policy(value: object) -> ScopePolicy:
    if not isinstance(value, dict):
        raise ValueError("scope policy must be an object")
    obj = cast(dict[str, object], value)
    if (
        set(obj) != {"documentation", "owners", "dependencies", "platforms"}
        or type(obj["documentation"]) is not bool
    ):
        raise ValueError("invalid scope policy fields")
    owner_value, dep_value, platform_value = (
        obj["owners"],
        obj["dependencies"],
        obj["platforms"],
    )
    if not all(
        isinstance(item, list) for item in (owner_value, dep_value, platform_value)
    ):
        raise ValueError("scope entries must be lists")
    owner_items, dep_items, platform_items = (
        cast(list[object], item) for item in (owner_value, dep_value, platform_value)
    )
    if (
        len(owner_items) > 256
        or len(dep_items) > 1024
        or not 1 <= len(platform_items) <= 16
    ):
        raise ValueError("scope policy exceeds limits")
    owners: list[tuple[str, str]] = []
    for item in owner_items:
        if not isinstance(item, dict):
            raise ValueError("invalid owner")
        owner = cast(dict[str, object], item)
        if set(owner) != {"path", "domain"}:
            raise ValueError("invalid owner")
        owners.append((_path(owner["path"]), _domain(owner["domain"])))
    if len({path for path, _ in owners}) != len(owners):
        raise ValueError("duplicate ownership path")
    domains = {domain for _, domain in owners}
    edges: list[tuple[str, str]] = []
    for item in dep_items:
        if not isinstance(item, dict):
            raise ValueError("invalid dependency")
        edge = cast(dict[str, object], item)
        if set(edge) != {"consumer", "dependency"}:
            raise ValueError("invalid dependency")
        pair = (_domain(edge["consumer"]), _domain(edge["dependency"]))
        if not set(pair) <= domains or pair in edges:
            raise ValueError("unknown or duplicate dependency")
        edges.append(pair)
    platforms = tuple(_domain(item) for item in platform_items)
    if len(set(platforms)) != len(platforms):
        raise ValueError("duplicate platform obligation")
    return ScopePolicy(obj["documentation"], tuple(owners), tuple(edges), platforms)


def _full(policy: ScopePolicy, reason: str) -> Selection:
    return Selection("full", reason, (), policy.platforms)


def _docs(path: str) -> bool:
    return path == "README.md" or (path.startswith("docs/") and path.endswith(".md"))


def _global(path: str) -> bool:
    return (
        path.startswith((".github/", ".cargo/"))
        or path
        in {
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain",
            "rust-toolchain.toml",
            "verified_tooling",
            "src/lib.rs",
            "src/main.rs",
        }
        or path.endswith(("/Cargo.toml", "/Cargo.lock", "/build.rs"))
        or path == "build.rs"
    )


def _changes(root: Path, base: str, candidate: str) -> list[tuple[str, str, str]]:
    # The existing bounded object reader authenticates the exact commit IDs.
    snapshot.read_objects(
        root,
        [base, candidate],
        "commit",
        max_object_bytes=1048576,
        max_total_bytes=2097152,
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    ancestor = process.run(
        ["git", "--no-replace-objects", "merge-base", "--is-ancestor", base, candidate],
        cwd=root,
        env=env,
        capture_output=True,
        timeout=30,
    )
    if ancestor.returncode != 0:
        raise ValueError("base is not an available ancestor")
    with tempfile.TemporaryFile() as output:
        result = process.run(
            [
                "git",
                "--no-replace-objects",
                "diff-tree",
                "-r",
                "--raw",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                base,
                candidate,
            ],
            cwd=root,
            env=env,
            stdout=output,
            stderr=process.PIPE,
            timeout=30,
        )
        output.seek(0)
        data: bytes = output.read(4 * 1024 * 1024 + 1)
    if (
        result.returncode != 0
        or len(data) > 4 * 1024 * 1024
        or (data and not data.endswith(b"\0"))
    ):
        raise ValueError("invalid or oversized diff")
    parts = data[:-1].split(b"\0") if data else []
    if len(parts) % 2 or len(parts) // 2 > 4096:
        raise ValueError("invalid or excessive diff entries")
    changes: list[tuple[str, str, str]] = []
    for position in range(0, len(parts), 2):
        fields = parts[position].split(b" ")
        if len(fields) != 5 or not fields[0].startswith(b":"):
            raise ValueError("invalid raw diff")
        old_mode, new_mode = fields[0][1:].decode("ascii"), fields[1].decode("ascii")
        status = fields[4].decode("ascii")
        path = _path(parts[position + 1].decode("utf-8"))
        if (
            path.endswith("/")
            or status not in {"A", "D", "M"}
            or old_mode not in {"000000", "100644", "100755"}
            or new_mode not in {"000000", "100644", "100755"}
        ):
            raise ValueError("unsupported diff entry")
        changes.append((path, old_mode, new_mode))
    if len({path for path, _, _ in changes}) != len(changes):
        raise ValueError("duplicate diff path")
    return changes


def select(root: Path, base: str, candidate: str, policy: ScopePolicy) -> Selection:
    """Return hints on authenticated commits; all ambiguity retains full work."""
    if not all(
        re.fullmatch(r"[0-9a-f]{40}", value) and value.strip("0")
        for value in (base, candidate)
    ):
        return _full(policy, "missing or invalid revision")
    try:
        changes = _changes(root, base, candidate)
        if not changes:
            return _full(policy, "empty diff")
        if any(_global(path) for path, _, _ in changes):
            return _full(policy, "global input changed")
        if policy.documentation and all(_docs(path) for path, _, _ in changes):
            present = frozenset(path for path, _, mode in changes if mode != "000000")
            if present:
                source = inventory.snapshot_git(
                    root,
                    candidate,
                    targets=present,
                    excluded_gitlinks=frozenset({"verified_tooling"}),
                    max_object_bytes=1048576,
                    max_total_bytes=4194304,
                )
                for item in source.files:
                    item.data.decode("utf-8")
                    if b"\0" in item.data:
                        raise ValueError("binary documentation")
                    actual = root / item.entry.path
                    if (
                        actual.resolve(strict=True) != actual
                        or actual.read_bytes() != item.data
                    ):
                        raise ValueError("documentation checkout changed")
            return Selection(
                "docs", "supported UTF-8 documentation only", (), policy.platforms
            )
        affected: set[str] = set()
        for path, _, _ in changes:
            matches = {
                domain
                for prefix, domain in policy.owners
                if path == prefix or (prefix.endswith("/") and path.startswith(prefix))
            }
            if not matches:
                return _full(policy, "unowned input changed")
            affected.update(matches)
        while True:
            expanded = affected | {
                consumer
                for consumer, dependency in policy.dependencies
                if dependency in affected
            }
            if expanded == affected:
                break
            affected = expanded
        return Selection(
            "scoped",
            "declared reverse dependency closure",
            tuple(sorted(affected)),
            policy.platforms,
        )
    except (OSError, ValueError, UnicodeError, TimeoutError, process.SubprocessError):
        return _full(policy, "unavailable or invalid diff")
