# SPDX-License-Identifier: BSD-3-Clause
"""Conservative Git-diff scope hints; declarations are not dependency proofs."""

from __future__ import annotations

from dataclasses import dataclass
import importlib
import hashlib
import json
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
    excluded_gitlinks: frozenset[str] = frozenset({"verified_tooling"})
    extra_readmes: frozenset[str] = frozenset()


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


def _docs(path: str, policy: ScopePolicy) -> bool:
    if path.endswith("/README.md") and path in policy.extra_readmes:
        return True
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


def _valid_oid(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{40}", value) and value.strip("0"))


def _verify_documentation(
    root: Path,
    candidate: str,
    changes: list[tuple[str, str, str]],
    excluded_gitlinks: frozenset[str],
) -> None:
    present = frozenset(path for path, _, mode in changes if mode != "000000")
    if present:
        source = inventory.snapshot_git(
            root,
            candidate,
            targets=present,
            excluded_gitlinks=excluded_gitlinks,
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


def _select_owned(
    policy: ScopePolicy, changes: list[tuple[str, str, str]]
) -> Selection:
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


def _select_changes(
    root: Path, candidate: str, policy: ScopePolicy, changes: list[tuple[str, str, str]]
) -> Selection:
    if not changes:
        return _full(policy, "empty diff")
    if any(_global(path) for path, _, _ in changes):
        return _full(policy, "global input changed")
    if policy.documentation and all(_docs(path, policy) for path, _, _ in changes):
        if any("100755" in (old, new) for _, old, new in changes):
            return _full(policy, "executable documentation")
        _verify_documentation(root, candidate, changes, policy.excluded_gitlinks)
        return Selection(
            "docs", "supported UTF-8 documentation only", (), policy.platforms
        )
    return _select_owned(policy, changes)


def select(root: Path, base: str, candidate: str, policy: ScopePolicy) -> Selection:
    """Return hints on authenticated commits; all ambiguity retains full work."""
    if not _valid_oid(base) or not _valid_oid(candidate):
        return _full(policy, "missing or invalid revision")
    try:
        return _select_changes(root, candidate, policy, _changes(root, base, candidate))
    except (OSError, ValueError, UnicodeError, TimeoutError, process.SubprocessError):
        return _full(policy, "unavailable or invalid diff")


@dataclass(frozen=True)
class ScopedCommit:
    """Authenticated declaration and derived scoped obligations, not a release."""

    base: str
    candidate: str
    policy_sha256: str
    selection: Selection
    targets: tuple[str, ...]


def _unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate scope declaration field")
    return result


def _declaration(
    raw: bytes,
) -> tuple[ScopePolicy, tuple[str, ...], tuple[str, ...], dict[str, tuple[str, ...]]]:
    document: object = json.loads(raw, object_pairs_hook=_unique_json)
    if not isinstance(document, dict):
        raise ValueError("invalid scope declaration")
    obj = cast(dict[str, object], document)
    if set(obj) != {"scope", "full_on", "targets", "critical_domains"}:
        raise ValueError("invalid scope declaration fields")
    policy = parse_policy(obj["scope"])
    full_on = obj["full_on"]
    targets = obj["targets"]
    if not isinstance(full_on, list) or not full_on or not isinstance(targets, dict):
        raise ValueError("missing safety boundaries or targets")
    boundaries = tuple(_path(x) for x in cast(list[object], full_on))
    if len(boundaries) != len(set(boundaries)):
        raise ValueError("duplicate full-work boundary")
    target_map = cast(dict[str, object], targets)
    domains = {domain for _, domain in policy.owners}
    if set(target_map) != domains or not domains:
        raise ValueError("target domains do not match owners")
    critical_value = obj["critical_domains"]
    if not isinstance(critical_value, list):
        raise ValueError("invalid critical domains")
    critical = tuple(_domain(x) for x in cast(list[object], critical_value))
    if len(set(critical)) != len(critical) or not set(critical) <= domains:
        raise ValueError("unknown or duplicate critical domain")
    by_domain: dict[str, tuple[str, ...]] = {}
    for domain, value in target_map.items():
        if not isinstance(value, list):
            raise ValueError("invalid target declaration")
        names = tuple(_domain(x) for x in cast(list[object], value))
        if not names or len(names) != len(set(names)) or len(names) > 128:
            raise ValueError("missing or duplicate target")
        by_domain[domain] = names
    return policy, boundaries, critical, by_domain


def _guarded_selection(
    root: Path,
    candidate: str,
    policy: ScopePolicy,
    changes: list[tuple[str, str, str]],
    boundaries: tuple[str, ...],
    path: str,
    critical: tuple[str, ...],
) -> Selection:
    if any(
        name == boundary or (boundary.endswith("/") and name.startswith(boundary))
        for name, _, _ in changes
        for boundary in (*boundaries, path)
    ) or any(
        any(
            part.lower().split(".")[0] in {"abi", "safety", "security"}
            for part in PurePosixPath(name).parts
        )
        for name, _, _ in changes
    ):
        selection = _full(policy, "safety or scope declaration changed")
    else:
        try:
            selection = _select_changes(root, candidate, policy, changes)
        except (
            OSError,
            ValueError,
            UnicodeError,
            TimeoutError,
            process.SubprocessError,
        ):
            selection = _full(policy, "unavailable or invalid diff")
        if set(selection.affected) & set(critical):
            selection = _full(policy, "critical dependency affected")
    return selection


def select_commit(
    root: Path,
    base: str,
    candidate: str,
    *,
    policy_path: str,
    policy_sha256: str,
    excluded_gitlinks: frozenset[str],
) -> ScopedCommit:
    """Derive scoped work from caller-authorized tree bytes and dependency claims.

    The caller authenticates the candidate and supplies a complete conservative
    ownership/dependency declaration; this does not prove those claims. Full
    release qualification and actual job execution are separate obligations.
    """
    if not _valid_oid(base) or not _valid_oid(candidate):
        raise ValueError("expected exact base and candidate commit IDs")
    path = _path(policy_path)
    if path.endswith("/") or re.fullmatch(r"[0-9a-f]{64}", policy_sha256) is None:
        raise ValueError("invalid source-bound scope authority")
    source = inventory.snapshot_git(
        root,
        candidate,
        targets=frozenset({path}),
        excluded_gitlinks=excluded_gitlinks,
        max_object_bytes=1048576,
        max_total_bytes=1048576,
    )
    if source.revision != candidate or len(source.files) != 1:
        raise ValueError("scope declaration missing from candidate")
    raw = source.files[0].data
    if hashlib.sha256(raw).hexdigest() != policy_sha256:
        raise ValueError("scope declaration digest mismatch")
    policy, boundaries, critical, by_domain = _declaration(raw)
    try:
        changes = _changes(root, base, candidate)
    except (OSError, ValueError, UnicodeError, TimeoutError, process.SubprocessError):
        return ScopedCommit(
            base, candidate, policy_sha256, _full(policy, "invalid diff"), ()
        )
    selection = _guarded_selection(
        root, candidate, policy, changes, boundaries, path, critical
    )
    if not set(selection.affected) <= by_domain.keys():
        raise ValueError("unknown affected domain")
    jobs = tuple(
        sorted({job for domain in selection.affected for job in by_domain[domain]})
    )
    if selection.mode == "scoped" and not jobs:
        raise ValueError("scoped selection has no targets")
    return ScopedCommit(base, candidate, policy_sha256, selection, jobs)


def validate_scoped_results(
    selection: ScopedCommit,
    results: tuple[tuple[str, str], ...],
) -> None:
    """Check caller-authenticated results for exactly the selected scoped jobs."""
    if selection.selection.mode != "scoped" or not selection.targets:
        raise ValueError("not a nonempty scoped qualification")
    found = dict(results)
    if (
        len(found) != len(results)
        or set(found) != set(selection.targets)
        or any(status != "success" for status in found.values())
    ):
        raise ValueError("missing, unexpected or unsuccessful scoped result")
