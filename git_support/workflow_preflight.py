# SPDX-License-Identifier: BSD-3-Clause
"""Bind a reusable workflow, checked-out gitlink and tracked plan before CI work.

The caller must authenticate the supplied caller commit and expected plan hash.
This is a point-in-time check; the caller must keep both checkouts immutable while
using the result. The caller's github.sha identifies the caller, not the callee.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from collections.abc import Callable
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, cast

import yaml

process = importlib.import_module(
    ".".join(
        filter(None, ((__package__ or "").rpartition(".")[0], "process.python_process"))
    )
)
inventory: Any = importlib.import_module(
    ".".join(
        filter(
            None, ((__package__ or "").rpartition(".")[0], "source_ast.git_inventory")
        )
    )
)


@dataclass(frozen=True)
class Authority:
    caller_commit: str
    tooling_commit: str
    workflow_path: str
    workflow_sha256: str
    plan_path: str
    plan_sha256: str
    job: str


def _path(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or str(path) != value
        or any(p in {".", ".."} for p in path.parts)
    ):
        raise ValueError("expected a normalized relative path")
    return value


def _git(root: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    return cast(
        bytes, process.check_output(["git", *args], cwd=root, env=env, timeout=20)
    )


def _clean_at(root: Path, commit: str) -> None:
    if (
        Path(_git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve()
        != root.resolve()
    ):
        raise ValueError("checkout root mismatch")
    if _git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip() != commit:
        raise ValueError("checkout commit mismatch")
    if _git(
        root,
        "status",
        "--porcelain=v1",
        "--untracked-files=normal",
        "--ignore-submodules=none",
    ):
        raise ValueError("dirty or untracked checkout")


def _checkout_bytes(root: Path, path: str, data: bytes) -> None:
    actual = root / path
    if (
        actual.resolve(strict=True) != actual
        or actual.stat().st_size != len(data)
        or actual.read_bytes() != data
    ):
        raise ValueError("checkout file differs from tracked object")


def _workflow_uses(data: bytes, job: str) -> str:
    # Compose the safe loader's nodes and reject aliases and duplicate keys before
    # loading. No custom tags or arbitrary Python objects are constructed.
    compose = cast(Callable[..., object], yaml.compose)
    try:
        node = compose(data, Loader=yaml.SafeLoader)
    except RecursionError as error:
        raise ValueError("YAML nesting exceeds parser limit") from error
    seen: set[int] = set()
    pending = [node]
    while pending:
        value = pending.pop()
        if id(value) in seen:
            raise ValueError("YAML aliases are not permitted")
        seen.add(id(value))
        if isinstance(value, yaml.MappingNode):
            keys: set[str] = set()
            for key, child in value.value:
                if (
                    not isinstance(key, yaml.ScalarNode)
                    or key.value == "<<"
                    or key.tag == "tag:yaml.org,2002:merge"
                    or key.value in keys
                ):
                    raise ValueError("invalid or duplicate YAML key")
                keys.add(key.value)
                pending.append(child)
        elif isinstance(value, yaml.SequenceNode):
            for child in value.value:
                pending.append(child)
        elif not isinstance(value, yaml.ScalarNode):
            raise ValueError("invalid YAML node")
    try:
        document: object = yaml.safe_load(data)
    except RecursionError as error:
        raise ValueError("YAML nesting exceeds parser limit") from error
    if not isinstance(document, dict):
        raise ValueError("workflow lacks jobs")
    fields = cast(dict[str, object], document)
    if not isinstance(fields.get("jobs"), dict):
        raise ValueError("workflow lacks jobs")
    jobs = cast(dict[str, object], fields["jobs"])
    selected = jobs.get(job)
    if not isinstance(selected, dict):
        raise ValueError("job is not a literal reusable workflow")
    selected_fields = cast(dict[str, object], selected)
    uses = selected_fields.get("uses")
    if not isinstance(uses, str):
        raise ValueError("job is not a literal reusable workflow")
    return uses


def verify(
    root: Path,
    *,
    caller_commit: str,
    workflow_path: str,
    job: str,
    plan_path: str,
    plan_sha256: str,
) -> Authority:
    """Check exact clean Git checkouts and bind selected workflow and plan bytes."""
    if (
        re.fullmatch(r"[0-9a-f]{40}", caller_commit) is None
        or re.fullmatch(r"[0-9a-f]{64}", plan_sha256) is None
    ):
        raise ValueError("expected full caller SHA-1 and plan SHA-256")
    workflow_path, plan_path = _path(workflow_path), _path(plan_path)
    if (
        not workflow_path.startswith(".github/workflows/")
        or not job
        or workflow_path == plan_path
    ):
        raise ValueError("invalid workflow or job")
    root = root.resolve(strict=True)
    _clean_at(root, caller_commit)
    if any(
        key.startswith("GIT_")
        and key not in {"GIT_NO_REPLACE_OBJECTS", "GIT_TERMINAL_PROMPT", "GIT_PAGER"}
        for key in os.environ
    ):
        raise ValueError("Git environment overrides are unsupported")
    snapshot = inventory.snapshot_git(
        root,
        caller_commit,
        targets=frozenset({workflow_path, plan_path}),
        excluded_gitlinks=frozenset({"verified_tooling"}),
        max_object_bytes=1048576,
        max_total_bytes=2097152,
    )
    if snapshot.revision != caller_commit or len(snapshot.excluded_gitlinks) != 1:
        raise ValueError("caller snapshot mismatch")
    tooling_commit: str = snapshot.excluded_gitlinks[0].oid
    files: dict[str, bytes] = {item.entry.path: item.data for item in snapshot.files}
    if set(files) != {workflow_path, plan_path}:
        raise ValueError("snapshot targets mismatch")
    tooling = root / "verified_tooling"
    if tooling.is_symlink() or not tooling.is_dir():
        raise ValueError("missing or symlinked tooling checkout")
    _clean_at(tooling, tooling_commit)
    workflow, plan = files[workflow_path], files[plan_path]
    _checkout_bytes(root, workflow_path, workflow)
    _checkout_bytes(root, plan_path, plan)
    if hashlib.sha256(plan).hexdigest() != plan_sha256:
        raise ValueError("plan digest mismatch")
    uses = _workflow_uses(workflow, job)
    prefix = "ComputerCraftr/verified-tooling/.github/workflows/"
    name, separator, revision = uses.removeprefix(prefix).partition("@")
    if (
        not uses.startswith(prefix)
        or not separator
        or not name
        or "/" in name
        or revision != tooling_commit
    ):
        raise ValueError("reusable workflow does not match tooling gitlink")
    # Recheck after reading the immutable objects; concurrent mutation fails closed.
    _clean_at(tooling, tooling_commit)
    _clean_at(root, caller_commit)
    return Authority(
        caller_commit,
        tooling_commit,
        workflow_path,
        hashlib.sha256(workflow).hexdigest(),
        plan_path,
        plan_sha256,
        job,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--caller-commit", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    from dataclasses import asdict

    print(
        json.dumps(
            asdict(
                verify(
                    args.root,
                    caller_commit=args.caller_commit,
                    workflow_path=args.workflow,
                    job=args.job,
                    plan_path=args.plan,
                    plan_sha256=args.plan_sha256,
                )
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
