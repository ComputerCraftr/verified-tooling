# SPDX-License-Identifier: BSD-3-Clause
"""Build one disjoint focused Cargo plan from a checked workspace.

These jobs use native Cargo with one library target and the default features.
The caller provides the process owner for streaming and per-filter pass checks.
"""

from collections.abc import Callable
import hashlib
import importlib
import json
import os
from pathlib import Path
import platform
import sys
from .libtest import verify_focused_plan
from .plan import Identity, Outcome, Step, execute

_prefix = (__package__ or "").rpartition(".")[0]
inventory = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)


def _git(root: Path, *args: str) -> str:
    text: str = process.check_output(
        ["git", "--no-replace-objects", *args], cwd=root, text=True, timeout=30
    )
    return text.rstrip("\n")


def _clean(root: Path, revision: str) -> None:
    if _git(root, "rev-parse", "HEAD") != revision or _git(
        root,
        "status",
        "--porcelain=v1",
        "--untracked-files=normal",
        "--ignore-submodules=none",
    ):
        raise ValueError(f"focused CI requires a clean checkout at {revision}")


def _tools() -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = [("python", sys.version)]
    for name in ("cargo", "rustc"):
        version: str = process.check_output([name, "-vV"], text=True, timeout=30)
        pairs.append((name, version.strip()))
    return tuple(pairs)


def _env_digest() -> str:
    return hashlib.sha256(
        json.dumps(dict(os.environ), sort_keys=True).encode()
    ).hexdigest()


def _identity(root: Path, links: frozenset[str], release: bool) -> Identity:
    source = inventory.snapshot_git(
        root,
        "HEAD",
        targets=frozenset({"Cargo.toml", "Cargo.lock"}),
        excluded_gitlinks=links,
    )
    pins = tuple((item.path, item.oid) for item in source.excluded_gitlinks)
    if frozenset(name for name, _ in pins) != links:
        raise ValueError("expected pinned dependencies")
    _clean(root, source.revision)
    for name, oid in pins:
        dependency = (root / name).resolve(strict=True)
        if (
            not dependency.is_relative_to(root)
            or Path(_git(dependency, "rev-parse", "--show-toplevel")).resolve()
            != dependency
        ):
            raise ValueError("dependency is not a checkout")
        _clean(dependency, oid)
    tools = _tools()
    host = next(
        (
            line.removeprefix("host: ")
            for line in dict(tools)["rustc"].splitlines()
            if line.startswith("host: ")
        ),
        "",
    )
    return Identity(
        source.revision,
        _git(root, "rev-parse", source.revision + "^{tree}"),
        pins,
        sys.platform,
        platform.release(),
        platform.machine(),
        os.environ.get("CARGO_BUILD_TARGET", host),
        tools,
        "release" if release else "test",
        ("default",),
        "lib",
        None,
        str(root),
        _env_digest(),
    )


def run_focused(
    commands: list[list[str]],
    *,
    links: frozenset[str],
    run: Callable[[list[str]], object],
) -> tuple[Outcome, ...]:
    """Validate the compiled inventory before running any selected test."""
    root = Path.cwd().resolve()
    if not commands:
        raise ValueError("empty focused plan")
    base = ["cargo", "test", "--locked", "--lib"]
    release = "--release" in commands[0]
    if release:
        base.append("--release")
    for cmd in commands:
        if cmd[: cmd.index("--") - 1] != base:
            raise ValueError("unsupported focused build")
    identity = _identity(root, links, release)
    verify_focused_plan(commands, capture=process.check_output)
    steps = [
        Step(cmd[cmd.index("--") - 1], identity, tuple(cmd), share="test")
        for cmd in commands
    ]

    def invoke(step: Step) -> int:
        if _env_digest() != identity.environment_digest or Path.cwd().resolve() != root:
            raise ValueError("execution context changed")
        result = run(list(step.argv))
        status: object = getattr(result, "returncode", None)
        if type(status) is not int:
            raise ValueError("missing child status")
        return status

    outcomes = execute(steps, invoke)
    _clean(root, identity.revision)
    if any(result.status != "passed" for result in outcomes):
        raise RuntimeError("focused test failed")
    return outcomes
