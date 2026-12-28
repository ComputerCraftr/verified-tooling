# SPDX-License-Identifier: BSD-3-Clause
"""Authenticate and stage guest checkouts; use the shared CI DAG executor."""

from collections.abc import Sequence
from pathlib import Path
import importlib
import hashlib
import json
import platform
import sys
import os
import tempfile

from .plan import Identity, Step, schedule

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
inventory = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)


def _environment() -> dict[str, str]:
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    return env


def _git(root: Path, *args: str) -> bytes:
    result: bytes = process.check_output(
        ["git", "--no-replace-objects", *args], cwd=root, env=_environment(), timeout=30
    )
    return result


def _clean(root: Path, revision: str) -> None:
    if (
        _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
        != revision
    ):
        raise ValueError("checkout revision mismatch")
    if _git(
        root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ):
        raise ValueError("checkout has changes")
    flags = _git(root, "ls-files", "-v", "-z")
    if any(not item.startswith(b"H ") for item in flags.split(b"\0") if item):
        raise ValueError("checkout has hidden index entries")


def authenticate_checkout(root: Path, identity: Identity) -> None:
    """Require the pinned commit, tree and clean initialized gitlinks."""
    root = root.resolve(strict=True)
    source = inventory.snapshot_git(
        root,
        "HEAD",
        suffixes=(".guest-no-source-selection",),
        excluded_gitlinks=frozenset(name for name, _ in identity.links),
    )
    if (
        source.revision != identity.revision
        or _git(root, "rev-parse", "HEAD^{tree}").strip().decode("ascii")
        != identity.tree
    ):
        raise ValueError("checkout revision or tree mismatch")
    if (
        tuple((entry.path, entry.oid) for entry in source.excluded_gitlinks)
        != identity.links
    ):
        raise ValueError("checkout gitlinks mismatch")
    _clean(root, identity.revision)
    for name, oid in identity.links:
        child = (root / name).resolve(strict=True)
        if (
            not child.is_relative_to(root)
            or Path(
                os.fsdecode(_git(child, "rev-parse", "--show-toplevel").strip())
            ).resolve()
            != child
        ):
            raise ValueError("gitlink is not an independent checkout")
        _clean(child, oid)


def source_identity(
    root: Path, expected_revision: str, links: frozenset[str]
) -> Identity:
    """Bind source authority to the caller's externally authenticated commit."""
    root = root.resolve(strict=True)
    source = inventory.snapshot_git(
        root, "HEAD", suffixes=(".guest-no-source-selection",), excluded_gitlinks=links
    )
    if source.revision != expected_revision:
        raise ValueError("checkout differs from caller revision")
    identity = Identity(
        source.revision,
        _git(root, "rev-parse", "HEAD^{tree}").strip().decode("ascii"),
        tuple((item.path, item.oid) for item in source.excluded_gitlinks),
        sys.platform,
        platform.release(),
        platform.machine(),
        "source-stage",
        (("git", _git(root, "--version").decode().strip()),),
        "source",
        (),
        "checkout",
        None,
        str(root),
        hashlib.sha256(
            json.dumps(dict(os.environ), sort_keys=True).encode()
        ).hexdigest(),
    )
    authenticate_checkout(root, identity)
    return identity


def stage_checkout(source: Path, destination: Path, identity: Identity) -> None:
    """Clone tracked source and gitlinks only, then verify before publication.

    The caller must own the destination parent exclusively during publication.
    """
    source = source.resolve(strict=True)
    parent = destination.parent.resolve(strict=True)
    destination = parent / destination.name
    if (
        destination.exists()
        or destination.is_symlink()
        or destination.is_relative_to(source)
    ):
        raise ValueError("invalid staging destination")
    authenticate_checkout(source, identity)
    with tempfile.TemporaryDirectory(prefix=".guest-source-", dir=parent) as temp:
        staged = Path(temp) / "checkout"
        process.run(
            [
                "git",
                "clone",
                "--quiet",
                "--no-local",
                "--no-checkout",
                "--",
                str(source),
                str(staged),
            ],
            check=True,
            env=_environment(),
            timeout=120,
        )
        process.run(
            [
                "git",
                "-C",
                str(staged),
                "checkout",
                "--quiet",
                "--detach",
                identity.revision,
            ],
            check=True,
            env=_environment(),
            timeout=120,
        )
        for name, oid in identity.links:
            child = staged / name
            child.parent.mkdir(parents=True, exist_ok=True)
            if child.is_dir() and not any(child.iterdir()):
                child.rmdir()
            process.run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--no-local",
                    "--no-checkout",
                    "--",
                    str(source / name),
                    str(child),
                ],
                check=True,
                env=_environment(),
                timeout=120,
            )
            process.run(
                ["git", "-C", str(child), "checkout", "--quiet", "--detach", oid],
                check=True,
                env=_environment(),
                timeout=120,
            )
        for checkout in (staged, *(staged / name for name, _ in identity.links)):
            process.run(
                ["git", "-C", str(checkout), "remote", "remove", "origin"],
                check=True,
                env=_environment(),
                timeout=30,
            )
        authenticate_checkout(staged, identity)
        authenticate_checkout(source, identity)
        if destination.exists() or destination.is_symlink():
            raise ValueError("staging destination appeared")
        staged.rename(destination)


def guest_steps(
    identity: Identity,
    stage: tuple[str, ...],
    restore: tuple[str, ...] | None,
    checks: Sequence[tuple[str, tuple[str, ...]]],
    publish: tuple[str, ...] | None,
) -> tuple[Step, ...]:
    """Construct a fail-closed versioned guest DAG, with no cross-run reuse."""
    if not checks:
        raise ValueError("guest plan requires checks")
    steps = [Step("stage", identity, stage)]
    prerequisite = "stage"
    if restore is not None:
        steps.append(Step("restore", identity, restore, (prerequisite,)))
        prerequisite = "restore"
    for name, argv in checks:
        steps.append(Step(name, identity, argv, (prerequisite,)))
    if publish is not None:
        steps.append(
            Step("publish", identity, publish, tuple(name for name, _ in checks))
        )
    return schedule(steps)
