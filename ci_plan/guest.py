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


checkout = importlib.import_module(
    f"{_prefix}.git_support.checkout" if _prefix else "git_support.checkout"
)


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
        or checkout.git_bytes(root, "rev-parse", "HEAD^{tree}").strip().decode("ascii")
        != identity.tree
    ):
        raise ValueError("checkout revision or tree mismatch")
    if (
        tuple((entry.path, entry.oid) for entry in source.excluded_gitlinks)
        != identity.links
    ):
        raise ValueError("checkout gitlinks mismatch")
    checkout.require_clean(root, identity.revision)
    for name, oid in identity.links:
        child = (root / name).resolve(strict=True)
        if not child.is_relative_to(root):
            raise ValueError("gitlink is not an independent checkout")
        checkout.require_clean(child, oid)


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
        checkout.git_bytes(root, "rev-parse", "HEAD^{tree}").strip().decode("ascii"),
        tuple((item.path, item.oid) for item in source.excluded_gitlinks),
        sys.platform,
        platform.release(),
        platform.machine(),
        "source-stage",
        (("git", checkout.git_bytes(root, "--version").decode().strip()),),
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


def _stage_revision(source: Path, destination: Path, revision: str) -> None:
    """Transfer only the selected commit, without tags, local refs or a remote."""
    algorithm = {40: "sha1", 64: "sha256"}[len(revision)]
    destination.mkdir(parents=True, exist_ok=True)
    commands = (
        ["init", "--quiet", "--object-format=" + algorithm],
        [
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            "--no-auto-maintenance",
            "--no-write-fetch-head",
            "--no-recurse-submodules",
            "--",
            str(source),
            revision,
        ],
        ["checkout", "--quiet", "--detach", revision],
    )
    for command in commands:
        process.run(
            ["git", "--no-replace-objects", *command],
            cwd=destination,
            env=checkout.git_environment(),
            check=True,
            timeout=120,
        )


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
        _stage_revision(source, staged, identity.revision)
        for name, oid in identity.links:
            _stage_revision(source / name, staged / name, oid)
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
