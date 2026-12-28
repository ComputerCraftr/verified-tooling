# SPDX-License-Identifier: BSD-3-Clause
"""Bounded-scope staging and execution for controlled Cargo observations.

The owner must exclusively reserve private scratch and enforce a disk budget.
This is not a sandbox for build scripts or an isolated dependency supply chain.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import os
from pathlib import Path

from . import cargo_events, cargo_producer
from .cargo_producer import environment_identity, file_identity

_prefix = (__package__ or "").rpartition(".")[0]
guest = importlib.import_module(
    f"{_prefix}.ci_plan.guest" if _prefix else "ci_plan.guest"
)
process_group = importlib.import_module(
    f"{_prefix}.process.process_group" if _prefix else "process.process_group"
)


@dataclass(frozen=True)
class BuildObservation:
    source: Path
    staged: Path
    revision: str
    links: frozenset[str]
    context: cargo_producer.Context
    events: str


def build_in_private_checkout(
    source: Path,
    revision: str,
    links: frozenset[str],
    scratch: Path,
    cargo: Path,
    binary: str,
    environment: tuple[tuple[str, str], ...],
    context_for_build: Callable[[Path, tuple[str, ...]], cargo_producer.Context],
    *,
    timeout: float,
    max_log_bytes: int,
) -> BuildObservation:
    """Stage a clean committed checkout and run one locked offline bin build.

    The caller owns scratch, captures complete dependencies/toolchain and supplies
    the same sorted environment to emission. Cargo's JSON is not yet a receipt;
    the caller must verify it and bind the emission using the producer contract.
    """
    environment_identity(environment)
    source = source.resolve(strict=True)
    scratch = scratch.resolve(strict=True)
    if not cargo.is_absolute() or cargo.name not in ("cargo", "cargo.exe"):
        raise ValueError("Cargo must be an absolute cargo executable path")
    cargo_target = cargo.resolve(strict=True)
    if not scratch.is_dir() or any(scratch.iterdir()) or scratch.is_relative_to(source):
        raise ValueError("scratch must be a separate empty directory")
    if os.name == "posix" and scratch.stat().st_mode & 0o077:
        raise ValueError("scratch directory must be private")
    if not binary or not all(
        c.isascii() and (c.isalnum() or c in "_-") for c in binary
    ):
        raise ValueError("invalid binary name")
    if type(max_log_bytes) is not int or max_log_bytes <= 0:
        raise ValueError("invalid Cargo log bound")
    identity = guest.source_identity(source, revision, links)
    staged = scratch / "source"
    guest.stage_checkout(source, staged, identity)
    lock = staged / "Cargo.lock"
    lock_before = file_identity(lock)
    cargo_before = file_identity(cargo_target)
    log = scratch / "cargo.jsonl"
    command = [
        str(cargo),
        "build",
        "--locked",
        "--offline",
        "--bin",
        binary,
        "--message-format=json",
        "--target-dir",
        str(scratch / "target"),
    ]
    context = context_for_build(staged, tuple(command))
    if (
        context.source_revision != identity.revision
        or context.source_tree != identity.tree
        or context.build_argv != tuple(command)
        or context.environment != environment
        or str(lock)
        not in {item.path for item in context.source + context.dependencies}
        or str(cargo_target) not in {item.path for item in context.toolchain}
    ):
        raise ValueError("build context does not match controlled inputs")
    context.verify()
    guest.authenticate_checkout(staged, identity)
    guest.authenticate_checkout(source, identity)
    with log.open("xb") as stream:
        status = process_group.run_group(
            command,
            cwd=staged,
            env=dict(environment),
            timeout=timeout,
            stdout=stream.fileno(),
        )
    if status != 0:
        raise ValueError("Cargo build failed")
    if log.stat().st_size > max_log_bytes:
        raise ValueError("Cargo JSON log exceeds bound")
    guest.authenticate_checkout(staged, identity)
    guest.authenticate_checkout(source, identity)
    if (
        file_identity(lock) != lock_before
        or cargo.resolve(strict=True) != cargo_target
        or file_identity(cargo_target) != cargo_before
    ):
        raise ValueError("lockfile or Cargo executable changed")
    context.verify()
    return BuildObservation(
        source, staged, revision, links, context, log.read_text(encoding="utf-8")
    )


def emit_and_seal(
    build: BuildObservation,
    plan: Mapping[cargo_events.Target, bool],
    target: cargo_events.Target,
    arguments: tuple[str, ...],
    output: Path,
    *,
    timeout: float,
    max_output_bytes: int,
) -> bytes:
    """Run the observed executable and seal its output under the original context.

    The trusted caller must provide a complete input closure, reserve the scratch
    and bound disk use externally. This does not sandbox build scripts.
    """
    if type(max_output_bytes) is not int or max_output_bytes <= 0:
        raise ValueError("invalid output bound")
    if output.parent != build.staged.parent or output.exists() or output.is_symlink():
        raise ValueError("output must be a new file in the private scratch")
    identity = guest.source_identity(build.source, build.revision, build.links)
    guest.authenticate_checkout(build.staged, identity)
    build.context.verify()
    expected_argv = (
        build.context.build_argv[0],
        "build",
        "--locked",
        "--offline",
        "--bin",
        target.name,
        "--message-format=json",
        "--target-dir",
        str(build.staged.parent / "target"),
    )
    if build.context.build_argv != expected_argv:
        raise ValueError("selected target does not match controlled build")
    artifact = cargo_producer.selected_executable(build.events, plan, target)
    executable_name = target.name + (".exe" if os.name == "nt" else "")
    expected = build.staged.parent / "target" / "debug" / executable_name
    if (
        Path(artifact.path) != expected
        or expected.resolve(strict=True) != expected
        or file_identity(expected) != artifact
    ):
        raise ValueError("Cargo executable is outside the controlled target path")
    command = (artifact.path, *arguments)
    with output.open("xb") as stream:
        status = process_group.run_group(
            command,
            cwd=build.staged,
            env=dict(build.context.environment),
            timeout=timeout,
            stdout=stream.fileno(),
        )
    if status != 0 or output.stat().st_size > max_output_bytes:
        raise ValueError("emission failed or exceeded output bound")
    guest.authenticate_checkout(build.staged, identity)
    guest.authenticate_checkout(build.source, identity)
    return cargo_producer.seal(
        build.context,
        build.context,
        build.events,
        plan,
        target,
        artifact,
        command,
        build.context.environment,
        status,
        {output.name: file_identity(output)},
    )
