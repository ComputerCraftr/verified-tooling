# SPDX-License-Identifier: BSD-3-Clause
"""Compose the existing native gates for a tracked Rust workspace."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import tempfile
from typing import Any


def _module(name: str) -> Any:
    prefix = (__package__ or "").rpartition(".")[0]
    return importlib.import_module(".".join(filter(None, (prefix, name))))


def run(root: Path, manifest: str, mode: str) -> dict[str, object]:
    policy = _module("build_policy.rust_quality")
    docs = _module("build_policy.rustdoc")
    workspace = _module("ci_plan.workspace")
    path = root / manifest
    if (
        path.resolve(strict=True) != path
        or path.name != "Cargo.toml"
        or path.relative_to(root).as_posix() != manifest
        or mode not in ("adapter", "production")
    ):
        raise ValueError("invalid Rust quality manifest or mode")
    pins = policy.load_policy(
        Path(policy.__file__).with_name("rust_quality.toml").read_bytes()
    )
    stable = pins.toolchains["stable"]
    if os.environ.get("RUSTUP_TOOLCHAIN") != stable:
        raise ValueError(f"workspace test execution requires RUSTUP_TOOLCHAIN={stable}")
    toolchain = policy.Toolchain("rustup", stable)
    policy.run_quality(path, mode, controls=True, toolchain=toolchain)
    with tempfile.TemporaryDirectory(prefix="vt-doc-controls-") as scratch:
        docs.run(path, toolchain=toolchain, control_parent=Path(scratch))
    command = ["cargo", "test", "--locked", "--workspace", "--manifest-path", str(path)]
    counts = {"default": workspace.run_workspace(command)}
    if mode == "production":
        counts["all_features"] = workspace.run_workspace([*command, "--all-features"])
    if min(counts.values()) <= 0:
        raise ValueError("Rust quality requires passing tests")
    return dict(manifest=manifest, toolchain=stable, mode=mode, passing=counts)
