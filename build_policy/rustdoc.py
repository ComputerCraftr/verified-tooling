# SPDX-License-Identifier: BSD-3-Clause
"""Locked workspace Rustdoc with real positive and broken-link controls.

The caller owns setup and supplies an exclusive control parent. Each invocation
uses a fresh Cargo target, so successful output cannot come from stale docs.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any, cast

from . import rust_quality as quality


def _cargo(toolchain: quality.Toolchain) -> list[str]:
    return (
        ["cargo", "+" + toolchain.version] if toolchain.kind == "rustup" else ["cargo"]
    )


def command(manifest: Path, target: Path, toolchain: quality.Toolchain) -> list[str]:
    return [
        *_cargo(toolchain),
        "doc",
        "--locked",
        "--workspace",
        "--all-features",
        "--no-deps",
        "--manifest-path",
        str(manifest),
        "--target-dir",
        str(target),
    ]


def environment(extra_flags: tuple[str, ...]) -> dict[str, str]:
    """Allow only the explicit platform CRT setting; refuse inherited overrides."""
    quality.check_environment(os.environ)
    if any(
        name in os.environ
        for name in ("CARGO_ENCODED_RUSTDOCFLAGS", "CARGO_BUILD_TARGET")
    ):
        raise ValueError("inherited Rustdoc target or flags are not allowed")
    if extra_flags not in ((), ("-C", "target-feature=+crt-static")):
        raise ValueError("unsupported Rustdoc flags")
    inherited = os.environ.get("RUSTDOCFLAGS", "").strip()
    if inherited not in ("", " ".join(extra_flags)):
        raise ValueError("unreviewed inherited Rustdoc flags")
    return {**os.environ, "RUSTDOCFLAGS": " ".join((*extra_flags, "-D", "warnings"))}


def documented_targets(
    manifest: Path, toolchain: quality.Toolchain, env: dict[str, str]
) -> tuple[str, ...]:
    result = quality.process.run(
        [
            *_cargo(toolchain),
            "metadata",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            str(manifest),
        ],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate Cargo metadata field")
            result[key] = value
        return result

    value = json.loads(result.stdout, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("invalid Cargo metadata")
    value = cast(dict[str, Any], value)
    if not isinstance(value.get("workspace_root"), str):
        raise ValueError("invalid Cargo workspace root")
    root = Path(value["workspace_root"]).resolve(strict=True)
    raw_ids: object = value["workspace_members"]
    raw_packages: object = value["packages"]
    if not isinstance(raw_ids, list) or not isinstance(raw_packages, list):
        raise ValueError("invalid Cargo workspace")
    id_values = cast(list[object], raw_ids)
    if not id_values or any(not isinstance(item, str) for item in id_values):
        raise ValueError("invalid Cargo workspace members")
    ids = cast(list[str], id_values)
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate Cargo workspace member")
    seen: set[str] = set()
    names: set[str] = set()
    for raw_package in cast(list[object], raw_packages):
        if not isinstance(raw_package, dict):
            raise ValueError("invalid Cargo package")
        package = cast(dict[str, object], raw_package)
        ident = package.get("id")
        if ident not in ids:
            continue
        if not isinstance(ident, str) or ident in seen:
            raise ValueError("invalid Cargo package identity")
        raw_targets = package.get("targets")
        if not isinstance(raw_targets, list):
            raise ValueError("invalid Cargo package targets")
        seen.add(ident)
        for raw_target in cast(list[object], raw_targets):
            if not isinstance(raw_target, dict):
                raise ValueError("invalid Cargo target")
            target = cast(dict[str, object], raw_target)
            if target.get("doc") is not True:
                continue
            kind, name, source = (
                target.get("kind"),
                target.get("name"),
                target.get("src_path"),
            )
            if not isinstance(kind, list) or not any(
                k in ("lib", "rlib", "bin") for k in cast(list[object], kind)
            ):
                continue
            if (
                not isinstance(name, str)
                or not name
                or not all(c.isascii() and (c.isalnum() or c in "_-") for c in name)
                or not isinstance(source, str)
            ):
                raise ValueError("invalid Rustdoc target")
            source_path = Path(source)
            if (
                not source_path.is_absolute()
                or not source_path.resolve(strict=True).is_relative_to(root)
                or not source_path.is_file()
            ):
                raise ValueError("missing or external Rustdoc source")
            name = name.replace("-", "_")
            if name in names:
                raise ValueError("ambiguous Rustdoc target")
            names.add(name)
    if seen != set(ids) or not names:
        raise ValueError("workspace has no authenticated documentation targets")
    return tuple(sorted(names))


def run(
    manifest: Path,
    *,
    toolchain: quality.Toolchain,
    control_parent: Path,
    extra_flags: tuple[str, ...] = (),
) -> None:
    """Run both real link controls then document a nonempty workspace."""
    manifest = manifest.resolve(strict=True)
    if manifest.name != "Cargo.toml" or not manifest.is_file():
        raise ValueError("invalid Cargo manifest")
    env = environment(extra_flags)
    quality.verify_toolchain(toolchain)
    names = documented_targets(manifest, toolchain, env)
    with tempfile.TemporaryDirectory(
        prefix="verified-rustdoc-", dir=control_parent
    ) as directory:
        root = Path(directory)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(
            '[package]\nname="rustdoc-control"\nversion="0.0.0"\nedition="2021"\n[workspace]\n',
            encoding="utf-8",
        )
        (root / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "rustdoc-control"\nversion = "0.0.0"\n',
            encoding="utf-8",
        )
        for name, source in (
            ("good", "/// Link to [`value`].\npub fn value() {}\n"),
            ("broken", "/// Link to [`missing_item`].\npub fn value() {}\n"),
        ):
            (root / "src" / "lib.rs").write_text(source, encoding="utf-8")
            result = quality.process.run(
                command(root / "Cargo.toml", root / name, toolchain),
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            diagnostic = result.stderr.replace("-", "_")
            if (name == "good" and result.returncode != 0) or (
                name == "broken"
                and (
                    result.returncode == 0
                    or "broken_intra_doc_links" not in diagnostic
                    or "missing_item" not in diagnostic
                )
            ):
                raise RuntimeError(f"Rustdoc {name} control failed: {result.stderr}")
        target = root / "workspace-target"
        quality.process.run(command(manifest, target, toolchain), env=env, check=True)
        for name in names:
            index = target / "doc" / name / "index.html"
            if not index.is_file() or index.is_symlink() or index.stat().st_size == 0:
                raise RuntimeError(f"missing generated documentation for {name}")
