# SPDX-License-Identifier: BSD-3-Clause
"""Locked workspace Rustdoc with real positive and broken-link controls.

The caller owns setup and supplies an exclusive control parent. Each invocation
uses a fresh Cargo target, so successful output cannot come from stale docs.
"""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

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
    selection = quality.metadata_selection(manifest, toolchain, env=env)
    root = selection.workspace_manifest.parent
    names: dict[str, tuple[str, str, set[str]]] = {}
    for target in selection.targets:
        if not target.documented or not set(target.kind).intersection(
            {"lib", "rlib", "bin"}
        ):
            continue
        name = target.name.replace("-", "_")
        if (
            not name.isascii()
            or not name.isidentifier()
            or not Path(target.source).is_relative_to(root)
        ):
            raise ValueError("invalid Rustdoc target identity")
        kind = "bin" if target.kind == ("bin",) else "lib"
        # Cargo documents only the library when the same package's binary
        # has its exact name. A different package or normalized collision is ambiguous.
        owner, original, kinds = names.setdefault(
            name, (target.package, target.name, set())
        )
        if owner != target.package or original != target.name or kind in kinds:
            raise ValueError("ambiguous Rustdoc target")
        kinds.add(kind)
    if not names:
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
