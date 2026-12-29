# SPDX-License-Identifier: BSD-3-Clause
"""Isolated actual-Clippy positive and fail-closed negative controls."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import cast

from .rust_quality import Mode, Policy, Toolchain, clippy_argv, process


# Each case isolates one expected compiler/Clippy error under the same argv.
CONTROLS: tuple[tuple[str, str, str | None], ...] = (
    (
        "propagate",
        "pub fn value(x: Result<u8,u8>) -> Result<u8,u8> { let n = x?; Ok(n.saturating_add(1)) }\n",
        None,
    ),
    ("release", "pub fn release(x: String) { drop(x); }\n", None),
    (
        "discard_result",
        "pub fn value(x: Result<u8,u8>) { let _ = x; }\n",
        "clippy::let_underscore_must_use",
    ),
    (
        "discard_guard",
        "pub fn value(x: String) { let _ = x; }\n",
        "let_underscore_drop",
    ),
    (
        "forget_guard",
        "pub struct Guard; impl Drop for Guard { fn drop(&mut self) {} } pub fn value(x: Guard) { std::mem::forget(x); }\n",
        "clippy::mem_forget",
    ),
    ("positive", "pub fn value() -> u8 { 1 }\n", None),
    ("dead", "fn hidden() {}\n", "dead_code"),
    ("imports", "use std::fmt::Debug; pub fn value() {}\n", "unused_imports"),
    (
        "unsafe_block",
        "pub fn value() -> u8 { unsafe { core::ptr::read(&1) } }\n",
        "clippy::undocumented_unsafe_blocks",
    ),
    ("safety_doc", "pub unsafe fn value() {}\n", "clippy::missing_safety_doc"),
    (
        "unsafe_op",
        "/// # Safety\n/// Pointer must be valid.\npub unsafe fn value(p: *const u8) -> u8 { *p }\n",
        "E0133",
    ),
    ("allow_dead", "#![allow(dead_code)]\npub fn value() {}\n", "E0453"),
    ("allow_imports", "#![allow(unused_imports)]\npub fn value() {}\n", "E0453"),
    ("must_use", 'pub fn value() { std::fs::read("absent"); }\n', "unused_must_use"),
    (
        "truncate",
        "pub fn value(x: u64) -> u8 { x as u8 }\n",
        "clippy::cast_possible_truncation",
    ),
    ("wrap", "pub fn value(x: u8) -> i8 { x as i8 }\n", "clippy::cast_possible_wrap"),
    ("sign", "pub fn value(x: i8) -> u8 { x as u8 }\n", "clippy::cast_sign_loss"),
    (
        "expect",
        'pub fn value(x: Option<u8>) -> u8 { x.expect("value") }\n',
        "clippy::expect_used",
    ),
    (
        "unwrap",
        "pub fn value(x: Option<u8>) -> u8 { x.unwrap() }\n",
        "clippy::unwrap_used",
    ),
    ("panic", 'pub fn value() { panic!("control") }\n', "clippy::panic"),
    ("todo", "pub fn value() { todo!() }\n", "clippy::todo"),
    ("unimplemented", "pub fn value() { unimplemented!() }\n", "clippy::unimplemented"),
    ("unreachable", "pub fn value() { unreachable!() }\n", "clippy::unreachable"),
    (
        "enum",
        "pub enum Value { Large([u8; 1024]), Small(u8) }\n",
        "clippy::large_enum_variant",
    ),
)


def error_codes(text: str) -> set[str]:
    codes: set[str] = set()
    for line in text.splitlines():
        try:
            value: object = json.loads(line)
        except json.JSONDecodeError as error:
            raise RuntimeError("malformed Cargo JSON control output") from error
        if not isinstance(value, dict):
            raise RuntimeError("invalid Cargo JSON control output")
        message = cast(dict[str, object], value)
        if message.get("reason") != "compiler-message":
            continue
        raw = message.get("message")
        if not isinstance(raw, dict):
            raise RuntimeError("invalid Cargo compiler diagnostic")
        diagnostic = cast(dict[str, object], raw)
        if diagnostic.get("level") != "error":
            continue
        code = diagnostic.get("code")
        if isinstance(code, dict):
            fields = cast(dict[str, object], code)
            if isinstance(fields.get("code"), str):
                codes.add(cast(str, fields["code"]))
    return codes


def run_controls(
    policy: Policy, *, mode: Mode, parent: Path, toolchain: Toolchain
) -> None:
    """Compile controls in distinct targets with bounded inherited environment."""
    controls = list(CONTROLS)
    if mode == "adapter":
        # Clippy counts the entry plus each branch. Separate adjacent
        # branches by lines so possible_missing_else remains independent.
        for count, lint in ((24, None), (25, "clippy::cognitive_complexity")):
            controls.append(
                (
                    f"cognitive-{count + 1}",
                    "pub fn value(mut x: u32) -> u32 {\n"
                    + "\n".join(
                        f"if x == {i} {{ x = x.wrapping_add(1); }}"
                        for i in range(count)
                    )
                    + "\nx }\n",
                    lint,
                )
            )
    with tempfile.TemporaryDirectory(
        prefix="rust-quality-controls-", dir=parent
    ) as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(
            '[package]\nname="quality-control"\nversion="0.0.0"\nedition="2021"\n[workspace]\n',
            encoding="utf-8",
        )
        (root / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "quality-control"\nversion = "0.0.0"\n',
            encoding="utf-8",
        )
        for name, source, expected in controls:
            (root / "src" / "lib.rs").write_text(source, encoding="utf-8")
            env = {
                **os.environ,
                "CARGO_TARGET_DIR": str(root / "targets" / name),
                "CARGO_INCREMENTAL": "0",
                "CLIPPY_CONF_DIR": str(Path(__file__).resolve().parent / "presets"),
            }
            result = process.run(
                clippy_argv(
                    policy,
                    root / "Cargo.toml",
                    mode,
                    all_features=False,
                    json_output=True,
                    toolchain=toolchain,
                ),
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            codes = error_codes(result.stdout)
            good = (
                result.returncode == 0 and not codes
                if expected is None
                else result.returncode != 0 and codes == {expected}
            )
            if not good:
                raise RuntimeError(
                    f"Rust quality control {name} failed: exit={result.returncode}, codes={sorted(codes)}, stderr={result.stderr}"
                )
            print(f"Rust quality control {name}: passed", flush=True)
