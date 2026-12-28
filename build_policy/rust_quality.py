# SPDX-License-Identifier: BSD-3-Clause
"""Versioned, fail-closed Cargo quality argv and compiled lint controls."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import importlib
import os
import re
import shutil
import sys
from pathlib import Path
import subprocess
import tempfile
import tomllib
from typing import Any, Literal, Protocol, cast


class _Processes(Protocol):
    def run(self, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]: ...


_prefix = (__package__ or "").rpartition(".")[0]
process = cast(
    _Processes,
    importlib.import_module(
        f"{_prefix}.process.python_process" if _prefix else "process.python_process"
    ),
)
Mode = Literal["production", "adapter", "test"]
_FORBID = frozenset(
    {
        "dead_code",
        "unused_imports",
        "unsafe_op_in_unsafe_fn",
        "clippy::missing_safety_doc",
        "clippy::undocumented_unsafe_blocks",
    }
)
_DENY = frozenset(
    {
        "unused_must_use",
        "clippy::cast_possible_truncation",
        "clippy::cast_possible_wrap",
        "clippy::cast_sign_loss",
        "clippy::expect_used",
        "clippy::large_enum_variant",
        "clippy::panic",
        "clippy::todo",
        "clippy::unimplemented",
        "clippy::unreachable",
        "clippy::unwrap_used",
    }
)
_PINS = {
    "verified_on": "2026-12-28",
    "stable": "1.101.0",
    "msrv": "1.98.0",
    "miri": "nightly-2026-12-28",
}
_EXTRAS: dict[str, frozenset[str]] = {
    "production": frozenset(),
    "test": frozenset(),
    "adapter": frozenset({"clippy::cognitive_complexity"}),
}


@dataclass(frozen=True)
class Policy:
    forbid: tuple[str, ...]
    deny: tuple[str, ...]
    extras: Mapping[str, tuple[str, ...]]
    toolchains: Mapping[str, str]


@dataclass(frozen=True)
class Toolchain:
    """An explicit rustup selection or FreeBSD's verified native package."""

    kind: Literal["rustup", "native"]
    version: str

    def __post_init__(self) -> None:
        if self.kind not in {"rustup", "native"} or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+", self.version
        ):
            raise ValueError("invalid explicit Rust toolchain")
        if self.kind == "native" and not sys.platform.startswith("freebsd"):
            raise ValueError("native package toolchain requires FreeBSD")


@dataclass(frozen=True)
class CargoScope:
    """One package and a typed production or test target selection."""

    package: str
    target: Literal["lib", "bin", "tests"]
    name: str | None = None

    def __post_init__(self) -> None:
        pattern = r"[A-Za-z0-9][A-Za-z0-9_-]*"
        if not re.fullmatch(pattern, self.package) or self.target not in {
            "lib",
            "bin",
            "tests",
        }:
            raise ValueError("invalid Cargo scope")
        if self.target == "bin":
            if self.name is None or not re.fullmatch(pattern, self.name):
                raise ValueError("binary scope requires a valid name")
        elif self.name is not None:
            raise ValueError("only a binary scope accepts a name")


def _cargo(toolchain: Toolchain) -> list[str]:
    return (
        ["cargo", "+" + toolchain.version] if toolchain.kind == "rustup" else ["cargo"]
    )


def verify_toolchain(toolchain: Toolchain) -> None:
    """Verify selected compiler/Clippy versions and FreeBSD package ownership."""
    rustc = (
        ["rustc", "+" + toolchain.version] if toolchain.kind == "rustup" else ["rustc"]
    )
    compiler = process.run(
        [*rustc, "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    clippy = process.run(
        [*_cargo(toolchain), "clippy", "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    rust_match = re.fullmatch(
        r"rustc ([0-9]+\.[0-9]+\.[0-9]+) \(([0-9a-f]+) [^)]+\)", compiler
    )
    clippy_match = re.fullmatch(
        r"clippy [0-9]+\.[0-9]+\.[0-9]+ \(([0-9a-f]+) [^)]+\)", clippy
    )
    if (
        rust_match is None
        or clippy_match is None
        or rust_match.group(1) != toolchain.version
        or not (
            rust_match.group(2).startswith(clippy_match.group(1))
            or clippy_match.group(1).startswith(rust_match.group(2))
        )
    ):
        raise ValueError("Rust/Clippy version or build identity mismatch")
    if toolchain.kind == "native":
        paths = [shutil.which(name) for name in ("rustc", "clippy-driver")]
        if any(path is None for path in paths):
            raise ValueError("native Rust tools unavailable")
        owners = [
            process.run(
                ["pkg", "which", "-q", str(Path(cast(str, path)).resolve())],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            for path in paths
        ]
        if not owners[0] or owners[0] != owners[1]:
            raise ValueError("native rustc and Clippy package identities differ")


def _items(value: object, expected: frozenset[str]) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("lint inventory must be a string array")
    raw = cast(list[object], value)
    if any(not isinstance(item, str) for item in raw):
        raise ValueError("lint inventory must be a string array")
    items = cast(list[str], raw)
    if len(items) != len(set(items)) or frozenset(items) != expected:
        raise ValueError("missing, extra or repeated required lints")
    return tuple(items)


def load_policy(data: bytes) -> Policy:
    """Accept only the reviewed v1 inventory; no policy-level lint opt-outs."""
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError("invalid Rust quality TOML") from error
    if (
        set(parsed) != {"schema", "forbid", "deny", "modes", "toolchains"}
        or parsed["schema"] != "verified-tooling-rust-quality-v1"
    ):
        raise ValueError("invalid Rust quality schema")
    modes: object = parsed["modes"]
    if not isinstance(modes, dict):
        raise ValueError("missing or extra quality modes")
    typed = cast(dict[str, object], modes)
    if set(typed) != set(_EXTRAS):
        raise ValueError("missing or extra quality modes")
    extras: dict[str, tuple[str, ...]] = {}
    for mode, expected in _EXTRAS.items():
        value = typed[mode]
        if not isinstance(value, dict):
            raise ValueError("invalid quality mode")
        mode_value = cast(dict[str, object], value)
        if set(mode_value) != {"extra_deny"}:
            raise ValueError("invalid quality mode")
        extras[mode] = _items(mode_value["extra_deny"], expected)
    pins: object = parsed["toolchains"]
    if pins != _PINS:
        raise ValueError("unreviewed Rust toolchain pins")
    return Policy(
        _items(parsed["forbid"], _FORBID),
        _items(parsed["deny"], _DENY),
        extras,
        dict(_PINS),
    )


def clippy_argv(
    policy: Policy,
    manifest: Path,
    mode: Mode,
    *,
    all_features: bool,
    json_output: bool = False,
    scope: CargoScope | None = None,
    toolchain: Toolchain | None = None,
) -> list[str]:
    """Generate fixed all-targets arguments; callers cannot append lint overrides."""
    if (
        mode not in _EXTRAS
        or frozenset(policy.forbid) != _FORBID
        or frozenset(policy.deny) != _DENY
        or frozenset(policy.extras.get(mode, ())) != _EXTRAS[mode]
        or dict(policy.toolchains) != _PINS
    ):
        raise ValueError("invalid or weakened Rust quality policy")
    selected = toolchain or Toolchain("rustup", policy.toolchains["stable"])
    command = [
        *_cargo(selected),
        "clippy",
        "--manifest-path",
        str(manifest),
        "--locked",
    ]
    if scope is None:
        command += ["--workspace", "--all-targets"]
    else:
        command += ["-p", scope.package]
        if scope.target == "bin":
            assert scope.name is not None
            command += ["--bin", scope.name]
        else:
            command.append("--" + scope.target)
        command.append("--no-deps")
    if all_features:
        command.append("--all-features")
    if json_output:
        command.append("--message-format=json")
    command += ["--", "-D", "warnings"]
    for lint in policy.forbid:
        command += ["-F", lint]
    for lint in (*policy.deny, *policy.extras[mode]):
        command += ["-D", lint]
    return command


def _check_environment(env: Mapping[str, str]) -> None:
    """Refuse inherited flags/wrappers that could cap or replace lint checks."""
    blocked = {
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CLIPPY_ARGS",
        "CLIPPY_CONF_DIR",
    }
    for name in env:
        upper = name.upper()
        if upper in blocked or (
            upper.startswith("CARGO_TARGET_") and upper.endswith("_RUSTFLAGS")
        ):
            raise ValueError(f"unreviewed inherited Rust lint override: {name}")


def run_quality(
    manifest: Path, mode: Mode, *, controls: bool, toolchain: Toolchain | None = None
) -> None:
    """Run the canonical locked formatter, check and both Clippy feature modes."""
    from .rust_quality_controls import run_controls

    manifest = manifest.resolve(strict=True)
    if not manifest.is_file() or manifest.name != "Cargo.toml":
        raise ValueError("manifest must name an existing Cargo.toml")
    _check_environment(os.environ)
    policy = load_policy(Path(__file__).with_name("rust_quality.toml").read_bytes())
    selected = toolchain or Toolchain("rustup", policy.toolchains["stable"])
    verify_toolchain(selected)
    cargo = _cargo(selected)
    commands = [
        [
            *cargo,
            "fmt",
            "--manifest-path",
            str(manifest),
            "--all",
            "--",
            "--check",
        ],
        [
            *cargo,
            "check",
            "--manifest-path",
            str(manifest),
            "--locked",
            "--workspace",
            "--all-targets",
            "--all-features",
        ],
        clippy_argv(policy, manifest, mode, all_features=False, toolchain=selected),
        clippy_argv(policy, manifest, mode, all_features=True, toolchain=selected),
    ]
    for command in commands:
        print("Rust quality:", " ".join(command), flush=True)
        process.run(command, check=True)
    if controls:
        parent = Path(tempfile.gettempdir())
        run_controls(policy, mode=mode, parent=parent, toolchain=selected)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-path", required=True, type=Path)
    parser.add_argument(
        "--mode", required=True, choices=("production", "adapter", "test")
    )
    parser.add_argument("--controls", action="store_true")
    parser.add_argument(
        "--toolchain-kind", choices=("rustup", "native"), default="rustup"
    )
    parser.add_argument("--toolchain-version", default="1.101.0")
    args = parser.parse_args()
    selected = Toolchain(args.toolchain_kind, args.toolchain_version)
    run_quality(
        args.manifest_path,
        cast(Mode, args.mode),
        controls=args.controls,
        toolchain=selected,
    )


if __name__ == "__main__":
    main()
