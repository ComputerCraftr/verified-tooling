# SPDX-License-Identifier: BSD-3-Clause
"""Versioned, fail-closed Cargo quality argv and compiled lint controls."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass, field
from . import cargo_events
import importlib
import json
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
    def check_output(
        self, args: list[str], *, text: Literal[True], timeout: int
    ) -> str: ...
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
        "let_underscore_drop",
        "clippy::let_underscore_must_use",
        "clippy::mem_forget",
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
    verify_versions(toolchain, compiler, clippy)
    if toolchain.kind == "native":
        verify_package()


def verify_versions(toolchain: Toolchain, compiler: str, clippy: str) -> None:
    """Rustup requires matching Git builds. FreeBSD source packages can omit Git metadata."""
    release = toolchain.version
    major, minor, _patch = release.split(".")
    expected = (f"rustc {release}", f"clippy 0.{major}.{minor}")
    hashes: list[str] = []
    for text, prefix in zip((compiler, clippy), expected, strict=True):
        details = (
            text.removesuffix(" (built from a source tarball)")
            if toolchain.kind == "native"
            else text
        )
        if details == prefix and toolchain.kind == "native":
            continue
        match = re.fullmatch(
            re.escape(prefix) + r" \(([0-9a-f]{7,40}) [^)]+\)", details
        )
        if not match:
            raise ValueError(f"unexpected tool version {text!r}, expected {prefix}")
        hashes.append(match.group(1))
    if len(hashes) == 2 and not (
        hashes[0].startswith(hashes[1]) or hashes[1].startswith(hashes[0])
    ):
        raise ValueError("Rust/Clippy build identity mismatch")


def verify_package() -> None:
    """Require one actual FreeBSD package for the compiler, driver and cargo subcommand."""
    owners: set[str] = set()
    for name in ("rustc", "clippy-driver", "cargo-clippy"):
        path = shutil.which(name)
        if not path:
            raise ValueError(f"missing package tool: {name}")
        owner = process.check_output(
            ["pkg", "which", "-q", str(Path(path).resolve(strict=True))],
            text=True,
            timeout=15,
        ).strip()
        if not owner or len(owner.splitlines()) != 1:
            raise ValueError(f"unverified native package: {name}")
        owners.add(owner)
    if len(owners) != 1:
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
    selection: ManifestSelection | None = None,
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
    lint_flags = ["-D", "warnings"]
    for lint in policy.forbid:
        lint_flags += ["-F", lint]
    for lint in (*policy.deny, *policy.extras[mode]):
        lint_flags += ["-D", lint]
    if selection is not None:
        from .manifest_lints import missing_flags

        lint_flags = missing_flags(
            selection.workspace_manifest, lint_flags, members=selection.members
        )
    command += ["--", *lint_flags]

    return command


@dataclass(frozen=True)
class ManifestSelection:
    """Actual Cargo metadata workspace and selected package manifests."""

    workspace_manifest: Path
    members: tuple[Path, ...]
    targets: dict[cargo_events.Target, bool] = field(
        default_factory=dict[cargo_events.Target, bool]
    )


def metadata_selection(
    manifest: Path,
    toolchain: Toolchain,
    *,
    scope: CargoScope | None = None,
    env: Mapping[str, str] | None = None,
) -> ManifestSelection:
    """Resolve actual selected packages from one locked Cargo metadata output."""
    result = process.run(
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

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate Cargo metadata field")
        return value

    return _members(json.loads(result.stdout, object_pairs_hook=unique), scope)


def _workspace(raw: object) -> tuple[str, set[str], list[object]]:
    if not isinstance(raw, dict):
        raise ValueError("invalid Cargo metadata")
    meta = cast(dict[str, object], raw)
    root, member_ids, packages = (
        meta.get("workspace_root"),
        meta.get("workspace_members"),
        meta.get("packages"),
    )
    if (
        not isinstance(root, str)
        or not Path(root).is_absolute()
        or not isinstance(member_ids, list)
        or not isinstance(packages, list)
    ):
        raise ValueError("incomplete Cargo metadata")
    ids = cast(list[object], member_ids)
    package_list = cast(list[object], packages)
    if (
        not ids
        or any(not isinstance(value, str) for value in ids)
        or len(set(cast(list[str], ids))) != len(ids)
    ):
        raise ValueError("invalid Cargo workspace members")
    return root, set(cast(list[str], ids)), package_list


def _members(raw: object, scope: CargoScope | None) -> ManifestSelection:
    root, ids, package_list = _workspace(raw)
    targets: dict[cargo_events.Target, bool] = {}
    selected: list[Path] = []
    found: set[str] = set()
    for raw_package in package_list:
        if not isinstance(raw_package, dict):
            raise ValueError("invalid Cargo package")
        package = cast(dict[str, object], raw_package)
        ident, name, path = (
            package.get("id"),
            package.get("name"),
            package.get("manifest_path"),
        )
        if (
            not isinstance(ident, str)
            or not isinstance(name, str)
            or not isinstance(path, str)
        ):
            raise ValueError("invalid Cargo package identity")
        if ident not in ids:
            continue
        if ident in found:
            raise ValueError("duplicate Cargo package identity")
        found.add(ident)
        if scope is None or name == scope.package:
            candidate = Path(path)
            if not candidate.is_absolute() or not candidate.is_file():
                raise ValueError("missing Cargo package manifest")
            selected.append(candidate.resolve())
            targets.update(cargo_events.targets(package))
    if (
        found != set(ids)
        or not selected
        or (scope is not None and len(selected) != 1)
        or len(set(selected)) != len(selected)
    ):
        raise ValueError("missing or ambiguous Cargo package selection")
    workspace = (Path(root) / "Cargo.toml").resolve(strict=True)
    return ManifestSelection(workspace, tuple(selected), targets)


def check_environment(env: Mapping[str, str]) -> None:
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


def run_step(command: list[str], selection: ManifestSelection) -> None:
    command = command.copy()
    capture = "check" in command or "clippy" in command
    if capture and "--message-format=json" not in command:
        command.insert(
            command.index("--") if "--" in command else len(command),
            "--message-format=json",
        )
    print("Rust quality:", " ".join(command), flush=True)
    result = process.run(
        command,
        check=False,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        env={
            **os.environ,
            "CLIPPY_CONF_DIR": str(Path(__file__).resolve().parent / "presets"),
        },
    )
    if result.returncode:
        if result.stdout:
            print(result.stdout[-65536:], flush=True)
        result.check_returncode()
    if capture:
        print(
            cargo_events.verify(
                result.stdout,
                selection.targets,
                all_features="--all-features" in command,
            ),
            flush=True,
        )


def run_quality(
    manifest: Path, mode: Mode, *, controls: bool, toolchain: Toolchain | None = None
) -> None:
    """Run the canonical locked formatter, check and both Clippy feature modes."""
    from .rust_quality_controls import run_controls

    manifest = manifest.resolve(strict=True)
    if not manifest.is_file() or manifest.name != "Cargo.toml":
        raise ValueError("manifest must name an existing Cargo.toml")
    check_environment(os.environ)
    policy = load_policy(Path(__file__).with_name("rust_quality.toml").read_bytes())
    selected = toolchain or Toolchain("rustup", policy.toolchains["stable"])
    verify_toolchain(selected)
    cargo = _cargo(selected)
    selection = metadata_selection(manifest, selected)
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
        clippy_argv(
            policy,
            manifest,
            mode,
            all_features=False,
            toolchain=selected,
            selection=selection,
        ),
        clippy_argv(
            policy,
            manifest,
            mode,
            all_features=True,
            toolchain=selected,
            selection=selection,
        ),
    ]
    for command in commands:
        run_step(command, selection)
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
