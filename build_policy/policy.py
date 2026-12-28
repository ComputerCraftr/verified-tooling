# SPDX-License-Identifier: BSD-3-Clause
"""Explicit native-build contracts. Callers must supply actual effective inputs."""

from dataclasses import dataclass
import hashlib
import re
import tomllib
from typing import Literal, Mapping, Sequence


class PolicyError(ValueError):
    """Build inputs do not meet the declared target contract."""


Target = Literal[
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-pc-windows-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-unknown-freebsd",
]
Artifact = Literal["executable", "python-extension"]


@dataclass(frozen=True)
class Contract:
    target: Target
    artifact: Artifact
    rust_toolchain: str
    rust_msrv: str
    lock_version: int
    lock_sha256: str
    toolchain_sha256: str
    rust_linker: str | None = None
    diagnostics: bool = False
    # This is an explicit attestation; this module cannot prove allocation ownership.
    python_boundary_audited: bool = False
    release_debug: int = 0
    release_strip: Literal["none", "debuginfo", "symbols"] = "symbols"

    def __post_init__(self) -> None:
        targets = {
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "x86_64-pc-windows-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-unknown-freebsd",
        }
        if self.target not in targets or self.artifact not in {
            "executable",
            "python-extension",
        }:
            raise PolicyError("unsupported target or artifact")
        for version in (self.rust_toolchain, self.rust_msrv):
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                raise PolicyError("Rust versions must be exact major.minor.patch")
        if tuple(map(int, self.rust_msrv.split("."))) > tuple(
            map(int, self.rust_toolchain.split("."))
        ):
            raise PolicyError("MSRV exceeds selected toolchain")
        if type(self.lock_version) is not int or self.lock_version <= 0:
            raise PolicyError("invalid Cargo lock format")
        if not all(
            re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in (self.lock_sha256, self.toolchain_sha256)
        ):
            raise PolicyError("invalid build-input digest")
        if (
            type(self.release_debug) is not int
            or self.release_debug not in (0, 1, 2)
            or self.release_strip not in {"none", "debuginfo", "symbols"}
        ):
            raise PolicyError("invalid explicit release debug/strip policy")


def _codegen(flags: Sequence[str]) -> list[str]:
    result: list[str] = []
    it = iter(flags)
    for flag in it:
        if flag in {"-C", "--codegen"}:
            try:
                result.append(next(it))
            except StopIteration as exc:
                raise PolicyError("missing -C value") from exc
        elif flag.startswith("-C"):
            result.append(flag[2:])
        elif flag.startswith("--codegen="):
            result.append(flag[len("--codegen=") :])
    return result


def validate_rust_inputs(
    contract: Contract,
    manifest: bytes,
    lock: bytes,
    toolchain: bytes,
    env: Mapping[str, str],
    rustflags: Sequence[str],
    rustdocflags: Sequence[str],
    *,
    effective_cfg: Sequence[str],
    host_rustflags: Sequence[str],
    allowed_overrides: Mapping[str, str],
    cargo_configs: Mapping[str, bytes],
    cargo_argv: Sequence[str],
    rustc_version: str,
) -> None:
    """Validate declared profiles, pinned files and caller-supplied effective flags.

    This is an input gate, not a Cargo interpreter: caller must resolve and provide
    the actual config/flags and ensure sources stay immutable during the build.
    """
    from .config import validate_cargo_configs

    if (
        hashlib.sha256(lock).hexdigest() != contract.lock_sha256
        or hashlib.sha256(toolchain).hexdigest() != contract.toolchain_sha256
    ):
        raise PolicyError("Cargo lock or toolchain digest differs")
    validate_cargo_configs(contract, cargo_configs)
    if not re.fullmatch(
        r"rustc " + re.escape(contract.rust_toolchain) + r" \([^\r\n]+\)",
        rustc_version.strip(),
    ):
        raise PolicyError("actual rustc version differs from the toolchain pin")
    if (
        len(cargo_argv) < 2
        or cargo_argv[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        not in {"cargo", "cargo.exe"}
        or cargo_argv[1] != "build"
    ):
        raise PolicyError("expected a controlled cargo build command")
    args = list(cargo_argv[2:])
    if "--" in args or any(
        arg == "--config" or arg.startswith("--config=") for arg in args
    ):
        raise PolicyError("unreviewed Cargo command override")
    if args.count("--locked") != 1:
        raise PolicyError("cargo build must use --locked")
    if contract.diagnostics:
        if (
            args.count("--profile") != 1
            or args.index("--profile") + 1 >= len(args)
            or args[args.index("--profile") + 1] != "release-debug"
            or "--release" in args
        ):
            raise PolicyError("diagnostic build must select release-debug")
    elif (
        args.count("--release") != 1
        or "--profile" in args
        or any(arg.startswith("--profile=") for arg in args)
    ):
        raise PolicyError("release build must select --release")
    targets = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "--target"] + [
        arg.split("=", 1)[1] for arg in args if arg.startswith("--target=")
    ]
    if targets != [contract.target] or args[-1] == "--target":
        raise PolicyError("cargo command target differs or is ambiguous")
    try:
        cargo = tomllib.loads(manifest.decode("utf-8"))
        lock_data = tomllib.loads(lock.decode("utf-8"))
        tool = tomllib.loads(toolchain.decode("utf-8"))
        package = cargo["package"]
        release = cargo["profile"]["release"]
        diagnostic = cargo["profile"]["release-debug"]
        channel = tool["toolchain"]["channel"]
        if not all(isinstance(item, dict) for item in (package, release, diagnostic)):
            raise TypeError("expected Cargo tables")
    except (KeyError, TypeError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError("missing or malformed build metadata") from exc
    if (
        not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", contract.rust_toolchain)
        or channel != contract.rust_toolchain
    ):
        raise PolicyError("Rust toolchain must be pinned to the declared version")
    if (
        package.get("rust-version") != contract.rust_msrv
        or type(lock_data.get("version")) is not int
        or lock_data.get("version") != contract.lock_version
    ):
        raise PolicyError("MSRV or lock format mismatch")
    required = {
        "opt-level": 3,
        "lto": "fat",
        "codegen-units": 1,
        "panic": "unwind",
        "debug": contract.release_debug,
        "strip": contract.release_strip,
    }
    if (
        any(
            type(release.get(k)) is not type(v) or release.get(k) != v
            for k, v in required.items()
        )
        or "package" in release
        or "build-override" in release
    ):
        raise PolicyError("release profile is not the explicit qualified profile")
    if (
        diagnostic.get("inherits") != "release"
        or type(diagnostic.get("debug")) is not int
        or diagnostic.get("debug") != 2
        or diagnostic.get("strip") != "none"
        or diagnostic.get("panic", "unwind") != "unwind"
        or "package" in diagnostic
        or "build-override" in diagnostic
    ):
        raise PolicyError("missing explicit diagnostic profile")
    sensitive = {
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_RUSTDOCFLAGS",
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "RUSTUP_TOOLCHAIN",
        "CC",
        "CXX",
        "AR",
        "LD",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
    }
    target_prefix = "CARGO_TARGET_" + contract.target.upper().replace("-", "_")
    target_linker = target_prefix + "_LINKER"
    target_rustflags = target_prefix + "_RUSTFLAGS"
    for key, value in env.items():
        upper = key.upper()
        inherited = (
            upper in sensitive
            or upper.startswith("CARGO_PROFILE_")
            or (
                upper.startswith("CARGO_TARGET_")
                and upper.endswith(
                    ("_LINKER", "_RUSTFLAGS", "_RUSTDOCFLAGS", "_RUNNER")
                )
            )
            or upper.startswith(
                ("CFLAGS_", "CXXFLAGS_", "LDFLAGS_", "CC_", "CXX_", "AR_")
            )
        )
        controlled_tool = (
            upper in {"CC", "CXX", "AR", "LD"}
            or upper.startswith(("CC_", "CXX_", "AR_"))
            or upper == target_linker
        )
        controlled_flags = (
            upper == target_rustflags
            and value.split() == list(rustflags)
            or upper == "RUSTDOCFLAGS"
            and value.split() == list(rustdocflags)
        )
        if inherited and (
            not (controlled_tool or controlled_flags)
            or allowed_overrides.get(key) != value
        ):
            raise PolicyError(f"inherited build override: {key}")
        if (
            upper.startswith("CARGO_TARGET_")
            and upper.endswith("_LINKER")
            and (upper != target_linker or value != contract.rust_linker)
        ):
            raise PolicyError(f"unexpected linker override: {key}")
    if any("crt-static" in flag for flag in _codegen(host_rustflags)):
        raise PolicyError("target CRT flags must not be forced onto host plugins")
    for flags in (rustflags, rustdocflags):
        if any(flag.startswith("@") for flag in flags):
            raise PolicyError("unexpanded Rust response file")
        for item in _codegen(flags):
            if item.split("=", 1)[0] in {
                "opt-level",
                "lto",
                "codegen-units",
                "panic",
                "debuginfo",
                "strip",
                "linker",
            }:
                raise PolicyError("unreviewed code generation override")
        if any(f == "--target" or f.startswith("--target=") for f in flags):
            raise PolicyError("target must be set by the controlled command")
    cg = _codegen(rustflags)
    dcg = _codegen(rustdocflags)
    arch = contract.target.split("-", 1)[0]
    if f'target_arch="{arch}"' not in effective_cfg:
        raise PolicyError("effective compiler target architecture differs")
    expected_os = (
        "windows"
        if "windows" in contract.target
        else "macos"
        if "apple" in contract.target
        else "freebsd"
        if "freebsd" in contract.target
        else "linux"
    )
    if f'target_os="{expected_os}"' not in effective_cfg:
        raise PolicyError("effective compiler target OS differs")
    if "windows-gnu" in contract.target and 'target_env="gnu"' not in effective_cfg:
        raise PolicyError("effective compiler target is not Windows GNU")
    if "musl" in contract.target and 'target_env="musl"' not in effective_cfg:
        raise PolicyError("effective compiler target is not musl")
    if "msvc" in contract.target and 'target_env="msvc"' not in effective_cfg:
        raise PolicyError("effective compiler target is not MSVC")
    if "musl" in contract.target and contract.artifact == "executable":
        if (
            any("-crt-static" in x for x in cg + dcg)
            or 'target_feature="crt-static"' not in effective_cfg
        ):
            raise PolicyError("musl static CRT not established")
    if contract.artifact == "python-extension" and (
        "musl" in contract.target or "msvc" in contract.target
    ):
        if not any("-crt-static" in x for x in cg) or not any(
            "-crt-static" in x for x in dcg
        ):
            raise PolicyError("extension must use a dynamic CRT for rustc and rustdoc")
        if any("+crt-static" in x for x in cg + dcg):
            raise PolicyError("extension has conflicting static CRT flags")
    if "msvc" in contract.target and contract.artifact == "executable":
        if not any("target-feature=+crt-static" in x for x in cg) or not any(
            "target-feature=+crt-static" in x for x in dcg
        ):
            raise PolicyError("MSVC static CRT must be scoped to rustc and rustdoc")
        if any("-crt-static" in x for x in cg + dcg):
            raise PolicyError("MSVC static CRT disabled")
    if contract.artifact == "python-extension" and not contract.python_boundary_audited:
        raise PolicyError("extension ABI and allocation boundary not declared audited")


def validate_cpp_inputs(
    contract: Contract,
    *,
    compiler_flags: Sequence[str],
    linker_flags: Sequence[str],
    cmake_runtime: str | None = None,
    reported_target: str,
) -> None:
    """Check actual effective C/C++ compile/link options for the declared target."""
    if reported_target != contract.target:
        raise PolicyError("C++ compiler target differs from the contract")
    flags = list(compiler_flags) + list(linker_flags)
    if any(flag.startswith("@") or ",@" in flag for flag in flags):
        raise PolicyError("unexpanded C++ response file")
    msvc = "msvc" in contract.target
    if not contract.diagnostics:
        if msvc:
            compile_upper = {flag.upper() for flag in compiler_flags}
            link_upper = {flag.upper() for flag in linker_flags}
            if (
                not {"/O2", "/GL"} <= compile_upper
                or "/LTCG" not in link_upper
                or compile_upper & {"/OD", "/O1", "/GL-"}
            ):
                raise PolicyError("MSVC release requires /O2, /GL and /LTCG")
        elif (
            "-O3" not in compiler_flags
            or "-flto" not in compiler_flags
            or "-flto" not in linker_flags
            or any(
                flag
                in {"-O0", "-O1", "-O2", "-Os", "-Oz", "-Og", "-fno-lto", "-flto=thin"}
                for flag in flags
            )
        ):
            raise PolicyError("native release requires -O3 and full -flto")
    if (
        contract.artifact == "python-extension"
        and not msvc
        and ("-fPIC" not in compiler_flags or "-static" in linker_flags)
    ):
        raise PolicyError("Python extension must be PIC and dynamically loadable")
    if msvc:
        required = (
            ("/MDd" if contract.diagnostics else "/MD")
            if contract.artifact == "python-extension"
            else ("/MTd" if contract.diagnostics else "/MT")
        )
        choices = {
            f.upper()
            for f in compiler_flags
            if f.upper() in {"/MT", "/MTD", "/MD", "/MDD"}
        }
        if choices != {required.upper()}:
            raise PolicyError("wrong or ambiguous MSVC runtime")
        expected = {
            "/MT": "MultiThreaded",
            "/MTd": "MultiThreadedDebug",
            "/MD": "MultiThreadedDLL",
            "/MDd": "MultiThreadedDebugDLL",
        }[required]
        if cmake_runtime != expected:
            raise PolicyError("CMake MSVC_RUNTIME_LIBRARY mismatch")
    elif "musl" in contract.target:
        if contract.artifact == "executable" and (
            "-static" not in linker_flags
            or any(x == "-shared" or "-Bdynamic" in x for x in flags)
        ):
            raise PolicyError(
                "musl executable and C++ dependencies must link statically"
            )
        if contract.artifact == "python-extension" and (
            "-fPIC" not in compiler_flags or "-static" in linker_flags
        ):
            raise PolicyError("Python extension must be PIC and loadable")
    if contract.artifact == "python-extension" and not contract.python_boundary_audited:
        raise PolicyError("extension ABI and allocation boundary not declared audited")
