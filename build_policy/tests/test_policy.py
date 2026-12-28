# SPDX-License-Identifier: BSD-3-Clause
"""Native policy controls, including malformed binary and profile inputs."""

from pathlib import Path
import hashlib
import struct
import tempfile
import unittest

from build_policy.elf import ArtifactError, validate_static_musl_executable
from build_policy.policy import (
    Contract,
    PolicyError,
    validate_cpp_inputs,
    validate_rust_inputs,
)


MANIFEST = b"""[package]
rust-version = "1.85.0"
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "unwind"
debug = 0
strip = "symbols"
[profile.release-debug]
inherits = "release"
debug = 2
strip = "none"
"""
LOCK = b"version = 4\n"
TOOLCHAIN = b'[toolchain]\nchannel = "1.86.0"\n'
LOCK_SHA = hashlib.sha256(LOCK).hexdigest()
TOOLCHAIN_SHA = hashlib.sha256(TOOLCHAIN).hexdigest()


def elf(machine: int = 62, interp: bool = False, needed: bool = False) -> bytes:
    data = bytearray(256)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        data,
        0,
        ident,
        2,
        machine,
        1,
        1,
        64,
        0,
        0,
        64,
        56,
        2,
        0,
        0,
        0,
    )
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 1, 0, 0, 0, 1, 1, 1)
    struct.pack_into(
        "<IIQQQQQQ", data, 120, 3 if interp else 2, 0, 192, 0, 0, 32, 32, 8
    )
    struct.pack_into("<qQqQ", data, 192, 1 if needed else 0, 0, 0, 0)
    return bytes(data)


class BuildPolicyTests(unittest.TestCase):
    def test_static_elf_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "program"
            p.write_bytes(elf())
            validate_static_musl_executable(p, "x86_64")
            for bad in (
                elf(interp=True),
                elf(needed=True),
                elf(machine=183),
                b"\x7fELF",
            ):
                p.write_bytes(bad)
                with self.assertRaises(ArtifactError):
                    validate_static_musl_executable(p, "x86_64")

    def test_profile_flags_and_cpp_controls(self) -> None:
        c = Contract(
            "x86_64-unknown-linux-musl",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
        )
        validate_rust_inputs(
            c,
            MANIFEST,
            LOCK,
            TOOLCHAIN,
            {},
            [],
            [],
            effective_cfg=[
                'target_arch="x86_64"',
                'target_env="musl"',
                'target_os="linux"',
                'target_feature="crt-static"',
            ],
            host_rustflags=[],
            allowed_overrides={},
            cargo_configs={},
            cargo_argv=[
                "cargo",
                "build",
                "--locked",
                "--release",
                "--target",
                "x86_64-unknown-linux-musl",
            ],
            rustc_version="rustc 1.86.0 (fixture)",
        )
        validate_cpp_inputs(
            c,
            compiler_flags=["-O3", "-flto"],
            linker_flags=["-static", "-flto"],
            reported_target=c.target,
        )
        for manifest, env, flags, cfg in (
            (
                MANIFEST.replace(b'lto = "fat"', b'lto = "thin"'),
                {},
                [],
                ['target_feature="crt-static"'],
            ),
            (
                MANIFEST + b"\n[profile.release.package.dependency]\nopt-level=0\n",
                {},
                [],
                ['target_feature="crt-static"'],
            ),
            (
                MANIFEST,
                {"CARGO_BUILD_TARGET": "elsewhere"},
                [],
                ['target_feature="crt-static"'],
            ),
            (
                MANIFEST,
                {},
                ["-Ctarget-feature=-crt-static"],
                ['target_feature="crt-static"'],
            ),
            (MANIFEST, {}, ["--codegen=opt-level=0"], ['target_feature="crt-static"']),
            (
                MANIFEST,
                {},
                ["--codegen", "target-feature=-crt-static"],
                ['target_feature="crt-static"'],
            ),
            (MANIFEST, {}, [], []),
        ):
            with self.assertRaises(PolicyError):
                validate_rust_inputs(
                    c,
                    manifest,
                    LOCK,
                    TOOLCHAIN,
                    env,
                    flags,
                    [],
                    effective_cfg=[
                        'target_arch="x86_64"',
                        'target_env="musl"',
                        'target_os="linux"',
                        *cfg,
                    ],
                    host_rustflags=[],
                    allowed_overrides={},
                    cargo_configs={},
                    cargo_argv=[
                        "cargo",
                        "build",
                        "--locked",
                        "--release",
                        "--target",
                        "x86_64-unknown-linux-musl",
                    ],
                    rustc_version="rustc 1.86.0 (fixture)",
                )
        with self.assertRaises(PolicyError):
            validate_cpp_inputs(
                c,
                compiler_flags=["-O3", "-flto"],
                linker_flags=["-flto"],
                reported_target=c.target,
            )

    def test_msvc_runtime_rustdoc_host_and_extension_controls(self) -> None:
        msvc = Contract(
            "x86_64-pc-windows-msvc",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
        )
        cfg = [
            'target_arch="x86_64"',
            'target_env="msvc"',
            'target_os="windows"',
            'target_os="windows"',
        ]
        static = ["-C", "target-feature=+crt-static"]
        validate_rust_inputs(
            msvc,
            MANIFEST,
            LOCK,
            TOOLCHAIN,
            {},
            static,
            static,
            effective_cfg=cfg,
            host_rustflags=[],
            allowed_overrides={},
            cargo_configs={},
            cargo_argv=[
                "cargo",
                "build",
                "--locked",
                "--release",
                "--target",
                "x86_64-pc-windows-msvc",
            ],
            rustc_version="rustc 1.86.0 (fixture)",
        )
        validate_cpp_inputs(
            msvc,
            compiler_flags=["/MT", "/O2", "/GL"],
            linker_flags=["/LTCG"],
            cmake_runtime="MultiThreaded",
            reported_target=msvc.target,
        )
        with self.assertRaises(PolicyError):
            validate_rust_inputs(
                msvc,
                MANIFEST,
                LOCK,
                TOOLCHAIN,
                {},
                static,
                [],
                effective_cfg=cfg,
                host_rustflags=[],
                allowed_overrides={},
                cargo_configs={},
                cargo_argv=[
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    "x86_64-pc-windows-msvc",
                ],
                rustc_version="rustc 1.86.0 (fixture)",
            )
        with self.assertRaises(PolicyError):
            validate_rust_inputs(
                msvc,
                MANIFEST,
                LOCK,
                TOOLCHAIN,
                {},
                static,
                static,
                effective_cfg=cfg,
                host_rustflags=static,
                allowed_overrides={},
                cargo_configs={},
                cargo_argv=[
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    "x86_64-pc-windows-msvc",
                ],
                rustc_version="rustc 1.86.0 (fixture)",
            )
        with self.assertRaises(PolicyError):
            validate_cpp_inputs(
                msvc,
                compiler_flags=["/MD", "/O2", "/GL"],
                linker_flags=["/LTCG"],
                cmake_runtime="MultiThreadedDLL",
                reported_target=msvc.target,
            )
        extension = Contract(
            "x86_64-pc-windows-msvc",
            "python-extension",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
            python_boundary_audited=True,
        )
        dynamic = ["-C", "target-feature=-crt-static"]
        validate_rust_inputs(
            extension,
            MANIFEST,
            LOCK,
            TOOLCHAIN,
            {},
            dynamic,
            dynamic,
            effective_cfg=cfg,
            host_rustflags=[],
            allowed_overrides={},
            cargo_configs={},
            cargo_argv=[
                "cargo",
                "build",
                "--locked",
                "--release",
                "--target",
                "x86_64-pc-windows-msvc",
            ],
            rustc_version="rustc 1.86.0 (fixture)",
        )
        validate_cpp_inputs(
            extension,
            compiler_flags=["/MD", "/O2", "/GL"],
            linker_flags=["/LTCG"],
            cmake_runtime="MultiThreadedDLL",
            reported_target=extension.target,
        )
        with self.assertRaises(PolicyError):
            validate_cpp_inputs(
                extension,
                compiler_flags=["/MT", "/O2", "/GL"],
                linker_flags=["/LTCG"],
                cmake_runtime="MultiThreaded",
                reported_target=extension.target,
            )

    def test_target_linker_and_inherited_config_controls(self) -> None:
        from build_policy.config import validate_cargo_configs

        c = Contract(
            "x86_64-unknown-linux-musl",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
            rust_linker="/tool/musl-cc",
        )
        validate_cargo_configs(
            c,
            {
                "project": b'[target.x86_64-unknown-linux-musl]\nlinker="/tool/musl-cc"\n'
            },
        )
        for raw in (
            b'[build]\ntarget="other"\n',
            b'[target.x86_64-unknown-linux-musl]\nrustflags=["-Ctarget-feature=-crt-static"]\n',
            b'[target.x86_64-unknown-linux-musl]\nlinker="/wrong"\n',
            b'[env]\nRUSTFLAGS="-Copt-level=0"\n',
            b'include="other.toml"\n',
        ):
            with self.assertRaises(PolicyError):
                validate_cargo_configs(c, {"project": raw})

    def test_scoped_msvc_environment_must_match_effective_flags(self) -> None:
        c = Contract(
            "x86_64-pc-windows-msvc",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
        )
        flags = ["-C", "target-feature=+crt-static"]
        env = {
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C target-feature=+crt-static",
            "RUSTDOCFLAGS": "-C target-feature=+crt-static",
        }

        def check(actual_env: dict[str, str]) -> None:
            validate_rust_inputs(
                c,
                MANIFEST,
                LOCK,
                TOOLCHAIN,
                actual_env,
                flags,
                flags,
                effective_cfg=[
                    'target_arch="x86_64"',
                    'target_env="msvc"',
                    'target_os="windows"',
                    'target_os="windows"',
                ],
                host_rustflags=[],
                allowed_overrides=env,
                cargo_configs={},
                cargo_argv=[
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    c.target,
                ],
                rustc_version="rustc 1.86.0 (fixture)",
            )

        check(env)
        altered = {**env, "RUSTDOCFLAGS": "-C target-feature=-crt-static"}
        with self.assertRaises(PolicyError):
            check(altered)

    def test_actual_cargo_command_and_compiler_pin(self) -> None:
        c = Contract(
            "x86_64-unknown-linux-musl",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
        )
        cfg = [
            'target_arch="x86_64"',
            'target_env="musl"',
            'target_os="linux"',
            'target_feature="crt-static"',
        ]
        bad_cases = [
            (
                ["cargo", "build", "--release", "--target", c.target],
                "rustc 1.86.0 (fixture)",
            ),
            (
                [
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    "aarch64-unknown-linux-musl",
                ],
                "rustc 1.86.0 (fixture)",
            ),
            (
                ["cargo", "build", "--locked", "--release", "--target", c.target],
                "rustc 1.87.0 (fixture)",
            ),
            (
                [
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    c.target,
                    "--config=build.target=other",
                ],
                "rustc 1.86.0 (fixture)",
            ),
        ]
        for argv, version in bad_cases:
            with self.assertRaises(PolicyError):
                validate_rust_inputs(
                    c,
                    MANIFEST,
                    LOCK,
                    TOOLCHAIN,
                    {},
                    [],
                    [],
                    effective_cfg=cfg,
                    host_rustflags=[],
                    allowed_overrides={},
                    cargo_configs={},
                    cargo_argv=argv,
                    rustc_version=version,
                )

    def test_digest_and_dynamic_linker_negatives(self) -> None:
        c = Contract(
            "x86_64-unknown-linux-musl",
            "executable",
            "1.86.0",
            "1.85.0",
            4,
            LOCK_SHA,
            TOOLCHAIN_SHA,
        )
        cfg = [
            'target_arch="x86_64"',
            'target_env="musl"',
            'target_os="linux"',
            'target_feature="crt-static"',
        ]
        for lock, tool in (
            (LOCK + b"# changed\n", TOOLCHAIN),
            (LOCK, TOOLCHAIN + b"# changed\n"),
        ):
            with self.assertRaises(PolicyError):
                validate_rust_inputs(
                    c,
                    MANIFEST,
                    lock,
                    tool,
                    {},
                    [],
                    [],
                    effective_cfg=cfg,
                    host_rustflags=[],
                    allowed_overrides={},
                    cargo_configs={},
                    cargo_argv=[
                        "cargo",
                        "build",
                        "--locked",
                        "--release",
                        "--target",
                        c.target,
                    ],
                    rustc_version="rustc 1.86.0 (fixture)",
                )
        for link in (
            ["-static", "-flto", "-Wl,-Bdynamic"],
            ["-static", "-flto", "@opaque.rsp"],
        ):
            with self.assertRaises(PolicyError):
                validate_cpp_inputs(
                    c,
                    compiler_flags=["-O3", "-flto"],
                    linker_flags=link,
                    reported_target=c.target,
                )

    def test_gnu_macos_and_freebsd_native_linkage_is_allowed(self) -> None:
        cases = [
            (
                "x86_64-pc-windows-gnu",
                ['target_arch="x86_64"', 'target_os="windows"', 'target_env="gnu"'],
            ),
            ("aarch64-apple-darwin", ['target_arch="aarch64"', 'target_os="macos"']),
            ("x86_64-unknown-freebsd", ['target_arch="x86_64"', 'target_os="freebsd"']),
        ]
        from typing import cast
        from build_policy.policy import Target

        for target, cfg in cases:
            c = Contract(
                cast(Target, target),
                "executable",
                "1.86.0",
                "1.85.0",
                4,
                LOCK_SHA,
                TOOLCHAIN_SHA,
            )
            validate_rust_inputs(
                c,
                MANIFEST,
                LOCK,
                TOOLCHAIN,
                {},
                [],
                [],
                effective_cfg=cfg,
                host_rustflags=[],
                allowed_overrides={},
                cargo_configs={},
                cargo_argv=[
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--target",
                    target,
                ],
                rustc_version="rustc 1.86.0 (fixture)",
            )
            validate_cpp_inputs(
                c,
                compiler_flags=["-O3", "-flto"],
                linker_flags=["-flto"],
                reported_target=target,
            )
