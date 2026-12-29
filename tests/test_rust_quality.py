# SPDX-License-Identifier: BSD-3-Clause
"""Typed Rust quality policy, exact argv and fail-closed parsing controls."""

from pathlib import Path
import tempfile
from typing import Literal
import unittest
from unittest.mock import patch

from build_policy import cargo_events, rust_quality
from build_policy.rust_quality_controls import error_codes


class RustQualityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = (
            Path(rust_quality.__file__).with_name("rust_quality.toml").read_bytes()
        )
        self.policy = rust_quality.load_policy(self.source)

    def test_modes_have_exact_forbids_denials_and_locked_scope(self) -> None:
        modes: tuple[Literal["production", "adapter", "test"], ...] = (
            "production",
            "adapter",
            "test",
        )
        for mode in modes:
            with self.subTest(mode=mode):
                command = rust_quality.clippy_argv(
                    self.policy, Path("Cargo.toml"), mode, all_features=True
                )
                self.assertEqual(
                    command[:4], ["cargo", "+1.101.0", "clippy", "--manifest-path"]
                )
                self.assertIn("--locked", command)
                self.assertIn("--workspace", command)
                self.assertIn("--all-targets", command)
                self.assertIn("--all-features", command)
                for lint in (
                    "unused_must_use",
                    "let_underscore_drop",
                    "clippy::let_underscore_must_use",
                    "clippy::mem_forget",
                ):
                    self.assertEqual(command.count(lint), 1)
                    self.assertEqual(command[command.index(lint) - 1], "-D")
                self.assertIn("clippy::cast_possible_truncation", command)
                self.assertEqual(command[command.index("dead_code") - 1], "-F")
                self.assertEqual(
                    command[command.index("clippy::undocumented_unsafe_blocks") - 1],
                    "-F",
                )
                self.assertEqual(
                    "clippy::cognitive_complexity" in command, mode == "adapter"
                )

    def test_weakened_missing_duplicate_unknown_and_pin_fail_closed(self) -> None:
        for broken in (
            self.source.replace(b'  "dead_code",\n', b""),
            self.source.replace(
                b'  "dead_code",\n', b'  "dead_code",\n  "dead_code",\n'
            ),
            self.source.replace(b'  "unused_must_use",', b'  "unrelated",'),
            self.source.replace(b"1.101.0", b"1.100.1"),
            self.source + b"\n[unexpected]\nvalue=1\n",
        ):
            with self.assertRaises(ValueError):
                rust_quality.load_policy(broken)

    def test_environment_and_json_fail_closed(self) -> None:
        for env in (
            {"RUSTFLAGS": "--cap-lints=allow"},
            {"CARGO_TARGET_X_RUSTFLAGS": "-A warnings"},
            {"RUSTC_WRAPPER": "wrapper"},
        ):
            with self.assertRaises(ValueError):
                rust_quality.check_environment(env)
        self.assertEqual(
            error_codes(
                '{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0453"}}}\n'
            ),
            {"E0453"},
        )
        with self.assertRaises(RuntimeError):
            error_codes("not json")

    def test_runner_invokes_one_canonical_sequence_and_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                '[package]\nname="fixture"\nversion="0.0.0"\n[workspace]\n',
                encoding="utf-8",
            )
            selection = rust_quality.ManifestSelection(manifest, (manifest,))
            with (
                patch.object(rust_quality.process, "run") as run,
                patch.object(cargo_events, "verify", return_value="verified") as verify,
                patch.object(rust_quality, "verify_toolchain"),
                patch.object(
                    rust_quality, "metadata_selection", return_value=selection
                ),
                patch("build_policy.rust_quality_controls.run_controls") as controls,
            ):
                run.return_value.returncode = 0
                rust_quality.run_quality(manifest, "adapter", controls=True)
            self.assertEqual(verify.call_count, 3)
            self.assertEqual(run.call_count, 4)
            for call in run.call_args_list:
                self.assertEqual(
                    call.kwargs["env"]["CLIPPY_CONF_DIR"],
                    str(Path(rust_quality.__file__).resolve().parent / "presets"),
                )
            self.assertEqual(
                [call.args[0][2] for call in run.call_args_list],
                ["fmt", "check", "clippy", "clippy"],
            )
            self.assertNotIn("--all-features", run.call_args_list[2].args[0])
            self.assertIn("--all-features", run.call_args_list[3].args[0])
            controls.assert_called_once()

    def test_tarball_versions_require_native_package_identity(self) -> None:
        with patch("build_policy.rust_quality.sys.platform", "freebsd15"):
            native = rust_quality.Toolchain("native", "1.101.0")
        rustup = rust_quality.Toolchain("rustup", "1.101.0")
        compiler = "rustc 1.101.0 (built from a source tarball)"
        clippy = "clippy 0.1.101"
        rust_quality.verify_versions(native, compiler, clippy)
        for pair in [(rustup, clippy), (native, "clippy 0.1.100")]:
            with self.assertRaises(ValueError):
                rust_quality.verify_versions(pair[0], compiler, pair[1])
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            rust_quality.verify_versions(
                native,
                "rustc 1.101.0 (1234567 2026-12-24)",
                clippy + " (abcdef0 2026-12-24)",
            )
        with (
            patch("build_policy.rust_quality.shutil.which", return_value=__file__),
            patch.object(
                rust_quality.process,
                "check_output",
                side_effect=["rust-1", "rust-1", "rust-2"],
            ),
        ):
            with self.assertRaisesRegex(ValueError, "identities differ"):
                rust_quality.verify_package()

    def test_scoped_targets_and_native_selection(self) -> None:
        scope = rust_quality.CargoScope("pkthere", "bin", "pkthere")
        flags = rust_quality.clippy_argv(
            self.policy,
            Path("Cargo.toml"),
            "production",
            all_features=True,
            scope=scope,
            toolchain=rust_quality.Toolchain("rustup", "1.98.0"),
        )
        self.assertEqual(flags[:3], ["cargo", "+1.98.0", "clippy"])
        self.assertIn("--no-deps", flags)
        self.assertNotIn("--workspace", flags)
        with self.assertRaises(ValueError):
            rust_quality.CargoScope("--bad", "bin", "pkthere")
        with self.assertRaises(ValueError):
            rust_quality.CargoScope("pkthere", "lib", "unexpected")
        with patch("build_policy.rust_quality.sys.platform", "freebsd15"):
            native = rust_quality.Toolchain("native", "1.101.0")
            native_flags = rust_quality.clippy_argv(
                self.policy,
                Path("Cargo.toml"),
                "test",
                all_features=False,
                toolchain=native,
            )
            self.assertEqual(native_flags[:2], ["cargo", "clippy"])
        with patch("build_policy.rust_quality.sys.platform", "linux"):
            with self.assertRaises(ValueError):
                rust_quality.Toolchain("native", "1.101.0")
