# SPDX-License-Identifier: BSD-3-Clause
"""Typed Rust quality policy, exact argv and fail-closed parsing controls."""

from pathlib import Path
import tempfile
from typing import Literal
import unittest
from unittest.mock import patch

from build_policy import rust_quality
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
                self.assertIn("unused_must_use", command)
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
                getattr(rust_quality, "_check_environment")(env)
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
            manifest.write_text("[workspace]\n", encoding="utf-8")
            with (
                patch.object(rust_quality.process, "run") as run,
                patch("build_policy.rust_quality_controls.run_controls") as controls,
            ):
                rust_quality.run_quality(manifest, "adapter", controls=True)
            self.assertEqual(run.call_count, 4)
            self.assertEqual(
                [call.args[0][2] for call in run.call_args_list],
                ["fmt", "check", "clippy", "clippy"],
            )
            self.assertNotIn("--all-features", run.call_args_list[2].args[0])
            self.assertIn("--all-features", run.call_args_list[3].args[0])
            controls.assert_called_once()
