# SPDX-License-Identifier: BSD-3-Clause
"""Verify manifest scope and mandatory per-profile execution."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from quality import rust


class RustPlanTests(unittest.TestCase):
    def test_missing_manifest_and_wrong_toolchain_fail_before_build(self) -> None:
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict("os.environ", {}, clear=True),
        ):
            root = Path(d).resolve()
            with self.assertRaises(FileNotFoundError):
                rust.run(root, "Cargo.toml", "production")
            (root / "Cargo.toml").touch()
            with self.assertRaisesRegex(ValueError, "RUSTUP_TOOLCHAIN"):
                rust.run(root, "Cargo.toml", "production")
            with self.assertRaisesRegex(ValueError, "invalid Rust"):
                rust.run(root, str(root / "Cargo.toml"), "production")

    def test_empty_second_profile_cannot_inherit_first_pass(self) -> None:
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict("os.environ", {"RUSTUP_TOOLCHAIN": "1.101.0"}),
            patch("build_policy.rust_quality.run_quality") as lint,
            patch("build_policy.rustdoc.run") as doc,
            patch("ci_plan.workspace.run_workspace", side_effect=[7, 0]) as tests,
        ):
            root = Path(d).resolve()
            (root / "Cargo.toml").touch()
            with self.assertRaisesRegex(ValueError, "passing tests"):
                rust.run(root, "Cargo.toml", "production")
            lint.assert_called_once()
            doc.assert_called_once()
            default, features = tests.call_args_list
            self.assertNotIn("--all-features", default.args[0])
            self.assertIn("--all-features", features.args[0])
