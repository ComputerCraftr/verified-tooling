# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed Rustdoc driver controls; compiler execution is externally scheduled."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from build_policy import rustdoc, rust_quality


class RustdocTests(unittest.TestCase):
    def test_environment_rejects_overrides_and_accepts_explicit_crt(self) -> None:
        with patch.dict(
            os.environ, {"RUSTDOCFLAGS": "-C target-feature=+crt-static"}, clear=True
        ):
            self.assertIn(
                "-D warnings",
                rustdoc.environment(("-C", "target-feature=+crt-static"))[
                    "RUSTDOCFLAGS"
                ],
            )
            with self.assertRaises(ValueError):
                rustdoc.environment(())
        for bad in (
            {"CARGO_ENCODED_RUSTDOCFLAGS": "-Awarnings"},
            {"RUSTDOCFLAGS": "-Awarnings"},
            {"CARGO_BUILD_TARGET": "bad"},
        ):
            with patch.dict(os.environ, bad, clear=True), self.assertRaises(ValueError):
                rustdoc.environment(())

    def test_real_driver_checks_controls_and_nonempty_fresh_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "Cargo.toml"
            manifest.write_text("[workspace]\n", encoding="utf-8")
            source = root / "lib.rs"
            source.write_text("pub fn value() {}\n", encoding="utf-8")
            metadata = json.dumps(
                {
                    "workspace_root": str(root),
                    "workspace_members": ["p"],
                    "packages": [
                        {
                            "id": "p",
                            "name": "example",
                            "manifest_path": str(manifest),
                            "targets": [
                                {
                                    "doc": True,
                                    "name": "example",
                                    "kind": ["lib"],
                                    "src_path": str(source),
                                },
                                {
                                    "doc": True,
                                    "name": "example",
                                    "kind": ["bin"],
                                    "src_path": str(source),
                                },
                            ],
                        }
                    ],
                }
            )
            calls: list[list[str]] = []

            def fake(
                command: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(command)
                if "metadata" in command:
                    return subprocess.CompletedProcess(command, 0, metadata, "")
                target = Path(command[command.index("--target-dir") + 1])
                if target.name == "broken":
                    return subprocess.CompletedProcess(
                        command, 1, "", "broken_intra_doc_links missing_item"
                    )
                if target.name == "workspace-target":
                    index = target / "doc" / "example" / "index.html"
                    index.parent.mkdir(parents=True)
                    index.write_text("documentation", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, "", "")

            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(rust_quality, "verify_toolchain"),
                patch.object(rust_quality.process, "run", side_effect=fake),
            ):
                rustdoc.run(
                    manifest,
                    toolchain=rust_quality.Toolchain("rustup", "1.101.0"),
                    control_parent=root,
                )
            self.assertEqual(len(calls), 4)
            self.assertEqual(sum("doc" in call for call in calls), 3)

    def test_false_broken_control_and_missing_docs_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "Cargo.toml"
            manifest.touch()
            good = subprocess.CompletedProcess([], 0, "", "")
            broken = subprocess.CompletedProcess(
                [], 1, "", "broken_intra_doc_links missing_item"
            )
            toolchain = rust_quality.Toolchain("rustup", "1.101.0")
            for outputs, message in (
                ([good, good], "broken control"),
                ([good, broken, good], "missing generated"),
            ):
                with (
                    self.subTest(message=message),
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(rust_quality, "verify_toolchain"),
                    patch.object(rustdoc, "documented_targets", return_value=("x",)),
                    patch.object(rust_quality.process, "run", side_effect=outputs),
                    self.assertRaisesRegex(RuntimeError, message),
                ):
                    rustdoc.run(manifest, toolchain=toolchain, control_parent=root)

    def test_empty_targets_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "Cargo.toml"
            manifest.touch()
            metadata = json.dumps(
                {
                    "workspace_root": str(root),
                    "workspace_members": ["p"],
                    "packages": [
                        {
                            "id": "p",
                            "name": "example",
                            "manifest_path": str(manifest),
                            "targets": [],
                        }
                    ],
                }
            )
            with patch.object(
                rust_quality.process,
                "run",
                return_value=subprocess.CompletedProcess([], 0, metadata, ""),
            ):
                with self.assertRaisesRegex(ValueError, "empty package targets"):
                    rustdoc.documented_targets(
                        manifest, rust_quality.Toolchain("rustup", "1.101.0"), {}
                    )
