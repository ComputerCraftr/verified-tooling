# SPDX-License-Identifier: BSD-3-Clause
"""Reported Cargo package graph and bounded file inventory controls."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from build_policy import cargo_metadata


class MetadataTests(unittest.TestCase):
    def test_graph_targets_hashes_and_incomplete_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "src"
            source.mkdir()
            (root / "Cargo.toml").write_text(
                "[package]\nname='fixture'\nversion='0.1.0'\n"
            )
            (root / "Cargo.lock").write_text(
                'version=4\n[[package]]\nname="fixture"\nversion="0.1.0"\n'
            )
            (source / "lib.rs").write_text("pub fn f() {}\n")
            (root / "build.rs").write_text("fn main() {}\n")
            cargo = root.parent / (root.name + "-cargo")
            rustc = root.parent / (root.name + "-rustc")
            cargo.write_bytes(b"cargo")
            rustc.write_bytes(b"rustc")
            self.addCleanup(cargo.unlink)
            self.addCleanup(rustc.unlink)
            metadata: dict[str, object] = {
                "version": 1,
                "workspace_root": str(root),
                "packages": [
                    {
                        "id": "fixture",
                        "name": "fixture",
                        "version": "0.1.0",
                        "source": None,
                        "manifest_path": str(root / "Cargo.toml"),
                        "targets": [
                            {
                                "name": "fixture",
                                "kind": ["proc-macro"],
                                "src_path": str(source / "lib.rs"),
                            },
                            {
                                "name": "build-script-build",
                                "kind": ["custom-build"],
                                "src_path": str(root / "build.rs"),
                            },
                        ],
                    }
                ],
                "resolve": {"nodes": [{"id": "fixture", "dependencies": []}]},
            }
            env = (("PATH", "/usr/bin"),)

            def run(value: object) -> cargo_metadata.Observation:
                with patch.object(
                    cargo_metadata.process,
                    "check_output",
                    side_effect=[json.dumps(value).encode(), "cargo 1\n", "rustc 1\n"],
                ):
                    return cargo_metadata.observe(root, cargo, rustc, env)

            with patch("os.scandir", side_effect=PermissionError("unreadable")):
                with self.assertRaises(PermissionError):
                    run(metadata)
            observation = run(metadata)
            self.assertEqual(
                {
                    kind
                    for _, kinds, _ in observation.packages[0].targets
                    for kind in kinds
                },
                {"proc-macro", "custom-build"},
            )
            self.assertIn("undeclared-reads", observation.limitations)
            self.assertIn(
                str(root / "build.rs"), {item.path for item in observation.inputs}
            )
            (root / "build.rs").write_text("fn main() { println!(); }\n")
            self.assertNotEqual(observation.inputs, run(metadata).inputs)
            broken = dict(metadata)
            broken["resolve"] = {"nodes": []}
            with self.assertRaisesRegex(ValueError, "incomplete"):
                run(broken)
            (root / "Cargo.lock").write_text("version=4\n")
            with self.assertRaisesRegex(ValueError, "Cargo.lock"):
                run(metadata)
            (root / "Cargo.lock").write_text(
                'version=4\n[[package]]\nname="fixture"\nversion="0.1.0"\n'
            )
            (source / "link").symlink_to(root / "build.rs")
            with self.assertRaisesRegex(ValueError, "linked"):
                run(metadata)
