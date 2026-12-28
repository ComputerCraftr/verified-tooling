# SPDX-License-Identifier: BSD-3-Clause
"""Cargo target coverage against actual metadata and an independent output."""

import json
from pathlib import Path
import tempfile
import unittest

from build_policy import cargo_events


class ArtifactChecks(unittest.TestCase):
    def test_green_terminal_alone_does_not_cover_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "lib.rs"
            artifact = root / "libdemo.rmeta"
            source.write_bytes(b"")
            artifact.write_bytes(b"metadata")
            target = {"name": "demo", "src_path": str(source), "kind": ["lib"]}
            plan = cargo_events.targets({"id": "demo", "targets": [target]})
            event = {
                "reason": "compiler-artifact",
                "target": target,
                "package_id": "demo",
                "filenames": [str(artifact)],
                "fresh": False,
            }
            finish = json.dumps({"reason": "build-finished", "success": True})
            raw = json.dumps(event)
            valid = raw + "\n" + finish
            self.assertIn(
                "Verified 1", cargo_events.verify(valid, plan, all_features=True)
            )
            for text in (
                "",
                finish,
                raw,
                valid + "\n" + finish,
                valid.replace("demo", "other"),
                valid.replace("true", "false"),
                valid.replace("lib.rs", "missing.rs"),
            ):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    cargo_events.verify(text, plan, all_features=True)
            artifact.unlink()
            with self.assertRaisesRegex(ValueError, "absent"):
                cargo_events.verify(valid, plan, all_features=True)
