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
                valid + "\n\n",
                "stable installed - rustc 1.0\n" + valid,
                raw.replace('"fresh": false', '"fresh": true, "fresh": false')
                + "\n"
                + finish,
                valid.replace("demo", "other"),
                valid.replace("true", "false"),
                valid.replace("lib.rs", "missing.rs"),
            ):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    cargo_events.verify(text, plan, all_features=True)
            artifact.unlink()
            with self.assertRaisesRegex(ValueError, "absent"):
                cargo_events.verify(valid, plan, all_features=True)

    def test_executable_still_requires_one_verified_nonfresh_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "demo"
            source = root / "main.rs"
            binary.touch()
            source.touch()
            target = {"name": "demo", "src_path": str(source), "kind": ["bin"]}
            plan = cargo_events.targets({"id": "demo", "targets": [target]})
            selected = next(iter(plan))
            raw = json.dumps(
                dict(
                    reason="compiler-artifact",
                    target=target,
                    package_id="demo",
                    executable=str(binary),
                    filenames=[str(binary)],
                    fresh=False,
                )
            )
            valid = raw + '\r\n{"reason":"build-finished","success":true}\r\n'
            self.assertEqual(
                cargo_events.selected_executable(valid, plan, selected), binary
            )
            for changed in (
                raw,
                raw + "\n" + valid,
                valid.replace("false", "true"),
                valid + "{}",
            ):
                with self.assertRaises(ValueError):
                    cargo_events.selected_executable(changed, plan, selected)


class MessageChecks(unittest.TestCase):
    def test_preserves_diagnostics_and_unicode_separators(self) -> None:
        text = "one\u2028two\u2029three\u0085four"
        raw = json.dumps({"message": {"rendered": text}}, ensure_ascii=False)
        events = cargo_events.parse_messages(
            "\r\n \t\n" + raw + '\r\n{}\n{"message":null}\n'
            '{"message":{"rendered":2}}\n{"message":{"rendered":"last"}}\r\n'
        )
        self.assertEqual(len(events), 5)
        self.assertEqual(
            list(cargo_events.rendered_diagnostics(iter(events))), [text, "last"]
        )

    def test_rustup_status_requires_explicit_opt_in(self) -> None:
        for status in (
            "stable installed - rustc 1.0",
            " beta unchanged - rustc 2",
            "nightly-x86_64-unknown-linux-gnu updated - rustc 3",
        ):
            output = status + "\r\n{}\n"
            with self.assertRaisesRegex(ValueError, "line 1"):
                cargo_events.parse_messages(output)
            self.assertEqual(
                cargo_events.parse_messages(output, allow_rustup_status=True), [{}]
            )
        with self.assertRaises(ValueError) as error:
            cargo_events.parse_messages(
                "{}\ncross status text\n", allow_rustup_status=True
            )
        self.assertEqual(
            str(error.exception), "line 2 was not JSON: 'cross status text'"
        )

    def test_invalid_values_keep_physical_line_numbers(self) -> None:
        for raw in (
            '{"a":1,"a":2}',
            '{"x":[{"a":1,"\\u0061":2}]}',
            "[]",
            "1",
            "null",
            '"string"',
            "false",
            '{"x":NaN}',
            '{"x":Infinity}',
            '{"x":-Infinity}',
            '{"x":[1e999]}',
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, r"^line 3:"):
                cargo_events.parse_messages("{}\r\n\n" + raw)
        with self.assertRaises(ValueError) as error:
            cargo_events.parse_messages("z" * 201)
        self.assertEqual(
            str(error.exception), "line 1 was not JSON: '" + "z" * 197 + "...'"
        )
