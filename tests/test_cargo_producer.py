# SPDX-License-Identifier: BSD-3-Clause
"""Controlled observation joins do not imply an independently trusted build."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from build_policy import cargo_events, cargo_producer


class ProducerTests(unittest.TestCase):
    def test_controlled_observation_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, dep, tool, exe, output = (
                root / name
                for name in ("main.rs", "Cargo.lock", "rustc", "program", "out.c")
            )
            for path in (source, dep, tool, exe, output):
                path.write_bytes(path.name.encode())
            identity = cargo_producer.file_identity
            context = cargo_producer.Context(
                "a" * 40,
                "b" * 40,
                (identity(source),),
                (identity(dep),),
                (identity(tool),),
                (("PATH", "/usr/bin"),),
                (
                    "cargo",
                    "build",
                    "--locked",
                    "--message-format=json",
                    "--bin",
                    "program",
                ),
            )
            raw_target = {"name": "program", "src_path": str(source), "kind": ["bin"]}
            target = next(
                iter(cargo_events.targets({"id": "pkg", "targets": [raw_target]}))
            )
            plan = {target: True}
            event = {
                "reason": "compiler-artifact",
                "target": raw_target,
                "package_id": "pkg",
                "filenames": [str(exe)],
                "executable": str(exe),
                "fresh": False,
            }
            finish = json.dumps({"reason": "build-finished", "success": True})
            events = json.dumps(event) + "\n" + finish
            artifact = identity(exe)
            outputs = {"out.c": identity(output)}

            def seal(
                before: cargo_producer.Context = context,
                after: cargo_producer.Context = context,
                raw: str = events,
                code: int = 0,
            ) -> bytes:
                return cargo_producer.seal(
                    before,
                    after,
                    raw,
                    plan,
                    target,
                    artifact,
                    (str(exe), "--emit"),
                    (("PATH", "/usr/bin"),),
                    code,
                    outputs,
                )

            receipt = json.loads(seal())
            self.assertEqual(
                receipt["trust"],
                "trusted-controller-and-complete-input-closure-required",
            )
            self.assertNotIn("/usr/bin", seal().decode())
            self.assertEqual(receipt["build_environment"]["keys"], ["PATH"])
            with self.assertRaises(ValueError):
                seal(before=replace(context, environment=(("LD_PRELOAD", "secret"),)))
            self.assertEqual(
                receipt["outputs"]["out.c"]["sha256"], identity(output).sha256
            )
            for raw in (
                finish,
                events + "\n" + finish,
                json.dumps({**event, "fresh": True}) + "\n" + finish,
                json.dumps({**event, "executable": str(tool)}) + "\n" + finish,
            ):
                with self.subTest(raw=raw), self.assertRaises(ValueError):
                    seal(raw=raw)
            with self.assertRaises(ValueError):
                seal(code=1)
            with self.assertRaises(ValueError):
                seal(after=replace(context, source_tree="c" * 40))
            with self.assertRaises(ValueError):
                seal(before=replace(context, dependencies=()))
            dep.write_bytes(b"mutated")
            with self.assertRaises(ValueError):
                seal()
            dep.write_bytes(b"Cargo.lock")
            output.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                seal()
