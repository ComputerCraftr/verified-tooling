# SPDX-License-Identifier: BSD-3-Clause
"""Scheduled integration: real offline Cargo build and emitted output."""

from __future__ import annotations

from dataclasses import replace

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from build_policy import cargo_events, cargo_producer, cargo_producer_controller
from process import python_process


def initialize(root: Path, *, missing_dependency: bool) -> str:
    root.mkdir()
    (root / "src").mkdir()
    dependency = (
        '\n[dependencies]\nnonexistent_fixture_dependency_964298 = "=0.0.0"\n'
        if missing_dependency
        else ""
    )
    (root / "Cargo.toml").write_text(
        '[package]\nname = "producer_fixture"\nversion = "0.1.0"\nedition = "2021"\n'
        + dependency
    )
    (root / "src/main.rs").write_text('fn main() { println!("generated fixture"); }\n')
    (root / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "producer_fixture"\nversion = "0.1.0"\n'
    )
    for command in (
        ["git", "init", "-q"],
        ["git", "add", "."],
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    ):
        python_process.run(command, cwd=root, check=True, timeout=30)
    result = python_process.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=30
    )
    return result.strip()


def environment() -> tuple[tuple[str, str], ...]:
    permitted = (
        "PATH",
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
    )
    return tuple(
        sorted((name, os.environ[name]) for name in permitted if name in os.environ)
    )


class RealCargoProducerTests(unittest.TestCase):
    def test_real_offline_build_and_emission(self) -> None:
        cargo_path = shutil.which("cargo")
        self.assertIsNotNone(cargo_path)
        cargo = Path(str(cargo_path)).absolute()
        with tempfile.TemporaryDirectory(prefix="cargo-producer-real-") as tmp:
            root = Path(tmp).resolve()
            source = root / "original"
            revision = initialize(source, missing_dependency=False)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            tree = python_process.check_output(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=source, text=True
            ).strip()
            env = environment()

            def context(staged: Path, argv: tuple[str, ...]) -> cargo_producer.Context:
                identity = cargo_producer.file_identity
                return cargo_producer.Context(
                    revision,
                    tree,
                    (identity(staged / "src/main.rs"), identity(staged / "Cargo.toml")),
                    (identity(staged / "Cargo.lock"),),
                    (identity(cargo.resolve()),),
                    env,
                    argv,
                )

            build = cargo_producer_controller.build_in_private_checkout(
                source,
                revision,
                frozenset(),
                scratch,
                cargo,
                "producer_fixture",
                env,
                context,
                timeout=120,
                max_log_bytes=1_000_000,
            )
            staged, events = build.staged, build.events
            artifacts = [
                json.loads(line)
                for line in events.splitlines()
                if json.loads(line).get("reason") == "compiler-artifact"
            ]
            matches = [
                event
                for event in artifacts
                if event["target"]["name"] == "producer_fixture"
                and event["target"]["kind"] == ["bin"]
            ]
            self.assertEqual(len(matches), 1)
            event = matches[0]
            target = cargo_events.Target(
                event["package_id"],
                "producer_fixture",
                ("bin",),
                str(staged / "src/main.rs"),
            )
            foreign = root / "foreign-executable"
            foreign.write_text("not the selected Cargo executable")
            altered: list[str] = []
            for line in events.splitlines():
                value = json.loads(line)
                if (
                    value.get("reason") == "compiler-artifact"
                    and value.get("package_id") == target.package
                    and value.get("target", {}).get("name") == target.name
                ):
                    value["executable"] = str(foreign)
                    value["filenames"] = [str(foreign)]
                altered.append(json.dumps(value))
            refused = scratch / "refused.txt"
            with self.assertRaisesRegex(
                ValueError, "outside the controlled target path"
            ):
                cargo_producer_controller.emit_and_seal(
                    replace(build, events="\n".join(altered)),
                    {target: True},
                    target,
                    (),
                    refused,
                    timeout=30,
                    max_output_bytes=1024,
                )
            self.assertFalse(
                refused.exists(), "foreign executable must never be launched"
            )
            output = scratch / "emitted.txt"
            receipt = cargo_producer_controller.emit_and_seal(
                build,
                {target: True},
                target,
                (),
                output,
                timeout=30,
                max_output_bytes=1024,
            )
            self.assertEqual(output.read_bytes(), b"generated fixture\n")
            self.assertEqual(
                json.loads(receipt)["outputs"]["emitted.txt"]["size"],
                len(output.read_bytes()),
            )
            with self.assertRaises(ValueError):
                cargo_producer_controller.emit_and_seal(
                    build,
                    {target: True},
                    target,
                    (),
                    output,
                    timeout=30,
                    max_output_bytes=1024,
                )
            missing = root / "missing"
            missing_rev = initialize(missing, missing_dependency=True)
            other = root / "missing-scratch"
            other.mkdir(mode=0o700)
            missing_tree = python_process.check_output(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=missing, text=True
            ).strip()

            def missing_context(
                staged: Path, argv: tuple[str, ...]
            ) -> cargo_producer.Context:
                return cargo_producer.Context(
                    missing_rev,
                    missing_tree,
                    (
                        cargo_producer.file_identity(staged / "src/main.rs"),
                        cargo_producer.file_identity(staged / "Cargo.toml"),
                    ),
                    (cargo_producer.file_identity(staged / "Cargo.lock"),),
                    (cargo_producer.file_identity(cargo.resolve()),),
                    env,
                    argv,
                )

            with self.assertRaisesRegex(ValueError, "Cargo build failed"):
                cargo_producer_controller.build_in_private_checkout(
                    missing,
                    missing_rev,
                    frozenset(),
                    other,
                    cargo,
                    "producer_fixture",
                    env,
                    missing_context,
                    timeout=120,
                    max_log_bytes=1_000_000,
                )
