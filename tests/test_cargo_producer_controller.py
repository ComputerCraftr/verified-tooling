# SPDX-License-Identifier: BSD-3-Clause
"""Basic preflight refusals before a private Cargo build can start."""

from pathlib import Path
import tempfile
import unittest

from build_policy import cargo_producer, cargo_producer_controller


def no_context(_root: Path, _argv: tuple[str, ...]) -> cargo_producer.Context:
    raise AssertionError("preflight must refuse before capturing context")


class PrivateBuildTests(unittest.TestCase):
    def test_nonempty_scratch_and_unsafe_environment_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / "source"
            scratch = root / "scratch"
            source.mkdir()
            scratch.mkdir(mode=0o700)
            cargo = root / "cargo"
            cargo.write_bytes(b"placeholder")
            (scratch / "occupied").write_bytes(b"do not overwrite")
            with self.assertRaisesRegex(ValueError, "empty"):
                cargo_producer_controller.build_in_private_checkout(
                    source,
                    "a" * 40,
                    frozenset(),
                    scratch,
                    cargo,
                    "sample",
                    (("PATH", "/usr/bin"),),
                    no_context,
                    timeout=1,
                    max_log_bytes=1000,
                )
            with self.assertRaisesRegex(ValueError, "environment"):
                cargo_producer_controller.build_in_private_checkout(
                    source,
                    "a" * 40,
                    frozenset(),
                    scratch,
                    cargo,
                    "sample",
                    (("LD_PRELOAD", "untrusted"),),
                    no_context,
                    timeout=1,
                    max_log_bytes=1000,
                )
            self.assertEqual((scratch / "occupied").read_bytes(), b"do not overwrite")
