# SPDX-License-Identifier: BSD-3-Clause
"""Offline round-trip controls using a synthetic locked archive."""

import hashlib
from pathlib import Path
import tempfile
import unittest

from ci_plan.guest_cache import REGISTRY
from ci_plan.guest_cache_control import roundtrip
from ci_plan.guest_identity import GuestIdentity, lock_digest
from ci_plan.platform_matrix import Platform


class ControlTests(unittest.TestCase):
    def test_roundtrip_and_corrupt_archive_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cargo = root / "cargo"
            crate = (
                cargo / "registry/cache/index.crates.io-0123456789abcdef/a-1.0.0.crate"
            )
            crate.parent.mkdir(parents=True)
            crate.write_bytes(b"locked archive")
            checksum = hashlib.sha256(crate.read_bytes()).hexdigest()
            lock = root / "Cargo.lock"
            lock.write_text(
                f'version = 3\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{REGISTRY}"\nchecksum = "{checksum}"\n'
            )
            identity = GuestIdentity(
                "FreeBSD",
                "15.1-RELEASE",
                "amd64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "3.12.9 (fixture)",
                "release",
                "a" * 64,
                lock_digest(lock),
            )
            platform = Platform("freebsd", "15.1", "3.12", "pkg", "process")
            control = root / "control"
            control.mkdir()
            self.assertEqual(
                roundtrip(lock, identity, platform, cargo, control),
                (crate.name, len(b"locked archive")),
            )
            crate.write_bytes(b"substitution")
            other = root / "other"
            other.mkdir()
            with self.assertRaises(ValueError):
                roundtrip(lock, identity, platform, cargo, other)

    def test_missing_archive_is_not_a_hit(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lock = root / "Cargo.lock"
            lock.write_text(
                'version = 3\n[[package]]\nname = "local"\nversion = "1.0.0"\n'
            )
            identity = GuestIdentity(
                "FreeBSD",
                "15.1-RELEASE",
                "amd64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "3.12.9 (fixture)",
                "release",
                "a" * 64,
                lock_digest(lock),
            )
            with self.assertRaises(FileNotFoundError):
                roundtrip(
                    lock,
                    identity,
                    Platform("freebsd", "15.1", "3.12", "pkg", "process"),
                    root / "empty",
                    root,
                )
