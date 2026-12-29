# SPDX-License-Identifier: BSD-3-Clause
"""Actual locked crate provenance without modifying guest contents."""

import hashlib
import os
import unittest
from host_lease.platforms import supported
from pathlib import Path
import tempfile

from ci_plan.guest import source_identity
from ci_plan.guest_cache_retirement import locked_crate
from ci_plan.guest_identity import GuestIdentity, lock_digest
from process import python_process as process


@unittest.skipUnless(
    os.name == "posix" and supported(__import__("sys").platform),
    "POSIX archive paths",
)
class GuestRetirementTests(unittest.TestCase):
    def test_authenticated_locked_crate_and_dirty_or_tampered_refusal(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name).resolve()
        root = directory / "source"
        root.mkdir()

        def git(*args: str) -> str:
            return process.check_output(
                ["git", "-C", str(root), *args], text=True
            ).strip()

        process.run(["git", "init", "-q", str(root)], check=True)
        git("config", "user.name", "fixture")
        git("config", "user.email", "fixture@example.test")
        content = b"fixture-locked-crate"
        digest = hashlib.sha256(content).hexdigest()
        lock = root / "Cargo.lock"
        lock.write_text(
            "version = 3\n[[package]]\nname = 'unit'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\nchecksum = '"
            + digest
            + "'\n"
        )
        git("add", "Cargo.lock")
        git("commit", "-qm", "fixture")
        source = source_identity(root, git("rev-parse", "HEAD"), frozenset())
        guest = GuestIdentity(
            "Linux",
            "6",
            "x86_64",
            "x86_64-unknown-linux-gnu",
            "rust",
            "cargo",
            "cc",
            "python",
            "release",
            "a" * 64,
            lock_digest(lock),
        )
        filename = "unit-1.0.0.crate"
        crate = directory / filename
        crate.write_bytes(content)
        self.assertEqual(locked_crate(root, source, guest, crate)["sha256"], digest)
        lock.write_text(lock.read_text() + "# changed\n")
        with self.assertRaises(ValueError):
            locked_crate(root, source, guest, crate)
        git("checkout", "--", "Cargo.lock")
        crate.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            locked_crate(root, source, guest, crate)
        crate.write_bytes(content)
        crate.rename(directory / "other")
        crate.symlink_to(directory / "other")
        with self.assertRaises(ValueError):
            locked_crate(root, source, guest, crate)
        self.assertTrue(crate.exists())
        self.assertTrue(lock.exists())
