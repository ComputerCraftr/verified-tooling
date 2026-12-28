# SPDX-License-Identifier: BSD-3-Clause
"""Actual locked crate provenance and explicit leased retirement."""

import hashlib
import os
import unittest
from host_lease.platforms import supported
from pathlib import Path
from typing import cast

from ci_plan.guest import source_identity
from ci_plan.guest_cache_retirement import checked_authority, locked_crate
from ci_plan.guest_identity import GuestIdentity, lock_digest
from host_lease.cache_enforcement import Authority, retire_attested_files
from host_lease.cache_policy import Holds, Policy
from process import python_process as process
from tests.test_cache_inventory import ScratchFixture
from tests.test_cache_policy import identity


@unittest.skipUnless(
    os.name == "posix" and supported(__import__("sys").platform),
    "POSIX scheduler scratch",
)
class GuestRetirementTests(ScratchFixture, unittest.TestCase):
    def test_authenticated_locked_crate_and_dirty_or_tampered_refusal(self) -> None:
        root = Path(self.temp.name) / "source"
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
        crate = self.paths.run_dir / filename
        crate.write_bytes(content)
        holds = Holds(False, False, False, False, False, False)
        cache, artifact = locked_crate(
            root,
            source,
            guest,
            self.paths,
            self.entry,
            filename,
            "unit",
            holds,
            last_used_ns=0,
        )
        claim = (
            artifact.key,
            str(self.paths.run_dir),
            str(self.entry["generation"]),
            filename,
            digest,
        )
        authority = Authority("d" * 64, (cache,), identity("a"), True, (claim,))

        def observe() -> Authority:
            return authority

        lock.write_text(lock.read_text() + "# changed\n")
        with self.assertRaises(ValueError):
            checked_authority(root, source, guest, artifact, observe)()
        with self.assertRaises(ValueError):
            locked_crate(
                root,
                source,
                guest,
                self.paths,
                self.entry,
                filename,
                "unit",
                holds,
                last_used_ns=0,
            )
        git("checkout", "--", "Cargo.lock")
        crate.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            locked_crate(
                root,
                source,
                guest,
                self.paths,
                self.entry,
                filename,
                "unit",
                holds,
                last_used_ns=0,
            )
        crate.write_bytes(content)
        result = retire_attested_files(
            (artifact,),
            checked_authority(root, source, guest, artifact, observe),
            Policy(0, 0),
            now_ns=1,
            requested=1,
            operation_id="7" * 64,
        )
        self.assertEqual(
            cast(list[dict[str, object]], result["outcomes"])[0]["status"], "absent"
        )
        self.assertFalse(crate.exists())
        self.assertTrue(lock.exists())
