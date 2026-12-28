# SPDX-License-Identifier: BSD-3-Clause
"""Disposable, attested fixtures for explicit cache enforcement."""

import hashlib
import os
import unittest
from host_lease.platforms import supported
import json
from pathlib import Path
from unittest.mock import patch
from typing import cast

from host_lease.cache_enforcement import Artifact, Authority, retire_attested_files
from host_lease.cache_policy import CacheEntry, Holds, Policy
from host_lease.cache_inventory import inventory_owned_scratch
from host_lease.runtime import create_run_scratch
from host_lease.scheduler_storage import atomic
from host_lease import scratch_retirement
from tests.test_cache_inventory import ScratchFixture
from tests.test_cache_policy import identity


@unittest.skipUnless(
    os.name == "posix" and supported(__import__("sys").platform),
    "POSIX scheduler scratch",
)
class CacheEnforcementTests(ScratchFixture, unittest.TestCase):
    def _candidate(self) -> tuple[Artifact, Authority]:
        path = self.paths.run_dir / "cache.bin"
        path.write_bytes(b"reproducible")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        item = Artifact("cache", self.paths, self.entry, path.name, digest)
        allocation = self._inventory().allocated
        entry = CacheEntry(
            "cache",
            identity("b"),
            allocation,
            0,
            Holds(False, False, False, False, False, False),
        )
        claim = (
            item.key,
            str(self.paths.run_dir),
            str(self.entry["generation"]),
            item.filename,
            digest,
        )
        return item, Authority("c" * 64, (entry,), identity("a"), True, (claim,))

    def test_explicit_retirement_records_verified_absence(self) -> None:
        item, snapshot = self._candidate()

        def observe() -> Authority:
            return snapshot

        result = retire_attested_files(
            (item,),
            observe,
            Policy(0, 0),
            now_ns=1,
            requested=1,
            operation_id="a" * 64,
        )
        self.assertEqual(
            cast(list[dict[str, object]], result["outcomes"])[0]["status"], "absent"
        )
        self.assertFalse((self.paths.run_dir / item.filename).exists())
        receipt = self.paths.resource_dir / ("cache-outcome-" + "a" * 64 + ".json")
        self.assertEqual(json.loads(receipt.read_text()), result)
        self.assertTrue((self.paths.run_dir / "receipt.json").exists())
        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                observe,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="a" * 64,
            )

    def test_missing_authority_and_generation_change_refuse(self) -> None:
        item, snapshot = self._candidate()
        changed = Authority(
            "d" * 64, snapshot.entries, snapshot.current, True, snapshot.artifacts
        )
        counter = 0

        def authority() -> Authority:
            nonlocal counter
            counter += 1
            return snapshot if counter < 3 else changed

        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                authority,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="b" * 64,
            )
        self.assertTrue((self.paths.run_dir / item.filename).exists())
        outcome = self.paths.resource_dir / ("cache-outcome-" + "b" * 64 + ".json")
        self.assertEqual(json.loads(outcome.read_text())["outcomes"], [])
        missing = Authority("e" * 64, snapshot.entries, snapshot.current, True, ())
        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                lambda: missing,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="c" * 64,
            )

    def test_changed_file_and_active_claim_refuse(self) -> None:
        item, snapshot = self._candidate()
        (self.paths.run_dir / item.filename).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                lambda: snapshot,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="d" * 64,
            )
        self.assertTrue((self.paths.run_dir / item.filename).exists())

    def test_current_hold_and_symlink_refuse_before_publication(self) -> None:
        item, snapshot = self._candidate()
        current = Authority(
            snapshot.revision,
            snapshot.entries,
            snapshot.entries[0].identity,
            True,
            snapshot.artifacts,
        )
        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                lambda: current,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="6" * 64,
            )
        path = self.paths.run_dir / item.filename
        path.unlink()
        path.symlink_to(self.paths.run_dir / "receipt.json")
        with self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                lambda: snapshot,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="7" * 64,
            )
        self.assertTrue(path.is_symlink())
        self.assertFalse(
            (self.paths.resource_dir / "cache-retirement-active.json").exists()
        )

    def test_two_runs_publish_one_aggregate_and_pending_hold_blocks_retry(self) -> None:
        first, snapshot = self._candidate()
        other_paths = create_run_scratch(self.paths.resource_dir.parent, "scheduler")
        other_entry: dict[str, object] = {
            "job_id": "4" * 32,
            "generation": "5" * 32,
            "scratch": str(other_paths.run_dir),
        }
        scratch_retirement.mark(other_paths.run_dir, other_entry, atomic)
        scratch_retirement.attest(other_paths.run_dir, other_entry, atomic)
        atomic(
            other_paths.run_dir / "receipt.json",
            {
                "schema": "verified-tooling-scheduler-receipt-v1",
                **other_entry,
                "status": "passed",
                "exit_code": 0,
            },
        )
        path = other_paths.run_dir / "other.bin"
        path.write_bytes(b"other")
        other = Artifact(
            "other",
            other_paths,
            other_entry,
            path.name,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        measured = inventory_owned_scratch(
            other_paths, other_entry, max_nodes=32, max_depth=4, max_read_bytes=100000
        )
        second = CacheEntry(
            "other",
            identity("c"),
            measured.allocated,
            0,
            Holds(False, False, False, False, False, False),
        )
        claim = (
            other.key,
            str(other_paths.run_dir),
            str(other_entry["generation"]),
            other.filename,
            other.sha256,
        )
        combined = Authority(
            "c" * 64,
            (*snapshot.entries, second),
            snapshot.current,
            True,
            (*snapshot.artifacts, claim),
        )
        result = retire_attested_files(
            (first, other),
            lambda: combined,
            Policy(0, 0),
            now_ns=1,
            requested=1,
            operation_id="f" * 64,
        )
        self.assertEqual(
            [
                item["status"]
                for item in cast(list[dict[str, object]], result["outcomes"])
            ],
            ["absent", "absent"],
        )
        self.assertFalse(
            (self.paths.resource_dir / "cache-retirement-active.json").exists()
        )

    def test_noop_unlink_is_not_reported_as_success(self) -> None:
        item, snapshot = self._candidate()
        original = type(self.paths.run_dir).unlink

        def no_op(path: object, missing_ok: bool = False) -> None:
            if path == self.paths.run_dir / item.filename:
                return
            original(cast(Path, path), missing_ok=missing_ok)

        with patch("pathlib.Path.unlink", new=no_op), self.assertRaises(ValueError):
            retire_attested_files(
                (item,),
                lambda: snapshot,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="9" * 64,
            )
        outcome = self.paths.resource_dir / ("cache-outcome-" + "9" * 64 + ".json")
        self.assertEqual(
            json.loads(outcome.read_text())["outcomes"][0]["status"], "uncertain"
        )
        self.assertTrue(
            (self.paths.resource_dir / "cache-retirement-active.json").exists()
        )

    def test_failed_removal_records_uncertainty(self) -> None:
        item, snapshot = self._candidate()
        with (
            patch("pathlib.Path.unlink", side_effect=OSError("fixture")),
            self.assertRaises(OSError),
        ):
            retire_attested_files(
                (item,),
                lambda: snapshot,
                Policy(0, 0),
                now_ns=1,
                requested=1,
                operation_id="e" * 64,
            )
        outcome = self.paths.resource_dir / ("cache-outcome-" + "e" * 64 + ".json")
        self.assertEqual(
            json.loads(outcome.read_text())["outcomes"][0]["status"], "uncertain"
        )
        self.assertTrue((self.paths.run_dir / item.filename).exists())
