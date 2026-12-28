# SPDX-License-Identifier: BSD-3-Clause
"""Owned post-run scratch inventories are bounded and never remove evidence."""

import os
import tempfile
import time
from pathlib import Path
import unittest
from unittest.mock import patch
from collections.abc import Callable
from typing import cast

from host_lease.cache_inventory import ScratchInventory, inventory_owned_scratch
from host_lease.runtime import create_run_scratch
from host_lease.scheduler_lock import transaction
from host_lease.scheduler_storage import atomic
from host_lease import scratch_retirement
from host_lease.platforms import supported


class ScratchFixture:
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        cast(Callable[[Callable[[], None]], None], getattr(self, "addCleanup"))(
            self.temp.cleanup
        )
        self.paths = create_run_scratch(Path(self.temp.name), "scheduler")
        self.entry: dict[str, object] = {
            "job_id": "1" * 32,
            "generation": "2" * 32,
            "scratch": str(self.paths.run_dir),
        }
        self.receipt: dict[str, object] = {
            "schema": "verified-tooling-scheduler-receipt-v1",
            **self.entry,
            "status": "passed",
            "exit_code": 0,
        }
        scratch_retirement.mark(self.paths.run_dir, self.entry, atomic)
        scratch_retirement.attest(self.paths.run_dir, self.entry, atomic)
        atomic(self.paths.run_dir / "receipt.json", self.receipt)
        self._state([])

    def _state(self, entries: list[dict[str, object]]) -> None:
        with transaction(self.paths.resource_dir, time.monotonic() + 2) as identity:
            state: dict[str, object] = {
                "schema": "verified-tooling-scheduler-state-v1",
                "limits": {
                    "max_parallel": 1,
                    "cpu_units": 1,
                    "memory_bytes": 1,
                    "disk_bytes": 1,
                    "min_free_memory_bytes": 0,
                    "min_free_disk_bytes": 0,
                    "max_load_milli": 0,
                },
                "next_ticket": 2,
                "entries": entries,
                "lock_identity": list(identity),
                "profile": "v1",
            }
            atomic(self.paths.resource_dir / "state.json", state)

    def _inventory(self, **bounds: int) -> ScratchInventory:
        return inventory_owned_scratch(
            self.paths,
            self.entry,
            max_nodes=bounds.get("max_nodes", 32),
            max_depth=bounds.get("max_depth", 4),
            max_read_bytes=bounds.get("max_read_bytes", 100000),
        )


@unittest.skipUnless(
    os.name == "posix" and supported(__import__("sys").platform),
    "POSIX scheduler scratch",
)
class ScratchInventoryTests(ScratchFixture, unittest.TestCase):
    def test_measures_actual_allocated_blocks_and_stable_digest(self) -> None:
        path = self.paths.run_dir / "cache.bin"
        path.write_bytes(b"abc")
        first = self._inventory()
        second = self._inventory()
        self.assertEqual(first, second)
        self.assertGreaterEqual(first.allocated, path.stat().st_blocks * 512)
        self.assertEqual(first.files, 4)
        self.assertEqual(first.directories, 1)
        path.write_bytes(b"abcd")
        self.assertNotEqual(first.class_sha256, self._inventory().class_sha256)
        self.assertTrue(path.exists())

    def test_missing_attestation_active_state_and_unowned_root_refuse(self) -> None:
        active: dict[str, object] = {
            **self.entry,
            "pid": 1234,
            "start": "fixture",
            "ticket": 1,
            "phase": "running",
            "group": 5678,
            "claims": {"cpu_units": 1, "memory_bytes": 1, "disk_bytes": 1},
            "resources": [],
        }
        self._state([active])
        with self.assertRaises(ValueError):
            self._inventory()
        other = {
            **active,
            "job_id": "3" * 32,
            "scratch": str(self.paths.run_dir.parent / "run-other"),
            "resources": [f"cache:{(self.paths.run_dir / 'nested').resolve()}"],
        }
        self._state([other])
        with self.assertRaises(ValueError):
            self._inventory()
        self._state([])
        (self.paths.run_dir / "retirement-tree.json").unlink()
        with self.assertRaises((FileNotFoundError, ValueError)):
            self._inventory()
        with self.assertRaises(ValueError):
            inventory_owned_scratch(
                self.paths,
                {**self.entry, "scratch": str(Path(self.temp.name))},
                max_nodes=32,
                max_depth=4,
                max_read_bytes=100000,
            )

    def test_symlinks_hardlinks_and_bounds_refuse(self) -> None:
        link = self.paths.run_dir / "linked"
        link.symlink_to(self.paths.run_dir / "receipt.json")
        with self.assertRaises(ValueError):
            self._inventory()
        link.unlink()
        original = self.paths.run_dir / "original"
        original.write_bytes(b"x")
        hard = self.paths.run_dir / "hard"
        os.link(original, hard)
        with self.assertRaises(ValueError):
            self._inventory()
        hard.unlink()
        with self.assertRaises(ValueError):
            self._inventory(max_nodes=1)
        with self.assertRaises(ValueError):
            self._inventory(max_depth=0)
        with self.assertRaises(ValueError):
            self._inventory(max_read_bytes=0)
        self.assertTrue(original.exists())

    def test_unsafe_state_and_midscan_mutation_refuse(self) -> None:
        state = self.paths.resource_dir / "state.json"
        data = state.read_bytes()
        state.write_bytes(b'{"schema":"bad","entries":[]}')
        with self.assertRaises(ValueError):
            self._inventory()
        state.write_bytes(data)
        subject = self.paths.run_dir / "data"
        subject.write_bytes(b"abc")
        from host_lease import cache_inventory

        original = cast(
            Callable[[Path, os.stat_result], str],
            getattr(cache_inventory, "file_digest"),
        )

        def mutate(path: Path, info: os.stat_result) -> str:
            result = original(path, info)
            if path == subject:
                subject.write_bytes(b"changed")
            return result

        with (
            patch.object(cache_inventory, "file_digest", side_effect=mutate),
            self.assertRaises(ValueError),
        ):
            self._inventory()


if __name__ == "__main__":
    unittest.main()
