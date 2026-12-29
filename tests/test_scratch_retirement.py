# SPDX-License-Identifier: BSD-3-Clause
"""Owned scratch retirement keeps unknown evidence and durable outcomes."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from host_lease import scratch_retirement as retirement
from host_lease.scheduler_storage import atomic


@unittest.skipUnless(os.name == "posix", "private POSIX scheduler scratch")
class ScratchRetirementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.scratch = self.parent / "run-fixture"
        self.scratch.mkdir(mode=0o700)
        self.entry: dict[str, object] = {
            "job_id": "1" * 32,
            "generation": "2" * 32,
            "scratch": str(self.scratch),
        }
        self.receipt: dict[str, object] = {
            "schema": "verified-tooling-scheduler-receipt-v1",
            **self.entry,
            "status": "passed",
            "exit_code": 0,
        }
        retirement.mark(self.scratch, self.entry, atomic)
        retirement.attest(self.scratch, self.entry, atomic)
        atomic(self.scratch / "receipt.json", self.receipt)

    def test_terminal_statuses_and_zero_logs_publish_before_removal(self) -> None:
        (self.scratch / "stdout.log").touch()
        self.assertTrue(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertFalse(self.scratch.exists())
        compact = json.loads(
            (self.parent / ("retired-" + "1" * 32 + ".json")).read_bytes()
        )
        self.assertEqual(compact["receipt"], self.receipt)
        self.assertTrue(retirement.resume(self.scratch, self.entry))

    def test_unknown_bytecode_nonempty_logs_and_symlinks_hold(self) -> None:
        for name, content in (
            ("__pycache__", None),
            ("orphan.pyc", b""),
            ("orphan.pyo", b""),
            ("stdout.log", b"data"),
            ("unknown", b""),
        ):
            path = self.scratch / name
            if content is None:
                path.mkdir()
            else:
                path.write_bytes(content)
            self.assertFalse(
                retirement.retire(self.scratch, self.entry, self.receipt, atomic)
            )
            self.assertFalse((self.parent / ("retired-" + "1" * 32 + ".json")).exists())
            if content is None:
                path.rmdir()
            else:
                path.unlink()
        (self.scratch / "stderr.log").symlink_to(self.scratch / "receipt.json")
        self.assertFalse(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertTrue(self.scratch.exists())

    def test_unverified_receipts_and_mismatched_owners_hold(self) -> None:
        for status, code in (
            ("unverified", None),
            ("error", None),
            ("passed", 1),
            ("interrupted", 0),
        ):
            bad = {**self.receipt, "status": status, "exit_code": code}
            atomic(self.scratch / "receipt.json", bad)
            self.assertFalse(retirement.retire(self.scratch, self.entry, bad, atomic))
        self.assertFalse(
            retirement.recover(
                self.scratch, {**self.entry, "generation": "3" * 32}, atomic
            )
        )
        self.assertTrue(self.scratch.exists())

    def test_published_partial_removal_recovers_without_unknown_material(self) -> None:
        identity = {
            "schema": "verified-tooling-scratch-retirement-v1",
            **self.entry,
            "descendants_retired": True,
            "receipt": self.receipt,
        }
        atomic(self.parent / ("retired-" + "1" * 32 + ".json"), identity)
        (self.scratch / "receipt.json").unlink()
        self.assertTrue(retirement.resume(self.scratch, self.entry))
        self.assertFalse(self.scratch.exists())

    def test_no_descendant_attestation_never_retires(self) -> None:
        (self.scratch / "retirement-tree.json").unlink()
        self.assertFalse(
            retirement.retire(self.scratch, self.entry, self.receipt, atomic)
        )
        self.assertTrue(self.scratch.exists())
        self.assertFalse((self.parent / ("retired-" + "1" * 32 + ".json")).exists())

    def test_all_attested_terminal_outcomes_preserve_exact_compact_receipts(
        self,
    ) -> None:
        for index, (status, code) in enumerate(
            (
                ("passed", 0),
                ("failed", 9),
                ("timeout", None),
                ("interrupted", 143),
                ("abandoned", None),
            ),
            start=1,
        ):
            run = self.parent / f"run-terminal-{index}"
            run.mkdir(mode=0o700)
            entry: dict[str, object] = {
                "job_id": f"{index:032x}",
                "generation": "a" * 32,
                "scratch": str(run),
            }
            receipt = {
                "schema": "verified-tooling-scheduler-receipt-v1",
                **entry,
                "status": status,
                "exit_code": code,
            }
            retirement.mark(run, entry, atomic)
            retirement.attest(run, entry, atomic)
            atomic(run / "receipt.json", receipt)
            self.assertTrue(retirement.retire(run, entry, receipt, atomic))
            compact = self.parent / f"retired-{entry['job_id']}.json"
            self.assertEqual(json.loads(compact.read_bytes())["receipt"], receipt)
            self.assertFalse(run.exists())
