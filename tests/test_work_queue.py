# SPDX-License-Identifier: BSD-3-Clause
"""Offline dispatch and receipt boundary controls."""

from dataclasses import replace
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from ci_plan import claim, receipt_spool
from ci_plan.acceptance import TargetReceipt
from ci_plan.landing import Execution, Lane
from ci_plan.plan import Identity
from ci_plan.work_queue import Queue, Task, Ticket

MAC = frozenset({("macos", "arm64")})


@unittest.skipUnless(os.name == "posix", "POSIX coordinator store")
class Dispatch(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        identity = Identity(
            "a" * 40,
            "b" * 40,
            (("tools", "c" * 40),),
            "macos",
            "15",
            "arm64",
            "native",
            (("rust", "1.101"),),
            "release",
            (),
            "bin",
            None,
            ".",
            "d" * 64,
        )
        self.first = Task(
            "example",
            "cross",
            "mac",
            Lane(identity, "d" * 64, ("bin",), ("case",)),
            "e" * 64,
            2,
            1024,
            4096,
            30,
        )
        self.second = replace(self.first, job="native")
        self.tasks = (self.first, self.second)

    def decode(self, task: Task, generation: str, data: bytes) -> Execution:
        # Synthetic, independently known envelope for this offline test.
        if data != f"{task.key}/{generation}".encode():
            raise ValueError("unknown envelope")
        r = TargetReceipt(
            task.job,
            task.target,
            11,
            "success",
            12,
            task.lane.identity.revision,
            task.plan_sha256,
            hashlib.sha256(data).hexdigest(),
            data,
        )
        return Execution(task.lane, "local", "mac", "receipt", r)

    def test_fifo_after_timeout_and_exact_once_ready(self) -> None:
        q = Queue(self.root, self.tasks)
        self.assertIsNone(
            q.take(
                "linux", "e" * 32, capabilities=frozenset({("linux", "x86_64")}), ttl=10
            )
        )
        old = q.take("mac", "a" * 32, capabilities=MAC, ttl=10)
        assert old
        q.defer(old)
        q = Queue(self.root, self.tasks)
        with self.assertRaises(claim.ClaimBusy):
            q.take("mac", "a" * 32, capabilities=MAC, ttl=10)
        for task, g in zip(self.tasks, ("b", "c"), strict=True):
            self.assertIsNone(q.ready(lambda _: True))
            ticket = q.take("mac", g * 32, capabilities=MAC, ttl=10)
            assert ticket
            self.assertEqual(ticket.task, task)
            self.assertEqual(q.take("mac", g * 32, capabilities=MAC, ttl=10), ticket)
            packet = f"{task.key}/{ticket.generation}".encode()
            with self.assertRaises(ValueError):
                q.ingest(ticket, b"forged", authenticate=self.decode)
            for _ in range(2):
                q.ingest(ticket, packet, authenticate=self.decode)
        self.assertIsNone(q.ready(lambda _: False))
        self.assertEqual(q.ready(lambda _: True), q.plan)
        self.assertIsNone(Queue(self.root, self.tasks).ready(lambda _: True))

    def test_stale_coverage_and_changed_caps_do_not_qualify(self) -> None:
        q = Queue(self.root, (self.first,))
        with self.assertRaises(ValueError):
            Queue(self.root, (replace(self.first, memory=2048),))
        ticket = q.take("mac", "b" * 32, capabilities=MAC, ttl=10)
        assert ticket
        packet = f"{self.first.key}/{ticket.generation}".encode()
        good = self.decode(self.first, ticket.generation, packet)
        for bad in (
            replace(good, lane=replace(good.lane, tests=())),
            replace(good, receipt=replace(good.receipt, evidence=b"bad")),
        ):
            with self.assertRaises(ValueError):
                q.ingest(
                    ticket, packet, authenticate=lambda _task, _generation, _packet: bad
                )
        failed = replace(good, receipt=replace(good.receipt, status="failure"))
        q.ingest(
            ticket, packet, authenticate=lambda _task, _generation, _packet: failed
        )
        self.assertEqual(q.snapshot()[self.first.key], "failed")
        self.assertIsNone(q.ready(lambda _: True))

    def test_live_generation_cannot_be_displaced_by_recovery_hint(self) -> None:
        q = Queue(self.root, (self.first,))
        old = q.take("mac", "a" * 32, capabilities=MAC, ttl=0.000001)
        assert old
        self.assertIsNone(
            q.take(
                "other",
                "b" * 32,
                capabilities=MAC,
                ttl=1,
                retired=frozenset({old.generation}),
            )
        )
        request = old.task.request(wait_seconds=10, resources=("target:tmp",))
        self.assertEqual(request["timeout_seconds"], 30)
        self.assertEqual(request["memory_bytes"], 1024)
        q.defer(old)

    def test_process_recovery_fences_every_old_transition(self) -> None:
        from concurrent.futures import ProcessPoolExecutor
        import multiprocessing

        with ProcessPoolExecutor(
            max_workers=2, mp_context=multiprocessing.get_context("spawn")
        ) as pool:
            workers = [
                pool.submit(_compete, self.root, self.first, g * 32) for g in ("a", "b")
            ]
            wins = [
                result for work in workers if (result := work.result(20)) is not None
            ]
        self.assertEqual(len(wins), 1)
        old = wins[0]
        q = Queue(self.root, (self.first,))
        new = q.take(
            "next",
            "c" * 32,
            capabilities=MAC,
            ttl=10,
            retired=frozenset({old.generation}),
        )
        assert new
        self.assertEqual(new.claim_gen, old.claim_gen + 1)
        q.heartbeat(new, 20)
        self.assertEqual(q.take("next", "c" * 32, capabilities=MAC, ttl=10), new)
        for ticket in (
            old,
            replace(new, owner="other"),
            replace(new, claim_gen=old.claim_gen),
        ):
            with self.assertRaises(claim.ClaimBusy):
                q.heartbeat(ticket, 2)
            with self.assertRaises(claim.ClaimBusy):
                q.defer(ticket)
            with self.assertRaises(claim.ClaimBusy):
                q.ingest(
                    ticket,
                    f"{self.first.key}/{ticket.generation}".encode(),
                    authenticate=self.decode,
                )
        q.defer(new)

    def test_spool_replays_after_rollback_and_lost_ack(self) -> None:
        import secrets
        import sqlite3

        key = secrets.token_bytes(32)
        q = Queue(self.root, (self.first,))
        ticket = q.take("mac", "e" * 32, capabilities=MAC, ttl=30)
        assert ticket
        payload = f"{self.first.key}/{ticket.generation}".encode()
        path = receipt_spool.stage(self.root, ticket, payload, key)
        self.assertEqual(path, receipt_spool.stage(self.root, ticket, payload, key))
        with self.assertRaises(ValueError):
            receipt_spool.stage(self.root, ticket, b"conflict", key)

        def decode(body: bytes) -> Execution:
            return self.decode(self.first, ticket.generation, body)

        packet = path.read_bytes()
        with self.assertRaises(ValueError):
            receipt_spool.deliver(q, ticket, packet, secrets.token_bytes(32), decode)
        with self.assertRaises(ValueError):
            receipt_spool.deliver(q, replace(ticket, claim_gen=2), packet, key, decode)
        db = sqlite3.connect(self.root / "dispatch.sqlite")
        try:
            db.execute(
                "CREATE TRIGGER fault BEFORE UPDATE ON work BEGIN SELECT RAISE(ABORT,'fault'); END"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                receipt_spool.deliver(q, ticket, packet, key, decode)
            self.assertEqual(q.snapshot()[self.first.key], "running")
            q.heartbeat(ticket, 30)
            db.execute("DROP TRIGGER fault")
        finally:
            db.close()
        ack = receipt_spool.deliver(q, ticket, packet, key, decode)
        with self.assertRaises(ValueError):
            receipt_spool.acknowledge(self.root, ticket, key, b"wrong")
        self.assertTrue(path.exists())
        self.assertEqual(
            ack,
            receipt_spool.deliver(
                Queue(self.root, (self.first,)), ticket, packet, key, decode
            ),
        )
        with tempfile.TemporaryDirectory() as other:
            conflict = receipt_spool.stage(
                Path(other).resolve(), ticket, b"different", key
            )
            with self.assertRaisesRegex(ValueError, "conflicting terminal"):
                receipt_spool.deliver(
                    q, ticket, conflict.read_bytes(), key, lambda _: decode(payload)
                )
        receipt_spool.acknowledge(self.root, ticket, key, ack)
        self.assertFalse(path.exists())


def _compete(root: Path, task: Task, gen: str) -> Ticket | None:
    return Queue(root, (task,)).take("worker", gen, capabilities=MAC, ttl=0.00001)
