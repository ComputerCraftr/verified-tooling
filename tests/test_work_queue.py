# SPDX-License-Identifier: BSD-3-Clause
"""Offline dispatch and receipt boundary controls."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
import multiprocessing
import signal
import sqlite3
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

    def test_remote_wait_is_durable_and_does_not_block_other_work(self) -> None:
        queue = Queue(self.root, self.tasks)
        first = queue.take("mac", "a" * 32, capabilities=MAC, ttl=60)
        assert first
        queue.awaiting_remote(first)
        with self.assertRaises(claim.ClaimBusy):
            queue.launch(
                first,
                self.root / "profile.json",
                ("not-executed",),
                ("target:test",),
                1,
            )
        self.assertEqual(
            Queue(self.root, self.tasks).snapshot()[self.first.key], "awaiting_remote"
        )
        second = queue.take("mac", "b" * 32, capabilities=MAC, ttl=60)
        assert second
        self.assertEqual(second.task, self.second)
        payload = f"{first.task.key}/{first.generation}".encode()
        queue.ingest(first, payload, authenticate=self.decode)
        self.assertEqual(queue.snapshot()[self.first.key], "qualified")

    def test_ecdh_mtls_loopback_and_stop(self) -> None:
        import shutil
        import socket
        import ssl
        from ci_plan import receipt_keys
        from ci_plan.dispatch.dispatch_core import transport as receipt_service
        from process import python_process as process

        binary = shutil.which("openssl")
        if binary is None:
            self.skipTest("OpenSSL is required")
        openssl = Path(binary).resolve()
        pairs: list[tuple[Path, Path]] = []
        for name in ("server", "client"):
            private_key, cert = self.root / (name + ".key"), self.root / (name + ".pem")
            process.run(
                [
                    str(openssl),
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    str(private_key),
                    "-out",
                    str(cert),
                    "-subj",
                    "/CN=" + name,
                    "-days",
                    "1",
                ],
                check=True,
                stdout=process.PIPE,
                stderr=process.PIPE,
                timeout=20,
            )
            private_key.chmod(0o600)
            pairs.append((private_key, cert))
        (server_key, server_cert), (client_key, client_cert) = pairs
        server_pin, client_pin = (
            receipt_keys.fingerprint(server_cert),
            receipt_keys.fingerprint(client_cert),
        )
        key = receipt_keys.derive(
            openssl, server_key, server_cert, client_cert, server_pin, client_pin
        )
        self.assertEqual(
            key,
            receipt_keys.derive(
                openssl, client_key, client_cert, server_cert, client_pin, server_pin
            ),
        )
        with self.assertRaises(ValueError):
            receipt_keys.derive(
                openssl, server_key, server_cert, client_cert, server_pin, "0" * 64
            )
        queue = Queue(self.root, (self.first,))
        ticket = queue.take("mac", "f" * 32, capabilities=MAC, ttl=60)
        assert ticket
        queue.awaiting_remote(ticket)
        payload = f"{ticket.task.key}/{ticket.generation}".encode()
        spool = receipt_spool.stage(self.root, ticket, payload, key)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(server_cert, server_key)
        server_ctx.load_verify_locations(cafile=client_cert)
        server_ctx.verify_mode = ssl.CERT_REQUIRED
        client_ctx = ssl.create_default_context(cafile=server_cert)
        client_ctx.check_hostname = False
        client_ctx.load_cert_chain(client_cert, client_key)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        addr = listener.getsockname()
        allowed = receipt_spool.handler(
            queue,
            ticket,
            key,
            lambda data: self.decode(self.first, ticket.generation, data),
        )
        intake = receipt_service.Intake(server_ctx, listener, {client_pin: (allowed,)})
        intake.start()
        try:
            packet = spool.read_bytes()
            with self.assertRaises(ValueError):
                receipt_service.transmit(addr, client_ctx, "server", "0" * 64, packet)
            with self.assertRaises((OSError, ValueError)):
                receipt_service.transmit(addr, client_ctx, "server", server_pin, b"[]")
            ack = receipt_service.transmit(
                addr, client_ctx, "server", server_pin, packet
            )
            self.assertTrue(intake.wake.wait(5))
            receipt_spool.acknowledge(self.root, ticket, key, ack)
            self.assertEqual(queue.snapshot()[ticket.task.key], "qualified")
        finally:
            intake.stop()

    def test_wake_survives_lost_ack_after_commit(self) -> None:
        import struct
        import threading
        import ssl
        from typing import cast
        from ci_plan.dispatch.dispatch_core import transport as receipt_service

        queue = Queue(self.root, (self.first,))
        ticket = queue.take("mac", "e" * 32, capabilities=MAC, ttl=60)
        assert ticket
        queue.awaiting_remote(ticket)
        key = os.urandom(32)
        payload = f"{ticket.task.key}/{ticket.generation}".encode()
        packet = receipt_spool.stage(self.root, ticket, payload, key).read_bytes()

        class BrokenConnection:
            def __init__(self) -> None:
                self.input = bytearray(struct.pack("!I", len(packet)) + packet)

            def getpeercert(self, *, binary_form: bool) -> bytes:
                assert binary_form
                return b"fixture certificate"

            def recv(self, size: int) -> bytes:
                data = bytes(self.input[:size])
                del self.input[:size]
                return data

            def sendall(self, _: bytes) -> None:
                raise OSError("lost acknowledgement")

        pin = hashlib.sha256(b"fixture certificate").hexdigest()
        allowed = receipt_spool.handler(
            queue,
            ticket,
            key,
            lambda data: self.decode(self.first, ticket.generation, data),
        )
        event = threading.Event()
        with self.assertRaises(OSError):
            receipt_service.serve_one(
                cast(ssl.SSLSocket, BrokenConnection()),
                {pin: (allowed,)},
                wake=event,
            )
        self.assertTrue(event.is_set())
        self.assertEqual(queue.snapshot()[ticket.task.key], "qualified")

    def test_remote_wait_recovery_fences_old_receipts(self) -> None:
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(
            max_workers=1, mp_context=multiprocessing.get_context("spawn")
        ) as pool:
            old = pool.submit(_await_then_exit, self.root, self.first).result(20)
        queue = Queue(self.root, (self.first,))
        new = queue.take(
            "replacement",
            "b" * 32,
            capabilities=MAC,
            ttl=30,
            retired=frozenset({old.generation}),
        )
        assert new
        self.assertNotEqual(old.generation, new.generation)
        with self.assertRaises(claim.ClaimBusy):
            queue.ingest(
                old,
                f"{old.task.key}/{old.generation}".encode(),
                authenticate=self.decode,
            )
        queue.defer(new)

    def test_notification_attempt_recovery_and_exact_ack(self) -> None:
        from unittest.mock import patch

        queue = Queue(self.root, (self.first,))
        ticket = queue.take("mac", "d" * 32, capabilities=MAC, ttl=60)
        assert ticket
        payload = f"{ticket.task.key}/{ticket.generation}".encode()
        queue.ingest(ticket, payload, authenticate=self.decode)
        (pending,) = queue.notifications()
        first = queue.notification_attempt(pending)
        restarted = Queue(self.root, (self.first,))
        self.assertEqual(restarted.notifications(), (first,))
        with self.assertRaises(ValueError):
            restarted.notification_attempt(first)
        with self.assertRaises(ValueError):
            restarted.notification_acknowledge(replace(first, evidence="f" * 64))
        with patch(
            "ci_plan.dispatch.dispatch_core.notifications.time.time_ns",
            return_value=100,
        ):
            restarted.notification_refused(first, 1)
            (delayed,) = restarted.notifications()
            with self.assertRaises(ValueError):
                restarted.notification_attempt(delayed)
        with patch(
            "ci_plan.dispatch.dispatch_core.notifications.time.time_ns",
            return_value=1_000_000_100,
        ):
            second = restarted.notification_attempt(delayed)
        with self.assertRaises(ValueError):
            restarted.notification_acknowledge(first)
        with self.assertRaises(ValueError):
            restarted.notification_refused(first, 1)
        restarted.notification_acknowledge(second)
        restarted.notification_acknowledge(second)
        (consumed,) = Queue(self.root, (self.first,)).notifications()
        self.assertEqual(consumed.state, "consumed")
        with self.assertRaises(ValueError):
            restarted.notification_attempt(consumed)

    def test_notification_reconcile_and_legacy_qualified_recovery(self) -> None:
        queue = Queue(self.root, (self.first,))
        ticket = queue.take("mac", "e" * 32, capabilities=MAC, ttl=60)
        assert ticket
        payload = f"{ticket.task.key}/{ticket.generation}".encode()
        queue.ingest(ticket, payload, authenticate=self.decode)
        from contextlib import closing

        with closing(sqlite3.connect(self.root / "dispatch.sqlite")) as db:
            with db:
                db.execute("DELETE FROM notifications")
        (pending,) = Queue(self.root, (self.first,)).notifications()
        attempted = queue.notification_attempt(pending)
        with self.assertRaises(ValueError):
            queue.notification_attempt(pending)
        queue.notification_reconcile(attempted, "not_consumed")
        (recovered,) = queue.notifications()
        retry = queue.notification_attempt(recovered)
        with self.assertRaises(ValueError):
            queue.notification_reconcile(attempted, "consumed")
        queue.notification_reconcile(retry, "consumed")
        self.assertEqual(queue.notifications()[0].state, "consumed")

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

    def test_receiver_and_ready_consumer_crash(self) -> None:
        key = os.urandom(32)
        q = Queue(self.root, (self.first,))
        ticket = q.take("mac", "f" * 32, capabilities=MAC, ttl=60)
        assert ticket
        body = f"{self.first.key}/{ticket.generation}".encode()
        path = receipt_spool.stage(self.root, ticket, body, key)
        packet = path.read_bytes()
        context = multiprocessing.get_context("spawn")

        def run(action: str, expected: int) -> None:
            child = context.Process(
                target=_receive,
                args=(self.root, ticket, packet, key, os.getpid(), action),
            )
            child.start()
            try:
                child.join(15)
                self.assertEqual(child.exitcode, expected)
            finally:
                if child.is_alive():
                    child.kill()
                    child.join()
                child.close()

        run("wrong-parent", 0)
        run("wrong-start", 0)
        run("before-commit", -signal.SIGKILL)
        self.assertEqual(q.snapshot(), {self.first.key: "running"})
        q.heartbeat(ticket, 60)
        self.assertTrue(path.exists())
        run("retry", 0)
        self.assertEqual(q.snapshot(), {self.first.key: "qualified"})
        self.assertIsNone(q.take("other", "1" * 32, capabilities=MAC, ttl=30))
        ack = receipt_spool.deliver(
            q,
            ticket,
            packet,
            key,
            lambda data: self.decode(self.first, ticket.generation, data),
        )
        receipt_spool.acknowledge(self.root, ticket, key, ack)
        run("after-ready", -signal.SIGKILL)
        restarted = Queue(self.root, (self.first,))
        self.assertIsNone(restarted.ready(lambda _: True))
        self.assertIsNone(restarted.pending_landing(lambda _: False))
        self.assertEqual(restarted.pending_landing(lambda _: True), q.plan)
        with sqlite3.connect(self.root / "dispatch.sqlite") as db:
            self.assertEqual(
                db.execute("SELECT evidence FROM work").fetchall(),
                [(hashlib.sha256(packet).hexdigest(),)],
            )
            self.assertEqual(
                db.execute("SELECT plan FROM ready").fetchall(), [(q.plan,)]
            )
            db.execute("UPDATE batch SET landed=?", ("a" * 40,))
        db.close()
        self.assertIsNone(restarted.pending_landing(lambda _: True))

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


def _await_then_exit(root: Path, task: Task) -> Ticket:
    queue = Queue(root, (task,))
    ticket = queue.take("worker", "a" * 32, capabilities=MAC, ttl=0.000001)
    assert ticket
    queue.awaiting_remote(ticket, ttl=0.000001)
    return ticket


def _compete(root: Path, task: Task, gen: str) -> Ticket | None:
    return Queue(root, (task,)).take("worker", gen, capabilities=MAC, ttl=0.00001)


class _CrashBeforeCommit(Queue):
    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        with super()._transaction() as db:
            yield db
            if db.execute("SELECT phase FROM work").fetchone() == ("qualified",):
                os.kill(os.getpid(), signal.SIGKILL)


def _receive(
    root: Path, ticket: Ticket, packet: bytes, key: bytes, parent: int, action: str
) -> None:
    from unittest.mock import patch

    if action == "wrong-start":
        with patch.object(claim, "_start", return_value="different process start"):
            _attempt_delivery(root, ticket, packet, key, parent, action)
    else:
        _attempt_delivery(root, ticket, packet, key, parent, action)


def _attempt_delivery(
    root: Path, ticket: Ticket, packet: bytes, key: bytes, parent: int, action: str
) -> None:
    task = ticket.task
    queue = (_CrashBeforeCommit if action == "before-commit" else Queue)(root, (task,))
    if action == "after-ready":
        if queue.ready(lambda _: True) == queue.plan:
            os.kill(os.getpid(), signal.SIGKILL)
        raise AssertionError("missing ready plan")

    def decode(body: bytes) -> Execution:
        return Dispatch().decode(task, ticket.generation, body)

    try:
        receipt_spool.deliver(
            queue,
            ticket,
            packet,
            key,
            decode,
            claimant_parent=os.getpid() if action == "wrong-parent" else parent,
        )
    except claim.ClaimBusy:
        if action not in ("wrong-parent", "wrong-start"):
            raise
    else:
        if action != "retry":
            raise AssertionError("unexpected receipt commit")
