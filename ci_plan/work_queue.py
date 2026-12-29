# SPDX-License-Identifier: BSD-3-Clause
"""Private POSIX dispatch journal. Resource admission stays with host_lease.

The coordinator supplies the immutable ordered plan and trusted receipt decoder.
No command or endpoint is loaded from an inbox. A task is not a reservation.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Literal
import os

from . import claim
from .dispatch.dispatch_core import notifications as notice
from .acceptance import CIRun, landed_removals, validate_target_inventory
from .landing import Execution, Lane


@dataclass(frozen=True)
class Task:
    repo: str
    job: str
    target: str
    lane: Lane
    plan_sha256: str
    cpu: int
    memory: int
    disk: int
    timeout: int

    def __post_init__(self) -> None:
        for digest in (self.plan_sha256, self.lane.manifest_sha256):
            if not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError("invalid plan digest")
        for n in (self.cpu, self.memory, self.disk, self.timeout):
            if type(n) is not int or n <= 0:
                raise ValueError("invalid execution bounds")
        for names in (self.lane.targets, self.lane.tests):
            if (
                not names
                or len(set(names)) != len(names)
                or any(not n.strip() for n in names)
            ):
                raise ValueError("missing or ambiguous inventory")
        if not all(x.strip() for x in (self.repo, self.job, self.target)):
            raise ValueError("incomplete task")

    def request(
        self, *, wait_seconds: int, resources: tuple[str, ...]
    ) -> dict[str, object]:
        """Supply the existing host profile request without mutating its limits."""
        if (
            type(wait_seconds) is not int
            or wait_seconds <= 0
            or not resources
            or not all(resources)
        ):
            raise ValueError("missing admission scope")
        return dict(
            cpu_units=self.cpu,
            memory_bytes=self.memory,
            disk_bytes=self.disk,
            timeout_seconds=self.timeout,
            wait_seconds=wait_seconds,
            resources=list(resources),
        )

    @property
    def key(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True).encode()
        ).hexdigest()


@dataclass(frozen=True)
class Ticket:
    task: Task
    owner: str
    generation: str
    claim_gen: int


class Queue:
    """One coordinator store per repo, outside the checkout. Never pushes."""

    def __init__(self, root: Path, tasks: tuple[Task, ...]):
        self.root = root.resolve(strict=True)
        if self.root != root.absolute():
            raise ValueError("linked dispatch directory")
        self.directory = claim.runtime.private_directory_identity(self.root)
        if not tasks or len({(x.job, x.target) for x in tasks}) != len(tasks):
            raise ValueError("empty or duplicate plan")
        if (
            len(
                {
                    (
                        x.repo,
                        x.lane.identity.revision,
                        x.lane.identity.tree,
                        x.lane.identity.links,
                        x.plan_sha256,
                    )
                    for x in tasks
                }
            )
            != 1
        ):
            raise ValueError("mixed source plan")
        self.tasks = {x.key: x for x in tasks}
        self.plan = hashlib.sha256("".join(self.tasks).encode()).hexdigest()
        with self._transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, phase TEXT NOT NULL, generation TEXT, evidence TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS owners (generation TEXT PRIMARY KEY, owner TEXT NOT NULL, launched INTEGER DEFAULT 0)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS resume (id TEXT PRIMARY KEY, boot TEXT, token TEXT, deadline REAL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS ready (plan TEXT PRIMARY KEY)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS attempts (generation TEXT PRIMARY KEY, id TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS batch (plan TEXT PRIMARY KEY, landed TEXT)"
            )
            existing = db.execute("SELECT plan FROM batch").fetchall()
            if existing and existing != [(self.plan,)]:
                raise ValueError("finish current plan before changing scope")
            db.execute("INSERT OR IGNORE INTO batch VALUES (?, NULL)", (self.plan,))
            db.executemany(
                "INSERT OR IGNORE INTO work VALUES (?, 'waiting', NULL, NULL)",
                [(key,) for key in self.tasks],
            )

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        path = self.root / "dispatch.sqlite"
        if path.exists() and (
            not path.is_file()
            or path.stat().st_uid != os.getuid()
            or path.stat().st_nlink != 1
        ):
            raise ValueError("unsafe dispatch state")
        if (
            path.is_symlink()
            or claim.runtime.private_directory_identity(self.root) != self.directory
        ):
            raise ValueError("unsafe dispatch directory")
        db = sqlite3.connect(path, timeout=5)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA synchronous").fetchone() != (2,):
                raise ValueError("FULL durability required")
            with claim.scheduler_lock.transaction(self.root, time.monotonic() + 5):
                if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                    raise ValueError("WAL required")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def take(
        self,
        owner: str,
        generation: str,
        *,
        capabilities: frozenset[tuple[str, str]],
        ttl: float,
        retired: frozenset[str] = frozenset(),
    ) -> Ticket | None:
        """Retired generations require independent scheduler/child retirement evidence."""
        with self._transaction() as db:
            previous = db.execute(
                "SELECT id FROM attempts WHERE generation=?", (generation,)
            ).fetchone()
            for key, task in self.tasks.items():
                if previous and previous[0] != key:
                    continue
                identity = task.lane.identity
                if (identity.platform, identity.arch) not in capabilities:
                    continue
                phase, old = db.execute(
                    "SELECT phase,generation FROM work WHERE id=?", (key,)
                ).fetchone()
                if previous and (old != generation or phase != "running"):
                    raise claim.ClaimBusy("generation already consumed")
                if (
                    phase in {"running", "awaiting_remote"}
                    and old != generation
                    and old not in retired
                ):
                    continue
                if phase not in {"waiting", "running", "awaiting_remote"}:
                    continue
                try:
                    claim.acquire(self.root, key, owner, generation, ttl=ttl)
                except claim.ClaimBusy:
                    continue
                db.execute(
                    "INSERT OR IGNORE INTO attempts VALUES (?,?)", (generation, key)
                )
                db.execute(
                    "UPDATE work SET phase='running',generation=? WHERE id=?",
                    (generation, key),
                )
                db.execute(
                    "INSERT OR IGNORE INTO owners(generation,owner) VALUES (?,?)",
                    (generation, owner),
                )
                number = db.execute(
                    "SELECT COUNT(*) FROM attempts WHERE id=?", (key,)
                ).fetchone()[0]
                return Ticket(task, owner, generation, number)
        return None

    def _check(self, db: sqlite3.Connection, ticket: Ticket) -> None:
        key = ticket.task.key
        row = db.execute(
            "SELECT w.generation,o.owner,(SELECT COUNT(*) FROM attempts WHERE id=w.id) FROM work w JOIN owners o ON w.generation=o.generation WHERE w.id=?",
            (key,),
        ).fetchone()
        if row != (ticket.generation, ticket.owner, ticket.claim_gen):
            raise claim.ClaimBusy("stale owner or generation")

    def heartbeat(self, ticket: Ticket, ttl: float) -> None:
        with self._transaction() as db:
            self._check(db, ticket)
            claim.renew(
                self.root, ticket.task.key, ticket.owner, ticket.generation, ttl=ttl
            )

    def launch(
        self,
        ticket: Ticket,
        profile: Path,
        command: tuple[str, ...],
        resources: tuple[str, ...],
        wait_seconds: int,
    ) -> dict[str, object]:
        """Authenticate command and executor in the caller. Reserve via the host scheduler once."""
        task = ticket.task
        request = task.request(wait_seconds=wait_seconds, resources=resources)
        self.heartbeat(ticket, min(wait_seconds + task.timeout + 30, 86400))
        with self._transaction() as db:
            self._check(db, ticket)
            if db.execute(
                "SELECT phase FROM work WHERE id=?", (task.key,)
            ).fetchone() != ("running",):
                raise claim.ClaimBusy("task is not running")
            if not db.execute(
                "UPDATE owners SET launched=1 WHERE generation=? AND launched=0",
                (ticket.generation,),
            ).rowcount:
                raise claim.ClaimBusy("already launched")
        job = dict(
            schema="verified-tooling-profile-job-v1",
            profile=str(profile),
            source=task.key,
            scope=task.job,
            toolchain=task.lane.manifest_sha256,
            features=list(task.lane.identity.features),
            request=request,
            command=list(command),
            retire_scratch=True,
        )
        with self._transaction() as db:
            resume = db.execute(
                "SELECT boot,token,deadline FROM resume WHERE id=?", (task.key,)
            ).fetchone()
            if (
                resume
                and resume[0] == claim.requeue.boot_identity()
                and time.monotonic() < resume[2]
            ):
                job["resume_token"] = resume[1]
        result: dict[str, object] = claim.scheduler.run_request(job, stdout=2)
        if result.get("status") == "requeue":
            with self._transaction() as db:
                self._check(db, ticket)
                db.execute(
                    "INSERT OR REPLACE INTO resume VALUES (?,?,?,?)",
                    (
                        task.key,
                        claim.requeue.boot_identity(),
                        result["resume_token"],
                        result["expires_monotonic"],
                    ),
                )
            self._record(ticket, "waiting", None, admission_timeout=True)
        return result

    def awaiting_remote(self, ticket: Ticket, *, ttl: float = 60) -> None:
        """Persist a remote receipt wait without reserving a local scheduler slot."""
        with self._transaction() as db:
            self._check(db, ticket)
            claim.renew(
                self.root, ticket.task.key, ticket.owner, ticket.generation, ttl=ttl
            )
            current = db.execute(
                "SELECT phase FROM work WHERE id=?", (ticket.task.key,)
            ).fetchone()
            launched = db.execute(
                "SELECT launched FROM owners WHERE generation=?", (ticket.generation,)
            ).fetchone()
            if launched != (0,):
                raise claim.ClaimBusy("scheduler launch already committed")
            if current == ("awaiting_remote",):
                return
            if current != ("running",):
                raise ValueError("cannot await from this state")
            db.execute(
                "UPDATE work SET phase='awaiting_remote' WHERE id=?", (ticket.task.key,)
            )

    def defer(self, ticket: Ticket) -> None:
        """Admission deadline elapsed before launch. Keep original plan order."""
        self._record(ticket, "waiting", None)

    def ingest(
        self,
        ticket: Ticket,
        packet: bytes,
        *,
        authenticate: Callable[[Task, str, bytes], Execution],
        claimant_parent: int | None = None,
    ) -> None:
        """Decoder verifies independently trusted provenance and actual inventories."""
        if type(packet) is not bytes or not packet or len(packet) > 1048576:
            raise ValueError("invalid inbox size")
        task = ticket.task
        result = authenticate(task, ticket.generation, packet)
        r = result.receipt
        if (
            result.lane != task.lane
            or not result.host.strip()
            or not result.execution_id.strip()
            or result.origin not in ("local", "hosted")
        ):
            raise ValueError("wrong execution")
        validate_target_inventory(
            CIRun(r.run_id, r.head_sha, (r,)),
            task.lane.identity,
            task.plan_sha256,
            {task.job: (task.target,)},
        )
        self._record(
            ticket,
            "qualified" if r.status == "success" else "failed",
            hashlib.sha256(packet).hexdigest(),
            claimant_parent=claimant_parent,
        )

    def _record(
        self,
        ticket: Ticket,
        phase: Literal["waiting", "qualified", "failed"],
        digest: str | None,
        admission_timeout: bool = False,
        claimant_parent: int | None = None,
    ) -> None:
        key = ticket.task.key
        if key not in self.tasks:
            raise ValueError("unknown task")
        with self._transaction() as db:
            self._check(db, ticket)
            current, gen, old = db.execute(
                "SELECT phase,generation,evidence FROM work WHERE id=?", (key,)
            ).fetchone()
            if gen != ticket.generation:
                raise claim.ClaimBusy("stale generation")
            if (current, old) == (phase, digest):
                return
            if current not in ("running", "awaiting_remote") or (
                current == "awaiting_remote" and phase == "waiting"
            ):
                raise ValueError("conflicting terminal receipt")
            if (
                phase == "waiting"
                and not admission_timeout
                and db.execute(
                    "SELECT launched FROM owners WHERE generation=?", (gen,)
                ).fetchone()[0]
            ):
                raise claim.ClaimBusy("scheduler launch already committed")
            if phase != "waiting":
                db.execute("DELETE FROM resume WHERE id=?", (key,))
            if claimant_parent is not None and phase == "waiting":
                raise claim.ClaimBusy("receipt receiver cannot defer")
            claim.finish_receipt(
                self.root,
                key,
                ticket.owner,
                ticket.generation,
                claimant_parent,
                committed=False,
            )
            db.execute(
                "UPDATE work SET phase=?,evidence=? WHERE id=?", (phase, digest, key)
            )
            if phase == "qualified":
                notice.create(db)

        # A rolled-back transaction must retain its owner and permit retry.
        claim.finish_receipt(
            self.root,
            key,
            ticket.owner,
            ticket.generation,
            claimant_parent,
            committed=True,
        )

    def notifications(self) -> tuple[notice.Notification, ...]:
        """Recover qualified notifications, including rows predating this journal."""
        with self._transaction() as db:
            return notice.all_items(db)

    def notification_attempt(self, item: notice.Notification) -> notice.Notification:
        with self._transaction() as db:
            return notice.attempt(db, item)

    def notification_acknowledge(self, item: notice.Notification) -> None:
        with self._transaction() as db:
            notice.acknowledge(db, item)

    def notification_refused(
        self, item: notice.Notification, delay_seconds: int
    ) -> None:
        with self._transaction() as db:
            notice.refused(db, item, delay_seconds)

    def notification_reconcile(
        self,
        item: notice.Notification,
        outcome: Literal["consumed", "not_consumed"],
    ) -> None:
        with self._transaction() as db:
            notice.reconcile(db, item, outcome)

    def ready(self, authorize: Callable[[str], bool]) -> str | None:
        """Emit once after fresh parent, exact CI and required-check assessment."""
        with self._transaction() as db:
            statuses = dict(db.execute("SELECT id,phase FROM work"))
            if not all(statuses[k] == "qualified" for k in self.tasks):
                return None
            if db.execute("SELECT 1 FROM ready WHERE plan=?", (self.plan,)).fetchone():
                return None
        if authorize(self.plan) is not True:
            return None
        with self._transaction() as db:
            if db.execute(
                "INSERT OR IGNORE INTO ready VALUES (?)", (self.plan,)
            ).rowcount:
                return self.plan
        return None

    def pending_landing(self, authorize: Callable[[str], bool]) -> str | None:
        """Poll the same durable key until main is confirmed, including after a lost return."""
        with self._transaction() as db:
            row = db.execute(
                "SELECT 1 FROM ready JOIN batch USING(plan) WHERE plan=? AND landed IS NULL",
                (self.plan,),
            ).fetchone()
            if not row or dict(
                db.execute("SELECT id,phase FROM work")
            ) != dict.fromkeys(self.tasks, "qualified"):
                return None
        if authorize(self.plan) is not True:
            return None
        with self._transaction() as db:
            if db.execute(
                "SELECT landed FROM batch WHERE plan=?", (self.plan,)
            ).fetchone() == (None,):
                return self.plan
        return None

    def confirm_main(self, checkout: Path, main_revision: str) -> None:
        """Use freshly fetched origin/main; never update refs from the journal."""
        identity = next(iter(self.tasks.values())).lane.identity
        landed_removals(checkout, identity, main_revision, None, None)
        with self._transaction() as db:
            if not db.execute(
                "SELECT 1 FROM ready WHERE plan=?", (self.plan,)
            ).fetchone():
                raise ValueError("plan has no landing assessment")
            db.execute(
                "UPDATE batch SET landed=? WHERE plan=? AND landed IS NULL",
                (main_revision, self.plan),
            )

    def snapshot(self) -> dict[str, str]:
        with self._transaction() as db:
            return dict(db.execute("SELECT id,phase FROM work ORDER BY rowid"))
