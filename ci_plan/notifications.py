# SPDX-License-Identifier: BSD-3-Clause
"""Durable, generation-fenced local notifications for qualified work.

An attempted send remains ambiguous after a crash. A caller must obtain
independent consumer evidence before reconciling it as consumed or unsent.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import sqlite3
import time
from typing import Literal


@dataclass(frozen=True)
class Notification:
    task: str
    generation: str
    evidence: str
    event: str
    state: str
    attempts: int
    retry_at_ns: int


def create(db: sqlite3.Connection) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS notifications (task TEXT PRIMARY KEY, generation TEXT NOT NULL, evidence TEXT NOT NULL, event TEXT NOT NULL UNIQUE, state TEXT NOT NULL, attempts INTEGER NOT NULL, retry_at_ns INTEGER NOT NULL)"
    )
    for task, generation, evidence in db.execute(
        "SELECT id,generation,evidence FROM work WHERE phase='qualified'"
    ).fetchall():
        if (
            not isinstance(generation, str)
            or not isinstance(evidence, str)
            or len(evidence) != 64
        ):
            raise ValueError("invalid qualified notification source")
        event = hashlib.sha256(
            json.dumps([task, generation, evidence], separators=(",", ":")).encode()
        ).hexdigest()
        db.execute(
            "INSERT OR IGNORE INTO notifications VALUES (?,?,?,?, 'pending',0,0)",
            (task, generation, evidence, event),
        )
        if db.execute(
            "SELECT generation,evidence,event FROM notifications WHERE task=?", (task,)
        ).fetchone() != (generation, evidence, event):
            raise ValueError("qualified notification identity changed")


def all_items(db: sqlite3.Connection) -> tuple[Notification, ...]:
    create(db)
    return tuple(
        Notification(*row)
        for row in db.execute(
            "SELECT task,generation,evidence,event,state,attempts,retry_at_ns FROM notifications ORDER BY rowid"
        )
    )


def _current(db: sqlite3.Connection, item: Notification) -> Notification:
    create(db)
    row = db.execute(
        "SELECT task,generation,evidence,event,state,attempts,retry_at_ns FROM notifications WHERE event=?",
        (item.event,),
    ).fetchone()
    if row is None:
        raise ValueError("unknown notification")
    current = Notification(*row)
    if db.execute(
        "SELECT phase,generation,evidence FROM work WHERE id=?", (current.task,)
    ).fetchone() != ("qualified", current.generation, current.evidence):
        raise ValueError("notification source is no longer qualified")
    if (current.task, current.generation, current.evidence) != (
        item.task,
        item.generation,
        item.evidence,
    ):
        raise ValueError("stale notification identity")
    return current


def attempt(db: sqlite3.Connection, item: Notification) -> Notification:
    current = _current(db, item)
    if (
        item.state != "pending"
        or item.attempts != current.attempts
        or current.state != "pending"
        or time.time_ns() < current.retry_at_ns
    ):
        raise ValueError("notification cannot be sent")
    db.execute(
        "UPDATE notifications SET state='attempted',attempts=attempts+1 WHERE event=?",
        (item.event,),
    )
    return _current(db, item)


def acknowledge(db: sqlite3.Connection, item: Notification) -> None:
    current = _current(db, item)
    if item.state != "attempted" or item.attempts != current.attempts:
        raise ValueError("stale notification attempt")
    if current.state == "consumed":
        return
    if current.state != "attempted":
        raise ValueError("notification was not attempted")
    db.execute("UPDATE notifications SET state='consumed' WHERE event=?", (item.event,))


def refused(db: sqlite3.Connection, item: Notification, delay_seconds: int) -> None:
    current = _current(db, item)
    if (
        item.state != "attempted"
        or item.attempts != current.attempts
        or current.state != "attempted"
        or type(delay_seconds) is not int
        or not 1 <= delay_seconds <= 300
    ):
        raise ValueError("invalid active-writer refusal")
    db.execute(
        "UPDATE notifications SET state='pending',retry_at_ns=? WHERE event=?",
        (time.time_ns() + delay_seconds * 1_000_000_000, item.event),
    )


def reconcile(
    db: sqlite3.Connection,
    item: Notification,
    outcome: Literal["consumed", "not_consumed"],
) -> None:
    """Apply caller-authenticated consumer evidence; never infer an outcome."""
    current = _current(db, item)
    if (
        item.state != "attempted"
        or item.attempts != current.attempts
        or current.state != "attempted"
        or outcome not in ("consumed", "not_consumed")
    ):
        raise ValueError("invalid reconciliation")
    db.execute(
        "UPDATE notifications SET state=?,retry_at_ns=0 WHERE event=?",
        ("consumed" if outcome == "consumed" else "pending", item.event),
    )
