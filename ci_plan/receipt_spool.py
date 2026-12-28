# SPDX-License-Identifier: BSD-3-Clause
"""Offline per-sender spool. Keys and authenticated transport are caller-owned."""

from __future__ import annotations

import base64
from collections.abc import Callable
import hashlib
import hmac
import json
import os
from pathlib import Path
import time

from . import claim
from .landing import Execution
from .work_queue import Queue, Ticket


def _canonical(body: dict[str, object]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _id(ticket: Ticket) -> str:
    return hashlib.sha256(
        _canonical(
            dict(
                task=ticket.task.key,
                owner=ticket.owner,
                generation=ticket.generation,
                epoch=ticket.claim_gen,
            )
        )
    ).hexdigest()


def _envelope(ticket: Ticket, payload: bytes, key: bytes) -> dict[str, object]:
    if len(key) < 32 or not 0 < len(payload) <= 700000:
        raise ValueError("invalid sender key or receipt size")
    identity = ticket.task.lane.identity
    fields: dict[str, object] = dict(
        schema="vt-receipt-v1",
        id=_id(ticket),
        task=ticket.task.key,
        owner=ticket.owner,
        generation=ticket.generation,
        claim_gen=ticket.claim_gen,
        source=identity.revision,
        tree=identity.tree,
        links=identity.links,
        digest=hashlib.sha256(payload).hexdigest(),
        payload=base64.b64encode(payload).decode("ascii"),
    )
    fields["mac"] = hmac.digest(
        key, b"vt-receipt-v1\x00" + _canonical(fields), "sha256"
    ).hex()
    if len(_canonical(fields)) > 1048576:
        raise ValueError("envelope too large")
    return fields


def stage(root: Path, ticket: Ticket, payload: bytes, key: bytes) -> Path:
    """Atomically publish one immutable message per attempt, retaining it until ACK."""
    identity = claim.runtime.private_directory_identity(root)
    path = root / (_id(ticket) + ".json")
    body = _envelope(ticket, payload, key)
    with claim.scheduler_lock.transaction(root, time.monotonic() + 5):
        if (
            identity != claim.runtime.private_directory_identity(root)
            or path.is_symlink()
        ):
            raise ValueError("unsafe sender directory")
        if path.exists():
            if (
                not path.is_file()
                or path.stat().st_size > 1048576
                or path.read_bytes() != _canonical(body)
            ):
                raise ValueError("conflicting staged message")
        else:
            claim.scheduler_storage.atomic(path, body)
    return path


def deliver(
    queue: Queue,
    ticket: Ticket,
    packet: bytes,
    key: bytes,
    decode: Callable[[bytes], Execution],
    *,
    claimant_parent: int | None = None,
) -> bytes:
    """The trusted decoder derives actual coverage from evidence, never the request."""
    if not 0 < len(packet) <= 1048576:
        raise ValueError("invalid packet length")
    encoded: object = json.loads(packet)["payload"]
    if not isinstance(encoded, str):
        raise ValueError("invalid payload")
    payload = base64.b64decode(encoded, validate=True)
    expected = _canonical(_envelope(ticket, payload, key))
    if not hmac.compare_digest(packet, expected):
        raise ValueError("unauthenticated or stale envelope")
    queue.ingest(
        ticket,
        packet,
        authenticate=lambda _task, _gen, _packet: decode(payload),
        claimant_parent=claimant_parent,
    )
    return hmac.digest(key, b"vt-ack-v1\x00" + packet, "sha256")


def acknowledge(root: Path, ticket: Ticket, key: bytes, ack: bytes) -> None:
    identity = claim.runtime.private_directory_identity(root)
    path = root / (_id(ticket) + ".json")
    with claim.scheduler_lock.transaction(root, time.monotonic() + 5):
        if (
            identity != claim.runtime.private_directory_identity(root)
            or path.is_symlink()
            or not path.is_file()
            or path.stat().st_size > 1048576
        ):
            raise ValueError("unsafe spool entry")
        expected = hmac.digest(key, b"vt-ack-v1\x00" + path.read_bytes(), "sha256")
        if not hmac.compare_digest(ack, expected):
            raise ValueError("unverified ACK")
        path.unlink()
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
