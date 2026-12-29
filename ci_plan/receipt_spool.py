# SPDX-License-Identifier: BSD-3-Clause
"""Offline per-sender spool. Keys and authenticated transport are caller-owned."""

from __future__ import annotations

import base64
from collections.abc import Callable
import hashlib
import hmac
import json
from pathlib import Path

from .dispatch.dispatch_core import outbox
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
    return outbox.stage(root, _id(ticket), _canonical(_envelope(ticket, payload, key)))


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
    if len(key) < 32:
        raise ValueError("invalid sender key")
    outbox.acknowledge(
        root,
        _id(ticket),
        lambda packet: hmac.digest(key, b"vt-ack-v1\x00" + packet, "sha256"),
        ack,
    )


def handler(
    queue: Queue, ticket: Ticket, key: bytes, decode: Callable[[bytes], Execution]
) -> Callable[[bytes], bytes]:
    """Bind the approved decoder and ticket locally before accepting any frames."""

    from . import claim

    def commit(packet: bytes) -> bytes:
        try:
            return deliver(queue, ticket, packet, key, decode)
        except claim.ClaimBusy as exc:
            raise ValueError("stale receipt claim") from exc

    return commit
