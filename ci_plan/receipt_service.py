# SPDX-License-Identifier: BSD-3-Clause
"""Bounded mTLS intake of allowlisted, HMAC-authenticated queue receipts.

Only configured tickets and decoder functions can be addressed. TLS keys and
peer certificate pins are provisioned by the caller; this module installs no
listener or service by itself. ACKs authenticate the exact delivered packet.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import socket
import ssl
import struct
import threading

from . import claim
from .landing import Execution
from .receipt_spool import deliver
from .work_queue import Queue, Ticket

MAX_PACKET = 1_048_576


@dataclass(frozen=True)
class Allowed:
    ticket: Ticket
    key: bytes
    decode: Callable[[bytes], Execution]


def _read(connection: ssl.SSLSocket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise ValueError("truncated receipt")
        chunks.extend(chunk)
    return bytes(chunks)


def serve_one(
    queue: Queue,
    connection: ssl.SSLSocket,
    peers: dict[str, tuple[Allowed, ...]],
    *,
    wake: threading.Event | None = None,
) -> bytes:
    """Read one frame and deliver only an exact preconfigured peer/ticket."""
    cert = connection.getpeercert(binary_form=True)
    if not cert:
        raise ValueError("peer certificate missing")
    options = peers.get(hashlib.sha256(cert).hexdigest())
    if not options or len(options) > 128:
        raise ValueError("peer is not allowlisted")
    size = struct.unpack("!I", _read(connection, 4))[0]
    if not 0 < size <= MAX_PACKET:
        raise ValueError("invalid frame length")
    packet = _read(connection, size)
    for option in options:
        try:
            ack = deliver(queue, option.ticket, packet, option.key, option.decode)
        except (ValueError, TypeError, KeyError, claim.ClaimBusy):
            continue
        if wake is not None:
            wake.set()
        connection.sendall(ack)
        return ack
    raise ValueError("receipt did not match an allowed attempt")


class Intake:
    """Explicitly started, bounded service with cooperative stop and wake event."""

    def __init__(
        self,
        queue: Queue,
        context: ssl.SSLContext,
        listener: socket.socket,
        peers: dict[str, tuple[Allowed, ...]],
    ) -> None:
        if context.verify_mode != ssl.CERT_REQUIRED or not peers:
            raise ValueError("mutual TLS and peer allowlist required")
        self.queue, self.context, self.listener, self.peers = (
            queue,
            context,
            listener,
            peers,
        )
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.thread is not None:
            raise RuntimeError("intake already started")
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(
            target=self._run, name="receipt-intake", daemon=False
        )
        self.thread.start()

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                raw, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                raw.settimeout(2)
                with self.context.wrap_socket(raw, server_side=True) as connection:
                    serve_one(self.queue, connection, self.peers, wake=self.wake)
            except (OSError, ValueError, ssl.SSLError):
                raw.close()

    def stop(self) -> None:
        self.stop_event.set()
        self.listener.close()
        if self.thread is not None:
            self.thread.join(timeout=4)
            if self.thread.is_alive():
                raise RuntimeError("intake did not stop")


def transmit(
    address: tuple[str, int],
    context: ssl.SSLContext,
    server_name: str,
    server_pin: str,
    packet: bytes,
    *,
    timeout: float = 5,
) -> bytes:
    """Send an existing spool packet to a pinned server; caller verifies ACK."""
    if context.verify_mode != ssl.CERT_REQUIRED or not 0 < len(packet) <= MAX_PACKET:
        raise ValueError("verified TLS and bounded packet required")
    if not 0 < timeout <= 30:
        raise ValueError("invalid transport timeout")
    with socket.create_connection(address, timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=server_name) as connection:
            cert = connection.getpeercert(binary_form=True)
            if not cert or hashlib.sha256(cert).hexdigest() != server_pin:
                raise ValueError("server certificate pin mismatch")
            connection.sendall(struct.pack("!I", len(packet)) + packet)
            return _read(connection, 32)
