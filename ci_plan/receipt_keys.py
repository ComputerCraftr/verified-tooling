# SPDX-License-Identifier: BSD-3-Clause
"""Derive a stable receipt key from pinned P-256 peer certificates.

Private keys stay in their local files and are never transmitted. OpenSSL is
an explicitly configured trusted executable; this performs no key generation.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import os
from pathlib import Path
import ssl
import stat

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)


def fingerprint(cert: Path) -> str:
    data = cert.read_text(encoding="ascii")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(data)).hexdigest()


def derive(
    openssl: Path, private: Path, own: Path, peer: Path, own_pin: str, peer_pin: str
) -> bytes:
    """Authenticate both leaf pins and derive a domain-separated symmetric key."""
    if not openssl.is_absolute() or not openssl.is_file():
        raise ValueError("invalid OpenSSL executable")
    mode = private.lstat()
    if (
        not stat.S_ISREG(mode.st_mode)
        or mode.st_mode & 0o077
        or mode.st_uid != os.getuid()
        or mode.st_nlink != 1
    ):
        raise ValueError("private key must be a private regular file")
    if (
        fingerprint(own) != own_pin
        or fingerprint(peer) != peer_pin
        or own_pin == peer_pin
    ):
        raise ValueError("certificate pin mismatch")
    own_public = process.run(
        [str(openssl), "x509", "-in", str(own), "-pubkey", "-noout"],
        check=True,
        stdout=process.PIPE,
        timeout=10,
    ).stdout
    local_public = process.run(
        [str(openssl), "pkey", "-in", str(private), "-pubout"],
        check=True,
        stdout=process.PIPE,
        timeout=10,
    ).stdout
    if own_public != local_public:
        raise ValueError("private key does not match local certificate")
    peer_public = process.run(
        [str(openssl), "x509", "-in", str(peer), "-pubkey", "-noout"],
        check=True,
        stdout=process.PIPE,
        timeout=10,
    ).stdout
    for public in (own_public, peer_public):
        details = process.run(
            [str(openssl), "pkey", "-pubin", "-text", "-noout"],
            input=public,
            check=True,
            stdout=process.PIPE,
            timeout=10,
        ).stdout
        if b"ASN1 OID: prime256v1" not in details:
            raise ValueError("certificate key is not P-256")
    result = process.run(
        [
            str(openssl),
            "pkeyutl",
            "-derive",
            "-inkey",
            str(private),
            "-peerkey",
            "/dev/stdin",
        ],
        input=peer_public,
        check=True,
        stdout=process.PIPE,
        timeout=10,
    ).stdout
    if len(result) != 32:
        raise ValueError("expected P-256 shared secret")
    salt = (
        b"vt-receipt-ecdh-v1\0"
        + bytes.fromhex(min(own_pin, peer_pin))
        + bytes.fromhex(max(own_pin, peer_pin))
    )
    return hmac.digest(
        hmac.digest(salt, result, "sha256"), b"receipt-key\x01", "sha256"
    )
