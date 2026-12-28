# SPDX-License-Identifier: BSD-3-Clause
"""Bounded same-boot scheduler ticket handoff records."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import importlib
import os
from pathlib import Path
import sys
import math
import secrets
from typing import Any, Mapping, Protocol, cast


class _Processes(Protocol):
    def check_output(self, *args: Any, **kwargs: Any) -> str: ...


@lru_cache(maxsize=1)
def boot_identity() -> str:
    """Obtain an immutable host boot token or refuse requeue operation."""
    if sys.platform == "linux":
        value = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )
    elif sys.platform == "darwin" or sys.platform.startswith("freebsd"):
        prefix = (
            __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
        )
        process = cast(
            _Processes,
            importlib.import_module(
                f"{prefix}.process.python_process"
                if prefix
                else "process.python_process"
            ),
        )
        value = process.check_output(
            ["sysctl", "-n", "kern.boottime"],
            text=True,
            timeout=2,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
        ).strip()
    else:
        raise RuntimeError("boot identity unavailable")
    if not value or len(value) > 512:
        raise RuntimeError("boot identity unavailable")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_record(
    *, now: float, boot: str, duration: float
) -> tuple[dict[str, object], str]:
    """Return a persisted hash/expiry and a one-time caller-held bearer token."""
    if (
        not math.isfinite(now)
        or now < 0
        or not boot
        or not math.isfinite(duration)
        or not 0 < duration <= 300
        or not math.isfinite(now + duration)
    ):
        raise ValueError("invalid requeue time or boot identity")
    token = secrets.token_hex(32)
    return {
        "token_hash": hashlib.sha256(token.encode("ascii")).hexdigest(),
        "boot": boot,
        "expires": now + duration,
    }, token


def alive(record: Mapping[str, object], *, now: float, boot: str) -> bool:
    """Check expiry; refuse malformed state instead of silently expiring it."""
    if (
        set(record) != {"token_hash", "boot", "expires"}
        or not math.isfinite(now)
        or now < 0
    ):
        raise ValueError("invalid requeue record")
    digest, saved_boot, expires = (
        record.get("token_hash"),
        record.get("boot"),
        record.get("expires"),
    )
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
        or not isinstance(saved_boot, str)
        or not saved_boot
        or not isinstance(expires, (int, float))
        or isinstance(expires, bool)
        or not math.isfinite(expires)
    ):
        raise ValueError("invalid requeue record")
    return saved_boot == boot and now < expires


def valid(record: Mapping[str, object], token: str, *, now: float, boot: str) -> bool:
    """Accept only the exact token before the original expiry on the same boot."""
    try:
        if not alive(record, now=now, boot=boot):
            return False
        actual = hashlib.sha256(token.encode("ascii")).hexdigest()
    except (ValueError, UnicodeEncodeError):
        return False
    return secrets.compare_digest(actual, str(record["token_hash"]))
