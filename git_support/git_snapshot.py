# SPDX-License-Identifier: BSD-3-Clause
"""Bounded, replacement-disabled reads of immutable Git objects."""

from collections.abc import Sequence
import hashlib
import importlib
import os
from pathlib import Path
import re
import tempfile
from typing import BinaryIO

process = importlib.import_module(
    ".".join(
        filter(None, ((__package__ or "").rpartition(".")[0], "process.python_process"))
    )
)


def read_objects(
    root: Path,
    oids: Sequence[str],
    expected_type: str,
    *,
    max_object_bytes: int,
    max_total_bytes: int,
) -> list[bytes]:
    """Read full SHA-1 or SHA-256 OIDs in order; reject substitutions and excess."""
    if (
        expected_type not in {"blob", "commit"}
        or max_object_bytes < 0
        or max_total_bytes < 0
    ):
        raise ValueError("invalid object type or limits")
    if not oids:
        return []
    length = len(oids[0])
    if length not in (40, 64) or any(
        len(x) != length or re.fullmatch(r"[0-9a-f]+", x) is None for x in oids
    ):
        raise ValueError("expected full, uniformly formatted object IDs")
    query = ("\n".join(oids) + "\n").encode("ascii")
    env = os.environ.copy()
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    with tempfile.TemporaryFile() as sizes:
        process.run(
            ["git", "cat-file", "--batch-check"],
            cwd=root,
            env=env,
            input=query,
            stdout=sizes,
            stderr=process.PIPE,
            check=True,
            timeout=60,
        )
        sizes.seek(0)
        lines = sizes.read((length + 64) * len(oids) + 1).splitlines()
        if len(lines) != len(oids):
            raise ValueError("invalid object metadata count")
    counts = checked_sizes(
        oids, lines, expected_type, max_object_bytes, max_total_bytes
    )
    with tempfile.TemporaryFile() as output:
        process.run(
            ["git", "cat-file", "--batch"],
            cwd=root,
            env=env,
            input=query,
            stdout=output,
            stderr=process.PIPE,
            check=True,
            timeout=60,
        )
        output.seek(0)
        return parse_batch(output, oids, counts, expected_type)


def parse_batch(
    output: BinaryIO, oids: Sequence[str], counts: Sequence[int], expected_type: str
) -> list[bytes]:
    """Check every ordered object response against its expected size and identity."""
    result: list[bytes] = []
    for oid, size in zip(oids, counts, strict=True):
        length = len(oid)
        header = output.readline(length + 80)
        if header != f"{oid} {expected_type} {size}\n".encode():
            raise ValueError("Git object response changed")
        data = output.read(size)
        if len(data) != size or output.read(1) != b"\n":
            raise ValueError("truncated Git object response")
        digest = hashlib.new("sha1" if length == 40 else "sha256")
        digest.update(f"{expected_type} {size}\0".encode())
        digest.update(data)
        if digest.hexdigest() != oid:
            raise ValueError("Git object hash mismatch")
        result.append(data)
    if output.read(1):
        raise ValueError("extra Git object response")
    return result


def checked_sizes(
    oids: Sequence[str],
    lines: list[bytes],
    expected_type: str,
    max_object_bytes: int,
    max_total_bytes: int,
) -> list[int]:
    counts: list[int] = []
    for oid, line in zip(oids, lines, strict=True):
        parts = line.split(b" ")
        if (
            len(parts) != 3
            or parts[0] != oid.encode()
            or parts[1] != expected_type.encode()
            or not parts[2].isdigit()
        ):
            raise ValueError("missing, changed or wrong-type Git object")
        size = int(parts[2])
        if size > max_object_bytes:
            raise ValueError("Git object exceeds size limit")
        counts.append(size)
    if sum(counts) > max_total_bytes:
        raise ValueError("Git objects exceed total size limit")
    return counts
