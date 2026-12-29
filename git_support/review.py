# SPDX-License-Identifier: BSD-3-Clause
"""Verify a bounded source-only Git bundle for review without checking it out.

The expected identities and exact paths must come from an independent owner.
A successful check neither approves, executes nor publishes the candidate.
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
from pathlib import Path
import re
import stat
import tempfile
import zlib

from .candidate import approved_history, validate_paths
from .checkout import git_bytes, git_environment, process
from .git_snapshot import _checked_sizes
from .source_revision import oid

LIMIT = 256 * 1024
OBJECT_LIMIT = 2 * 1024 * 1024
TOTAL_LIMIT = 16 * 1024 * 1024
COUNT_LIMIT = 512


def read_bundle(path: Path) -> bytes:
    """Read one stable, bounded regular bundle without following a symlink."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("safe bundle opening unavailable")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= LIMIT:
            raise ValueError("invalid bundle file")
        data = bytearray()
        while len(data) <= LIMIT:
            chunk = os.read(fd, min(65536, LIMIT + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if len(data) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("bundle changed while reading")
        return bytes(data)
    finally:
        os.close(fd)


def _header(data: bytes, base: str, source: str) -> bytes:
    header, separator, pack = data.partition(b"\n\n")
    lines = header.splitlines()
    if not separator or len(lines) != 3 or lines[0] != b"# v2 git bundle":
        raise ValueError("expected one v2 bundle head and prerequisite")
    if lines[1].split(b" ", 1)[0] != b"-" + base.encode("ascii"):
        raise ValueError("wrong bundle prerequisite")
    fields = lines[2].split(b" ")
    if (
        len(fields) != 2
        or fields[0] != source.encode("ascii")
        or not re.fullmatch(rb"(?:HEAD|refs/heads/[A-Za-z0-9_./-]{1,180})", fields[1])
        or b".." in fields[1]
        or b"//" in fields[1]
    ):
        raise ValueError("wrong bundle head")
    return pack


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = shift = 0
    for _ in range(10):
        if offset >= len(data):
            raise ValueError("truncated delta size")
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, offset
        shift += 7
    raise ValueError("oversized delta size")


def _object_header(pack: bytes, offset: int) -> tuple[int, int, int]:
    if offset >= len(pack) - 20:
        raise ValueError("truncated pack object")
    byte = pack[offset]
    offset += 1
    kind, size, shift = (byte >> 4) & 7, byte & 15, 4
    for _ in range(10):
        if not byte & 128:
            break
        if offset >= len(pack) - 20:
            raise ValueError("truncated pack size")
        byte = pack[offset]
        offset += 1
        size |= (byte & 127) << shift
        shift += 7
    else:
        raise ValueError("oversized pack size")
    if kind not in (1, 2, 3, 4, 6, 7) or size > OBJECT_LIMIT:
        raise ValueError("unsupported or oversized pack object")
    return kind, size, offset


def _delta_header(
    pack: bytes, offset: int, kind: int, start: int
) -> tuple[str | None, int]:
    if kind == 7:
        if offset + 20 > len(pack) - 20:
            raise ValueError("truncated reference delta")
        return pack[offset : offset + 20].hex(), offset + 20
    if kind != 6:
        return None, offset
    if offset >= len(pack) - 20:
        raise ValueError("truncated offset delta")
    byte = pack[offset]
    offset += 1
    distance = byte & 127
    for _ in range(10):
        if not byte & 128:
            break
        if offset >= len(pack) - 20:
            raise ValueError("truncated offset delta")
        byte = pack[offset]
        offset += 1
        distance = ((distance + 1) << 7) | (byte & 127)
    else:
        raise ValueError("oversized offset delta")
    if not 0 < distance <= start - 12:
        raise ValueError("invalid offset delta")
    return None, offset


def _inflate(pack: bytes, offset: int, declared: int) -> tuple[bytes, int]:
    decoder = zlib.decompressobj()
    try:
        content = decoder.decompress(pack[offset:], OBJECT_LIMIT + 1)
    except zlib.error as error:
        raise ValueError("invalid compressed object") from error
    if not decoder.eof or len(content) != declared or len(content) > OBJECT_LIMIT:
        raise ValueError("invalid or oversized inflated object")
    consumed = len(pack) - offset - len(decoder.unused_data)
    if consumed <= 0:
        raise ValueError("empty compressed object")
    return content, offset + consumed


def _pack_preflight(pack: bytes) -> dict[str, int]:
    """Bound inflation and declared delta targets before Git sees the pack."""
    if len(pack) < 32 or pack[:4] != b"PACK" or int.from_bytes(pack[4:8], "big") != 2:
        raise ValueError("invalid pack header")
    count = int.from_bytes(pack[8:12], "big")
    if not 0 < count <= COUNT_LIMIT:
        raise ValueError("pack object count exceeds limit")
    offset, total = 12, 0
    references: dict[str, int] = {}
    for _ in range(count):
        start = offset
        kind, size, offset = _object_header(pack, offset)
        reference, offset = _delta_header(pack, offset, kind, start)
        content, offset = _inflate(pack, offset, size)
        total += len(content)
        if kind in (6, 7):
            base_size, cursor = _varint(content, 0)
            target_size, _ = _varint(content, cursor)
            if base_size > OBJECT_LIMIT or target_size > OBJECT_LIMIT:
                raise ValueError("oversized delta result")
            total += target_size
            if reference is not None:
                if reference in references and references[reference] != base_size:
                    raise ValueError("inconsistent delta base")
                references[reference] = base_size
        if total > TOTAL_LIMIT:
            raise ValueError("pack inflated size exceeds limit")
    if offset != len(pack) - 20:
        raise ValueError("extra or truncated pack data")
    return references


def _git(root: Path, *args: str, input_data: bytes = b"") -> bytes:
    with tempfile.TemporaryFile() as output:
        result = process.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).with_name("review_git.py").resolve(strict=True)),
                *args,
            ],
            cwd=root,
            env=git_environment(),
            input=input_data,
            stdout=output,
            stderr=process.DEVNULL,
            timeout=45,
        )
        if result.returncode:
            raise ValueError("Git review operation failed")
        output.seek(0)
        data = output.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError("Git review output exceeds limit")
        return data


def _check_external_deltas(root: Path, references: dict[str, int]) -> None:
    if not references:
        return
    query = b"".join((name + "\n").encode("ascii") for name in references)
    rows = _git(root, "cat-file", "--batch-check", input_data=query).splitlines()
    if len(rows) != len(references):
        raise ValueError("invalid delta-base metadata")
    for (name, expected), raw in zip(references.items(), rows, strict=True):
        fields = raw.decode("ascii").split()
        if fields == [name, "missing"]:
            continue
        if len(fields) != 3 or fields[0] != name or not fields[2].isdigit():
            raise ValueError("invalid delta-base metadata")
        if int(fields[2]) != expected or int(fields[2]) > OBJECT_LIMIT:
            raise ValueError("unsafe delta base size")


def _object_ids(data: bytes) -> set[str]:
    lines = data.decode("ascii").splitlines()
    if len(lines) > 500_000 or any(
        re.fullmatch(r"[0-9a-f]{40}", line) is None for line in lines
    ):
        raise ValueError("invalid reachability output")
    return set(lines)


def _pack_objects(root: Path) -> set[str]:
    indexes = list((root / "objects/pack").glob("*.idx"))
    if len(indexes) != 1:
        raise ValueError("expected exactly one imported pack")
    output = _git(root, "verify-pack", "-v", str(indexes[0]))
    found: set[str] = set()
    for line in output.decode("ascii").splitlines():
        parts = line.split()
        if len(parts) >= 5 and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
            if (
                parts[1] not in ("commit", "tree", "blob", "tag")
                or not parts[2].isdigit()
            ):
                raise ValueError("invalid pack metadata")
            if int(parts[2]) > OBJECT_LIMIT or parts[0] in found:
                raise ValueError("oversized or duplicate packed object")
            found.add(parts[0])
    if not found or len(found) > COUNT_LIMIT * 2:
        raise ValueError("invalid imported pack object count")
    return found


def _verify_objects(root: Path, base: str, source: str) -> None:
    packed = _pack_objects(root)
    needed = _object_ids(
        _git(root, "rev-list", "--objects", "--no-object-names", source, "^" + base)
    )
    old = _object_ids(_git(root, "rev-list", "--objects", "--no-object-names", base))
    if not needed or not needed <= packed or not packed <= needed | old:
        raise ValueError("pack contains missing or unrelated objects")
    _git(
        root,
        "-c",
        "core.commitGraph=false",
        "fsck",
        "--connectivity-only",
        "--no-reflogs",
        "--no-dangling",
        "--no-progress",
        source,
    )


def _read_blobs(root: Path, blobs: list[str]) -> list[bytes]:
    query = b"".join((name + "\n").encode("ascii") for name in blobs)
    lines = _git(root, "cat-file", "--batch-check", input_data=query).splitlines()
    if len(lines) != len(blobs):
        raise ValueError("invalid object metadata count")
    sizes = _checked_sizes(blobs, lines, "blob", OBJECT_LIMIT, TOTAL_LIMIT)
    output = io.BytesIO(_git(root, "cat-file", "--batch", input_data=query))
    contents = []
    for name, size in zip(blobs, sizes, strict=True):
        if output.readline(120) != f"{name} blob {size}\n".encode():
            raise ValueError("Git object response changed")
        content = output.read(size)
        if len(content) != size or output.read(1) != b"\n":
            raise ValueError("truncated Git object response")
        if hashlib.sha1(f"blob {size}\0".encode() + content).hexdigest() != name:
            raise ValueError("Git object hash mismatch")
        contents.append(content)
    if output.read(1):
        raise ValueError("extra Git object response")
    return contents


def _source_changes(
    root: Path, base: str, source: str, tree: str, paths: tuple[str, ...]
) -> None:
    actual, changes = approved_history(root, base, source, paths)
    if actual != tree or not changes:
        raise ValueError("unexpected review tree or empty changes")
    blobs: set[str] = set()
    for old_mode, new_mode, old, new, _ in changes:
        if old_mode not in ("000000", "100644") or new_mode != "100644":
            raise ValueError("non-ordinary source mode")
        if old_mode == "100644":
            blobs.add(old)
        blobs.add(new)
    contents = _read_blobs(root, sorted(blobs))
    for content in contents:
        if b"\0" in content:
            raise ValueError("binary source change")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("binary source change") from error


def verify_review(
    repo: Path, bundle: Path, base: str, source: str, tree: str, paths: tuple[str, ...]
) -> None:
    """Verify owner-supplied source IDs and reviewed file paths or prefixes.

    A trailing slash denotes a non-root directory prefix. SHA-1 Git repositories
    and POSIX safe-open are supported. This verifies object integrity and scope,
    not the owner's approval or code correctness.
    """
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("safe review intake unavailable")
    base, source, tree = oid(base), oid(source), oid(tree)
    if (
        type(paths) is not tuple
        or len(paths) > 64
        or any(type(path) is not str for path in paths)
        or len(set(paths)) != len(paths)
    ):
        raise ValueError("invalid review paths")
    validate_paths(paths)
    data = read_bundle(bundle)
    references = _pack_preflight(_header(data, base, source))
    repo = repo.resolve(strict=True)
    if (
        git_bytes(repo, "rev-parse", "--verify", base + "^{commit}")
        .strip()
        .decode("ascii")
        != base
    ):
        raise ValueError("missing review base")
    common = Path(os.fsdecode(git_bytes(repo, "rev-parse", "--git-common-dir").strip()))
    objects = ((repo / common) if not common.is_absolute() else common) / "objects"
    objects = objects.resolve(strict=True)
    if (
        not objects.is_dir()
        or b"\n" in os.fsencode(objects)
        or b"\r" in os.fsencode(objects)
    ):
        raise ValueError("invalid source object directory")
    with tempfile.TemporaryDirectory(prefix="verified-review-") as temp:
        scratch = Path(temp).resolve()
        _git(scratch, "init", "--bare", "--quiet", "--template=", ".")
        (scratch / "objects/info/alternates").write_bytes(os.fsencode(objects) + b"\n")
        archive = scratch / "review.bundle"
        archive.write_bytes(data)
        _check_external_deltas(scratch, references)
        _git(scratch, "bundle", "verify", str(archive))
        _git(scratch, "bundle", "unbundle", str(archive))
        _verify_objects(scratch, base, source)
        _source_changes(scratch, base, source, tree, paths)
