# SPDX-License-Identifier: BSD-3-Clause
"""Bounded PE32+ import inspection for supported Windows executable targets."""

from pathlib import Path
import re
import struct
from typing import Literal

from .elf import ArtifactError


def validate_msvc_executable(path: Path, target: Literal["x86_64", "aarch64"]) -> None:
    """Reject imported dynamic VC/UCRT libraries; ordinary Windows DLLs are allowed.

    This checks imports, not transitive DLLs, delay-loaded imports, or C++ object
    build provenance. Delay-import directories are rejected rather than ignored.
    """
    data = path.read_bytes()

    def unpack(fmt: str, offset: int) -> tuple[int, ...]:
        if offset < 0 or offset + struct.calcsize(fmt) > len(data):
            raise ArtifactError("truncated PE structure")
        return struct.unpack_from(fmt, data, offset)

    if len(data) < 64 or data[:2] != b"MZ":
        raise ArtifactError("not a PE file")
    pe = unpack("<I", 60)[0]
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
        raise ArtifactError("bad PE signature")
    machine, sections, _, _, _, optional_size, characteristics = unpack(
        "<HHIIIHH", pe + 4
    )
    if (
        target not in ("x86_64", "aarch64")
        or machine != {"x86_64": 0x8664, "aarch64": 0xAA64}[target]
        or not 0 < sections <= 96
        or characteristics & 0x2000
    ):
        raise ArtifactError("wrong PE machine or section count")
    optional = pe + 24
    if (
        optional_size < 240
        or optional + optional_size > len(data)
        or unpack("<H", optional)[0] != 0x20B
        or unpack("<I", optional + 16)[0] == 0
    ):
        raise ArtifactError("unsupported PE optional header")
    count = unpack("<I", optional + 108)[0]
    if count < 2 or 112 + count * 8 > optional_size:
        raise ArtifactError("invalid PE data directories")
    if count > 13 and unpack("<II", optional + 112 + 13 * 8) != (0, 0):
        raise ArtifactError("delay imports are not covered")
    import_rva, import_size = unpack("<II", optional + 120)
    section_start = optional + optional_size
    ranges: list[tuple[int, int, int]] = []
    for i in range(sections):
        offset = section_start + i * 40
        if offset + 40 > len(data):
            raise ArtifactError("truncated PE section table")
        virtual_size, virtual, raw_size, raw = unpack("<IIII", offset + 8)
        if raw + raw_size > len(data):
            raise ArtifactError("truncated PE section")
        ranges.append((virtual, min(virtual_size, raw_size), raw))

    def locate(rva: int, size: int) -> int:
        matches = [
            raw + rva - start
            for start, length, raw in ranges
            if start <= rva and rva + size <= start + length
        ]
        if len(matches) != 1:
            raise ArtifactError("unmapped or ambiguous PE RVA")
        return matches[0]

    if not import_rva and not import_size:
        return
    if not import_rva or import_size < 20 or import_size > 20 * 4096:
        raise ArtifactError("invalid PE import directory")
    base = locate(import_rva, import_size)
    ended = False
    for offset in range(base, base + import_size - 19, 20):
        desc = unpack("<IIIII", offset)
        if desc == (0, 0, 0, 0, 0):
            ended = True
            break
        name_at = locate(desc[3], 1)
        section_ends = [
            raw + length
            for start, length, raw in ranges
            if start <= desc[3] < start + length
        ]
        if len(section_ends) != 1:
            raise ArtifactError("ambiguous PE import name")
        end = data.find(b"\0", name_at, min(name_at + 256, section_ends[0]))
        if end <= name_at:
            raise ArtifactError("invalid PE import name")
        try:
            name = data[name_at:end].decode("ascii").lower()
        except UnicodeError as exc:
            raise ArtifactError("invalid PE import name") from exc
        if re.fullmatch(
            r"(?:vcruntime|msvcp|msvcr|ucrtbase|concrt|vcomp|vcamp|mfc|api-ms-win-crt-).*\.dll",
            name,
        ):
            raise ArtifactError(f"dynamic VC runtime import: {name}")
    if not ended:
        raise ArtifactError("unterminated PE import directory")
