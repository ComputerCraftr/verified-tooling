# SPDX-License-Identifier: BSD-3-Clause
"""Bounded ELF executable checks for explicitly admitted little-endian targets."""

from pathlib import Path
import struct
from typing import Literal


class ArtifactError(ValueError):
    """The binary is malformed or violates its declared artifact contract."""


def validate_static_musl_executable(
    path: Path, target: Literal["x86_64", "aarch64"]
) -> None:
    """Check ELF64 architecture and absence of PT_INTERP or DT_NEEDED.

    This does not prove provenance, ABI, linkage semantics or which libc was used.
    Callers must authenticate the artifact and verify the compiler target separately.
    """
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ArtifactError("expected little-endian ELF64")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    (
        _,
        kind,
        machine,
        version,
        entry,
        program_offset,
        _,
        _,
        header_size,
        ph_size,
        ph_count,
        _,
        _,
        _,
    ) = header
    if (
        target not in ("x86_64", "aarch64")
        or kind not in (2, 3)
        or not entry
        or version != 1
        or machine != {"x86_64": 62, "aarch64": 183}[target]
    ):
        raise ArtifactError("wrong ELF machine or executable type")
    if header_size != 64 or ph_size != 56 or not 0 < ph_count < 65535:
        raise ArtifactError("invalid program header table")
    if program_offset + ph_count * ph_size > len(data):
        raise ArtifactError("truncated program headers")
    executable_load = False
    for index in range(ph_count):
        segment, flags, offset, _, _, file_size, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, program_offset + index * ph_size
        )
        if offset + file_size > len(data):
            raise ArtifactError("truncated program segment")
        if segment == 1 and flags & 1:
            executable_load = True
        if segment == 3:
            raise ArtifactError("ELF contains PT_INTERP")
        if segment == 2:
            if file_size % 16:
                raise ArtifactError("misaligned dynamic table")
            ended = False
            for position in range(offset, offset + file_size, 16):
                tag, _ = struct.unpack_from("<qQ", data, position)
                if tag == 1:
                    raise ArtifactError("ELF contains DT_NEEDED")
                if tag == 0:
                    ended = True
                    break
            if not ended:
                raise ArtifactError("unterminated dynamic table")
    if not executable_load:
        raise ArtifactError("missing executable load segment")


def validate_elf_extension(path: Path, target: Literal["x86_64", "aarch64"]) -> None:
    """Check a shared ELF has no interpreter, PIE flag, or text relocations.

    This is not a CPython import test, symbol check, allocator audit, or proof
    that every object in the shared library was compiled with PIC.
    """
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ArtifactError("expected little-endian ELF64")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    (
        _,
        kind,
        machine,
        version,
        _,
        program_offset,
        _,
        _,
        header_size,
        ph_size,
        ph_count,
        _,
        _,
        _,
    ) = header
    if (
        target not in ("x86_64", "aarch64")
        or kind != 3
        or version != 1
        or machine != {"x86_64": 62, "aarch64": 183}[target]
    ):
        raise ArtifactError("wrong ELF machine or shared-object type")
    if (
        header_size != 64
        or ph_size != 56
        or not 0 < ph_count < 65535
        or program_offset + ph_count * ph_size > len(data)
    ):
        raise ArtifactError("invalid program headers")
    executable_load = False
    dynamic = False
    for index in range(ph_count):
        segment, flags, offset, _, _, file_size, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, program_offset + index * ph_size
        )
        if offset + file_size > len(data):
            raise ArtifactError("truncated program segment")
        if segment == 1 and flags & 1:
            executable_load = True
        if segment == 3:
            raise ArtifactError("extension contains PT_INTERP")
        if segment == 2:
            dynamic = True
            if file_size % 16:
                raise ArtifactError("misaligned dynamic table")
            ended = False
            for position in range(offset, offset + file_size, 16):
                tag, value = struct.unpack_from("<qQ", data, position)
                if (
                    tag == 22
                    or (tag == 30 and value & 4)
                    or (tag == 0x6FFFFFFB and value & 0x08000000)
                ):
                    raise ArtifactError(
                        "extension contains text relocation or PIE flag"
                    )
                if tag == 0:
                    ended = True
                    break
            if not ended:
                raise ArtifactError("unterminated dynamic table")
    if not executable_load or not dynamic:
        raise ArtifactError("missing extension load or dynamic segment")
