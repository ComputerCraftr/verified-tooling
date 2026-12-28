# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic ELF architecture, dependency and malformed-input controls."""

from pathlib import Path
from typing import Literal
import struct
import tempfile
import unittest

from build_policy.elf import (
    ArtifactError,
    validate_elf_extension,
    validate_static_musl_executable,
)


def elf(machine: int = 62, interp: bool = False, needed: bool = False) -> bytes:
    data = bytearray(256)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        data,
        0,
        ident,
        2,
        machine,
        1,
        1,
        64,
        0,
        0,
        64,
        56,
        2,
        0,
        0,
        0,
    )
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 1, 0, 0, 0, 1, 1, 1)
    struct.pack_into(
        "<IIQQQQQQ", data, 120, 3 if interp else 2, 0, 192, 0, 0, 32, 32, 8
    )
    struct.pack_into("<qQqQ", data, 192, 1 if needed else 0, 0, 0, 0)
    return bytes(data)


class ElfTests(unittest.TestCase):
    def test_architecture_dependency_and_malformed_controls(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "program"
            cases: list[tuple[int, Literal["x86_64", "aarch64"]]] = [
                (62, "x86_64"),
                (183, "aarch64"),
            ]
            for machine, target in cases:
                path.write_bytes(elf(machine=machine))
                validate_static_musl_executable(path, target)
            for bad in (
                elf(interp=True),
                elf(needed=True),
                elf(machine=183),
                b"\x7fELF",
            ):
                path.write_bytes(bad)
                with self.assertRaises(ArtifactError):
                    validate_static_musl_executable(path, "x86_64")

    def test_shared_object_and_text_relocation_controls(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "module.so"
            shared = bytearray(elf())
            struct.pack_into("<H", shared, 16, 3)
            path.write_bytes(shared)
            validate_elf_extension(path, "x86_64")
            struct.pack_into("<qQ", shared, 192, 22, 1)
            path.write_bytes(shared)
            with self.assertRaises(ArtifactError):
                validate_elf_extension(path, "x86_64")
