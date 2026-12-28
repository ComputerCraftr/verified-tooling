# SPDX-License-Identifier: BSD-3-Clause
"""Typed PE architecture, system import and dynamic-CRT controls."""

from pathlib import Path
import struct
import tempfile
import unittest

from build_policy.elf import ArtifactError
from build_policy.pe import validate_msvc_executable


def pe(name: str, machine: int = 0x8664, delay: bool = False) -> bytes:
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 1, 0, 0, 0, 240, 2)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 120, 0x1000, 40)
    if delay:
        struct.pack_into("<II", data, optional + 112 + 13 * 8, 0x1080, 32)
    struct.pack_into("<IIII", data, optional + 240 + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<IIIII", data, 0x200, 1, 0, 0, 0x1100, 1)
    raw = name.encode("ascii") + b"\0"
    data[0x300 : 0x300 + len(raw)] = raw
    return bytes(data)


class PeTests(unittest.TestCase):
    def test_system_import_allowed_and_dynamic_crt_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "program.exe"
            path.write_bytes(pe("kernel32.dll"))
            validate_msvc_executable(path, "x86_64")
            path.write_bytes(pe("kernel32.dll", machine=0xAA64))
            validate_msvc_executable(path, "aarch64")
            for binary in (
                pe("vcruntime140.dll"),
                pe("api-ms-win-crt-runtime-l1-1-0.dll"),
                pe("kernel32.dll", machine=0xAA64),
                pe("kernel32.dll", delay=True),
                b"MZ",
            ):
                path.write_bytes(binary)
                with self.assertRaises(ArtifactError):
                    validate_msvc_executable(path, "x86_64")
