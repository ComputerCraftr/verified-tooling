# SPDX-License-Identifier: BSD-3-Clause
"""Check the signed profile boundary before execution."""

import unittest
from git_support.portable_check import verify_selection
from git_support.source_revision import wire


class PortableProfileTests(unittest.TestCase):
    def test_reject_scope_changes(self) -> None:
        caps = dict(cpu=1, disk=2048, memory=4096, timeout=20)
        options: dict[str, object] = dict(
            driver="unittest",
            modules=["suite.test_ok"],
            python="3.12",
            dependency="sample==1",
            pin="a" * 40,
            caps=caps,
            expected_count=1,
            ids_sha256="1" * 64,
        )
        declaration = wire(options).decode().rstrip()
        verify_selection(declaration, caps, False)
        with self.assertRaises(ValueError):
            verify_selection(declaration, caps | {"cpu": 2}, False)
        with self.assertRaises(ValueError):
            verify_selection(declaration, caps, True)
        for field, value in (
            ("pin", "BAD"),
            ("modules", ["--help"]),
            ("argv", ["run"]),
            ("expected_count", 0),
        ):
            with self.assertRaises(ValueError):
                verify_selection(
                    wire(options | {field: value}).decode().rstrip(), caps, False
                )
