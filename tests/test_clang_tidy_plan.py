# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed compile context and dependency parser controls."""

import json
from pathlib import Path
import tempfile
import unittest

from build_policy.clang_tidy_plan import dependency_paths, parse_commands


class ClangTidyPlanTests(unittest.TestCase):
    def test_context_and_malformed_database_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "test.cpp"
            source.write_text("int value;\n")
            compiler = root / "compiler"
            compiler.write_bytes(b"fixture")
            flags = [
                str(compiler),
                "--target=aarch64-unknown-linux-gnu",
                "-std=c++20",
                "-c",
                str(source),
            ]
            row = {"directory": str(root), "file": str(source), "arguments": flags}
            good = json.dumps([row]).encode()

            def parse(data: bytes) -> object:
                return parse_commands(
                    data, root, compiler, ("test.cpp",), "aarch64-unknown-linux-gnu"
                )

            self.assertEqual(
                len(
                    parse_commands(
                        good, root, compiler, ("test.cpp",), "aarch64-unknown-linux-gnu"
                    )
                ),
                1,
            )
            invalid = (
                b'[{"directory":"a","directory":"b"}]',
                json.dumps(
                    [{**row, "arguments": flags + ["-Wno-everything"]}]
                ).encode(),
                json.dumps(
                    [{**row, "arguments": flags + ["-fplugin=/tmp/plugin"]}]
                ).encode(),
                json.dumps([{**row, "arguments": flags + ["@response"]}]).encode(),
                json.dumps([{**row, "arguments": flags + ["-std=c++17"]}]).encode(),
                json.dumps([{**row, "arguments": flags + ["-x", "c"]}]).encode(),
                json.dumps([row, row]).encode(),
                b"[]",
            )
            for data in invalid:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    parse(data)

    def test_dependency_output_rejects_duplicates_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            file = root / "actual.h"
            file.write_text("int value;\n")
            self.assertEqual(dependency_paths(f"vt: {file}\n", root), (file,))
            for output in ("", f"vt: {file} {file}\n", "wrong: x\n"):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    dependency_paths(output, root)
            linked = root / "linked.h"
            try:
                linked.symlink_to(file)
            except (OSError, NotImplementedError):
                return
            with self.assertRaisesRegex(ValueError, "linked"):
                dependency_paths(f"vt: {linked}\n", root)
