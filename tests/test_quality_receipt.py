# SPDX-License-Identifier: BSD-3-Clause
"""Exact quality receipt identity, scope and stdin/file controls."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Literal, cast

from quality.receipt import Expected, validate


class QualityReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.item: dict[str, Any] = {
            "schema": "vt-quality-v2",
            "audit": dict(
                tree="d" * 40,
                scope="tracked-python-and-stubs",
                eligible=180,
                included=180,
                excluded=35,
                deferred=0,
                reasons=dict(non_python=35, separate_gitlink=0),
            ),
            "revision": "a" * 40,
            "tools": {"ruff": "0.17.8", "mypy": "2.5.0", "pyright": "1.1.414"},
            "pending_native": {},
            "rust": None,
            "clang": None,
            "excluded_gitlinks": {},
            "selected": 215,
            "inventory_sha256": "b" * 64,
            "ast_sha256": "c" * 64,
            "python_files": 180,
            "callables": 1142,
            "resolved": 1928,
            "unresolved": 11081,
            "exceptions": 23,
        }

    def encode(self, item: dict[str, Any]) -> tuple[bytes, Expected]:
        raw = json.dumps(item, sort_keys=True).encode()
        return raw, Expected(
            hashlib.sha256(raw).hexdigest(),
            "a" * 40,
            "d" * 40,
            215,
            180,
            "b" * 64,
            "c" * 64,
            {"ruff": "0.17.8", "mypy": "2.5.0", "pyright": "1.1.414"},
            {},
        )

    def test_actual_schema_and_identity(self) -> None:
        raw, expected = self.encode(self.item)
        self.assertEqual(validate(raw, expected)["selected"], 215)
        for bad in (
            replace(expected, receipt_sha256="f" * 64),
            replace(expected, revision="f" * 40),
            replace(expected, tree="f" * 40),
            replace(expected, tree="not-a-tree"),
            replace(expected, total_entries=216),
            replace(expected, total_entries=True),
            replace(expected, python_files=179),
            replace(expected, python_files=0),
            replace(expected, inventory_sha256="f" * 64),
            replace(expected, ast_sha256="f" * 64),
            replace(expected, tools={"ruff": "changed"}),
            replace(expected, links={"missing": "d" * 40}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate(raw, bad)

    def test_empty_missing_duplicate_and_pending_fail(self) -> None:
        for field, value in (
            ("audit", dict(self.item["audit"], included=179, deferred=1)),
            ("audit", dict(self.item["audit"], tree="e" * 40)),
            ("audit", dict(self.item["audit"], tree="bad")),
            (
                "audit",
                dict(
                    self.item["audit"],
                    excluded=36,
                    reasons=dict(non_python=36, separate_gitlink=0),
                ),
            ),
            ("selected", 0),
            ("selected", True),
            ("python_files", 0),
            ("pending_native", {"pending": "x"}),
            ("schema", "wrong"),
            ("inventory_sha256", "f" * 64),
        ):
            item = dict(self.item)
            item[field] = value
            raw, expected = self.encode(item)
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(raw, expected)
        item = dict(self.item)
        del item["selected"]
        raw, expected = self.encode(item)
        with self.assertRaises(ValueError):
            validate(raw, expected)
        raw, expected = self.encode(self.item)
        duplicate = raw[:-1] + b', "selected": 215}'
        with self.assertRaises(ValueError):
            validate(
                duplicate,
                replace(expected, receipt_sha256=hashlib.sha256(duplicate).hexdigest()),
            )

    def test_rust_and_clang_scopes_are_explicit_and_nonempty(self) -> None:
        item = dict(self.item)
        item["rust"] = {
            "manifest": "Cargo.toml",
            "toolchain": "1.101.0",
            "mode": "production",
            "passing": {"default": 1, "all_features": 2},
        }
        item["clang"] = {
            "plan_sha256": "d" * 64,
            "revision": "a" * 40,
            "target": "native",
            "selected_sha256": [["x.c", "e" * 64]],
            "jobs": [{"unit": "x.c"}],
        }
        raw, expected = self.encode(item)
        expected = replace(
            expected,
            rust_mode="production",
            rust_toolchain="1.101.0",
            rust_manifest="Cargo.toml",
            clang_plan_sha256="d" * 64,
        )
        self.assertEqual(validate(raw, expected)["selected"], 215)
        for mode, counts in (
            ("production", {"default": 1, "all_features": 0}),
            ("adapter", {"default": False}),
        ):
            altered = dict(item)
            altered["rust"] = {
                "manifest": "Cargo.toml",
                "toolchain": "1.101.0",
                "mode": mode,
                "passing": counts,
            }
            bad, _ = self.encode(altered)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                validate(
                    bad,
                    replace(
                        expected,
                        rust_mode=cast(Literal["adapter", "production"], mode),
                        receipt_sha256=hashlib.sha256(bad).hexdigest(),
                    ),
                )
        altered = dict(item)
        altered["clang"] = dict(item["clang"], jobs=[])
        bad, _ = self.encode(altered)
        with self.assertRaises(ValueError):
            validate(
                bad, replace(expected, receipt_sha256=hashlib.sha256(bad).hexdigest())
            )

    def test_real_cli_stdin_and_file(self) -> None:
        raw, expected = self.encode(self.item)
        args = [
            sys.executable,
            "-B",
            "-m",
            "quality.receipt",
            "--receipt-sha256",
            expected.receipt_sha256,
            "--revision",
            expected.revision,
            "--tree",
            expected.tree,
            "--total-entries",
            str(expected.total_entries),
            "--python-files",
            str(expected.python_files),
            "--inventory-sha256",
            expected.inventory_sha256,
            "--ast-sha256",
            expected.ast_sha256,
            "--tools-json",
            json.dumps(expected.tools),
        ]
        one = subprocess.run(
            args, input=raw, capture_output=True, check=True, timeout=10
        )
        self.assertEqual(json.loads(one.stdout)["revision"], expected.revision)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_bytes(raw)
            two = subprocess.run(
                [*args, "--file", str(path)],
                capture_output=True,
                check=True,
                timeout=10,
            )
            self.assertEqual(json.loads(two.stdout), json.loads(one.stdout))
            for flag, value in (
                ("--revision", "f" * 40),
                ("--tree", "e" * 40),
                ("--total-entries", "216"),
                ("--python-files", "179"),
            ):
                wrong = subprocess.run(
                    [*args, "--file", str(path), flag, value],
                    capture_output=True,
                    timeout=10,
                )
                self.assertNotEqual(wrong.returncode, 0)
                self.assertEqual(wrong.stdout, b"")
