# SPDX-License-Identifier: BSD-3-Clause
"""Exact Cargo receipt controls; no compiler or test binary is invoked."""

import copy
import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import types
from typing import cast
import unittest
from unittest import mock

from git_support import portable_cargo


class PortableCargoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "source"
        self.root.mkdir()
        self.home = base / "cargo-home"
        self.home.mkdir()
        (self.root / "Cargo.lock").write_bytes(b"locked\n")
        (self.root / "Cargo.toml").write_text(
            '[[test]]\nname = "sample"\npath = "tests/sample.rs"\n', encoding="utf-8"
        )
        executable = str(Path(__file__).resolve())
        self.selection: dict[str, object] = {
            "selectors": {"lib": ["module::case"], "sample": ["sample_case"]},
            "timeout": 9,
            "jobs": 2,
            "features": ["experimental"],
            "lock_sha256": hashlib.sha256(b"locked\n").hexdigest(),
            "rust": "1.101.0",
            "cargo": executable,
            "rustc": executable,
            "cargo_home": str(self.home),
        }

    def receipt(self) -> dict[str, object]:
        records: list[dict[str, object]] = []
        for target, name, owner in (
            ("lib", "module::case", "unittests src/lib.rs"),
            ("sample", "sample_case", "tests/sample.rs"),
        ):
            stderr = f"    Finished `test` profile\n     Running {owner} (target/debug/deps/example)\n"
            listing = f"{name}: test\n\n1 test, 0 benchmarks\n"
            execution = (
                f"\nrunning 1 test\ntest {name} ... ok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                "4 filtered out; finished in 0.00s\n"
            )
            records.append(
                {
                    "target": target,
                    "name": name,
                    "listing": [listing, stderr, 0],
                    "execution": [execution, stderr, 0],
                }
            )
        return {"selection": self.selection, "records": records}

    def validate(self, receipt: dict[str, object]) -> None:
        portable_cargo.validate(self.root, self.selection, json.dumps(receipt).encode())

    def test_realistic_exact_list_and_execution(self) -> None:
        self.validate(self.receipt())

    def test_distinct_valid_feature_and_toolchain_configs(self) -> None:
        self.validate(self.receipt())
        self.selection["features"] = ["alpha", "beta_feature"]
        self.selection["rust"] = "1.98.0"
        self.selection["timeout"] = 45
        self.validate(self.receipt())

    def test_feature_and_version_option_injection_rejected(self) -> None:
        for key, value in (
            ("timeout", False),
            ("timeout", 0),
            ("features", ["--all-features"]),
            ("features", ["good,bad"]),
            ("features", ["good", "good"]),
            ("rust", "1.101.0 --version"),
            ("rust", "--help"),
        ):
            with self.subTest(key=key, value=value):
                original = self.selection[key]
                self.selection[key] = value
                with self.assertRaises(ValueError):
                    self.validate(self.receipt())
                self.selection[key] = original

    def test_missing_duplicate_ignored_and_wrong_harness_rejected(self) -> None:
        original = self.receipt()
        for failure in ("missing", "duplicate", "ignored", "owner", "exit", "extra"):
            receipt = copy.deepcopy(original)
            cases = cast(list[dict[str, object]], receipt["records"])
            execution = cast(list[object], cases[0]["execution"])
            listing = cast(list[object], cases[0]["listing"])
            if failure == "missing":
                cases.pop()
            elif failure == "duplicate":
                cases[1] = copy.deepcopy(cases[0])
            elif failure == "ignored":
                execution[0] = cast(str, execution[0]).replace("... ok", "... ignored")
            elif failure == "owner":
                execution[1] = cast(str, execution[1]).replace(
                    "src/lib.rs", "src/other.rs"
                )
            elif failure == "exit":
                execution[2] = 101
            else:
                listing[0] = "other: test\n\n1 test, 0 benchmarks\n"
            with (
                self.subTest(failure=failure),
                self.assertRaises((ValueError, RuntimeError)),
            ):
                self.validate(receipt)

    def test_helper_output_cannot_supply_or_spoof_outer_pass(self) -> None:
        for replacement in (
            "running 1 test\ntest module::case ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
            * 2,
            "running 1 test\ntest helper::case ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n",
        ):
            receipt = self.receipt()
            records = cast(list[dict[str, object]], receipt["records"])
            cast(list[object], records[0]["execution"])[0] = replacement
            with self.assertRaises(ValueError):
                self.validate(receipt)

    def test_lock_and_credentials_are_checked(self) -> None:
        (self.root / "Cargo.lock").write_bytes(b"different\n")
        with self.assertRaises(ValueError):
            self.validate(self.receipt())
        (self.root / "Cargo.lock").write_bytes(b"locked\n")
        (self.home / "credentials.toml").write_text("token", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.validate(self.receipt())

    def test_package_and_checkout_imports_resolve_shared_parser(self) -> None:
        root = Path(__file__).resolve().parents[1]
        package = types.ModuleType("verified_tooling")
        package.__path__ = [str(root)]
        with mock.patch.dict(sys.modules, {"verified_tooling": package}):
            installed = importlib.import_module(
                "verified_tooling.git_support.portable_cargo"
            )
            installed.validate(
                self.root, self.selection, json.dumps(self.receipt()).encode()
            )
        portable_cargo.validate(
            self.root, self.selection, json.dumps(self.receipt()).encode()
        )
