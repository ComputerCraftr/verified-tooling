# SPDX-License-Identifier: BSD-3-Clause
"""Focused source-bound installed-wheel capsule controls."""

import copy
import hashlib
import html
import json
import unittest
from pathlib import Path
from typing import cast
from unittest.mock import patch

from git_support import portable_wheels
from git_support.source_revision import wire


def digest(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


class WheelCapsuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ids = dict(source="1" * 40, tree="2" * 40, pin="3" * 40)
        selectors = ["tests/test_a.py", "tests/test_b.py"]
        nodes = [
            f"{selector}::test_ok[{mode}]"
            for selector in selectors
            for mode in ("native", "pure")
        ]
        self.options: dict[str, object] = dict(
            **self.ids,
            selectors=selectors,
            expected_ids=nodes,
            python="3.14",
            timeout=300,
            command_timeout=60,
            extensions=["_reverse"],
            property_prefix="number_compiler",
        )
        source = dict(
            git_commit=self.ids["source"],
            git_tree=self.ids["tree"],
            git_object_format="sha1",
            git_dirty=False,
        )
        steps: list[dict[str, object]] = [
            dict(name=name, outcome=outcome)
            for name, outcome in (
                ("package-native", "completed"),
                ("package-pure", "completed"),
                ("native-source-stage", "completed"),
                ("unit", "completed"),
                ("unit-evidence", "validated"),
                ("installed-wheel-pair", "completed"),
            )
        ]
        self.verification: dict[str, str] = {}
        report_wheels: dict[str, object] = {}
        for mode, value in (("native", "a"), ("pure", "b")):
            relative = f"evidence/package-{mode}/checks/package_release/installed/environment/bin/python"
            verification = dict(
                wheel=f"{mode}.whl",
                wheel_sha256=value * 64,
                wheel_file_identity=[1, 2, 3],
                installed_python="/scratch/" + relative,
            )
            raw = json.dumps(verification)
            self.verification[mode] = raw
            extensions = ["_reverse"] if mode == "native" else []
            report_wheels[mode] = dict(
                wheel_sha256=value * 64,
                verification_sha256=digest(raw),
                installed_python=relative,
                extensions=extensions,
            )
            steps[-1][mode + "_wheel"] = dict(
                path=f"/scratch/{mode}.whl",
                sha256=value * 64,
                file_identity=[1, 2, 3],
                extensions=extensions,
            )
        self.manifest = json.dumps(
            dict(
                git_source_before=source,
                git_source_after=source,
                git_identity_unchanged=True,
                outcome="completed",
                steps=steps,
            )
        )
        properties = html.escape(json.dumps(nodes), quote=True)
        cases = "".join(
            f'<testcase classname="{node.split("::")[0][:-3].replace("/", ".")}" '
            f'name="{node.split("::")[1]}" time="0"><properties>'
            f'<property name="number_compiler_nodeid" value="{node}"/></properties></testcase>'
            for node in nodes
        )
        self.junit = (
            f'<testsuites><testsuite name="pytest" tests="4" errors="0" failures="0" skipped="0" time="0">'
            f'<properties><property name="number_compiler_test_manifest" value="{properties}"/></properties>'
            f"{cases}</testsuite></testsuites>"
        )
        self.report = dict(
            **self.ids,
            selectors=selectors,
            nodes=nodes,
            abi="cpython-314-x86_64-linux-gnu",
            manifest_sha256=digest(self.manifest),
            junit_sha256=digest(self.junit),
            **report_wheels,
        )

    def capsule(self) -> bytes:
        return wire(
            dict(
                report=self.report,
                junit=self.junit,
                manifest=self.manifest,
                **self.verification,
            )
        )

    def test_protected_capsule_and_bad_scope(self) -> None:
        with patch("git_support.portable_wheels._source"):
            portable_wheels.validate(Path("/source"), self.options, self.capsule())
            changes: tuple[tuple[str, object], ...] = (
                ("tree", "9" * 40),
                ("nodes", []),
                ("selectors", []),
            )
            for key, value in changes:
                original = copy.deepcopy(self.report)
                self.report[key] = value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    portable_wheels.validate(
                        Path("/source"), self.options, self.capsule()
                    )
                self.report = original
            self.junit = self.junit.replace('skipped="0"', 'skipped="1"')
            self.report["junit_sha256"] = digest(self.junit)
            with self.assertRaises(ValueError):
                portable_wheels.validate(Path("/source"), self.options, self.capsule())

    def test_profile_rejects_duplicate_and_missing_mode(self) -> None:
        profile = {k: v for k, v in self.options.items() if k not in self.ids}
        portable_wheels.validate_options(profile)
        nodes = cast(list[str], self.options["expected_ids"])
        with self.assertRaises(ValueError):
            portable_wheels.validate_options(
                profile | {"expected_ids": [nodes[0], nodes[0]]}
            )
        with self.assertRaises(ValueError):
            portable_wheels.validate_options(profile | {"expected_ids": [nodes[0]]})

    def test_rejects_bad_guard_and_wheel_records(self) -> None:
        with patch("git_support.portable_wheels._source"):
            original_manifest = self.manifest
            for mutation in ("failed", "extra"):
                data = json.loads(original_manifest)
                if mutation == "failed":
                    data["steps"][0]["outcome"] = "failed"
                else:
                    data["steps"].append({"name": "unexpected", "outcome": "failed"})
                self.manifest = json.dumps(data)
                self.report["manifest_sha256"] = digest(self.manifest)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    portable_wheels.validate(
                        Path("/source"), self.options, self.capsule()
                    )
            self.manifest = original_manifest
            self.report["manifest_sha256"] = digest(self.manifest)
            self.verification["native"] += " "
            with self.assertRaises(ValueError):
                portable_wheels.validate(Path("/source"), self.options, self.capsule())
