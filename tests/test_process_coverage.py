# SPDX-License-Identifier: BSD-3-Clause
"""Source inventory and actual unittest start/outcome controls."""

import io
import json
from pathlib import Path
import tempfile
import unittest

from process import python_process as process
from process import process_checks, test_inventory


class ProcessCoverageTests(unittest.TestCase):
    def test_source_cases_detect_removal_and_substitution(self) -> None:
        before = b"import unittest\nclass C(unittest.TestCase):\n def test_old(self): pass\n def test_keep(self): pass\n"
        for imported in (b"TestCase", b"TestCase as Base"):
            direct = before.replace(
                b"import unittest", b"from unittest import " + imported
            ).replace(b"unittest.TestCase", imported.split()[-1])
            self.assertEqual(
                test_inventory.cases("test_a.py", direct),
                test_inventory.cases("test_a.py", before),
            )
            for unrelated in (b"other", b".unittest"):
                self.assertEqual(
                    test_inventory.cases(
                        "test_a.py",
                        direct.replace(b"from unittest", b"from " + unrelated),
                    ),
                    [],
                )
        after = before.replace(b"test_old", b"test_new")
        original = test_inventory.inventory({"tests/test_a.py": before})
        changed = test_inventory.inventory({"tests/test_a.py": after})
        self.assertNotEqual(original, changed)
        self.assertEqual(
            original["files"]["tests/test_a.py"]["cases"],
            ["test_a.C.test_keep", "test_a.C.test_old"],
        )
        self.assertNotIn(
            "test_a.C.test_old", changed["files"]["tests/test_a.py"]["cases"]
        )
        with self.assertRaises(ValueError):
            test_inventory.cases("tests/test_a.py", b"def load_tests(*args): pass")

    def test_detached_reference_detects_removed_case_after_inventory_update(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            process.run(["git", "init", "-q", str(root)], check=True)
            process.run(
                ["git", "config", "user.email", "fixture@example.invalid"],
                cwd=root,
                check=True,
            )
            process.run(["git", "config", "user.name", "Fixture"], cwd=root, check=True)
            (root / "process").mkdir()
            (root / "tests").mkdir()
            for name in ("process_checks.py", "test_inventory.py", "ci_coverage.py"):
                (root / "process" / name).write_text("# fixture\n")
            path = root / "tests" / "test_a.py"

            def commit(source: bytes) -> str:
                path.write_bytes(source)
                payload = test_inventory.inventory({"tests/test_a.py": source})
                (root / test_inventory.INVENTORY).write_text(json.dumps(payload))
                process.run(["git", "add", "."], cwd=root, check=True)
                process.run(
                    ["git", "commit", "-q", "-m", "fixture"], cwd=root, check=True
                )
                return process.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=root, text=True
                ).strip()

            old = b"import unittest\nclass C(unittest.TestCase):\n def test_old(self): pass\n"
            base = commit(old)
            commit(old + b" def test_new(self): pass\n")
            self.assertEqual(
                len(test_inventory.authenticate(root, {"tests/test_a.py"}, base)), 2
            )
            commit(old.replace(b"test_old", b"test_new"))
            with self.assertRaisesRegex(ValueError, "removed reference test cases"):
                test_inventory.authenticate(root, {"tests/test_a.py"}, base)

    def test_verify_head_detects_same_name_body_changes_and_staged_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            process.run(["git", "init", "-q", str(root)], check=True)
            (root / "process").mkdir()
            (root / "tests").mkdir()
            for name in ("process_checks.py", "test_inventory.py", "ci_coverage.py"):
                (root / "process" / name).write_text("# fixture\n")
            path = root / "tests/test_a.py"
            original = b"import unittest\nclass C(unittest.TestCase):\n def test_keep(self): self.assertEqual(1, 1)\n"
            changed = original.replace(b"(1, 1)", b"(1, 2)")
            path.write_bytes(original)
            inventory = root / test_inventory.INVENTORY
            inventory.write_text(
                json.dumps(test_inventory.inventory({"tests/test_a.py": original}))
            )

            def commit() -> None:
                process.run(["git", "add", "."], cwd=root, check=True)
                process.run(
                    [
                        "git",
                        "-c",
                        "user.name=Fixture",
                        "-c",
                        "user.email=fixture@example.invalid",
                        "commit",
                        "-qm",
                        "fixture",
                    ],
                    cwd=root,
                    check=True,
                )

            commit()
            self.assertEqual(process_checks.verify_inventory(root), 1)
            path.write_bytes(changed)
            process.run(["git", "add", str(path)], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, "changed or linked"):
                process_checks.verify_inventory(root)
            commit()
            with self.assertRaisesRegex(ValueError, "does not match"):
                process_checks.verify_inventory(root)
            inventory.write_text(
                json.dumps(test_inventory.inventory({"tests/test_a.py": changed}))
            )
            commit()
            self.assertEqual(process_checks.verify_inventory(root), 1)
            inventory.write_text(
                json.dumps(
                    test_inventory.inventory(
                        {
                            "tests/test_a.py": changed,
                            "tests/test_extra.py": original.replace(
                                b"test_keep", b"test_other"
                            ),
                        }
                    )
                )
            )
            commit()
            with self.assertRaisesRegex(ValueError, "paths do not match"):
                process_checks.verify_inventory(root)

    def test_historical_gitlink_needs_no_checked_out_submodule(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for argv in (
                ("init", "-q"),
                ("config", "user.email", "a@example.invalid"),
                ("config", "user.name", "A"),
            ):
                process.run(["git", *argv], cwd=root, check=True)
            (root / "test_a.py").write_text("x = 1\n")
            process.run(["git", "add", "test_a.py"], cwd=root, check=True)
            process.run(["git", "commit", "-qm", "base"], cwd=root, check=True)
            oid = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            process.run(
                [
                    "git",
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"160000,{oid},nested/other",
                ],
                cwd=root,
                check=True,
            )
            process.run(["git", "commit", "-qm", "link"], cwd=root, check=True)
            actual = test_inventory.snapshot_git(root, "HEAD", suffixes=(".py",))
            self.assertEqual(
                [link.path for link in actual.excluded_gitlinks], ["nested/other"]
            )
            self.assertEqual([file.entry.path for file in actual.files], ["test_a.py"])

    def test_reviewed_retirement_is_exact_source_case_and_revision(self) -> None:
        root = Path(__file__).resolve().parents[1]
        reference = test_inventory.RETIREMENT_REFERENCE
        snapshot = test_inventory.snapshot_git(root, reference, suffixes=(".py",))
        sources = {item.entry.path: item.data for item in snapshot.files}
        self.assertEqual(len(snapshot.excluded_gitlinks), 1)
        for path in (
            "clients/tests/test_clients.py",
            "tests/test_scratch_retirement.py",
        ):
            raw = sources[path]
            names = set(test_inventory.cases(path, raw))
            self.assertTrue(
                test_inventory.reviewed_retirement(reference, path, raw, names)
            )
            self.assertFalse(
                test_inventory.reviewed_retirement("a" * 40, path, raw, names)
            )
            self.assertFalse(
                test_inventory.reviewed_retirement(reference, path, raw + b" ", names)
            )
            self.assertFalse(
                test_inventory.reviewed_retirement(
                    reference, path, raw, names | {"unreviewed"}
                )
            )
            self.assertFalse(
                test_inventory.reviewed_retirement(reference, "unknown.py", raw, names)
            )

    def test_critical_skipped_case_is_refused(self) -> None:
        from unittest.mock import Mock

        case = "test_python_process.PythonProcessTests.test_pip_environment_policy"
        skipped = Mock(spec=unittest.TestCase)
        skipped.id.return_value = case
        result = unittest.TestResult()
        result.skipped.append((skipped, "skipped"))
        with self.assertRaisesRegex(SystemExit, "pip environment isolation"):
            process_checks.require_native([], {case}, result)

    def test_start_outcomes_detect_skip_duplicate_and_substitution(self) -> None:
        class Fixture(unittest.TestCase):
            def test_ok(self) -> None:
                pass

            @unittest.skip("intentional")
            def test_skip(self) -> None:
                pass

        good = Fixture("test_ok")
        skipped = Fixture("test_skip")
        suite = unittest.TestSuite([good, skipped])
        result = unittest.TextTestRunner(
            stream=io.StringIO(), resultclass=test_inventory.RecordingResult
        ).run(suite)
        if not isinstance(result, test_inventory.RecordingResult):
            self.fail("wrong result type")
        result.verify({good.id(), skipped.id()})
        self.assertEqual([test.id() for test, _ in result.skipped], [skipped.id()])
        for expected in ({good.id()}, {good.id(), "replaced.test"}):
            with self.assertRaises(SystemExit):
                result.verify(expected)
        result.starts[good.id()] += 1
        with self.assertRaises(SystemExit):
            result.verify({good.id(), skipped.id()})
