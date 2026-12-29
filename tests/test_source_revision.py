# SPDX-License-Identifier: BSD-3-Clause
"""One fixed repository policy across independent, published revisions."""

import os
import platform
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_support.checkout import git_bytes
from git_support.portable import digest, select, execute
from git_support.source_revision import Repository, wire


class SourceRevisionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "cache"
        self.root.mkdir()
        self.pin = self.root / "verified_tooling"
        self.pin.mkdir()
        for repo in (self.root, self.pin):
            git_bytes(repo, "init", "-q", "-b", "main")
            git_bytes(repo, "config", "user.name", "Test")
            git_bytes(repo, "config", "user.email", "test@example.invalid")
        self.origin = "https://github.com/example/approved.git"
        git_bytes(self.root, "remote", "add", "origin", self.origin)
        git_bytes(self.pin, "commit", "-qm", "pin", "--allow-empty")
        git_bytes(self.root, "add", "--", "verified_tooling")
        self.first = self.commit("one")
        self.repo = Repository(self.root, self.origin, self.first)

    def commit(self, value: str) -> str:
        (self.root / "input").write_text(value)
        git_bytes(self.root, "add", "input")
        git_bytes(self.root, "commit", "-qm", value)
        tip = git_bytes(self.root, "rev-parse", "HEAD").decode().strip()
        git_bytes(self.root, "update-ref", "refs/remotes/origin/main", tip)
        return tip

    def test_real_history_and_clean_checkout(self) -> None:
        old = self.repo.identify(self.first)
        second = self.commit("two")
        with patch.object(Repository, "refresh", return_value=second):
            current = self.repo.current()
            self.assertNotEqual(current["source"], old["source"])
            self.assertNotEqual(current["bundle"], old["bundle"])
            self.assertEqual(self.repo.identify(self.first), old)
            (self.root / "input").write_text("dirty")
            with self.assertRaises(ValueError):
                self.repo.current()
            (self.root / "input").write_text("two")
            (self.pin / "dirty").touch()
            with self.assertRaises(ValueError):
                self.repo.current()
        with self.assertRaises(ValueError):
            Repository(self.root, self.origin + "x", self.first)
        with self.assertRaises(subprocess.CalledProcessError):
            Repository(self.root, self.origin, second).identify(self.first)
        git_bytes(self.root, "update-ref", "refs/remotes/origin/main", self.first)
        with self.assertRaises(subprocess.CalledProcessError):
            self.repo.identify(second)

    def test_connectivity_and_tampered_evidence(self) -> None:
        identity = self.repo.identify(self.first)
        data: dict[str, object] = dict(
            **identity, cpu=1, disk=1024, memory=1024, timeout=10
        )
        raw = wire(data).rstrip()
        output = self.root / "result"
        with patch.object(Repository, "refresh", return_value=self.first):
            result = self.repo.audit(raw, None)
        output.write_bytes(wire(result))
        self.assertEqual(self.repo.audit(raw, output), result)
        output.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.repo.audit(raw, output)
        for field, bad in (
            ("source", "--help"),
            ("tree", "2" * 40),
            ("bundle", "3" * 64),
            ("pin", "4" * 40),
            ("argv", "evil"),
            ("cpu", False),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.repo.check(wire(data | {field: bad}).rstrip(), fetch=False)

    def prepare_unit(self) -> dict[str, object]:

        driver = (Path(__file__).parent / "fixtures/unit_adapter.py").read_bytes()
        manifest = b'[tool.pytest.ini_options]\ntestpaths=["tests"]\n'
        for name, body in [
            ("domain/unit.py", driver),
            ("pyproject.toml", manifest),
            ("tests/test_sample.py", b"pass\n"),
        ]:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(body)
            git_bytes(self.root, "add", name)
        self.tip = self.commit("three")
        policy: dict[str, object] = dict(
            driver="domain.unit",
            driver_sha256=digest(driver),
            manifest_sha256=digest(manifest),
            selectors=["tests/test_sample.py"],
            expected=1,
            python=f"{sys.version_info.major}.{sys.version_info.minor}",
            interpreter=digest(Path(sys.executable).read_bytes()),
        )
        self.policy = wire(policy).decode().strip()
        return policy

    def test_tracked_unit_roots_restrict_operator_policy(self) -> None:
        policy = self.prepare_unit()
        self.assertEqual(select(self.root, self.tip, self.policy).expected, 1)
        for name, bad in [
            ("driver", "os.system"),
            ("expected", 0),
            ("selectors", ["../tests/test_sample.py"]),
            ("manifest_sha256", "0" * 64),
            ("argv", ["--extra"]),
        ]:
            with self.assertRaises(ValueError):
                select(self.root, self.tip, wire(policy | {name: bad}).decode().strip())

    def test_pinned_collection_rejects_harness_drift(self) -> None:
        policy = self.prepare_unit()
        harness = self.root / "tests/conftest.py"
        harness.write_bytes(b"# trusted collection")
        git_bytes(self.root, "add", "tests/conftest.py")
        commit = self.commit("collector")
        policy["expected"] = dict(
            prefix="pkg",
            collector_sha256=digest(harness.read_bytes()),
            anchor_cases="a" * 64,
        )
        declaration = wire(policy).decode().strip()
        self.assertIsNone(select(self.root, commit, declaration).expected)
        harness.write_bytes(b"# changed collection")
        git_bytes(self.root, "add", "tests/conftest.py")
        with self.assertRaisesRegex(ValueError, "unapproved collection"):
            select(self.root, self.commit("changed"), declaration)

    @unittest.skipUnless(
        sys.platform == "linux" and platform.machine() == "x86_64",
        "native Linux x86_64 unit capability",
    )
    def test_real_isolated_execution_and_validation(self) -> None:
        self.prepare_unit()
        python = self.root.parent / "python/bin/python"
        python.parent.mkdir(parents=True)
        python.symlink_to(sys.executable)
        scratch = self.root.parent / "scratch"
        scratch.mkdir(mode=0o700)
        raw = wire(
            dict(
                **self.repo.identify(self.tip),
                cpu=1,
                memory=1024,
                disk=1024,
                timeout=20,
            )
        ).rstrip()
        with (
            patch.dict(os.environ, TMPDIR=str(scratch)),
            patch.object(Repository, "refresh", return_value=self.tip),
        ):
            result = execute(self.repo, raw, self.policy, None)
            self.assertEqual(result["passed"], 1)
            self.assertEqual([p.name for p in scratch.iterdir()], ["unit-output"])
            output = scratch / "output"
            output.write_bytes(wire(result))
            self.assertEqual(execute(self.repo, raw, self.policy, output), result)
            output.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                execute(self.repo, raw, self.policy, output)
