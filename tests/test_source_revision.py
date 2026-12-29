# SPDX-License-Identifier: BSD-3-Clause
"""One fixed repository policy across independent, published revisions."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_support.checkout import git_bytes
from git_support.source_revision import Repository, wire


class SourceRevisionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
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
