# SPDX-License-Identifier: BSD-3-Clause
"""Real commit controls for conservative scoped CI selection."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from ci_plan.change_scope import ScopePolicy, parse_policy, select
from process import python_process as process


class ChangeScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = mock.patch.dict(
            os.environ,
            {k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
            clear=True,
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git("init", "-q")
        self.git("config", "user.email", "ci@example.invalid")
        self.git("config", "user.name", "CI")
        self.write("src/core/a.rs", "fn a() {}\n")
        self.write("README.md", "# Project\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        initial = self.git("rev-parse", "HEAD")
        self.git(
            "update-index", "--add", "--cacheinfo", f"160000,{initial},verified_tooling"
        )
        self.git("commit", "-qm", "gitlink")
        self.base = self.git("rev-parse", "HEAD")
        self.policy = ScopePolicy(
            True,
            (("src/core/", "core"), ("src/app/", "app")),
            (("app", "core"),),
            ("linux", "windows", "macos", "freebsd"),
        )

    def git(self, *args: str) -> str:
        return (
            process.check_output(["git", *args], cwd=self.root, timeout=10)
            .decode()
            .strip()
        )

    def write(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self) -> str:
        self.git("add", "-A", "--", ".", ":!verified_tooling")
        self.git("commit", "-qm", "change")
        return self.git("rev-parse", "HEAD")

    def test_reverse_reachability_keeps_platforms(self) -> None:
        self.write("src/core/a.rs", "fn a() { let _ = 1; }\n")
        result = select(self.root, self.base, self.commit(), self.policy)
        self.assertEqual((result.mode, result.affected), ("scoped", ("app", "core")))
        self.assertEqual(result.platforms, self.policy.platforms)

    def test_explicit_documentation_route_and_dirty_content(self) -> None:
        self.write("docs/new.md", "# Guide\n")
        candidate = self.commit()
        self.assertEqual(
            select(self.root, self.base, candidate, self.policy).mode, "docs"
        )
        self.write("docs/new.md", "changed outside git\n")
        self.assertEqual(
            select(self.root, self.base, candidate, self.policy).mode, "full"
        )
        disabled = ScopePolicy(
            False, self.policy.owners, self.policy.dependencies, self.policy.platforms
        )
        self.assertEqual(select(self.root, self.base, candidate, disabled).mode, "full")

    def test_unknown_global_missing_and_nonancestor_are_full(self) -> None:
        self.write("misc/new.txt", "unknown\n")
        candidate = self.commit()
        self.assertEqual(
            select(self.root, self.base, candidate, self.policy).mode, "full"
        )
        self.write("Cargo.toml", "[package]\n")
        candidate2 = self.commit()
        self.assertEqual(
            select(self.root, candidate, candidate2, self.policy).reason,
            "global input changed",
        )
        self.assertEqual(select(self.root, "", candidate2, self.policy).mode, "full")
        self.assertEqual(
            select(self.root, candidate2, self.base, self.policy).mode, "full"
        )

    def test_symlink_documentation_is_full(self) -> None:
        (self.root / "docs").mkdir()
        (self.root / "docs/link.md").symlink_to("../README.md")
        self.assertEqual(
            select(self.root, self.base, self.commit(), self.policy).mode, "full"
        )

    def test_policy_rejects_unclosed_and_ambiguous_ownership(self) -> None:
        good: dict[str, object] = {
            "documentation": True,
            "owners": [{"path": "src/core/", "domain": "core"}],
            "dependencies": [],
            "platforms": ["linux", "windows"],
        }
        self.assertEqual(parse_policy(good).platforms, ("linux", "windows"))
        for bad in (
            {**good, "owners": [{"path": "../src/", "domain": "core"}]},
            {**good, "dependencies": [{"consumer": "core", "dependency": "missing"}]},
            {**good, "platforms": ["linux", "linux"]},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_policy(bad)


if __name__ == "__main__":
    unittest.main()
