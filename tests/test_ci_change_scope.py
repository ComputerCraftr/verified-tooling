# SPDX-License-Identifier: BSD-3-Clause
"""Real commit controls for conservative scoped CI selection."""

from __future__ import annotations

import os
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from typing import TypedDict
from unittest import mock

from ci_plan import change_scope, workflow_scope
from ci_plan.change_scope import (
    ScopePolicy,
    parse_policy,
    select,
    select_commit,
    validate_scoped_results,
)
from process import python_process as process


class ScopeOptions(TypedDict):
    policy_path: str
    policy_sha256: str
    excluded_gitlinks: frozenset[str]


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

    def test_authenticated_commit_closure_and_exact_results(self) -> None:
        declaration = {
            "scope": {
                "documentation": False,
                "owners": [
                    {"path": "src/core/", "domain": "core"},
                    {"path": "src/app/", "domain": "app"},
                ],
                "dependencies": [{"consumer": "app", "dependency": "core"}],
                "platforms": ["linux", "windows"],
            },
            "full_on": ["src/core/abi/", "safety.rs"],
            "critical_domains": [],
            "targets": {"core": ["core_test"], "app": ["app_test"]},
        }
        raw = json.dumps(declaration).encode()
        self.write("policy.json", raw.decode())
        base = self.commit()
        self.write("src/core/a.rs", "fn a() { let _ = 1; }\n")
        candidate = self.commit()
        options = ScopeOptions(
            policy_path="policy.json",
            policy_sha256=hashlib.sha256(raw).hexdigest(),
            excluded_gitlinks=frozenset({"verified_tooling"}),
        )
        selected = select_commit(self.root, base, candidate, **options)
        self.assertEqual(selected.selection.affected, ("app", "core"))
        self.assertEqual(selected.targets, ("app_test", "core_test"))
        validate_scoped_results(
            selected, (("core_test", "success"), ("app_test", "success"))
        )
        for bad in (
            (),
            (("core_test", "success"),),
            (("core_test", "success"), ("app_test", "failed")),
            (("core_test", "success"), ("app_test", "success"), ("extra", "success")),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_scoped_results(selected, bad)
        with self.assertRaisesRegex(ValueError, "digest"):
            select_commit(
                self.root,
                base,
                candidate,
                policy_path="policy.json",
                policy_sha256="a" * 64,
                excluded_gitlinks=frozenset({"verified_tooling"}),
            )
        self.write("src/core/abi/new.rs", "changed")
        safety = self.commit()
        full = select_commit(self.root, candidate, safety, **options)
        self.assertEqual(full.selection.mode, "full")
        with self.assertRaises(ValueError):
            validate_scoped_results(full, (("core_test", "success"),))
        self.write("misc/unknown", "changed")
        unknown = self.commit()
        self.assertEqual(
            select_commit(self.root, safety, unknown, **options).selection.mode, "full"
        )
        self.write("policy.json", raw.decode() + " ")
        changed_policy = self.commit()
        new_options = ScopeOptions(
            policy_path="policy.json",
            policy_sha256=hashlib.sha256(raw + b" ").hexdigest(),
            excluded_gitlinks=frozenset({"verified_tooling"}),
        )
        self.assertEqual(
            select_commit(
                self.root, unknown, changed_policy, **new_options
            ).selection.mode,
            "full",
        )

    def test_critical_closure_invalid_commits_and_bad_edges_fail_closed(self) -> None:
        declaration = {
            "scope": {
                "documentation": False,
                "owners": [
                    {"path": "src/core/", "domain": "core"},
                    {"path": "src/app/", "domain": "app"},
                ],
                "dependencies": [{"consumer": "app", "dependency": "core"}],
                "platforms": ["linux"],
            },
            "full_on": ["global/"],
            "critical_domains": ["app"],
            "targets": {"core": ["core_test"], "app": ["app_test"]},
        }
        raw = json.dumps(declaration)
        self.write("policy.json", raw)
        base = self.commit()
        self.write("src/core/a.rs", "fn changed() {}\n")
        candidate = self.commit()
        options = ScopeOptions(
            policy_path="policy.json",
            policy_sha256=hashlib.sha256(raw.encode()).hexdigest(),
            excluded_gitlinks=frozenset({"verified_tooling"}),
        )
        with mock.patch(
            "ci_plan.change_scope._changes", wraps=getattr(change_scope, "_changes")
        ) as diff:
            selected = select_commit(self.root, base, candidate, **options)
            self.assertEqual(selected.selection.reason, "critical dependency affected")
            self.assertEqual(diff.call_count, 1)
        with mock.patch("ci_plan.change_scope._changes") as diff:
            for invalid in ("--help", "HEAD", "0" * 40, "f" * 39):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    select_commit(self.root, invalid, candidate, **options)
            diff.assert_not_called()
        bad_declaration = json.loads(raw)
        bad_declaration["scope"]["dependencies"] = [
            {"consumer": "missing", "dependency": "core"}
        ]
        bad = json.dumps(bad_declaration)
        self.write("policy.json", bad)
        bad_commit = self.commit()
        options["policy_sha256"] = hashlib.sha256(bad.encode()).hexdigest()
        with self.assertRaisesRegex(ValueError, "unknown or duplicate dependency"):
            select_commit(self.root, candidate, bad_commit, **options)

    def test_reverse_reachability_keeps_platforms(self) -> None:
        self.write("src/core/a.rs", "fn a() { let _ = 1; }\n")
        result = select(self.root, self.base, self.commit(), self.policy)
        self.assertEqual((result.mode, result.affected), ("scoped", ("app", "core")))
        self.assertEqual(result.platforms, self.policy.platforms)

    def test_standalone_workflow_requires_exact_nonexecutable_docs(self) -> None:
        self.git("rm", "--cached", "verified_tooling")
        self.git("commit", "-qm", "standalone")
        base = self.git("rev-parse", "HEAD")
        self.write("docs/index.md", "# Documentation\n")
        head = self.commit()
        selected = workflow_scope.plan(self.root, base, head, ("matrix",))
        self.assertEqual(selected.mode, "docs")
        workflow_scope.check_docs(self.root, base, selected)
        self.assertEqual(
            [j.name for j in selected.jobs if j.selected], ["selection", "docs"]
        )
        self.write("docs/index.md", "dirty")
        with self.assertRaises(ValueError):
            workflow_scope.plan(self.root, base, head, ("matrix",))
        self.git("restore", "docs/index.md")
        self.git("update-index", "--chmod=+x", "docs/index.md")
        self.git("commit", "-qm", "executable")
        tip = self.git("rev-parse", "HEAD")
        self.assertEqual(
            select(
                self.root,
                base,
                tip,
                ScopePolicy(True, (), (), ("matrix",), frozenset()),
            ).mode,
            "full",
        )

    def test_submodule_workflow_binds_only_named_readmes(self) -> None:
        self.write("docs/index.md", "# Docs\n")
        (self.root / "verified_tooling").mkdir(exist_ok=True)
        self.write("packaging/README.md", "# Package\n")
        head = self.commit()

        def mode(path: str) -> str:
            return workflow_scope.plan(
                self.root,
                self.base,
                head,
                ("matrix",),
                gitlink="verified_tooling",
                readmes=(path,),
            ).mode

        self.assertEqual(mode("packaging/README.md"), "docs")
        self.assertEqual(mode("other/README.md"), "full")
        with self.assertRaises(ValueError):
            mode("src/core/a.rs")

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
