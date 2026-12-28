# SPDX-License-Identifier: BSD-3-Clause
"""Real Git and YAML controls for reusable workflow authority."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from git_support.workflow_preflight import Authority, verify
from process import python_process as process
from ci_plan import reusable


class WorkflowPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        environment = mock.patch.dict(os.environ, clean_env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.tool = self.base / "tool"
        self.root = self.base / "caller"
        for path in (self.tool, self.root):
            path.mkdir()
            self.git(path, "init", "-q")
            self.git(path, "config", "user.email", "test@example.invalid")
            self.git(path, "config", "user.name", "Test")
        (self.tool / "file").write_text("one")
        self.commit(self.tool)
        self.first = self.git(self.tool, "rev-parse", "HEAD")
        (self.tool / "file").write_text("two")
        self.commit(self.tool)
        self.second = self.git(self.tool, "rev-parse", "HEAD")
        self.git(
            self.root,
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            str(self.tool),
            "verified_tooling",
        )
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / "plan.toml").write_bytes(b"version = 1\n")
        self.plan = hashlib.sha256(b"version = 1\n").hexdigest()
        self.write_workflow(self.second)
        self.commit(self.root)

    @staticmethod
    def git(root: Path, *args: str) -> str:
        return (
            process.check_output(["git", *args], cwd=root, timeout=10).decode().strip()
        )

    def commit(self, root: Path) -> None:
        self.git(root, "add", "-A")
        self.git(root, "commit", "-qm", "fixture")

    def write_workflow(self, revision: str) -> None:
        (self.root / ".github/workflows/ci.yml").write_text(
            "name: test\non: [push]\njobs:\n  check:\n    uses: ComputerCraftr/verified-tooling/.github/workflows/check.yml@"
            + revision
            + "\n"
        )

    def check(self) -> Authority:
        return verify(
            self.root,
            caller_commit=self.git(self.root, "rev-parse", "HEAD"),
            workflow_path=".github/workflows/ci.yml",
            job="check",
            plan_path="plan.toml",
            plan_sha256=self.plan,
        )

    def test_exact_gitlink_and_plan(self) -> None:
        result = self.check()
        self.assertEqual(result.tooling_commit, self.second)
        self.assertEqual(result.plan_sha256, self.plan)
        self.assertEqual(
            result.workflow_sha256,
            hashlib.sha256(
                (self.root / ".github/workflows/ci.yml").read_bytes()
            ).hexdigest(),
        )

    def test_command_reports_caller_and_tooling_separately(self) -> None:
        caller = self.git(self.root, "rev-parse", "HEAD")
        command = process.python_argv(
            "source",
            "-m",
            "git_support.workflow_preflight",
            str(self.root),
            "--caller-commit",
            caller,
            "--workflow",
            ".github/workflows/ci.yml",
            "--job",
            "check",
            "--plan",
            "plan.toml",
            "--plan-sha256",
            self.plan,
        )
        receipt = json.loads(process.check_output(command, timeout=15))
        self.assertEqual(receipt["caller_commit"], caller)
        self.assertEqual(receipt["tooling_commit"], self.second)
        self.assertNotEqual(caller, self.second)

    def test_valid_but_different_workflow_commit_is_refused(self) -> None:
        self.write_workflow(self.first)
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.check()

    def test_reusable_entry_checks_executing_sha_and_exact_workflow(self) -> None:
        (self.tool / "additional").write_text("new revision")
        self.commit(self.tool)
        tooling_sha = self.git(self.tool, "rev-parse", "HEAD")
        linked = self.root / "verified_tooling"
        self.git(linked, "fetch", "-q", str(self.tool), tooling_sha)
        self.git(linked, "checkout", "-q", tooling_sha)
        (self.root / reusable.PLAN_PATH).parent.mkdir()
        (self.root / reusable.PLAN_PATH).write_text(
            '{"schema":"rust-focused-plan-v1","profile":"release",'
            '"selectors":["hashlife::kernels::"],"environment":{}}\n'
        )
        workflow = self.root / ".github/workflows/ci.yml"
        workflow.write_text(
            "name: test\non: [push]\njobs:\n  scalar-fallback:\n    uses: ComputerCraftr/verified-tooling/.github/workflows/rust-focused.yml@"
            + tooling_sha
            + "\n"
        )
        self.commit(self.root)
        env = {
            "CALLER_REPOSITORY": "ComputerCraftr/ASimpleLife",
            "CALLER_WORKFLOW_REF": "ComputerCraftr/ASimpleLife/.github/workflows/ci.yml@refs/heads/main",
            "CALLER_JOB": "scalar-fallback",
            "CALLER_SHA": self.git(self.root, "rev-parse", "HEAD"),
            "WORKFLOW_CONTEXT_JSON": json.dumps(
                {
                    "workflow_repository": reusable.WORKFLOW_REPOSITORY,
                    "workflow_file_path": reusable.WORKFLOW_FILE,
                    "workflow_sha": tooling_sha,
                }
            ),
        }
        reusable.authorize(self.root, self.tool, env)
        local_env = {
            "GITHUB_REPOSITORY": "ComputerCraftr/ASimpleLife",
            "GITHUB_WORKFLOW_REF": "ComputerCraftr/ASimpleLife/.github/workflows/ci.yml@refs/heads/main",
            "GITHUB_SHA": env["CALLER_SHA"],
            "CALLER_JOB": "scalar-fallback",
        }
        reusable.authorize(self.root, linked, local_env, selection=True)
        with self.assertRaisesRegex(ValueError, "caller's verified tooling"):
            reusable.authorize(self.root, self.tool, local_env, selection=True)
        with self.assertRaisesRegex(ValueError, "executing workflow differs"):
            reusable.authorize(
                self.root,
                self.tool,
                {
                    **env,
                    "WORKFLOW_CONTEXT_JSON": json.dumps(
                        {
                            "workflow_repository": reusable.WORKFLOW_REPOSITORY,
                            "workflow_file_path": reusable.WORKFLOW_FILE,
                            "workflow_sha": self.second,
                        }
                    ),
                },
            )
        workflow.write_text(
            workflow.read_text().replace("rust-focused.yml", "other.yml")
        )
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "does not match"):
            reusable.authorize(
                self.root,
                self.tool,
                {**env, "CALLER_SHA": self.git(self.root, "rev-parse", "HEAD")},
            )

    def test_selection_cli_uses_caller_gitlink_without_job_context(self) -> None:
        donor = Path(__file__).resolve().parents[1]
        for name in ("ci_plan", "process", "git_support", "source_ast"):
            shutil.copytree(
                donor / name,
                self.tool / name,
                ignore=shutil.ignore_patterns("__pycache__", "target"),
            )
        self.commit(self.tool)
        tooling_sha = self.git(self.tool, "rev-parse", "HEAD")
        linked = self.root / "verified_tooling"
        self.git(linked, "fetch", "-q", str(self.tool), tooling_sha)
        self.git(linked, "checkout", "-q", tooling_sha)
        (self.root / reusable.PLAN_PATH).parent.mkdir()
        (self.root / reusable.PLAN_PATH).write_text(
            json.dumps(
                {
                    "schema": "rust-focused-plan-v1",
                    "profile": "release",
                    "selectors": ["example::"],
                    "environment": {},
                    "jobs": [
                        {"name": "selection", "kind": "selection"},
                        {"name": "freebsd", "kind": "platform"},
                    ],
                }
            )
        )
        workflow = self.root / ".github/workflows/ci.yml"
        workflow.write_text(
            "name: test\non: [push]\njobs:\n  scalar-fallback:\n    uses: ComputerCraftr/verified-tooling/.github/workflows/rust-focused.yml@"
            + tooling_sha
            + "\n"
        )
        self.commit(self.root)
        env = dict(
            os.environ,
            GITHUB_REPOSITORY="ComputerCraftr/ASimpleLife",
            GITHUB_WORKFLOW_REF="ComputerCraftr/ASimpleLife/.github/workflows/ci.yml@refs/heads/main",
            GITHUB_SHA=self.git(self.root, "rev-parse", "HEAD"),
            CALLER_JOB="scalar-fallback",
            PYTHONPATH=str(self.root),
        )
        command = process.python_argv(
            "source", "-P", "-m", "verified_tooling.ci_plan.reusable", "select"
        )
        result = process.run(
            command, cwd=self.root, env=env, capture_output=True, timeout=20
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["mode"], "full")
        self.assertEqual(
            {entry["name"] for entry in receipt["jobs"] if entry["selected"]},
            {"selection", "freebsd"},
        )

    def test_dirty_checkout_and_plan_mutation_are_refused(self) -> None:
        (self.root / "plan.toml").write_text("version = 2\n")
        with self.assertRaisesRegex(ValueError, "dirty"):
            self.check()
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "plan digest"):
            self.check()

    def test_dirty_tooling_checkout_is_refused(self) -> None:
        (self.root / "verified_tooling/file").write_text("altered")
        with self.assertRaisesRegex(ValueError, "dirty"):
            self.check()

    def test_hidden_worktree_plan_mutation_is_refused(self) -> None:
        self.git(self.root, "update-index", "--skip-worktree", "plan.toml")
        (self.root / "plan.toml").write_text("version = 2\n")
        with self.assertRaisesRegex(ValueError, "checkout hides tracked changes"):
            self.check()

    def test_hidden_tooling_mutation_is_refused(self) -> None:
        linked = self.root / "verified_tooling"
        self.git(linked, "update-index", "--skip-worktree", "file")
        (linked / "file").write_text("altered")
        with self.assertRaisesRegex(ValueError, "checkout hides tracked changes"):
            self.check()

    def test_assume_unchanged_is_refused(self) -> None:
        self.git(self.root, "update-index", "--assume-unchanged", "plan.toml")
        with self.assertRaisesRegex(ValueError, "checkout hides tracked changes"):
            self.check()

    def test_duplicate_yaml_job_is_refused(self) -> None:
        with (self.root / ".github/workflows/ci.yml").open("a") as stream:
            stream.write("  check:\n    uses: invalid\n")
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_expression_revision_is_refused(self) -> None:
        self.write_workflow("${{ github.sha }}")
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.check()

    def test_yaml_merge_key_is_refused(self) -> None:
        with (self.root / ".github/workflows/ci.yml").open("a") as stream:
            stream.write("  injected:\n    <<: {uses: invalid}\n")
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "invalid or duplicate"):
            self.check()

    def test_git_configuration_override_is_refused(self) -> None:
        with mock.patch.dict(os.environ, {"GIT_CONFIG_COUNT": "0"}):
            with self.assertRaisesRegex(ValueError, "Git environment overrides"):
                self.check()


if __name__ == "__main__":
    unittest.main()
