# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the hook entry points and history using actual Git objects."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from git_support import commit_policy as policy
from process import python_process as process


class CommitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "source with space"
        self.root.mkdir()

    def git(self, *args: str, data: bytes = b"") -> bytes:
        return process.check_output(["git", *args], cwd=self.root, input=data)

    def history(self, subjects: list[bytes], fmt: str = "sha1") -> list[str]:
        self.git("init", "-q", "-b", "main", f"--object-format={fmt}")
        stream = bytearray()
        for n, msg in enumerate(subjects, 1):
            stream.extend(
                f"commit refs/heads/main\nmark :{n}\ncommitter Test <test@example.org> {1700000000 + n} +0000\ndata {len(msg)}\n".encode()
                + msg
                + b"\n\n"
            )
        self.git("fast-import", "--quiet", data=bytes(stream))
        return self.git("rev-list", "--reverse", "HEAD").decode().splitlines()

    def test_check_event_uses_real_push_history_and_rejects_mismatches(self) -> None:
        base, bad, tip = self.history([b"legacy", b"Bad subject", b"fix: good"])
        self.git("update-ref", "refs/remotes/origin/main", base)
        path = self.root / "event.json"
        env = dict(
            GITHUB_SHA=tip,
            GITHUB_EVENT_PATH=str(path),
            GITHUB_EVENT_NAME="push",
            GITHUB_REF="refs/heads/main",
        )

        def check(ref: str, before: str, after: str) -> tuple[str, str]:
            path.write_text(json.dumps(dict(ref=ref, before=before, after=after)))
            return policy.event_range(self.root, env)

        self.assertEqual(check(env["GITHUB_REF"], bad, tip), (bad, tip))
        with self.assertRaises(ValueError):
            check(env["GITHUB_REF"], base, bad)
        with self.assertRaises(ValueError):
            check("refs/heads/other", bad, tip)
        env["GITHUB_REF"] = "refs/heads/topic"
        self.assertEqual(check(env["GITHUB_REF"], "0" * 40, tip), (base, tip))
        self.assertEqual(
            policy.violations(self.root, base, tip), [f"{bad[:12]} 'Bad subject'"]
        )
        for name in ("workflow_dispatch", "schedule"):
            self.assertEqual(
                policy.event_range(self.root, env | {"GITHUB_EVENT_NAME": name}),
                (base, tip),
            )
        for change in ({"GITHUB_SHA": base}, {"GITHUB_EVENT_NAME": "unknown"}):
            with self.assertRaises(ValueError):
                policy.event_range(self.root, env | change)

    def test_pr_checks_proposed_subjects_without_synthetic_merge(self) -> None:
        base, tip = self.history([b"legacy", b"docs: update"])
        merge = (
            self.git(
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.org",
                "commit-tree",
                "HEAD^{tree}",
                "-p",
                base,
                "-p",
                tip,
                "-m",
                "Synthetic merge",
            )
            .decode()
            .strip()
        )
        self.git("update-ref", "HEAD", merge)
        path = self.root / "event.json"
        env = dict(
            GITHUB_EVENT_NAME="pull_request",
            GITHUB_SHA=merge,
            GITHUB_EVENT_PATH=str(path),
        )
        for head in (tip, base):
            path.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "base": {"ref": "main", "sha": base},
                            "head": {"sha": head},
                        }
                    }
                )
            )
            if head == tip:
                self.assertEqual(policy.event_range(self.root, env), (base, tip))
            else:
                with self.assertRaises(ValueError):
                    policy.event_range(self.root, env)

    def test_constant_process_count(self) -> None:
        ids = self.history(
            [b"legacy"] + [f"fix: item {i}".encode() for i in range(1000)]
        )
        launches: list[object] = []

        def observe(event: str, args: tuple[object, ...]) -> None:
            if event == "subprocess.Popen" and str(args[2]) == str(self.root):
                launches.append(args[0])

        sys.addaudithook(observe)
        for count in (1, 100, 1000):
            launches.clear()
            self.assertEqual(policy.violations(self.root, ids[0], ids[count]), [])
            self.assertEqual(len(launches), 5)

    def test_raw_boundary_and_replace(self) -> None:
        a, b, c, d, e = self.history(
            [
                b"feat(x)!: A\n\nOne",
                b"feat(x)!: A\n\nTwo",
                b"test: B",
                b"feat(x)!: A",
                b"fix: bad\r\n",
            ]
        )
        self.git("replace", b, c)
        self.assertEqual(len(policy.violations(self.root, a, d)), 1)
        self.assertFalse(policy.violations(self.root, b, d))
        self.assertTrue(policy.violations(self.root, d, e))
        with self.assertRaises(ValueError):
            policy.check_push(
                self.root, [f"refs/heads/main {b} refs/heads/main {a}\n".encode()]
            )
        with self.assertRaises(ValueError):
            policy.violations(self.root, d, b)
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            policy.violations(self.root, "1" * 40, d)

    def test_interior_duplicate_and_unfolded_subject(self) -> None:
        a, b, c, d = self.history(
            [
                b"legacy",
                b"docs: title\ncontinuation",
                b"docs: title\nother",
                b"docs: title!",
            ]
        )
        self.assertEqual(
            policy.violations(self.root, a, d),
            [f"{c[:12]} duplicates previous subject"],
        )
        self.assertEqual(policy.violations(self.root, a, b), [])
        self.assertEqual(policy.violations(self.root, b, b), [])

    def test_wide_oids(self) -> None:
        a, b = self.history([b"legacy", b"fix: update"], "sha256")
        policy.check_push(self.root, [f"HEAD {b} refs/heads/main {a}\n".encode()])
        with self.assertRaises(ValueError):
            policy.check_push(
                self.root, [f"(delete) {'0' * 64} refs/heads/main {b}\n".encode()]
            )

    def test_merge_and_shallow(self) -> None:
        a, b = self.history([b"legacy", b"fix: change"])
        merge = (
            self.git(
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.org",
                "commit-tree",
                "HEAD^{tree}",
                "-p",
                b,
                "-p",
                a,
                "-m",
                "fix: merge",
            )
            .decode()
            .strip()
        )
        with self.assertRaises(ValueError):
            policy.violations(self.root, a, merge)
        (self.root / ".git/shallow").write_text(a + "\n")
        with self.assertRaises(ValueError):
            policy.violations(self.root, a, b)

    @unittest.skipUnless(os.name == "posix", "POSIX hook scripts")
    def test_self_install_from_tooling_checkout(self) -> None:
        self.history([b"legacy"])
        with self.assertRaisesRegex(ValueError, "self-install"):
            policy.install(self.root, standalone=True)
        for name in ("git_support", "process"):
            shutil.copytree(Path(policy.__file__).parents[1] / name, self.root / name)
        command = [
            sys.executable,
            "-B",
            "-m",
            "git_support.commit_policy",
            "install",
            "--self",
        ]
        for _ in range(2):
            process.check_output(command, cwd=self.root)
        msg = self.root / "message"
        hook = self.root / ".git/hooks/commit-msg"
        msg.write_text("fix: valid")
        process.check_output([hook, msg], cwd=self.root)
        msg.write_text("invalid")
        with self.assertRaises(subprocess.CalledProcessError):
            process.check_output([hook, msg], cwd=self.root, stderr=subprocess.PIPE)

    @unittest.skipUnless(os.name == "posix", "POSIX hook scripts")
    def test_installed_hooks(self) -> None:
        a, b = self.history([b"legacy", b"fix: newer"])
        tools = self.root / "verified_tooling"
        tools.mkdir()
        for name in ("git_support", "process"):
            shutil.copytree(Path(policy.__file__).parents[1] / name, tools / name)
        hooks = self.root / ".git/hooks"
        other = hooks / "pre-push"
        other.write_bytes(b"existing")
        with self.assertRaises(ValueError):
            policy.install(self.root)
        self.assertEqual(other.read_bytes(), b"existing")
        other.unlink()
        self.git("config", "core.hooksPath", "custom")
        with self.assertRaises(ValueError):
            policy.install(self.root)
        self.git("config", "--unset", "core.hooksPath")
        policy.install(self.root)
        policy.install(self.root)
        linked = self.root.parent / "linked worktree"
        self.git("worktree", "add", "--detach", str(linked), "HEAD")
        shutil.copytree(tools, linked / "verified_tooling")
        policy.install(linked)
        self.assertFalse((linked / ".git/hooks").exists())
        msg = self.root / "new message"
        for subject, ok in [
            (b"bad", False),
            (b"oops: unknown", False),
            (b"fix: newer\n\nbody", True),
            (b"perf(core)!: faster", True),
        ]:
            msg.write_bytes(subject)
            result = process.run(
                [hooks / "commit-msg", msg], cwd=self.root, capture_output=True
            )
            self.assertEqual(result.returncode == 0, ok, result.stderr)
        for old, new, ok in [(a, b, True), (b, a, False)]:
            result = process.run(
                [other, "origin", "url"],
                input=f"HEAD {new} refs/heads/main {old}\n".encode(),
                cwd=self.root,
                capture_output=True,
            )
            self.assertEqual(result.returncode == 0, ok, result.stderr)

    @unittest.skipUnless(os.name == "posix", "POSIX hook scripts")
    def test_actual_initial_amend_and_duplicate_push(self) -> None:
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.org")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "push.gpgSign", "false")
        tools = self.root / "verified_tooling"
        tools.mkdir()
        for name in ("git_support", "process"):
            shutil.copytree(Path(policy.__file__).parents[1] / name, tools / name)
        policy.install(self.root)
        self.git("commit", "--allow-empty", "-qm", "feat: first")
        initial = self.git("rev-parse", "HEAD")
        (self.root / "payload").write_text("updated")
        self.git("add", "payload")
        self.git("commit", "--amend", "--no-edit", "-q")
        amended = self.git("rev-parse", "HEAD")
        self.assertNotEqual(initial, amended)
        remote = self.root.parent / "local.git"
        self.git("clone", "-q", "--bare", ".", str(remote))
        self.git(
            "commit", "--allow-empty", "-qm", "feat: first", "-m", "different body"
        )
        result = process.run(
            ["git", "push", str(remote), "HEAD:refs/heads/main"],
            cwd=self.root,
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"duplicates previous subject", result.stderr)
        self.assertEqual(self.git("-C", str(remote), "rev-parse", "HEAD"), amended)
