# SPDX-License-Identifier: BSD-3-Clause
"""Trusted event reference and host-to-guest Git bundle controls."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from typing import Callable, cast
from unittest.mock import patch

from process import ci_coverage, python_process


class CiCoverageTests(unittest.TestCase):
    def test_guest_transfer_is_limited_and_stops_on_error(self) -> None:
        root = Path.cwd()
        env = {"PREPARED_HIT": "false"}
        with (
            patch.object(ci_coverage, "stage") as stage,
            patch.object(python_process, "run") as run,
        ):
            ci_coverage.transfer(root, env)
            stage.assert_called_once_with(root, env)
            create, copy, start = run.call_args_list
            self.assertEqual(create.args[0][:3], ["ssh", "freebsd", "mkdir"])
            self.assertEqual(
                copy.args[0][3:-1],
                [
                    ci_coverage.BUNDLE,
                    ci_coverage.CONTEXT,
                    "process/__init__.py",
                    "process/ci_coverage.py",
                    "process/python_process.py",
                ],
            )
            self.assertIn("process.ci_coverage guest", start.args[0][-1])
            self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))
            run.reset_mock()
            run.side_effect = [None, subprocess.CalledProcessError(1, "rsync")]
            with self.assertRaises(subprocess.CalledProcessError):
                ci_coverage.transfer(root, env)
            self.assertEqual(run.call_count, 2)

    def test_event_reference_and_guest_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            python_process.run(["git", "init", "-q", str(root)], check=True)
            python_process.run(
                ["git", "config", "user.name", "Fixture"], cwd=root, check=True
            )
            python_process.run(
                ["git", "config", "user.email", "fixture@example.invalid"],
                cwd=root,
                check=True,
            )
            path = root / "source.txt"

            def commit(text: str) -> str:
                path.write_text(text)
                python_process.run(["git", "add", "source.txt"], cwd=root, check=True)
                python_process.run(
                    ["git", "commit", "-q", "-m", "fixture"], cwd=root, check=True
                )
                return ci_coverage.git(root, "rev-parse", "HEAD")

            base = commit("before")
            head = commit("after")
            push = {
                "GITHUB_SHA": head,
                "GITHUB_EVENT_NAME": "push",
                "COVERAGE_PUSH_BEFORE": base,
            }
            pr = {
                "GITHUB_SHA": head,
                "GITHUB_EVENT_NAME": "pull_request",
                "COVERAGE_PR_BASE": base,
            }
            self.assertEqual(ci_coverage.resolve(root, push), (head, base))
            self.assertEqual(ci_coverage.resolve(root, pr), (head, base))
            with patch.object(ci_coverage, "BOOTSTRAP", base):
                self.assertEqual(
                    ci_coverage.resolve(
                        root, push | {"COVERAGE_PUSH_BEFORE": "0" * 40}
                    ),
                    (head, base),
                )
            for env in (
                push | {"GITHUB_SHA": base},
                push | {"COVERAGE_PUSH_BEFORE": "0" * 39},
                pr | {"COVERAGE_PR_BASE": "f" * 40},
            ):
                with (
                    self.subTest(env=env),
                    self.assertRaises((ValueError, subprocess.CalledProcessError)),
                ):
                    ci_coverage.resolve(root, env)
            ci_coverage.stage(root, push)
            invoked: list[list[str]] = []
            native_run = cast(
                Callable[..., subprocess.CompletedProcess[bytes]], python_process.run
            )

            def run(
                command: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[bytes]:
                if "process.process_checks" in command:
                    invoked.append(command)
                    self.assertEqual(command[-2:], ["--reference", base])
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                return native_run(command, **kwargs)

            with patch.object(python_process, "run", side_effect=run):
                ci_coverage.guest(root)
            self.assertEqual(len(invoked), 1)
            context = json.loads((root / ci_coverage.CONTEXT).read_text())
            context["head"] = base
            (root / ci_coverage.CONTEXT).write_text(json.dumps(context))
            with self.assertRaisesRegex(ValueError, "guest checkout"):
                ci_coverage.guest(root)


if __name__ == "__main__":
    unittest.main()
