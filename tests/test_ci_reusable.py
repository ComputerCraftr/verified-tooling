# SPDX-License-Identifier: BSD-3-Clause
"""Controls for the reusable CI process and typed caller-owned plans."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from ci_plan import reusable
from ci_plan.change_scope import ScopePolicy, Selection
from ci_plan.verdict import JobSpec, parse_plan as parse_selected_plan


class ReusableFocusedTests(unittest.TestCase):
    def test_typed_plan_rejects_commands_and_uncontrolled_environment(self) -> None:
        good = b'{"schema":"rust-focused-plan-v1","profile":"release","selectors":["a::","b::"],"environment":{"ASIMPLELIFE_HASHLIFE_KERNEL":"scalar"}}'
        plan = reusable.parse_plan(good)
        self.assertEqual(plan.selectors, ("a::", "b::"))
        self.assertTrue(plan.release and plan.scalar)
        for bad in (
            good.replace(b'"a::"', b'"a; rm"'),
            good.replace(b'"b::"', b'"a::"'),
            good.replace(b'"ASIMPLELIFE_HASHLIFE_KERNEL"', b'"PATH"'),
            good.replace(
                b'"profile":"release"', b'"profile":"release","profile":"test"'
            ),
            good.replace(b'"selectors"', b'"command"'),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                reusable.parse_plan(bad)

    def run_with_output(self, output: bytes, code: int = 0) -> object:
        def run(
            command: list[str], *, stdout: object, timeout: int
        ) -> subprocess.CompletedProcess[bytes]:
            self.assertEqual(command, ["cargo", "test"])
            self.assertEqual(timeout, 900)
            self.assertTrue(hasattr(stdout, "write"))
            getattr(stdout, "write")(output)
            return subprocess.CompletedProcess(command, code)

        with (
            mock.patch.object(reusable.process, "run", side_effect=run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return reusable.run_checked(["cargo", "test"])

    def test_requires_one_positive_libtest_summary(self) -> None:
        good = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        self.assertEqual(getattr(self.run_with_output(good), "returncode"), 0)
        for output in (
            b"",
            good + good,
            good.replace(b"1 passed", b"0 passed"),
            b"test result: malformed\n",
        ):
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.run_with_output(output)

    def test_real_process_output_is_checked(self) -> None:
        line = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"
        command = reusable.process.python_argv("source", "-c", f"print({line!r})")
        with contextlib.redirect_stdout(io.StringIO()):
            result = reusable.run_checked(command)
        self.assertEqual(getattr(result, "returncode"), 0)

    def test_nonzero_child_status_is_retained(self) -> None:
        good = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        self.assertEqual(getattr(self.run_with_output(good, 3), "returncode"), 3)

    def test_pinned_tool_versions_are_required(self) -> None:
        with mock.patch.object(
            reusable.process,
            "check_output",
            side_effect=["cargo 1.101.0 (abc)\n", "rustc 1.101.0 (def)\n"],
        ):
            reusable.verify_toolchain()
        with mock.patch.object(
            reusable.process, "check_output", return_value="cargo 1.100.1 (old)\n"
        ):
            with self.assertRaisesRegex(ValueError, "unexpected cargo"):
                reusable.verify_toolchain()

    def test_scoped_source_changes_keep_every_selector(self) -> None:
        policy = ScopePolicy(True, (("src/", "engine"),), (), ("linux", "freebsd"))
        plan = reusable.FocusedPlan(True, ("a::", "b::", "c::", "d::"), True, policy)
        env = {
            "RUSTUP_TOOLCHAIN": "1.101.0",
            "BASE_SHA": "1" * 40,
            "CALLER_SHA": "2" * 40,
        }
        selection = Selection("scoped", "declared", ("engine",), policy.platforms)
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(sys, "argv", ["reusable", "run"]),
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(reusable, "authorize", return_value=plan),
            mock.patch.object(reusable, "select", return_value=selection),
            mock.patch.object(reusable, "verify_toolchain"),
            mock.patch.object(reusable, "run_focused") as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            reusable.main()
        commands = run.call_args.args[0]
        self.assertEqual([command[-3] for command in commands], list(plan.selectors))
        self.assertTrue(
            all(
                command[:5] == ["cargo", "test", "--locked", "--lib", "--release"]
                for command in commands
            )
        )

    def test_explicit_docs_route_skips_only_this_rust_plan(self) -> None:
        policy = ScopePolicy(True, (), (), ("linux", "freebsd"))
        jobs = (
            JobSpec("selection", "selection"),
            JobSpec("docs", "docs"),
            JobSpec("freebsd", "platform"),
        )
        plan = reusable.FocusedPlan(True, ("a::",), False, policy, jobs)
        selection = Selection("docs", "validated docs", (), policy.platforms)
        with tempfile.TemporaryDirectory() as directory:
            output = str(Path(directory) / "output")
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": output}, clear=True),
                mock.patch.object(sys, "argv", ["reusable", "verify"]),
                mock.patch.object(reusable, "authorize", return_value=plan),
                mock.patch.object(reusable, "select", return_value=selection),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                reusable.main()
            self.assertEqual(Path(output).read_text(), "run_rust=false\n")
            with (
                mock.patch.object(sys, "argv", ["reusable", "run"]),
                mock.patch.object(reusable, "authorize", return_value=plan),
                mock.patch.object(reusable, "select", return_value=selection),
                mock.patch.object(reusable, "run_focused") as run,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                reusable.main()
            run.assert_not_called()

    def test_selection_outputs_closed_authenticated_job_plan(self) -> None:
        jobs = (
            JobSpec("selection", "selection"),
            JobSpec("docs", "docs"),
            JobSpec("scalar-fallback", "native"),
            JobSpec("freebsd", "platform"),
        )
        policy = ScopePolicy(True, (), (), ("freebsd",))
        plan = reusable.FocusedPlan(True, ("a::",), True, policy, jobs, "2" * 64)
        selection = Selection("docs", "validated docs", (), policy.platforms)
        with tempfile.TemporaryDirectory() as directory:
            output = str(Path(directory) / "output")
            env = {"GITHUB_OUTPUT": output, "GITHUB_SHA": "1" * 40}
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(sys, "argv", ["reusable", "select"]),
                mock.patch.object(reusable, "authorize", return_value=plan) as auth,
                mock.patch.object(reusable, "select", return_value=selection),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                reusable.main()
            self.assertTrue(auth.call_args.kwargs["selection"])
            values = dict(
                line.split("=", 1) for line in Path(output).read_text().splitlines()
            )
            selected = parse_selected_plan(
                values["plan"], revision="1" * 40, plan_sha256=values["plan_sha256"]
            )
            self.assertEqual(
                {job.name for job in selected.jobs if job.selected},
                {"selection", "docs"},
            )
            self.assertTrue(
                all(job.omission for job in selected.jobs if not job.selected)
            )


class ReusableWorkflowShapeTests(unittest.TestCase):
    def test_workflow_uses_fixed_steps_and_step_scoped_job_context(self) -> None:
        import yaml

        path = (
            Path(__file__).resolve().parents[1] / ".github/workflows/rust-focused.yml"
        )
        doc = yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        self.assertEqual(list(doc["on"]), ["workflow_call"])
        self.assertEqual(list(doc["on"]["workflow_call"]["inputs"]), ["caller-job"])
        self.assertEqual(doc["env"]["CALLER_SHA"], "${{ github.sha }}")
        job = doc["jobs"]["focused"]
        self.assertNotIn("env", job)
        steps = job["steps"]
        self.assertEqual(steps[0]["with"]["path"], "source")
        self.assertEqual(steps[0]["with"]["submodules"], "recursive")
        self.assertEqual(steps[1]["env"]["WORKFLOW_CONTEXT_JSON"], "${{ toJSON(job) }}")
        self.assertEqual(
            steps[2]["with"]["ref"], "${{ steps.workflow-identity.outputs.sha }}"
        )
        commands = [step["run"] for step in steps if "run" in step]
        self.assertTrue(commands[0].startswith("python3 -I -B -c "))
        self.assertEqual(
            commands[1:],
            [
                "python3 -B -m pip install --no-compile PyYAML==6.0.3",
                "python3 -P -B -m ci_plan.reusable verify",
                "rustup toolchain install 1.101.0 --profile minimal",
                "python3 -P -B -m ci_plan.reusable run",
            ],
        )
        for step in (steps[-3], steps[-1]):
            self.assertEqual(step["env"]["WORKFLOW_CONTEXT_JSON"], "${{ toJSON(job) }}")

    def test_bootstrap_accepts_only_exact_workflow_identity(self) -> None:
        import yaml

        if os.name != "posix":
            self.skipTest("bootstrap workflow runs on a POSIX runner")
        path = (
            Path(__file__).resolve().parents[1] / ".github/workflows/rust-focused.yml"
        )
        doc = yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        command: str = doc["jobs"]["focused"]["steps"][1]["run"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            base = {
                "workflow_repository": "ComputerCraftr/verified-tooling",
                "workflow_file_path": ".github/workflows/rust-focused.yml",
                "workflow_sha": "a" * 40,
            }
            for context, succeeds in (
                (base, True),
                ({**base, "workflow_sha": "main"}, False),
                ({**base, "workflow_repository": "other/repo"}, False),
                ({}, False),
            ):
                output.unlink(missing_ok=True)
                env = dict(
                    os.environ,
                    GITHUB_OUTPUT=str(output),
                    WORKFLOW_CONTEXT_JSON=json.dumps(context),
                )
                result = reusable.process.run(
                    ["/bin/sh", "-c", command],
                    cwd=directory,
                    env=env,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode == 0, succeeds)
                if succeeds:
                    self.assertEqual(output.read_text(), "sha=" + "a" * 40 + "\n")
                else:
                    self.assertFalse(output.exists())

    def test_safe_path_ignores_caller_shadow_package(self) -> None:
        trusted = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            shadow = Path(directory) / "ci_plan"
            shadow.mkdir()
            (shadow / "__init__.py").write_text(
                "raise RuntimeError('shadow imported')\n"
            )
            env = dict(os.environ, PYTHONPATH=str(trusted))
            result = reusable.process.run(
                [
                    sys.executable,
                    "-P",
                    "-B",
                    "-c",
                    "import ci_plan; print(ci_plan.__file__)",
                ],
                cwd=directory,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                Path(result.stdout.strip()).resolve(), trusted / "ci_plan/__init__.py"
            )


if __name__ == "__main__":
    unittest.main()
