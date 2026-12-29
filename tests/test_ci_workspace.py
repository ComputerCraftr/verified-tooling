# SPDX-License-Identifier: BSD-3-Clause
"""Real Cargo workspace and fail-closed libtest controls."""

from contextlib import chdir, redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci_plan.workspace import run_workspace, validate_workspace
from process import python_process as process


class WorkspaceTests(unittest.TestCase):
    def test_real_workspace_and_empty_library(self) -> None:
        with tempfile.TemporaryDirectory() as temp, chdir(temp):
            root = Path(temp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers=["a","b"]\nresolver="2"\n'
            )
            for name in ("a", "b"):
                (root / name / "src").mkdir(parents=True)
                (root / name / "Cargo.toml").write_text(
                    f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2024"\n'
                )
            a = root / "a/src/lib.rs"
            a.write_text(
                "//! ```\n//! assert_eq!(1, 1);\n//! ```\n#[test] fn works() {}\n#[ignore] #[test] fn held() {}\n"
            )
            (root / "a/src/main.rs").write_text("fn main() {}\n")
            (root / "a/tests").mkdir()
            (root / "a/tests/cfg_empty.rs").write_text(
                "#![cfg(any())]\n#[test] fn absent() {}\n"
            )
            (root / "b/src/lib.rs").write_text("#[test] fn other() {}\n")
            process.run(
                ["cargo", "generate-lockfile", "--offline"], check=True, timeout=30
            )
            command = [
                "cargo",
                "test",
                "--locked",
                "--offline",
                "--workspace",
                "--",
                "--nocapture",
            ]
            with (
                patch.dict("os.environ", {"CARGO_TARGET_DIR": str(root / "target")}),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    run_workspace(command, timeout=60, compile_timeout=60), 3
                )
                a.write_text("")
                with self.assertRaisesRegex(ValueError, "no passing test"):
                    run_workspace(command, timeout=60)

    def test_cold_build_has_separate_budget_and_never_counts_as_tests(self) -> None:
        command = [
            "cargo",
            "test",
            "--workspace",
            "--release",
            "--locked",
            "--all-features",
            "--",
            "--nocapture",
        ]
        with patch("ci_plan.workspace._capture", return_value=("", 0)) as capture:
            with self.assertRaisesRegex(ValueError, "missing or duplicate"):
                run_workspace(command, compile_timeout=1800)
            self.assertEqual(
                capture.call_args_list[0].args, ([*command[:-2], "--no-run"], 1800)
            )
            self.assertEqual([c.args[1] for c in capture.call_args_list[1:]], [900] * 3)
        with patch("ci_plan.workspace._capture", return_value=("", 101)) as capture:
            with self.assertRaisesRegex(ValueError, "compilation failed"):
                run_workspace(command, compile_timeout=1800)
            capture.assert_called_once()
        for unsupported in (
            ["cargo", "miri", "test", "--workspace"],
            ["cargo", "test", "--workspace", "--doc"],
            ["cargo", "test", "--no-run"],
        ):
            with self.assertRaises(ValueError):
                run_workspace(unsupported, compile_timeout=1800)

    def test_failure_retains_phase_and_case_before_log_tail(self) -> None:
        command = ["cargo", "test", "--workspace"]
        for position, phase in enumerate(("listing", "ignored listing", "execution")):
            with self.subTest(phase=phase), redirect_stdout(io.StringIO()):
                output = "test gc::pressure ... FAILED\r\n" + "x" * 70000
                phases = [("", 0)] * position + [(output, 101)]
                with patch("ci_plan.workspace._capture", side_effect=phases):
                    with self.assertRaisesRegex(
                        ValueError, f"{phase} failed: 101 .*gc::pressure"
                    ):
                        run_workspace(command)
        with (
            patch(
                "ci_plan.workspace._capture",
                return_value=("test ::error%0A ... FAILED", 1),
            ),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "^Cargo test listing failed: 1$"):
                run_workspace(command)

    def test_grouped_miri_requires_each_filter_to_pass(self) -> None:
        header = "     Running unittests src/lib.rs (/tmp/lib-test)\n"
        listing = (
            header
            + "mod::alpha: test\nmod::beta: test\nmod::held: test\n3 tests, 0 benchmarks\n"
        )
        ignored = header + "mod::held: test\n1 test, 0 benchmarks\n"
        run = (
            header
            + "running 3 tests\ntest mod::alpha ... ok\ntest mod::beta ... ok\ntest mod::held ... ignored\n"
            + "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )

        def check(arguments: list[str], *, ok: bool) -> None:
            command = ["cargo", "miri", "test", "--locked", "--lib", "--", *arguments]
            with (
                patch(
                    "ci_plan.workspace._phase",
                    side_effect=[(listing, 0), (ignored, 0), (run, 0)],
                ) as phase,
                redirect_stdout(io.StringIO()),
            ):
                if ok:
                    self.assertEqual(run_workspace(command), 2)
                else:
                    with self.assertRaisesRegex(ValueError, "Miri filter"):
                        run_workspace(command)
                self.assertEqual(phase.call_args_list[-1].args[1], command)

        check(["--test-threads=1", "alpha", "beta"], ok=True)
        check(["--exact", "--test-threads=1", "mod::alpha", "mod::beta"], ok=True)
        check(["mod::"], ok=True)
        check(["alpha"], ok=False)
        check(["mod::", "mod::"], ok=False)
        check(["alpha", "missing"], ok=False)
        check(["alpha", "held"], ok=False)
        check(["--exact", "alpha"], ok=False)

    def test_miri_selector_options_fail_closed(self) -> None:
        for arguments in (
            ["--test-threads"],
            ["--test-threads=bad"],
            ["--unknown", "alpha"],
            [""],
        ):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                run_workspace(["cargo", "miri", "test", "--", *arguments])

    def test_rustdoc_merged_footer_is_terminal_and_doc_only(self) -> None:
        header = "   Doc-tests a_simple_life\n"
        footer = "all doctests ran in 4.37s; merged doctests compilation took 4.37s\n"
        listing = header + "a: test\n1 test, 0 benchmarks\n"
        ignored = header + "0 tests, 0 benchmarks\n"
        run = (
            header
            + "running 1 test\ntest a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        self.assertEqual(
            validate_workspace(listing + footer, ignored + footer, run + footer, 0), 1
        )
        for bad in (
            footer + footer,
            footer + "extra",
            footer.replace("4.37", "invalid"),
        ):
            with self.assertRaises(ValueError):
                validate_workspace(listing + bad, ignored, run, 0)
            with self.assertRaises(ValueError):
                validate_workspace(listing, ignored, run + bad, 0)
        with self.assertRaises(ValueError):
            validate_workspace(header + footer, ignored, run, 0)
        with self.assertRaises(ValueError):
            validate_workspace(listing, ignored, header + footer, 0)
        unit = "Running unittests src/lib.rs (/tmp/lib-test)\n"
        with self.assertRaises(ValueError):
            validate_workspace(
                listing.replace(header, unit) + footer,
                ignored.replace(header, unit),
                run.replace(header, unit),
                0,
            )

    def test_matching_names_status_counts_and_boundaries(self) -> None:
        header = "     Running unittests src/lib.rs (/tmp/lib-test)\n"
        listing = header + "a: test\nb: test\n\n2 tests, 0 benchmarks\n"
        ignored = header + "b: test\n\n1 test, 0 benchmarks\n"
        run = (
            header
            + "\nrunning 2 tests\ntest a ... ok\ntest b ... ignored\n\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        self.assertEqual(validate_workspace(listing, ignored, run, 0), 1)
        progress = run.replace(
            "test a ... ok",
            "test a has been running for over 60 seconds\ntest a ... ok",
        )
        self.assertEqual(validate_workspace(listing, ignored, progress, 0), 1)
        self.assertEqual(
            validate_workspace(
                listing, ignored, run.replace("0 filtered out", "17 filtered out"), 0
            ),
            1,
        )
        for bad in (
            run.replace("test a ... ok", "test wrong ... ok"),
            run.replace("test a ... ok", "test a ... ok\ntest a ... ok"),
            run.replace("test a ... ok", ""),
            run.replace("test b ... ignored", "test b ... ok"),
            run.replace("1 passed", "0 passed"),
            run.replace("Running unittests", "Running tests"),
            run.replace("test result: ok", "test result: FAILED"),
            run + header,
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_workspace(listing, ignored, bad, 0)
        with self.assertRaises(ValueError):
            validate_workspace(listing, ignored, run, 1)
        with self.assertRaises(ValueError):
            validate_workspace(listing, listing, run, 0)


if __name__ == "__main__":
    unittest.main()


class BinaryReceiptTests(unittest.TestCase):
    def test_split_cargo_and_direct_binary(self) -> None:
        from ci_plan.workspace import cargo_harness, verify_binary

        head = "     Running unittests src/lib.rs (target/one)"
        out = "running 1 test\ntest a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.1s\n"
        err = (
            head.replace("Running", "\x1b[32mRunning\x1b[0m")
            + "\nnote: Miri diagnostic\n"
        )
        self.assertEqual(cargo_harness(out, err, 0), head + "\n" + out)
        self.assertEqual(verify_binary(out, 0, frozenset({"a"})), 1)
        for bad in (
            "",
            head + "\n" + head,
            head + "\nRunning bad",
            head + "\nRunning bad (x)",
            head + "\nrunning 3 tests",
        ):
            with self.assertRaises(ValueError):
                cargo_harness(out, bad, 0)
        for bad_out in (
            head + "\n" + out,
            out + out,
            out.replace("... ok", "... ignored"),
            out.replace("test a", "test b"),
            "",
        ):
            with self.assertRaises(ValueError):
                verify_binary(bad_out, 0, frozenset({"a"}))
        with self.assertRaises(RuntimeError):
            cargo_harness(out, err, 1)
        with self.assertRaises(RuntimeError):
            verify_binary(out, 101, frozenset({"a"}))
