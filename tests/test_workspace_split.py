# SPDX-License-Identifier: BSD-3-Clause
"""Strict ordinal pairing of Cargo stderr and libtest stdout."""

from contextlib import redirect_stdout
import io
import sys
import unittest
from unittest.mock import patch

from ci_plan.workspace import (
    capture_workspace_streams,
    run_workspace,
    validate_workspace_split,
)

HEADERS = (
    "     Running unittests src/main.rs (target/debug/deps/main-1)\n"
    "     Running unittests tests/support/src/bin/harness_child.rs (target/debug/deps/child-2)\n"
    "     Running tests/policy.rs (target/debug/deps/policy-3)\n"
    "     Running tests/socket_reality.rs (target/debug/deps/socket-4)\n"
)
LIST = "main: test\n1 test, 0 benchmarks\n0 tests, 0 benchmarks\npolicy: test\n1 test, 0 benchmarks\nsocket: test\n1 test, 0 benchmarks\n"
IGNORED = "0 tests, 0 benchmarks\n0 tests, 0 benchmarks\n0 tests, 0 benchmarks\nsocket: test\n1 test, 0 benchmarks\n"
RUN = (
    "running 1 test\ntest main ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    "running 1 test\ntest policy ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    "running 1 test\ntest socket ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
)


def validate(
    a: str = LIST, b: str = IGNORED, c: str = RUN, headers: str = HEADERS
) -> int:
    return validate_workspace_split(
        (a, headers),
        (b, headers),
        (c, headers),
        0,
        ignored_only_harnesses=("tests/socket_reality.rs",),
        required_passing_harnesses=("unittests src/main.rs", "tests/policy.rs"),
        incidental_empty_harnesses=(
            "unittests tests/support/src/bin/harness_child.rs",
        ),
    )


class SplitWorkspaceTests(unittest.TestCase):
    def test_multi_harness_split_and_actual_runner_options(self) -> None:
        self.assertEqual(validate(), 2)
        command = [
            "cargo",
            "test",
            "--workspace",
            "--lib",
            "--bins",
            "--tests",
            "--no-fail-fast",
        ]
        with (
            patch(
                "ci_plan.workspace._phase_separate",
                side_effect=[
                    (LIST, HEADERS, 0),
                    (IGNORED, HEADERS, 0),
                    (RUN, HEADERS, 0),
                ],
            ) as phase,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                run_workspace(
                    command,
                    split_streams=True,
                    ignored_only_harnesses=("tests/socket_reality.rs",),
                    required_passing_harnesses=(
                        "unittests src/main.rs",
                        "tests/policy.rs",
                    ),
                    incidental_empty_harnesses=(
                        "unittests tests/support/src/bin/harness_child.rs",
                    ),
                ),
                2,
            )
        self.assertEqual(phase.call_args_list[0].args[1], command + ["--", "--list"])
        self.assertEqual(phase.call_args_list[2].args[1], command + ["--"])

    def test_missing_extra_duplicate_and_cross_stream_spoof_rejected(self) -> None:
        for kwargs in (
            {"a": LIST.replace("0 tests, 0 benchmarks\n", "", 1)},
            {"a": LIST + "0 tests, 0 benchmarks\n"},
            {"a": HEADERS.splitlines()[0] + "\n" + LIST},
            {"b": IGNORED.replace("socket: test", "wrong: test")},
            {
                "c": RUN.replace(
                    "test socket ... ignored",
                    "test socket ... ignored\ntest socket ... ignored",
                )
            },
            {"headers": HEADERS + "test main ... ok\n"},
            {"headers": HEADERS + "manual: test\n"},
            {"headers": HEADERS + HEADERS.splitlines()[0] + "\n"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                validate(**kwargs)
        with self.assertRaises(ValueError):
            validate_workspace_split(
                (LIST, HEADERS), (IGNORED, HEADERS), (RUN, HEADERS), 1
            )

    def test_empty_requires_exact_bound_and_never_counts(self) -> None:
        with self.assertRaisesRegex(ValueError, "no passing test"):
            validate_workspace_split(
                (LIST, HEADERS),
                (IGNORED, HEADERS),
                (RUN, HEADERS),
                0,
                ignored_only_harnesses=("tests/socket_reality.rs",),
                required_passing_harnesses=("unittests src/main.rs", "tests/policy.rs"),
            )
        for candidate in (
            "unittests tests/support/src/bin/",
            "unittests tests/support/src/bin/other.rs",
        ):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                validate_workspace_split(
                    (LIST, HEADERS),
                    (IGNORED, HEADERS),
                    (RUN, HEADERS),
                    0,
                    ignored_only_harnesses=("tests/socket_reality.rs",),
                    required_passing_harnesses=(
                        "unittests src/main.rs",
                        "tests/policy.rs",
                    ),
                    incidental_empty_harnesses=(candidate,),
                )
        with self.assertRaises(ValueError):
            validate(
                a=LIST.replace(
                    "0 tests, 0 benchmarks", "invented: test\n1 test, 0 benchmarks", 1
                )
            )
        with self.assertRaises(ValueError):
            validate(c=RUN.replace("test policy ... ok", "test policy ... ignored"))

    def test_real_capture_keeps_diagnostics_separate(self) -> None:
        stdout, stderr, status = capture_workspace_streams(
            [
                sys.executable,
                "-c",
                "import sys; print('output'); print('diagnostic', file=sys.stderr)",
            ],
            10,
        )
        self.assertEqual((stdout, stderr, status), ("output\n", "diagnostic\n", 0))

    def test_failure_exposes_both_streams(self) -> None:
        with (
            patch(
                "ci_plan.workspace._phase_separate",
                return_value=("test x ... FAILED", "compiler diagnostic", 101),
            ),
            patch("ci_plan.workspace.reporting.excerpt") as excerpt,
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "listing failed: 101"),
        ):
            run_workspace(["cargo", "test", "--workspace"], split_streams=True)
        self.assertEqual(
            [call.args[0] for call in excerpt.call_args_list],
            ["test x ... FAILED", "compiler diagnostic"],
        )

    def test_cross_phase_boundary_mismatch_rejected(self) -> None:
        altered = HEADERS.replace("policy-3", "other-3")
        with self.assertRaisesRegex(ValueError, "harnesses differ"):
            validate_workspace_split(
                (LIST, HEADERS), (IGNORED, altered), (RUN, HEADERS), 0
            )
