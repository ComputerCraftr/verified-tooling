# SPDX-License-Identifier: BSD-3-Clause
"""Explicitly bound ignored-only Cargo integration harness controls."""

from contextlib import redirect_stdout
import io
import unittest
from unittest.mock import patch
from typing import TypedDict

from ci_plan.workspace import run_workspace, validate_workspace

OWNER = "Running unittests src/lib.rs (target/debug/deps/lib-a)\n"
INTEGRATION = "Running tests/slow.rs (target/debug/deps/slow-b)\n"
LIST = (
    OWNER
    + "live: test\n1 test, 0 benchmarks\n"
    + INTEGRATION
    + "manual: test\n1 test, 0 benchmarks\n"
)
IGNORED = (
    OWNER
    + "0 tests, 0 benchmarks\n"
    + INTEGRATION
    + "manual: test\n1 test, 0 benchmarks\n"
)
RUN = (
    OWNER
    + "running 1 test\ntest live ... ok\n"
    + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    + INTEGRATION
    + "running 1 test\ntest manual ... ignored, operator only\n"
    + "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
)


class OwnerPolicy(TypedDict, total=False):
    ignored_only_harnesses: tuple[str, ...]
    required_passing_harnesses: tuple[str, ...]


POLICY: OwnerPolicy = {
    "ignored_only_harnesses": ("tests/slow.rs",),
    "required_passing_harnesses": ("unittests src/lib.rs",),
}


class IgnoredHarnessTests(unittest.TestCase):
    def test_explicit_policy_and_combined_runner(self) -> None:
        with self.assertRaisesRegex(ValueError, "no passing test"):
            validate_workspace(LIST, IGNORED, RUN, 0, allow_incidental_empty=True)
        self.assertEqual(validate_workspace(LIST, IGNORED, RUN, 0, **POLICY), 1)
        self.assertEqual(
            validate_workspace(
                LIST.replace("tests/slow.rs", "tests\\slow.rs"),
                IGNORED.replace("tests/slow.rs", "tests\\slow.rs"),
                RUN.replace("tests/slow.rs", "tests\\slow.rs"),
                0,
                **POLICY,
            ),
            1,
        )
        with (
            patch(
                "ci_plan.workspace._phase",
                side_effect=[(LIST, 0), (IGNORED, 0), (RUN, 0)],
            ),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                run_workspace(["cargo", "test", "--workspace"], **POLICY), 1
            )

    def test_missing_owner_ignored_and_duplicate_policy_fail(self) -> None:
        policies: tuple[OwnerPolicy, ...] = (
            {"ignored_only_harnesses": ("tests/slow.rs",)},
            {
                "ignored_only_harnesses": ("tests/slow.rs",),
                "required_passing_harnesses": ("tests/slow.rs",),
            },
            {
                "ignored_only_harnesses": ("tests/slow.rs", "tests/slow.rs"),
                "required_passing_harnesses": ("unittests src/lib.rs",),
            },
            {
                "ignored_only_harnesses": ("tests/",),
                "required_passing_harnesses": ("unittests src/lib.rs",),
            },
            {
                "ignored_only_harnesses": ("tests/../slow.rs",),
                "required_passing_harnesses": ("unittests src/lib.rs",),
            },
            {
                "ignored_only_harnesses": ("tests/other.rs",),
                "required_passing_harnesses": ("unittests src/lib.rs",),
            },
        )
        for policy in policies:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                validate_workspace(LIST, IGNORED, RUN, 0, **policy)
        second = INTEGRATION.replace("slow-b", "slow-c")
        with self.assertRaisesRegex(ValueError, "ambiguous Cargo harness owner"):
            validate_workspace(
                LIST + second + "manual: test\n1 test, 0 benchmarks\n",
                IGNORED + second + "manual: test\n1 test, 0 benchmarks\n",
                RUN + RUN[RUN.index(INTEGRATION) :].replace(INTEGRATION, second),
                0,
                **POLICY,
            )

    def test_mismatched_ignored_results_and_empty_fail(self) -> None:
        cases = [
            (LIST, IGNORED.replace("manual: test", "other: test"), RUN),
            (
                LIST,
                IGNORED,
                RUN.replace("manual ... ignored, operator only", "manual ... ok"),
            ),
            (
                LIST,
                IGNORED,
                RUN.replace(
                    "manual ... ignored, operator only",
                    "manual ... ignored\ntest manual ... ignored",
                ),
            ),
            (LIST, IGNORED, RUN.replace("1 ignored", "0 ignored")),
            (
                LIST.replace("manual: test\n1 test", "0 tests"),
                IGNORED.replace("manual: test\n1 test", "0 tests"),
                RUN.replace(
                    "running 1 test\ntest manual ... ignored, operator only",
                    "running 0 tests",
                ).replace("1 ignored", "0 ignored"),
            ),
            (
                LIST,
                IGNORED,
                RUN.replace(
                    INTEGRATION, "Running tests/other.rs (target/debug/deps/slow-b)\n"
                ),
            ),
        ]
        for listing, ignored, run in cases:
            with self.subTest(run=run), self.assertRaises(ValueError):
                validate_workspace(listing, ignored, run, 0, **POLICY)
        with self.assertRaises(ValueError):
            validate_workspace(LIST, IGNORED, RUN, 1, **POLICY)

    def test_ignored_does_not_satisfy_selection_or_required_owner(self) -> None:
        owner_ignored = IGNORED.replace(
            "0 tests, 0 benchmarks", "live: test\n1 test, 0 benchmarks", 1
        )
        no_passes = RUN.replace("test live ... ok", "test live ... ignored").replace(
            "1 passed; 0 failed; 0 ignored", "0 passed; 0 failed; 1 ignored", 1
        )
        with self.assertRaises(ValueError):
            validate_workspace(LIST, owner_ignored, no_passes, 0, **POLICY)
        with self.assertRaises(ValueError):
            validate_workspace(
                LIST,
                IGNORED.replace("manual: test\n1 test", "0 tests"),
                RUN.replace(
                    "manual ... ignored, operator only", "manual ... ok"
                ).replace(
                    "0 passed; 0 failed; 1 ignored", "1 passed; 0 failed; 0 ignored"
                ),
                0,
                **POLICY,
            )
        with self.assertRaisesRegex(ValueError, "no nonignored"):
            validate_workspace(
                LIST, IGNORED, RUN, 0, required_filters=("manual",), **POLICY
            )
        with self.assertRaises(ValueError):
            validate_workspace(
                INTEGRATION + "manual: test\n1 test, 0 benchmarks\n",
                INTEGRATION + "manual: test\n1 test, 0 benchmarks\n",
                RUN[RUN.index(INTEGRATION) :],
                0,
                ignored_only_harnesses=("tests/slow.rs",),
                required_passing_harnesses=("unittests src/lib.rs",),
            )
