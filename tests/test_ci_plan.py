# SPDX-License-Identifier: BSD-3-Clause
from dataclasses import replace
import unittest
from unittest.mock import Mock

from ci_plan.libtest import passing_libtest_summary, verify_focused_plan
from ci_plan.plan import Identity, Step, execute

IDENTITY = Identity(
    "1" * 40,
    "2" * 40,
    (("tools", "3" * 40),),
    "FreeBSD",
    "15.1",
    "amd64",
    "native",
    (("cargo", "1.101.0"),),
    "release",
    (),
    "lib",
    None,
    ".",
    "4" * 64,
)


class Plans(unittest.TestCase):
    def test_setup_and_test_reuse_require_identical_inputs(self) -> None:
        build = Step("build", IDENTITY, ("cargo", "build"), share="setup")
        test = Step("test", IDENTITY, ("cargo", "test"), ("build",), "test")
        steps = [
            test,
            build,
            replace(build, name="copy"),
            replace(test, name="again", requires=("copy",)),
        ]
        variants = [
            replace(IDENTITY, os_version="14.4"),
            replace(IDENTITY, target="musl"),
            replace(IDENTITY, cap=32),
            replace(IDENTITY, features=("strict",)),
            replace(IDENTITY, links=()),
            replace(IDENTITY, environment_digest="5" * 64),
            replace(IDENTITY, artifact="bin"),
            replace(IDENTITY, profile="stress"),
        ]
        steps.extend(
            replace(test, name=str(i), identity=variant)
            for i, variant in enumerate(variants)
        )
        runner = Mock(return_value=0)
        receipts = execute(steps, runner)
        self.assertEqual(
            [r.owner for r in receipts if r.status == "reused"], ["build", "test"]
        )
        self.assertEqual(runner.call_count, len(steps) - 2)

    def test_failures_and_invalid_plans(self) -> None:
        root = Step("root", IDENTITY, ("false",), share="test")
        worker = Mock(side_effect=[1, 0])
        outcomes = execute(
            [
                root,
                replace(root, name="alias"),
                replace(root, name="dependent", requires=("alias",)),
                replace(root, name="other", share="never"),
            ],
            worker,
        )
        self.assertEqual(
            {r.name: r.status for r in outcomes},
            {
                "root": "failed",
                "alias": "failed",
                "dependent": "blocked",
                "other": "passed",
            },
        )
        for invalid in (
            [],
            [root, root],
            [replace(root, requires=("missing",))],
            [replace(root, requires=("root",))],
        ):
            with self.assertRaises(ValueError):
                execute(invalid, worker)
        self.assertEqual(worker.call_count, 2)

    def test_compiled_selection_is_disjoint_and_nonempty(self) -> None:
        listing = Mock(return_value="a::x: test\nb::x: test\n2 tests, 0 benchmarks\n")
        head = ["cargo", "test", "--lib", "--locked"]
        a = [*head, "a::", "--"]
        verify_focused_plan([a, [*head, "b::", "--"]], capture=listing)
        listing.assert_called_once_with([*head, "--", "--list"], text=True)
        for suffix in (
            ["x", "--"],
            ["z", "--"],
            ["a", "--", "--ignored"],
            ["--release", "b", "--"],
        ):
            with self.assertRaises(ValueError):
                verify_focused_plan([a, [*head, *suffix]], capture=listing)
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s"
        self.assertTrue(passing_libtest_summary(summary))
        self.assertFalse(
            passing_libtest_summary(summary.replace("1 passed", "0 passed"))
        )
        with self.assertRaises(ValueError):
            passing_libtest_summary(summary + " trailing")
