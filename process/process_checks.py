# SPDX-License-Identifier: BSD-3-Clause
"""Require native supervision tests, optionally in the full Linux suite."""

import argparse
import os
from pathlib import Path
import sys
import unittest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--full", action="store_true")
    tests = Path(__file__).resolve().parents[1] / "tests"
    modules = ["test_python_process", "test_process_observer", "test_host_platforms"]
    if os.name == "posix":
        modules.extend(
            [
                "test_process_group",
                "test_group_lifetime",
                "test_host_lease",
                "test_host_scheduler",
                "test_executor",
                "test_host_runtime",
                "test_scratch_retirement",
                "test_host_shard",
                "test_host_requeue",
                "test_legacy_bridge",
                "test_docker_lifecycle",
                "test_docker_scheduler",
            ]
        )
    elif os.name == "nt":
        modules.append("test_windows_job")
    else:
        raise RuntimeError("No native process supervisor")
    full = parser.parse_args().full
    patterns = ["test*.py"] if full else [f"{name}.py" for name in modules]
    suite = unittest.TestSuite(
        unittest.TestLoader().discover(str(tests), pattern=pattern)
        for pattern in patterns
    )
    if full:
        suite.addTests(build_policy_suite(tests.parent))
        modules.extend(
            [
                "test_elf",
                "test_pe",
                "test_policy",
                "test_proof_import",
                "test_clang_format_snapshot",
            ]
        )
    if os.name == "posix":
        suite.addTests(
            unittest.TestLoader().discover(str(tests.parent / "clients/tests"))
        )
        modules.append("test_clients")
    discovered = _test_ids(suite)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun != len(discovered):
        for failure, _ in (*result.failures, *result.errors):
            print(f"::error::Native conformance failed in {failure.id()}", flush=True)
        raise SystemExit("Native conformance failed")
    _require_native(modules, discovered, result)


def build_policy_suite(root: Path) -> unittest.TestSuite:
    """Discover the shared build-policy controls once and require coverage."""
    suite = unittest.TestLoader().discover(
        str(root / "build_policy" / "tests"), pattern="test_*.py"
    )
    if suite.countTestCases() < 11:
        raise SystemExit("Shared build policy controls missing")
    return suite


def _test_ids(suite: unittest.TestSuite) -> set[str]:
    pending = list(suite)
    discovered: set[str] = set()
    while pending:
        item = pending.pop()
        if isinstance(item, unittest.TestSuite):
            pending.extend(item)
        elif item.id() in discovered:
            raise SystemExit(f"Duplicate test {item.id()}")
        else:
            discovered.add(item.id())
    return discovered


def _require_native(
    modules: list[str], discovered: set[str], result: unittest.TestResult
) -> None:
    executed = discovered.difference(test.id() for test, _ in result.skipped)
    for name in modules:
        if not any(case.startswith(name + ".") for case in executed):
            raise SystemExit(f"::error::{name} did not execute on {sys.platform}")
    platform_cases = {
        "test_scratch_retirement.ScratchRetirementTests.test_linux_isolated_entrypoint_retires_verified_tree": "linux",
        "test_group_lifetime.AdoptionTests.test_lone_supervisor_reaps_before_returning": "linux",
        "test_group_lifetime.AdoptionTests.test_detached_adoptee_blocks_cleanup_without_signalling_it": "linux",
        "test_group_lifetime.AdoptionTests.test_exited_new_session_child_is_reaped_before_next_group": "linux",
        "test_host_scheduler.SchedulerTests.test_macos_idle_headroom_keeps_old_ticket": "darwin",
        "test_host_scheduler.SchedulerTests.test_native_linux_target_mount": "linux",
        "test_host_scheduler.SchedulerTests.test_native_linux_restricted_executor": "linux",
        "test_host_scheduler.SchedulerTests.test_macos_rejects_multiple_slots": "darwin",
        "test_host_scheduler.SchedulerTests.test_native_linux_two_overlap_and_third_times_out": "linux",
    }
    for case, platform in platform_cases.items():
        if sys.platform == platform and case not in executed:
            raise SystemExit(f"{case} is required on {platform}")
    for test, reason in result.skipped:
        if test.id().split(".")[0] in modules and test.id() not in platform_cases:
            raise SystemExit(f"Required test {test.id()} skipped: {reason}")


if __name__ == "__main__":
    main()
