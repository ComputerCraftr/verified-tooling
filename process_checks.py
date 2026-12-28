# SPDX-License-Identifier: BSD-3-Clause
"""Run native conformance suites without a tool-install dependency."""

import os
from pathlib import Path
import unittest


def main() -> None:
    tests = Path(__file__).resolve().parent / "tests"
    modules = ["test_python_process", "test_process_observer"]
    if os.name == "posix":
        modules.extend(["test_process_group", "test_group_lifetime", "test_host_lease"])
    elif os.name == "nt":
        modules.append("test_windows_job")
    else:
        raise RuntimeError("No native process supervisor")
    for module in modules:
        suite = unittest.TestLoader().discover(str(tests), pattern=f"{module}.py")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful() or result.testsRun == 0 or result.skipped:
            raise SystemExit(f"{module} required native coverage missing or failed")


if __name__ == "__main__":
    main()
