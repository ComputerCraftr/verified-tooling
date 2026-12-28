# SPDX-License-Identifier: BSD-3-Clause
"""Stable libtest output and disjoint Cargo selection checks.

Adapted from ASimpleLife .github/scripts/ci.py at 7779a8cf (BSD-3-Clause).
Listing tests is not a passing execution. Require a positive summary per filter.
"""

from collections.abc import Callable
import re


def passing_libtest_summary(line: str) -> bool:
    """Parse the stable libtest summary; stable Rust has no JSON test stream."""
    match = re.fullmatch(
        r"test result: (ok|FAILED)\. ([0-9]+) passed; ([0-9]+) failed; "
        r"([0-9]+) ignored; ([0-9]+) measured; ([0-9]+) filtered out; "
        r"finished in [0-9]+(?:\.[0-9]+)?s",
        line.rstrip("\r\n"),
    )
    if match is None:
        raise ValueError("malformed libtest summary")
    return match[1] == "ok" and int(match[2]) > 0 and int(match[3]) == 0


def libtest_inventory(listing: str) -> set[str]:
    """Require one complete stable libtest listing and consistent counts."""
    tests: set[str] = set()
    benchmarks: set[str] = set()
    totals: tuple[int, int] | None = None
    for line in listing.splitlines():
        if not line:
            continue
        if totals is not None:
            raise ValueError("unexpected output after libtest totals")
        if line.endswith(": test") or line.endswith(": benchmark"):
            name, kind = line.rsplit(": ", 1)
            if not name or name in tests or name in benchmarks:
                raise ValueError("empty or duplicate libtest name")
            (tests if kind == "test" else benchmarks).add(name)
        elif match := re.fullmatch(r"([0-9]+) tests?, ([0-9]+) benchmarks?", line):
            totals = (int(match[1]), int(match[2]))
        else:
            raise ValueError("malformed libtest listing")
    if totals != (len(tests), len(benchmarks)):
        raise ValueError("missing or inconsistent libtest totals")
    return tests


def selected_cases(plan: list[list[str]], inventory: set[str]) -> set[str]:
    """Resolve the positive libtest substring filters in one build configuration."""
    selected: set[str] = set()
    for command in plan:
        selector = command[command.index("--") - 1]
        matches = {case for case in inventory if selector in case}
        if not matches:
            raise ValueError(f"No library tests match {selector}")
        overlap = selected & matches
        if overlap:
            raise ValueError(
                f"Repeated library tests for {selector}: {sorted(overlap)}"
            )
        selected.update(matches)
    if not selected:
        raise ValueError("Empty focused library test plan")
    return selected


def verify_focused_plan(plan: list[list[str]], *, capture: Callable[..., str]) -> None:
    # Cargo lists this runner's compiled tests, including target-dependent cfg.
    # Each actual invocation must also report a passing test, even if some
    # discovered names are ignored on this platform.
    if not plan:
        raise ValueError("empty Cargo plan")
    for command in plan:
        split = command.index("--")
        if (
            command[:2] != ["cargo", "test"]
            or not {"--locked", "--lib"}.issubset(command[: split - 1])
            or not command[split - 1]
            or command[split - 1].startswith("-")
            or command[split + 1 :] not in ([], ["--nocapture"])
        ):
            raise ValueError("expected a single positive Cargo library filter")
    builds = {tuple(command[: command.index("--") - 1]) for command in plan}
    if len(builds) != 1:
        raise ValueError("Expected one build configuration per focused job")
    listing = capture([*builds.pop(), "--", "--list"], text=True)
    inventory = libtest_inventory(listing)
    cases = selected_cases(plan, inventory)
    print(
        f"Selected {len(cases)} distinct library tests from {len(inventory)}",
        flush=True,
    )
