# SPDX-License-Identifier: BSD-3-Clause
"""Compare Cargo's complete per-harness listings with its actual libtest runs.

Cargo progress lines identify harnesses. Captured child output is displayed and
bounded; unsupported or ambiguous formats fail closed. This is execution evidence,
not proof that the test suite itself is complete or adequate.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import os
import re
import tempfile
import time

from .libtest import libtest_inventory

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
reporting = importlib.import_module(
    f"{_prefix}.process.reporting" if _prefix else "process.reporting"
)
OUTPUT_LIMIT = 32 * 1024 * 1024
_HEADER = re.compile(r"^\s*(Running .+ \(.+\)|Doc-tests .+)$")
_RUNNING = re.compile(r"running ([0-9]+) tests?")
_SUMMARY = re.compile(
    r"test result: (ok|FAILED)\. ([0-9]+) passed; ([0-9]+) failed; "
    r"([0-9]+) ignored; ([0-9]+) measured; ([0-9]+) filtered out; "
    r"finished in [0-9]+(?:\.[0-9]+)?s"
)


@dataclass(frozen=True)
class Harness:
    name: str
    lines: tuple[str, ...]


def _sections(output: str) -> tuple[Harness, ...]:
    result: list[Harness] = []
    name: str | None = None
    lines: list[str] = []
    for line in output.splitlines():
        header = _HEADER.fullmatch(line)
        if header:
            if name is not None:
                result.append(Harness(name, tuple(lines)))
            name, lines = header[1], []
        elif name is None:
            if line.lstrip().startswith(
                ("test result:", "running ", "test ")
            ) or line.endswith((": test", ": benchmark")):
                raise ValueError("libtest output without Cargo harness boundary")
        else:
            lines.append(line)
    if name is not None:
        result.append(Harness(name, tuple(lines)))
    if not result or len({item.name for item in result}) != len(result):
        raise ValueError("missing or duplicate Cargo harness")
    return tuple(result)


def _libtest_lines(harness: Harness) -> list[str]:
    """Rustdoc may append one timing line after merged edition 2024 doctests."""
    lines = [line for line in harness.lines if line]
    if (
        harness.name.startswith("Doc-tests ")
        and lines
        and re.fullmatch(
            r"all doctests ran in [0-9]+(?:[.][0-9]+)?s; merged doctests compilation took [0-9]+(?:[.][0-9]+)?s",
            lines[-1],
        )
    ):
        lines.pop()
    return lines


def _inventory(harness: Harness) -> set[str]:
    nonempty = _libtest_lines(harness)
    if not nonempty or not re.fullmatch(r"[0-9]+ tests?, 0 benchmarks?", nonempty[-1]):
        raise ValueError("missing listing totals or unsupported benchmarks")
    return libtest_inventory("\n".join(nonempty))


def _outcomes(lines: list[str], listed: set[str]) -> dict[str, str]:
    cases: dict[str, str] = {}
    for line in lines:
        progress = re.fullmatch(r"test (.+) has been running for over 60 seconds", line)
        if progress:
            if progress[1] not in listed:
                raise ValueError("progress for unknown test")
            continue
        match = re.fullmatch(r"test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)", line)
        if not match:
            raise ValueError("malformed or extra test outcome")
        name, status = match.groups()
        if name not in listed and name.endswith(" - should panic"):
            name = name.removesuffix(" - should panic")
        if name not in listed or name in cases:
            raise ValueError("missing, duplicate or unexpected test name")
        cases[name] = "ignored" if status.startswith("ignored") else status
    return cases


def _results(
    harness: Harness,
    listed: set[str],
    ignored: set[str],
    *,
    allow_empty: bool,
    allow_ignored_only: bool = False,
) -> int:
    lines = _libtest_lines(harness)
    if len(lines) < 2 or not (running := _RUNNING.fullmatch(lines[0])):
        raise ValueError("missing libtest running count")
    summary = _SUMMARY.fullmatch(lines[-1])
    if summary is None:
        raise ValueError("missing or malformed libtest summary")
    cases = _outcomes(lines[1:-1], listed)
    passed = len(listed - ignored)
    if (
        int(running[1]) != len(listed)
        or set(cases) != listed
        or {name for name, status in cases.items() if status == "ignored"} != ignored
        or any(status == "FAILED" for status in cases.values())
        or summary[1] != "ok"
        or tuple(int(summary[i]) for i in range(2, 6)) != (passed, 0, len(ignored), 0)
    ):
        raise ValueError("libtest listing, outcomes and summary disagree")
    if passed == 0 and (
        (listed and not allow_ignored_only) or (not listed and not allow_empty)
    ):
        raise ValueError("selected harness has no passing test")
    return passed


def _verify_selection(filters: tuple[str, ...], passed: set[str], exact: bool) -> None:
    """Check both directions so a runner ignoring its filters cannot pass."""
    if len(set(filters)) != len(filters):
        raise ValueError("duplicate Miri filter")
    covered: set[str] = set()
    for selector in filters:
        matches = {
            name for name in passed if (name == selector if exact else selector in name)
        }
        if not selector or not matches:
            raise ValueError(
                f"Miri filter has no nonignored passing test: {selector!r}"
            )
        covered.update(matches)
    if covered != passed:
        raise ValueError("passing tests outside Miri filters")


def _harness_owner(header: str) -> str:
    """Return the exact Cargo source identity, without the binary path."""
    normalized = header.replace("\\", "/")
    if not normalized.startswith("Running ") or " (" not in normalized:
        return normalized
    return normalized.removeprefix("Running ").rsplit(" (", 1)[0]


def _valid_owner(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and "\\" not in value
        and "\n" not in value
        and "\r" not in value
    )


def _check_required_passing(name: str, passed: int, required: set[str]) -> None:
    if name in required and passed == 0:
        raise ValueError("required harness has no passing test")


def _owner_policy(
    sections: tuple[Harness, ...],
    ignored_only: tuple[str, ...],
    required: tuple[str, ...],
    empty: tuple[str, ...],
) -> dict[str, str]:
    if any(type(items) is not tuple for items in (ignored_only, required, empty)):
        raise ValueError("invalid harness policy")
    if any(not _valid_owner(item) for item in (*ignored_only, *required, *empty)):
        raise ValueError("invalid harness identity")
    if any(len(set(items)) != len(items) for items in (ignored_only, required, empty)):
        raise ValueError("duplicate harness policy")
    if (
        set(ignored_only) & set(required)
        or set(empty) & (set(required) | set(ignored_only))
        or (ignored_only and not required)
    ):
        raise ValueError("ignored-only harness requires a distinct passing owner")
    if any(
        re.fullmatch(
            r"tests/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*[.]rs",
            name,
        )
        is None
        for name in ignored_only
    ):
        raise ValueError("ignored-only policy requires exact integration source")
    if any(
        re.fullmatch(
            r"unittests (?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*[.]rs",
            name,
        )
        is None
        for name in empty
    ):
        raise ValueError("empty policy requires exact binary source")
    bound = set(ignored_only) | set(required) | set(empty)
    mapping: dict[str, str] = {}
    for section in sections:
        owner = _harness_owner(section.name)
        if owner in bound:
            if owner in mapping:
                raise ValueError("ambiguous Cargo harness owner")
            mapping[owner] = section.name
    if set(mapping) != bound:
        raise ValueError("missing bound Cargo harness owner")
    return mapping


def _check_bound_harness(
    name: str,
    all_tests: set[str],
    ignored: set[str],
    empty: set[str],
    ignored_only: set[str],
) -> None:
    if name in empty and all_tests:
        raise ValueError("bound empty harness is not empty")
    if name in ignored_only and (not all_tests or all_tests != ignored):
        raise ValueError("bound ignored-only harness is not entirely ignored")


def validate_workspace(
    listing: str,
    ignored_listing: str,
    run: str,
    exit_code: int,
    *,
    allow_incidental_empty: bool = False,
    required_filters: tuple[str, ...] = (),
    exact: bool = False,
    ignored_only_harnesses: tuple[str, ...] = (),
    required_passing_harnesses: tuple[str, ...] = (),
    incidental_empty_harnesses: tuple[str, ...] = (),
) -> int:
    """Require exact per-harness names, ignored status, counts and passing results."""
    if type(exit_code) is not int or exit_code != 0:
        raise ValueError("Cargo test failed")
    listings, ignored, runs = map(_sections, (listing, ignored_listing, run))
    names = tuple(item.name for item in listings)
    if names != tuple(item.name for item in ignored) or names != tuple(
        item.name for item in runs
    ):
        raise ValueError("Cargo harnesses differ between listing and execution")
    owners = _owner_policy(
        listings,
        ignored_only_harnesses,
        required_passing_harnesses,
        incidental_empty_harnesses,
    )
    empty_names = {owners[owner] for owner in incidental_empty_harnesses}
    ignored_names = {owners[owner] for owner in ignored_only_harnesses}
    required_names = {owners[owner] for owner in required_passing_harnesses}
    total = 0
    passed_names: set[str] = set()
    for listed_section, ignored_section, run_section in zip(
        listings, ignored, runs, strict=True
    ):
        all_tests = _inventory(listed_section)
        ignored_tests = _inventory(ignored_section)
        if not ignored_tests <= all_tests:
            raise ValueError("ignored tests missing from inventory")
        header = run_section.name.replace("\\", "/")
        incidental = allow_incidental_empty and (
            header.startswith("Running unittests src/main.rs (")
            or header.startswith("Running unittests src/bin/")
            or header.startswith("Running tests/")
        )
        _check_bound_harness(
            run_section.name, all_tests, ignored_tests, empty_names, ignored_names
        )
        passed = _results(
            run_section,
            all_tests,
            ignored_tests,
            allow_empty=header.startswith("Doc-tests ")
            or incidental
            or run_section.name in empty_names,
            allow_ignored_only=run_section.name in ignored_names,
        )
        _check_required_passing(run_section.name, passed, required_names)
        total += passed
        passed_names.update(all_tests - ignored_tests)
    if total == 0:
        raise ValueError("workspace selected no passing tests")
    if required_filters:
        _verify_selection(required_filters, passed_names, exact)
    return total


def _cargo_headers(stderr: str) -> list[str]:
    headers: list[str] = []
    for line in stderr.splitlines():
        plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
        stripped = plain.lstrip()
        if stripped.startswith(("Running ", "Doc-tests ")):
            if not _HEADER.fullmatch(plain):
                raise ValueError("unexpected Cargo boundary")
            headers.append(plain)
        elif (
            stripped.startswith(("test result:", "running ", "test "))
            or plain.endswith((": test", ": benchmark"))
            or re.fullmatch(r"[0-9]+ tests?, [0-9]+ benchmarks?", stripped)
        ):
            raise ValueError("unexpected libtest output on stderr")
    if not headers or len(set(headers)) != len(headers):
        raise ValueError("missing or duplicate Cargo boundary")
    return headers


def _terminal(line: str, listing: bool) -> bool:
    if listing:
        return re.fullmatch(r"[0-9]+ tests?, 0 benchmarks?", line) is not None
    return _SUMMARY.fullmatch(line) is not None


def _pair_split(stdout: str, stderr: str, *, listing: bool) -> str:
    if len(stdout) + len(stderr) > OUTPUT_LIMIT:
        raise ValueError("oversized Cargo output")
    headers = _cargo_headers(stderr)
    blocks: list[list[str]] = []
    pending: list[str] = []
    for line in stdout.splitlines():
        if line.lstrip().startswith(("Running ", "Doc-tests ")):
            raise ValueError("Cargo boundary on libtest stdout")
        if not line and not pending:
            continue
        if line.startswith("all doctests ran in ") and not pending:
            if not blocks or not headers[len(blocks) - 1].lstrip().startswith(
                "Doc-tests "
            ):
                raise ValueError("unexpected doctest footer")
            blocks[-1].append(line)
            continue
        pending.append(line)
        if _terminal(line, listing):
            if len(blocks) >= len(headers):
                raise ValueError("extra libtest harness")
            blocks.append(pending)
            pending = []
    if any(line for line in pending) or len(blocks) != len(headers):
        raise ValueError("missing or extra libtest harness")
    return "\n".join(
        "\n".join([header, *block])
        for header, block in zip(headers, blocks, strict=True)
    )


def validate_workspace_split(
    listing: tuple[str, str],
    ignored_listing: tuple[str, str],
    run: tuple[str, str],
    exit_code: int,
    *,
    allow_incidental_empty: bool = False,
    required_filters: tuple[str, ...] = (),
    exact: bool = False,
    ignored_only_harnesses: tuple[str, ...] = (),
    required_passing_harnesses: tuple[str, ...] = (),
    incidental_empty_harnesses: tuple[str, ...] = (),
) -> int:
    """Bind ordered stderr Cargo boundaries to stdout libtest sections."""
    a = _pair_split(*listing, listing=True)
    b = _pair_split(*ignored_listing, listing=True)
    c = _pair_split(*run, listing=False)
    return validate_workspace(
        a,
        b,
        c,
        exit_code,
        allow_incidental_empty=allow_incidental_empty,
        required_filters=required_filters,
        exact=exact,
        ignored_only_harnesses=ignored_only_harnesses,
        required_passing_harnesses=required_passing_harnesses,
        incidental_empty_harnesses=incidental_empty_harnesses,
    )


def _command(command: list[str]) -> tuple[list[str], list[str]]:
    if command[:2] == ["cargo", "test"]:
        start = 2
    elif command[:3] == ["cargo", "miri", "test"]:
        start = 3
    else:
        raise ValueError("expected Cargo or Cargo Miri test")
    if "--" in command:
        split = command.index("--")
        if split < start or "--" in command[split + 1 :]:
            raise ValueError("invalid Cargo arguments")
        cargo, arguments = command[:split], command[split + 1 :]
    else:
        cargo, arguments = command[:], []
    if any(
        arg in ("--list", "--ignored", "--include-ignored", "--quiet", "-q")
        or arg.startswith(("--format", "--report-time", "--skip"))
        for arg in arguments
    ) or any(arg in ("--quiet", "-q", "--no-run") for arg in cargo):
        raise ValueError("unsupported Cargo/libtest output mode")
    return cargo, [arg for arg in arguments if arg != "--nocapture"]


def _miri_filters(arguments: list[str]) -> tuple[tuple[str, ...], bool]:
    """Extract libtest selectors without mistaking an option value for one."""
    filters: list[str] = []
    exact = False
    index = 0
    while index < len(arguments):
        arg = arguments[index]
        if arg == "--exact":
            exact = True
        elif arg == "--test-threads":
            index += 1
            if index == len(arguments) or not arguments[index].isdigit():
                raise ValueError("invalid libtest thread count")
        elif arg.startswith("--test-threads="):
            if not arg.partition("=")[2].isdigit():
                raise ValueError("invalid libtest thread count")
        elif not arg or arg.startswith("-"):
            raise ValueError(f"unsupported Miri libtest argument: {arg!r}")
        else:
            filters.append(arg)
        index += 1
    return tuple(filters), exact


def _capture(command: list[str], timeout: int) -> tuple[str, int]:
    with tempfile.TemporaryFile() as output:
        env = os.environ | {"CARGO_TERM_COLOR": "never", "NO_COLOR": "1"}
        try:
            result = process.run(
                command, stdout=output, stderr=process.STDOUT, env=env, timeout=timeout
            )
        except BaseException:
            output.seek(0, os.SEEK_END)
            output.seek(max(0, output.tell() - 65536))
            reporting.excerpt(output.read().decode("utf-8", errors="replace"))
            raise
        output.seek(0)
        raw: bytes = output.read(OUTPUT_LIMIT + 1)
    if len(raw) > OUTPUT_LIMIT:
        reporting.excerpt(raw[:OUTPUT_LIMIT].decode("utf-8", errors="replace"))
        raise ValueError("Cargo test output exceeds limit")
    try:
        return raw.decode("utf-8"), result.returncode
    except UnicodeDecodeError:
        reporting.excerpt(raw.decode("utf-8", errors="replace"))
        raise


def capture_workspace_streams(command: list[str], timeout: int) -> tuple[str, str, int]:
    """Capture Cargo output separately while preserving bounded diagnostics."""
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        env = os.environ | {"CARGO_TERM_COLOR": "never", "NO_COLOR": "1"}
        try:
            result = process.run(
                command, stdout=stdout, stderr=stderr, env=env, timeout=timeout
            )
        except BaseException:
            for stream in (stdout, stderr):
                stream.seek(0, os.SEEK_END)
                stream.seek(max(0, stream.tell() - 65536))
                reporting.excerpt(stream.read().decode("utf-8", errors="replace"))
            raise
        stdout.seek(0)
        stderr.seek(0)
        a, b = stdout.read(OUTPUT_LIMIT + 1), stderr.read(OUTPUT_LIMIT + 1)
    if len(a) + len(b) > OUTPUT_LIMIT:
        reporting.excerpt((a + b)[:OUTPUT_LIMIT].decode("utf-8", errors="replace"))
        raise ValueError("Cargo test output exceeds limit")
    try:
        return a.decode("utf-8"), b.decode("utf-8"), result.returncode
    except UnicodeDecodeError:
        reporting.excerpt((a + b).decode("utf-8", errors="replace"))
        raise


def _phase_separate(
    name: str, command: list[str], timeout: int
) -> tuple[str, str, int]:
    started = time.monotonic()
    print(f"Cargo {name} started (limit {timeout}s)", flush=True)
    try:
        return capture_workspace_streams(command, timeout)
    finally:
        print(f"Cargo {name} elapsed {time.monotonic() - started:.3f}s", flush=True)


def _phase(name: str, command: list[str], timeout: int) -> tuple[str, int]:
    started = time.monotonic()
    print(f"Cargo {name} started (limit {timeout}s)", flush=True)
    try:
        return _capture(command, timeout)
    finally:
        print(f"Cargo {name} elapsed {time.monotonic() - started:.3f}s", flush=True)


def _failure_summary(phase: str, code: int, output: str) -> str:
    """Keep the phase and first test identifier even if the log tail rolls over."""
    summary = f"Cargo test {phase} failed: {code}"
    for line in output.splitlines():
        match = re.fullmatch(r"test ([A-Za-z0-9_:]{1,240}) \.\.\. FAILED", line)
        if match:
            return f"{summary} (test {match[1]})"
    return summary


def _compile_workspace(cargo: list[str], timeout: int) -> None:
    if (
        cargo[:2] != ["cargo", "test"]
        or "--workspace" not in cargo
        or "--doc" in cargo
        or type(timeout) is not int
        or timeout <= 0
    ):
        raise ValueError("invalid workspace compilation request")
    log, status = _phase("test compilation", [*cargo, "--no-run"], timeout)
    if status:
        reporting.excerpt(log)
        raise ValueError(_failure_summary("compilation", status, log))


def run_workspace(
    command: list[str],
    *,
    timeout: int = 900,
    compile_timeout: int | None = None,
    ignored_only_harnesses: tuple[str, ...] = (),
    required_passing_harnesses: tuple[str, ...] = (),
    incidental_empty_harnesses: tuple[str, ...] = (),
    split_streams: bool = False,
) -> int:
    """Optionally compile first. Only executed and verified tests count."""
    if type(split_streams) is not bool:
        raise ValueError("invalid split-stream mode")
    cargo, arguments = _command(command)
    filters, exact = (
        _miri_filters(arguments)
        if cargo[:3] == ["cargo", "miri", "test"]
        else ((), False)
    )
    if compile_timeout is not None:
        _compile_workspace(cargo, compile_timeout)
    outputs: list[str] = []
    split_outputs: list[tuple[str, str]] = []
    codes: list[int] = []
    for name, extra in (
        ("listing", ["--list"]),
        ("ignored listing", ["--ignored", "--list"]),
        ("execution", []),
    ):
        args = [*cargo, "--", *arguments, *extra]
        if split_streams:
            text, errors, code = _phase_separate(name, args, timeout)
            split_outputs.append((text, errors))
        else:
            text, code = _phase(name, args, timeout)
            errors = ""
        outputs.append(text)
        codes.append(code)
        if code != 0:
            reporting.excerpt(text)
            if errors:
                reporting.excerpt(errors)
            raise ValueError(_failure_summary(name, code, text))
    incidental = "--workspace" in cargo and not any(
        arg in ("--lib", "--bins", "--bin", "--tests", "--test")
        or arg.startswith(("--bin=", "--test="))
        for arg in cargo
    )
    try:
        if split_streams:
            outputs = [
                _pair_split(*streams, listing=index < 2)
                for index, streams in enumerate(split_outputs)
            ]
        count = validate_workspace(
            outputs[0],
            outputs[1],
            outputs[2],
            codes[-1],
            allow_incidental_empty=incidental,
            required_filters=filters,
            exact=exact,
            ignored_only_harnesses=ignored_only_harnesses,
            required_passing_harnesses=required_passing_harnesses,
            incidental_empty_harnesses=incidental_empty_harnesses,
        )
    except ValueError:
        for text in outputs:
            reporting.excerpt(text)
        for _, errors in split_outputs:
            reporting.excerpt(errors)
        raise
    digest = hashlib.sha256(outputs[0].encode("utf-8")).hexdigest()
    print(
        f"Verified {count} passing tests; harness inventory sha256={digest}", flush=True
    )
    return count


def cargo_harness(stdout: str, stderr: str, returncode: int) -> str:
    """Join exactly one Cargo boundary to libtest stdout, retaining split diagnostics."""
    if type(returncode) is not int or returncode != 0:
        raise RuntimeError(f"Cargo command failed with exit {returncode}")
    if len(stdout) + len(stderr) > OUTPUT_LIMIT:
        raise ValueError("oversized Cargo output")
    headers = _cargo_headers(stderr)
    if (
        len(headers) != 1
        or not headers[0].lstrip().startswith("Running ")
        or any(
            line.lstrip().startswith(("Running ", "Doc-tests "))
            for line in stdout.splitlines()
        )
    ):
        raise ValueError("expected exactly one Cargo harness")
    return headers[0] + "\n" + stdout


def verify_binary(
    stdout: str,
    returncode: int,
    expected: frozenset[str],
    *,
    ignored: frozenset[str] = frozenset(),
) -> int:
    """Check a built binary's stdout against its independently selected case names."""
    if type(returncode) is not int or returncode != 0:
        raise RuntimeError(f"test binary failed with exit {returncode}")
    if (
        not expected
        or not ignored < expected
        or any(not name for name in expected)
        or len(stdout) > OUTPUT_LIMIT
    ):
        raise ValueError("invalid selected binary tests or output size")
    return _results(
        Harness("", tuple(stdout.splitlines())),
        set(expected),
        set(ignored),
        allow_empty=False,
    )
