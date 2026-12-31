# SPDX-License-Identifier: BSD-3-Clause
"""Render diagnostics only. Producers retain exit status and validate coverage."""

from collections import deque
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from io import StringIO
import os
import re
from pathlib import Path
from typing import Literal


@dataclass(frozen=True)
class Diagnostic:
    title: str
    message: str
    level: Literal["error", "warning", "notice"] = "error"
    file: str | None = None
    line: int | None = None


def _encode(text: str, *, field: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    text = text.replace("##[", "%23%23[")
    if field:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def emit(item: Diagnostic) -> None:
    if item.level not in ("error", "warning", "notice") or not item.message.strip():
        raise ValueError("invalid diagnostic")
    fields: list[str] = []
    if item.title:
        fields.append("title=" + _encode(item.title[:256], field=True))
    if item.file:
        fields.append("file=" + _encode(item.file[:1024], field=True))
    if item.line is not None:
        if not item.file or type(item.line) is not int or item.line < 1:
            raise ValueError("invalid diagnostic location")
        fields.append(f"line={item.line}")
    suffix = " " + ",".join(fields) if fields else ""
    print(f"::{item.level}{suffix}::{_encode(item.message[:2048])}", flush=True)


@dataclass(frozen=True)
class FailureSelection:
    """First identified failure with bounded, inert plain-text context."""

    line_number: int
    identifier: str
    context: tuple[str, ...]


def _context_line(line: str, limit: int = 256) -> str:
    clean = "".join(char if char.isprintable() else "?" for char in line[:limit])
    return clean.replace("::", "%3A%3A").replace("##[", "%23%23[")


def select_failure(
    text: str,
    identify: Callable[[str], str | None],
    *,
    before: int = 2,
    after: int = 2,
) -> FailureSelection | None:
    """Select the earliest recognized line, without interpreting child output.

    `identify` must be a trusted recognizer. Lines longer than 4096 characters
    are not passed to it. Context is bounded, not HTML, and never a verdict.
    """
    if type(text) is not str or len(text) > 32 * 1024 * 1024:
        raise ValueError("invalid diagnostic output")
    if not callable(identify) or any(
        type(v) is not int or not 0 <= v <= 8 for v in (before, after)
    ):
        raise ValueError("invalid diagnostic selection")
    previous: deque[str] = deque(maxlen=before)
    lines = iter(StringIO(text, newline=None))
    for number, raw_line in enumerate(lines, 1):
        line = raw_line.removesuffix("\n")
        identifier = identify(line) if len(line) <= 4096 else None
        if identifier is None:
            previous.append(_context_line(line))
            continue
        if (
            type(identifier) is not str
            or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_:/.[\]-]{0,239}", identifier)
            is None
        ):
            raise ValueError("invalid diagnostic identifier")
        context = [*previous, _context_line(line)]
        for _ in range(after):
            following = next(lines, None)
            if following is None:
                break
            context.append(_context_line(following.removesuffix("\n")))
        return FailureSelection(number, identifier, tuple(context))
    return None


Marker = re.Pattern[str] | Callable[[str], bool]
_SGR = re.compile(r"\x1b\[[0-9;:]*m")


@dataclass(frozen=True)
class ConsoleSelection:
    """Inert diagnostic lines. Priority is the zero-based matching class."""

    priority: int | None
    headline: str | None
    lines: tuple[str, ...]


def _matches(marker: Marker, line: str) -> bool:
    return (
        marker.search(line) is not None
        if isinstance(marker, re.Pattern)
        else marker(line)
    )


def _console_lines(text: str) -> Generator[str, None, None]:
    for raw in StringIO(text, newline=None):
        yield _SGR.sub("", raw.removesuffix("\n"))


def _console_line(line: str) -> str:
    suffix = "… [line truncated in console]" if len(line) > 2000 else ""
    return _context_line(line, 2000) + suffix


def _marker_window(
    text: str, marker: Marker, tail: deque[str]
) -> tuple[str | None, list[str]]:
    """Collect one class, retaining the tail for fallback if it misses."""
    context: list[str] = []
    headline = None
    matches = end = last = 0
    for number, line in enumerate(_console_lines(text), 1):
        if matches < 40 and _matches(marker, line):
            matches += 1
            if headline is None:
                headline = _console_line(line.strip())
            count = min(6, number - last - 1)
            if count:
                context.extend(list(tail)[-count:])
            end = number + 8
        if number <= end:
            context.append(line)
            last = number
        tail.append(line)
        if len(context) >= 160 or (matches == 40 and number == end):
            break
    return headline, context


def failure_context(text: str, markers: tuple[Marker, ...]) -> ConsoleSelection:
    """Use the first matching trusted class and merge nearby line windows.

    Look at whole lines before truncation. Only the first 40 matches in the
    winning class contribute, each with six preceding and eight following lines.
    Caller retains the original log and owns exit status and stream ordering.
    """
    tail: deque[str] = deque(maxlen=40)
    for priority, marker in enumerate(markers):
        tail.clear()
        headline, context = _marker_window(text, marker, tail)
        if headline is not None:
            return ConsoleSelection(
                priority, headline, tuple(map(_console_line, context[:160]))
            )
    if not markers:
        tail.extend(_console_lines(text))
    return ConsoleSelection(None, None, tuple(map(_console_line, tail)))


def success_summaries(text: str, marker: Marker) -> tuple[str, ...]:
    """Return the final twenty matching summaries for a successful command."""
    return tuple(
        deque(
            (
                _console_line(line.strip())
                for line in _console_lines(text)
                if _matches(marker, line)
            ),
            maxlen=20,
        )
    )


def failure_site(error: BaseException, *, allowed_sources: frozenset[str]) -> str:
    """Return only the innermost explicitly approved traceback basename and line.

    This is a bounded diagnostic, not provenance or authorization evidence.
    Full paths and messages are intentionally omitted.
    """
    if type(allowed_sources) is not frozenset or any(
        type(name) is not str
        or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*[.]py", name) is None
        for name in allowed_sources
    ):
        raise ValueError("invalid diagnostic source allowlist")
    trace = error.__traceback__
    site = ""
    count = 0
    while trace is not None:
        count += 1
        if count > 256:
            return ""
        name = Path(trace.tb_frame.f_code.co_filename).name
        if name in allowed_sources:
            site = f" at {name}:{trace.tb_lineno}"
        trace = trace.tb_next
    return site


def error(title: str, message: str) -> None:
    emit(Diagnostic(title, message))


def excerpt(text: str) -> None:
    """Neutralize both Actions syntaxes before displaying bounded child output."""
    if text:
        clean = text[-65536:].replace("::", "%3A%3A").replace("##[", "%23%23[")
        print(clean[-65536:], flush=True)


@contextmanager
def group(title: str) -> Generator[None, None, None]:
    print("::group::" + _encode(title[:256]), flush=True)
    try:
        yield
    finally:
        print("::endgroup::", flush=True)


def append_action_file(key: str, line: str) -> None:
    """Write one trusted producer record, never child output or multiline commands."""
    if key not in {"GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"}:
        raise ValueError("unsupported action file")
    if any(char in line for char in "\r\n\0"):
        raise ValueError(f"Unexpected newline for {key}")
    if key in {"GITHUB_ENV", "GITHUB_OUTPUT"} and (
        "=" not in line or "<<" in line.partition("=")[0]
    ):
        raise ValueError("expected single assignment")
    with Path(os.environ[key]).open("a", encoding="utf-8") as output:
        print(line, file=output)
