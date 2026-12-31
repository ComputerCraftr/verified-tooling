# SPDX-License-Identifier: BSD-3-Clause
"""Capture separate text streams after supervised group retirement."""

from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
import math
from pathlib import Path
import tempfile
import time
from typing import BinaryIO

from . import process_group


@dataclass(frozen=True)
class TextResult:
    returncode: int
    stdout: str | None
    stderr: str | None
    duration: float


class CaptureTimeout(TimeoutError):
    """A timed-out group was retired. Its partial output is available."""

    def __init__(self, stdout: str | None, stderr: str | None, duration: float) -> None:
        super().__init__("supervised child timed out")
        self.stdout = stdout
        self.stderr = stderr
        self.duration = duration


def _text(stream: BinaryIO | None) -> str | None:
    if stream is None:
        return None
    stream.seek(0)
    return (
        stream.read()
        .decode("utf-8", errors="replace")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )


def run_text(
    command: tuple[str, ...],
    *,
    cwd: Path | None,
    env: Mapping[str, str] | None,
    timeout: float,
    cleanup_seconds: float,
    capture_output: bool,
) -> TextResult:
    """Run without checking status. Use capture only for size-bounded output.

    Inherited streams yield None. Interruption and uncertain retirement propagate
    unchanged. Duration includes group cleanup and excludes decoding.
    """
    for value in (timeout, cleanup_seconds):
        if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
            raise ValueError("timeout and cleanup must be finite and positive")
    with ExitStack() as stack:
        out = stack.enter_context(tempfile.TemporaryFile()) if capture_output else None
        err = stack.enter_context(tempfile.TemporaryFile()) if capture_output else None
        started = time.monotonic()
        try:
            code = process_group.run_group(
                command,
                cwd=cwd,
                env=env,
                timeout=timeout,
                cleanup_seconds=cleanup_seconds,
                stdout=out.fileno() if out is not None else None,
                stderr=err.fileno() if err is not None else None,
            )
        except TimeoutError as exc:
            duration = time.monotonic() - started
            raise CaptureTimeout(_text(out), _text(err), duration) from exc
        duration = time.monotonic() - started
        return TextResult(code, _text(out), _text(err), duration)
