# SPDX-License-Identifier: BSD-3-Clause
"""Render diagnostics only. Producers retain exit status and validate coverage."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import os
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
