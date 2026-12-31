# SPDX-License-Identifier: BSD-3-Clause
"""Match successful Cargo artifact events to the selected workspace targets."""

from __future__ import annotations
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
from typing import cast


def _obj(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("missing Cargo object")
    return cast(dict[str, object], value)


def _items(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("missing Cargo list")
    return cast(list[object], value)


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("missing Cargo identity")
    return value


@dataclass(frozen=True, order=True)
class Target:
    package: str
    name: str
    kind: tuple[str, ...]
    source: str
    documented: bool = field(default=False, compare=False)


def _identity(package: str, target: dict[str, object]) -> Target:
    kinds = tuple(_text(item) for item in _items(target.get("kind")))
    path = Path(_text(target.get("src_path")))
    if not kinds or not path.is_absolute() or not path.is_file():
        raise ValueError("invalid Cargo target")
    return Target(
        package,
        _text(target.get("name")),
        kinds,
        str(path.resolve()),
        target.get("doc") is True,
    )


def targets(package: dict[str, object]) -> dict[Target, bool]:
    """Map targets to whether they are unconditional for default features."""
    result: dict[Target, bool] = {}
    for value in _items(package.get("targets")):
        item = _obj(value)
        identity = _identity(_text(package.get("id")), item)
        if identity in result:
            raise ValueError("duplicate Cargo target")
        required = _items(item.get("required-features", []))
        result[identity] = not required
    if not result:
        raise ValueError("empty package targets")
    return result


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate Cargo event key")
    return obj


_RUSTUP_STATUS = re.compile(
    r"\s*(?:stable|beta|nightly)(?:-[A-Za-z0-9_.-]+)?\s+"
    r"(?:installed|unchanged|updated)\s+-\s+.+"
)


def _finite(token: str) -> float:
    number = float(token)
    if not math.isfinite(number):
        raise ValueError("non-finite Cargo number")
    return number


def _messages(
    output: str, *, blanks: bool = False, allow_rustup_status: bool = False
) -> Iterator[dict[str, object]]:
    # Only LF frames an event. Unicode line separators are legal string data.
    for number, raw in enumerate(output.removesuffix("\n").split("\n"), 1):
        line = raw.removesuffix("\r")
        if blanks and not line.strip():
            continue
        if allow_rustup_status and _RUSTUP_STATUS.fullmatch(line):
            continue
        try:
            yield _obj(
                json.loads(
                    line,
                    object_pairs_hook=_unique,
                    parse_float=_finite,
                    parse_constant=_finite,
                )
            )
        except json.JSONDecodeError as error:
            preview = line if len(line) <= 200 else line[:197] + "..."
            raise ValueError(f"line {number} was not JSON: {preview!r}") from error
        except (ValueError, RecursionError) as error:
            raise ValueError(f"line {number}: {error}") from error


def parse_messages(
    output: str, *, allow_rustup_status: bool = False
) -> list[dict[str, object]]:
    """Read Cargo objects without asserting command or workspace success."""
    return list(_messages(output, blanks=True, allow_rustup_status=allow_rustup_status))


def rendered_diagnostics(messages: Iterable[dict[str, object]]) -> Iterable[str]:
    """Yield rendered compiler messages in stream order."""
    for event in messages:
        message = event.get("message")
        if isinstance(message, dict):
            rendered = cast(dict[str, object], message).get("rendered")
            if isinstance(rendered, str):
                yield rendered


def _artifact(event: dict[str, object]) -> Target:
    outputs = _items(event.get("filenames"))
    if not outputs or not isinstance(event.get("fresh"), bool):
        raise ValueError("missing Cargo artifact output")
    for output in outputs:
        path = Path(_text(output))
        if not path.is_absolute() or not path.is_file():
            raise ValueError("Cargo artifact absent")
    return _identity(_text(event.get("package_id")), _obj(event.get("target")))


def _record(
    event: dict[str, object],
    packages: set[str],
    expected: dict[Target, bool],
    seen: set[Target],
) -> None:
    if _text(event.get("package_id")) not in packages:
        return
    key = _artifact(event)
    if key not in expected:
        raise ValueError("unexpected workspace target")
    seen.add(key)


def verify(output: str, expected: dict[Target, bool], *, all_features: bool) -> str:
    return _verify(_messages(output), expected, all_features=all_features)


def _verify(
    events: Iterable[dict[str, object]],
    expected: dict[Target, bool],
    *,
    all_features: bool,
) -> str:
    required = {key for key, default in expected.items() if default or all_features}
    if not required:
        raise ValueError("empty Cargo plan")
    packages = {key.package for key in expected}
    seen: set[Target] = set()
    finished = False
    for event in events:
        if finished:
            raise ValueError("event after Cargo completion")
        reason = event.get("reason")
        if reason == "compiler-artifact":
            _record(event, packages, expected, seen)
        elif reason == "build-finished":
            if event.get("success") is not True:
                raise ValueError("Cargo failure")
            finished = True
        elif reason == "compiler-message":
            message = _obj(event.get("message"))
            if message.get("level") == "error":
                raise ValueError(str(message.get("rendered")))
        elif reason != "build-script-executed":
            raise ValueError("unknown Cargo event")
    if not finished or not required <= seen:
        raise ValueError(
            f"missing Cargo completion or artifacts: {sorted(required - seen)}"
        )
    digest = hashlib.sha256(repr(sorted(seen)).encode()).hexdigest()
    return f"Verified {len(seen)} Cargo targets, inventory sha256={digest}"


def selected_executable(
    output: str, expected: dict[Target, bool], selected: Target
) -> Path:
    """Select exactly one non-fresh executable from a verified Cargo stream."""
    if selected not in expected or selected.kind != ("bin",):
        raise ValueError("selected target is not in binary plan")
    events = list(_messages(output))
    _verify(events, expected, all_features=False)
    matches: list[Path] = []
    for event in events:
        if (
            event.get("reason") != "compiler-artifact"
            or event.get("package_id") != selected.package
        ):
            continue
        if _identity(selected.package, _obj(event.get("target"))) != selected:
            continue
        if event.get("fresh") is not False:
            raise ValueError("fresh Cargo artifact lacks this build observation")
        executable = event.get("executable")
        if not isinstance(executable, str) or executable not in _items(
            event.get("filenames")
        ):
            raise ValueError("selected executable absent from artifact")
        matches.append(Path(executable))
    if len(matches) != 1:
        raise ValueError("missing or duplicate selected executable")
    return matches[0]
