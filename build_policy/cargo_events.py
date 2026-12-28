# SPDX-License-Identifier: BSD-3-Clause
"""Match successful Cargo artifact events to the selected workspace targets."""

from __future__ import annotations
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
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
    required = {key for key, default in expected.items() if default or all_features}
    if not required:
        raise ValueError("empty Cargo plan")
    packages = {key.package for key in expected}
    seen: set[Target] = set()
    finished = False
    for line in output.splitlines():
        if finished:
            raise ValueError("event after Cargo completion")
        event = _obj(json.loads(line, object_pairs_hook=_unique))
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
    verify(output, expected, all_features=False)
    matches: list[Path] = []
    for line in output.splitlines():
        event = _obj(json.loads(line, object_pairs_hook=_unique))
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
