# SPDX-License-Identifier: BSD-3-Clause
"""Explicit clang-tidy quality plan and source-bound result."""

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import cast

from .clang_tidy import check_snapshot


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("clang plan must be an object")
    return cast(dict[str, object], value)


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("clang plan selection must be a list")
    values = cast(list[object], value)
    if any(not isinstance(item, str) for item in values):
        raise ValueError("invalid clang plan selection")
    return tuple(cast(list[str], values))


def run(
    root: Path, revision: str, links: frozenset[str], plan: Path, expected_sha256: str
) -> dict[str, object]:
    """Check one explicit external plan; retain its exact digest in the receipt."""
    if (
        not plan.is_absolute()
        or plan.resolve(strict=True) != plan
        or plan.is_relative_to(root)
        or not plan.is_file()
        or plan.stat().st_size > 1024 * 1024
    ):
        raise ValueError("invalid external clang plan")
    data = plan.read_bytes()
    if len(data) > 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("clang plan differs from independent authority")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate clang plan field")
        return result

    obj = _object(json.loads(data, object_pairs_hook=unique))
    fields = {
        "revision",
        "selection_sha256",
        "compile_database_sha256",
        "compiler_sha256",
        "tidy_sha256",
        "preset_sha256",
        "translation_units",
        "headers",
        "compile_database",
        "clang",
        "clang_tidy",
        "compiler_version",
        "tidy_version",
        "target",
        "external_dependencies",
    }
    if set(obj) != fields:
        raise ValueError("missing or unexpected clang plan field")
    names = (
        "revision",
        "selection_sha256",
        "compile_database_sha256",
        "compiler_sha256",
        "tidy_sha256",
        "preset_sha256",
        "compile_database",
        "clang",
        "clang_tidy",
        "compiler_version",
        "tidy_version",
        "target",
    )
    if any(not isinstance(obj[name], str) or not obj[name] for name in names):
        raise ValueError("invalid clang plan tool or target")
    if obj["revision"] != revision:
        raise ValueError("clang plan source commit differs")
    external = _object(obj["external_dependencies"])
    if any(not isinstance(value, str) for value in external.values()):
        raise ValueError("invalid external dependency digest")
    receipt = check_snapshot(
        root,
        revision=revision,
        excluded_gitlinks=links,
        translation_units=_strings(obj["translation_units"]),
        headers=_strings(obj["headers"]),
        compile_database=Path(cast(str, obj["compile_database"])),
        expected_database_sha256=cast(str, obj["compile_database_sha256"]),
        expected_selection_sha256=cast(str, obj["selection_sha256"]),
        expected_compiler_sha256=cast(str, obj["compiler_sha256"]),
        expected_tidy_sha256=cast(str, obj["tidy_sha256"]),
        expected_preset_sha256=cast(str, obj["preset_sha256"]),
        clang=Path(cast(str, obj["clang"])),
        clang_tidy=Path(cast(str, obj["clang_tidy"])),
        compiler_version=cast(str, obj["compiler_version"]),
        tidy_version=cast(str, obj["tidy_version"]),
        target=cast(str, obj["target"]),
        external_dependencies={
            Path(key): cast(str, value) for key, value in external.items()
        },
    )
    if plan.resolve(strict=True) != plan or plan.read_bytes() != data:
        raise ValueError("clang plan changed during checking")
    return {"plan_sha256": hashlib.sha256(data).hexdigest(), **asdict(receipt)}
