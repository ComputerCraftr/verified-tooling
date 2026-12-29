# SPDX-License-Identifier: BSD-3-Clause
"""Classify tracked fixtures and require source-linked Rust include evidence.

This is syntactic inclusion evidence, not proof of macro resolution or test
execution. The caller must authenticate the committed donor and toolchain.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import tomllib
import tempfile
from typing import Any, cast

MANIFEST = "fixture-policy.toml"
_SUFFIXES = {
    "rust": ".rs.fixture",
    "c": ".c.fixture",
    "python": ".py.fixture",
    "isabelle": ".thy.fixture",
}


@dataclass(frozen=True)
class Rule:
    prefix: str
    suffix: str
    language: str
    role: str
    evidence: str


def rules(raw: bytes) -> tuple[Rule, ...]:
    data: dict[str, object] = tomllib.loads(raw.decode("utf-8"))
    if (
        set(data) != {"version", "rule"}
        or type(data["version"]) is not int
        or data["version"] != 1
        or not isinstance(data["rule"], list)
        or not data["rule"]
    ):
        raise ValueError("invalid fixture manifest")
    result: list[Rule] = []
    for raw_item in cast(list[object], data["rule"]):
        if not isinstance(raw_item, dict):
            raise ValueError("invalid fixture rule")
        item = cast(dict[str, object], raw_item)
        if set(item) != {"prefix", "suffix", "language", "role", "evidence"} or any(
            not isinstance(value, str) for value in item.values()
        ):
            raise ValueError("invalid fixture rule")
        rule = Rule(**cast(dict[str, str], item))
        path = PurePosixPath(rule.prefix.removesuffix("/"))
        if (
            not rule.prefix.endswith("/")
            or path.is_absolute()
            or str(path) != rule.prefix[:-1]
            or any(part in (".", "..") for part in path.parts)
            or "\\" in rule.prefix
            or rule.language not in _SUFFIXES
            or rule.suffix != _SUFFIXES[rule.language]
            or rule.role not in {"snippet", "negative"}
            or rule.evidence != "rust-include-str"
        ):
            raise ValueError("invalid fixture classification")
        result.append(rule)
    if len(result) != len(set(result)):
        raise ValueError("duplicate fixture rule")
    return tuple(result)


def classify(paths: set[str], policy: tuple[Rule, ...]) -> dict[str, Rule]:
    result: dict[str, Rule] = {}
    for path in sorted(name for name in paths if name.endswith(".fixture")):
        matches = [
            rule
            for rule in policy
            if path.startswith(rule.prefix) and path.endswith(rule.suffix)
        ]
        if len(matches) != 1:
            raise ValueError(f"fixture must have exactly one classification: {path}")
        result[path] = matches[0]
    if not result:
        raise ValueError("fixture manifest has no tracked fixtures")
    if any(not any(rule == value for value in result.values()) for rule in policy):
        raise ValueError("fixture manifest contains an unused rule")
    return result


def _resolved(owner: str, name: str) -> str:
    if not name or "\\" in name or name.startswith("/"):
        raise ValueError("invalid Rust include path")
    path = posixpath.normpath(posixpath.join(posixpath.dirname(owner), name))
    if path in ("", ".", "..") or path.startswith("../"):
        raise ValueError("Rust include escapes source root")
    return path


def _consumer(raw: object, files: dict[str, bytes]) -> tuple[str, list[str]]:
    if not isinstance(raw, dict):
        raise ValueError("invalid Rust fixture report")
    item = cast(dict[str, Any], raw)
    if (
        set(item)
        != {"schema", "source_path", "source_sha256", "source_bytes", "includes"}
        or item["schema"] != "rust-fixture-includes-v1"
    ):
        raise ValueError("invalid Rust fixture report")
    owner = item["source_path"]
    if not isinstance(owner, str) or owner not in files or not owner.endswith(".rs"):
        raise ValueError("invalid Rust consumer identity")
    if (
        item["source_sha256"] != hashlib.sha256(files[owner]).hexdigest()
        or type(item["source_bytes"]) is not int
        or item["source_bytes"] != len(files[owner])
    ):
        raise ValueError("Rust consumer source identity changed")
    raw_includes: object = item["includes"]
    if not isinstance(raw_includes, list):
        raise ValueError("invalid Rust include facts")
    values = cast(list[object], raw_includes)
    if any(not isinstance(value, str) for value in values):
        raise ValueError("invalid Rust include facts")
    includes = cast(list[str], values)
    if includes != sorted(set(includes)):
        raise ValueError("invalid Rust include facts")
    return owner, includes


def consume(files: dict[str, bytes], reports: list[object]) -> set[str]:
    """Verify report identities and collect syntactic inclusion edges."""
    covered: set[str] = set()
    seen: set[str] = set()
    for raw in reports:
        owner, includes = _consumer(raw, files)
        if owner in seen:
            raise ValueError("invalid Rust consumer identity")
        seen.add(owner)
        covered.update(
            _resolved(owner, value) for value in includes if value.endswith(".fixture")
        )
    if seen != {path for path in files if path.endswith(".rs")}:
        raise ValueError("missing Rust consumer report")
    return covered


def _chunks(files: dict[str, bytes], shape_paths: set[str]) -> list[bytes]:
    chunks: list[bytes] = []
    rows: list[bytes] = []
    size = 0
    for path, raw in sorted(files.items()):
        if path.endswith(".rs"):
            mode = "fixture-includes"
        elif path in shape_paths:
            mode = "fixture-shape"
        else:
            continue
        line = (
            json.dumps(
                {
                    "path": path,
                    "scope": "fixture-policy",
                    "source": raw.decode("utf-8"),
                    "mode": mode,
                },
                ensure_ascii=False,
            ).encode()
            + b"\n"
        )
        if len(line) > 16 * 1024 * 1024:
            raise ValueError("Rust input too large")
        if rows and (len(rows) == 128 or size + len(line) > 24 * 1024 * 1024):
            chunks.append(b"".join(rows))
            rows, size = [], 0
        rows.append(line)
        size += len(line)
    if rows:
        chunks.append(b"".join(rows))
    if not chunks:
        raise ValueError("no Rust consumers")
    return chunks


def _reports(
    files: dict[str, bytes], shape_paths: set[str]
) -> tuple[list[object], list[object]]:
    configured = os.environ.get("CARGO_TARGET_DIR")
    if configured:
        target = Path(configured)
        if (
            not target.is_absolute()
            or target.resolve(strict=True) != target
            or not target.is_dir()
        ):
            raise ValueError("explicit Cargo target must be a canonical directory")
        return _run_reports(files, shape_paths, target)
    with tempfile.TemporaryDirectory(prefix="vt-fixture-target-") as directory:
        return _run_reports(files, shape_paths, Path(directory).resolve())


def _run_reports(
    files: dict[str, bytes], shape_paths: set[str], target: Path
) -> tuple[list[object], list[object]]:
    prefix = (__package__ or "").rpartition(".")[0]
    process = importlib.import_module(
        ".".join(filter(None, (prefix, "process.python_process")))
    )
    donor = Path(__file__).resolve().parents[1]
    manifest = donor / "source_ast/rust_syn/Cargo.toml"
    reports: list[object] = []
    shapes: list[object] = []
    for data in _chunks(files, shape_paths):
        result = process.run(
            [
                "cargo",
                "run",
                "--locked",
                "--quiet",
                "--manifest-path",
                str(manifest),
                "--",
                "--batch-jsonl",
            ],
            input=data,
            capture_output=True,
            check=True,
            timeout=300,
            env={**os.environ, "CARGO_TARGET_DIR": str(target)},
        )
        if len(result.stdout) > 64 * 1024 * 1024:
            raise ValueError("Rust fixture report exceeds limit")
        raw_envelope: object = json.loads(result.stdout)
        if not isinstance(raw_envelope, dict):
            raise ValueError("invalid Rust batch response")
        envelope = cast(dict[str, object], raw_envelope)
        if (
            set(envelope) != {"schema", "records"}
            or envelope["schema"] != "rust-syn-batch-v1"
            or not isinstance(envelope["records"], list)
        ):
            raise ValueError("invalid Rust batch response")
        for raw_item in cast(list[object], envelope["records"]):
            if not isinstance(raw_item, dict):
                raise ValueError("invalid Rust batch record")
            item = cast(dict[str, object], raw_item)
            report = item.get("report")
            if (
                set(item) != {"path", "scope", "mode", "report"}
                or item["scope"] != "fixture-policy"
                or item["mode"] not in ("fixture-includes", "fixture-shape")
                or not isinstance(report, dict)
                or item["path"] != cast(dict[str, object], report).get("source_path")
            ):
                raise ValueError("invalid Rust batch record")
            (reports if item["mode"] == "fixture-includes" else shapes).append(
                cast(dict[str, object], report)
            )
    return reports, shapes


def check_shapes(
    files: dict[str, bytes], selected: dict[str, Rule], reports: list[object]
) -> None:
    expected = {
        path
        for path, rule in selected.items()
        if rule.language == "rust" and rule.role == "snippet"
    }
    seen: set[str] = set()
    for raw in reports:
        if not isinstance(raw, dict):
            raise ValueError("invalid Rust fixture shape")
        item = cast(dict[str, object], raw)
        if (
            set(item)
            != {
                "schema",
                "source_path",
                "source_sha256",
                "source_bytes",
                "parseable",
                "top_level_main",
            }
            or item["schema"] != "rust-fixture-shape-v1"
        ):
            raise ValueError("invalid Rust fixture shape")
        path = item["source_path"]
        if not isinstance(path, str) or path not in expected or path in seen:
            raise ValueError("invalid Rust fixture shape identity")
        seen.add(path)
        if (
            item["source_sha256"] != hashlib.sha256(files[path]).hexdigest()
            or type(item["source_bytes"]) is not int
            or item["source_bytes"] != len(files[path])
            or type(item["parseable"]) is not bool
            or type(item["top_level_main"]) is not bool
        ):
            raise ValueError("Rust fixture shape source mismatch")
        if item["top_level_main"]:
            raise ValueError(
                f"standalone Rust main cannot be hidden as snippet: {path}"
            )
    if seen != expected:
        raise ValueError("missing Rust fixture shape report")


def validate_reports(
    files: dict[str, bytes], reports: list[object], shapes: list[object]
) -> int:
    """Validate report shape and policy; callers must authenticate the producer."""
    if MANIFEST not in files:
        raise ValueError("missing fixture manifest")
    selected = classify(set(files), rules(files[MANIFEST]))
    covered = consume(files, reports)
    missing = sorted(set(selected) - covered)
    if missing:
        raise ValueError(f"fixtures lack Rust inclusion evidence: {missing}")
    check_shapes(files, selected, shapes)
    return len(selected)


def validate(files: dict[str, bytes]) -> int:
    """Run the pinned donor's syn adapter and require classified inclusion edges."""
    selected = classify(set(files), rules(files[MANIFEST]))
    shape_paths = {
        path
        for path, rule in selected.items()
        if rule.language == "rust" and rule.role == "snippet"
    }
    reports, shapes = _reports(files, shape_paths)
    return validate_reports(files, reports, shapes)
