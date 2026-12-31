# SPDX-License-Identifier: BSD-3-Clause
"""Execute an operator-selected, exact set of Cargo libtest cases offline."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import re
import subprocess
import time
import tempfile
import tomllib
from typing import cast

_prefix = (__package__ or "").rpartition(".")[0]
_workspace = importlib.import_module(
    f"{_prefix}.ci_plan.workspace" if _prefix else "ci_plan.workspace"
)
_libtest = importlib.import_module(
    f"{_prefix}.ci_plan.libtest" if _prefix else "ci_plan.libtest"
)
_LIMIT = 1024 * 1024


def _selection(
    root: Path, selection: dict[str, object]
) -> tuple[dict[str, list[str]], dict[str, str]]:
    if set(selection) != {
        "jobs",
        "timeout",
        "selectors",
        "features",
        "lock_sha256",
        "rust",
        "cargo",
        "rustc",
        "cargo_home",
    }:
        raise ValueError("unexpected Cargo selection")
    validate_options(selection)
    lock = selection["lock_sha256"]
    if hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest() != lock:
        raise ValueError("Cargo.lock digest mismatch")
    paths: dict[str, str] = {}
    for key in ("cargo", "rustc", "cargo_home"):
        value = selection[key]
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ValueError(f"{key} must be an absolute path")
        path = Path(value).resolve(strict=True)
        if (key == "cargo_home" and not path.is_dir()) or (
            key != "cargo_home" and not path.is_file()
        ):
            raise ValueError(f"invalid {key}")
        paths[key] = str(path)
    if any(
        (Path(paths["cargo_home"]) / name).exists()
        for name in ("credentials", "credentials.toml")
    ):
        raise ValueError("Cargo home must not contain credentials")
    return _targets(root, selection["selectors"]), paths


def _targets(root: Path, raw: object) -> dict[str, list[str]]:
    if not isinstance(raw, dict):
        raise ValueError("invalid target selection")
    raw = cast(dict[object, object], raw)
    if not raw or len(raw) > 32:
        raise ValueError("invalid target selection")
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    targets = {item["name"] for item in manifest.get("test", [])}
    selectors: dict[str, list[str]] = {}
    for target, names in raw.items():
        if (
            not isinstance(target, str)
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", target)
            or (target != "lib" and target not in targets)
        ):
            raise ValueError("unknown test target")
        if not isinstance(names, list):
            raise ValueError("empty or oversized test selection")
        names = cast(list[object], names)
        if not names or len(names) > 256:
            raise ValueError("empty or oversized test selection")
        if any(
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*", name)
            for name in names
        ):
            raise ValueError("invalid exact test name")
        typed = cast(list[str], names)
        if len(set(typed)) != len(typed):
            raise ValueError("duplicate test name")
        selectors[target] = typed
    return selectors


def _capture(
    argv: list[str], root: Path, scratch: Path, env: dict[str, str], deadline: float
) -> tuple[str, str, int]:
    with (
        tempfile.TemporaryFile(dir=scratch) as out,
        tempfile.TemporaryFile(dir=scratch) as err,
    ):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Cargo execution budget exhausted")
        result = subprocess.run(
            argv,
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            timeout=remaining,
            check=False,
        )
        if out.tell() > _LIMIT or err.tell() > _LIMIT:
            raise ValueError("Cargo output exceeds limit")
        out.seek(0)
        err.seek(0)
        return out.read().decode("utf-8"), err.read().decode("utf-8"), result.returncode


def run(root: Path, scratch: Path, selection: dict[str, object]) -> bytes:
    """Run each exact case after listing it; callers authenticate source and scratch."""
    root = root.resolve(strict=True)
    scratch = scratch.resolve(strict=True)
    if (
        not scratch.is_dir()
        or scratch == root
        or root in scratch.parents
        or scratch in root.parents
    ):
        raise ValueError("scratch must be separate from source")
    selectors, paths = _selection(root, selection)
    deadline = time.monotonic() + cast(int, selection["timeout"])
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch),
        "CARGO_HOME": paths["cargo_home"],
        "CARGO_TARGET_DIR": str(scratch / "target"),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_TERM_COLOR": "never",
        "RUSTC": paths["rustc"],
        "LC_ALL": "C",
    }
    for tool, prefix in (("cargo", "cargo"), ("rustc", "rustc")):
        stdout, _, status = _capture(
            [paths[tool], "--version"], root, scratch, env, deadline
        )
        version = cast(str, selection["rust"])
        if status or not re.fullmatch(
            re.escape(prefix + " " + version) + r"(?: \([^\n]*\))?\n", stdout
        ):
            raise ValueError(f"unexpected {tool} version")
    records: list[dict[str, object]] = []
    for target, names in selectors.items():
        for name in names:
            base = [
                paths["cargo"],
                "test",
                "--locked",
                "--offline",
                "-j",
                str(selection["jobs"]),
            ]
            features = cast(list[str], selection["features"])
            if features:
                base.extend(["--features", ",".join(features)])
            base.extend(["--lib"] if target == "lib" else ["--test", target])
            base.extend([name, "--", "--exact"])
            listing = _capture([*base, "--list"], root, scratch, env, deadline)
            execution = _capture(base, root, scratch, env, deadline)
            records.append(
                {
                    "target": target,
                    "name": name,
                    "listing": listing,
                    "execution": execution,
                }
            )
    result = json.dumps(
        {"selection": selection, "records": records},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    validate(root, selection, result)
    return result


def validate(root: Path, selection: dict[str, object], output: bytes) -> None:
    """Reject missing, duplicate, skipped, ignored, or extra selected executions."""
    selectors, _ = _selection(root.resolve(strict=True), selection)
    if len(output) > 16 * _LIMIT:
        raise ValueError("oversized receipt")
    raw_data: object = json.loads(output)
    if not isinstance(raw_data, dict):
        raise ValueError("receipt selection mismatch")
    data = cast(dict[str, object], raw_data)
    if set(data) != {"selection", "records"} or data["selection"] != selection:
        raise ValueError("receipt selection mismatch")
    expected = [(target, name) for target, names in selectors.items() for name in names]
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    owners = {item["name"]: item["path"] for item in manifest.get("test", [])}
    owners["lib"] = "unittests " + manifest.get("lib", {}).get("path", "src/lib.rs")
    records = data["records"]
    if not isinstance(records, list):
        raise ValueError("missing or extra execution")
    records = cast(list[object], records)
    if len(records) != len(expected):
        raise ValueError("missing or extra execution")
    for record, (target, name) in zip(records, expected, strict=True):
        if not isinstance(record, dict):
            raise ValueError("wrong or duplicate execution")
        record = cast(dict[str, object], record)
        if set(record) != {"target", "name", "listing", "execution"} or (
            record["target"],
            record["name"],
        ) != (target, name):
            raise ValueError("wrong or duplicate execution")
        _pair(record, owners[target], name)


def _pair(record: dict[str, object], owner: str, name: str) -> None:
    headers: list[str] = []
    outputs: dict[str, tuple[str, str, int]] = {}
    for key in ("listing", "execution"):
        value = record[key]
        if not isinstance(value, list):
            raise ValueError("malformed Cargo receipt")
        value = cast(list[object], value)
        if (
            len(value) != 3
            or not isinstance(value[0], str)
            or not isinstance(value[1], str)
            or type(value[2]) is not int
        ):
            raise ValueError("malformed Cargo receipt")
        stdout, stderr, status = value[0], value[1], value[2]
        outputs[key] = (stdout, stderr, status)
        combined = _workspace.cargo_harness(stdout, stderr, status)
        header = combined.splitlines()[0].strip()
        if not header.startswith("Running " + owner + " ("):
            raise ValueError("Cargo harness owner mismatch")
        headers.append(header)
    if headers[0] != headers[1]:
        raise ValueError("listing and execution harness mismatch")
    if _libtest.libtest_inventory(outputs["listing"][0]) != {name}:
        raise ValueError("listing does not match exact selection")
    _workspace.verify_binary(
        outputs["execution"][0], outputs["execution"][2], frozenset({name})
    )


def validate_options(selection: dict[str, object]) -> None:
    timeout = selection["timeout"]
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("invalid test timeout")
    jobs = selection["jobs"]
    if type(jobs) is not int or not 0 < jobs <= 1024:
        raise ValueError("invalid parallelism")
    features = selection["features"]
    if not isinstance(features, list):
        raise ValueError("features must be a list")
    features = cast(list[object], features)
    if len(features) > 64 or any(
        not isinstance(feature, str)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", feature)
        for feature in features
    ):
        raise ValueError("invalid feature name")
    if len(set(cast(list[str], features))) != len(features):
        raise ValueError("duplicate feature")
    rust = selection["rust"]
    if not isinstance(rust, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", rust
    ):
        raise ValueError("invalid Rust version")
    lock = selection["lock_sha256"]
    if not isinstance(lock, str) or not re.fullmatch(r"[0-9a-f]{64}", lock):
        raise ValueError("invalid lock digest")
