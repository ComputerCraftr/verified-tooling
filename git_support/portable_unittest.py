# SPDX-License-Identifier: BSD-3-Clause
"""Exact source-selected unittest execution; callers authenticate the checkout."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import unittest
from typing import cast

import importlib

_prefix = (__package__ or "").rpartition(".")[0]
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
python_process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
test_inventory = importlib.import_module(
    f"{_prefix}.process.test_inventory" if _prefix else "process.test_inventory"
)

if not __package__:
    sys.path.pop(0)


def _selection(
    selection: dict[str, object],
) -> tuple[list[str], str, str, str, int, str]:
    if set(selection) != {
        "modules",
        "python",
        "dependency",
        "interpreter",
        "ids_sha256",
        "expected_count",
    }:
        raise ValueError("unexpected unittest selection")
    raw_modules = selection["modules"]
    if not isinstance(raw_modules, list):
        raise ValueError("missing unittest modules")
    modules = cast(list[object], raw_modules)
    version, dep, interpreter = (
        selection["python"],
        selection["dependency"],
        selection["interpreter"],
    )
    expected, digest = selection["expected_count"], selection["ids_sha256"]
    if (
        not modules
        or len(modules) > 128
        or any(
            not isinstance(m, str)
            or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", m, re.ASCII)
            for m in modules
        )
        or len(set(modules)) != len(modules)
    ):
        raise ValueError("invalid unittest modules")
    if not isinstance(version, str) or not re.fullmatch(r"3\.\d{1,2}", version):
        raise ValueError("invalid Python version")
    if not isinstance(dep, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]+==[A-Za-z0-9.+_-]+", dep
    ):
        raise ValueError("invalid dependency identity")
    if not isinstance(interpreter, str) or not Path(interpreter).is_absolute():
        raise ValueError("invalid interpreter")
    if (
        type(expected) is not int
        or not 0 < expected <= 100000
        or not isinstance(digest, str)
        or not re.fullmatch(r"[a-f0-9]{64}", digest)
    ):
        raise ValueError("invalid expected test identity")
    return cast(list[str], modules), version, dep, interpreter, expected, digest


def validate_options(selection: dict[str, object]) -> None:
    _selection(selection | {"interpreter": sys.executable})


def _identities(root: Path, selection: dict[str, object]) -> list[str]:
    modules, _, _, _, count, digest = _selection(selection)
    ids: list[str] = []
    for module in modules:
        path = root.joinpath(*module.split(".")).with_suffix(".py")
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("unsafe test source")
        for name in test_inventory.cases(path.name, path.read_bytes()):
            ids.append(module.rpartition(".")[0] + "." + name)
    ids.sort()
    encoded = json.dumps(ids, separators=(",", ":")).encode()
    if (
        len(ids) != count
        or len(set(ids)) != count
        or hashlib.sha256(encoded).hexdigest() != digest
    ):
        raise ValueError("test source inventory mismatch")
    return ids


def validate(root: Path, selection: dict[str, object], output: bytes) -> None:
    ids = _identities(root, selection)
    expected = json.dumps(
        {"schema": "portable-unittest-v1", "ids": ids},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    if output != expected:
        raise ValueError("unittest receipt mismatch")


def _cases(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    out: list[unittest.TestCase] = []
    pending = list(suite)
    seen: set[int] = set()
    while pending:
        test = pending.pop()
        if isinstance(test, unittest.TestSuite):
            if id(test) in seen:
                raise ValueError("repeated unittest suite")
            seen.add(id(test))
            pending.extend(test)
        else:
            out.append(test)
    return out


def _child(root: Path, selection: dict[str, object], destination: Path) -> None:
    modules, version, dep, _, _, _ = _selection(selection)
    if f"{sys.version_info.major}.{sys.version_info.minor}" != version:
        raise ValueError("wrong interpreter version")
    name, _, expected_version = dep.partition("==")
    if importlib.metadata.version(name) != expected_version:
        raise ValueError("wrong dependency version")
    ids = _identities(root, selection)
    sys.path.insert(0, str(root))
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(modules)
    actual = [case.id() for case in _cases(suite)]
    if loader.errors or sorted(actual) != ids or len(actual) != len(set(actual)):
        raise ValueError("unittest collection mismatch")
    result = unittest.TextTestRunner(
        verbosity=1, resultclass=test_inventory.RecordingResult
    ).run(suite)
    if not isinstance(result, test_inventory.RecordingResult):
        raise ValueError("unexpected result")
    test_inventory.RecordingResult.verify(result, set(ids))
    if (
        not result.wasSuccessful()
        or result.skipped
        or result.expectedFailures
        or result.unexpectedSuccesses
    ):
        raise ValueError("unsuccessful unittest case")
    destination.write_bytes(
        json.dumps(
            {"schema": "portable-unittest-v1", "ids": ids},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )


def run(root: Path, scratch: Path, selection: dict[str, object]) -> bytes:
    _, _, _, interpreter, _, _ = _selection(selection)
    _identities(root, selection)
    for path in (root, scratch):
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or not path.is_dir()
        ):
            raise ValueError("noncanonical directory")
    if scratch.is_relative_to(root) or Path(__file__).resolve().is_relative_to(root):
        raise ValueError("scratch and trusted adapter must be outside source")
    info = scratch.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("scratch must be private")
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        area = Path(tmp)
        result = area / "result.json"
        argv = python_process.python_argv(
            "isolated",
            str(Path(__file__).resolve()),
            "child",
            str(root),
            json.dumps(selection),
            str(result),
            executable=interpreter,
        )
        env = {"PATH": os.defpath, "HOME": str(area), "TMPDIR": str(area)}
        # The outer supervisor owns the process group and timeout; do not detach.
        if python_process.run(argv, cwd=area, env=env, check=False).returncode != 0:
            raise ValueError("unittest child failed")
        if (
            result.is_symlink()
            or not result.is_file()
            or result.stat().st_size > 8_000_000
        ):
            raise ValueError("invalid unittest output")
        output = result.read_bytes()
        validate(root, selection, output)
        return output


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] != "child":
        raise SystemExit("invalid unittest entrypoint")
    raw = json.loads(sys.argv[3])
    if not isinstance(raw, dict):
        raise SystemExit("invalid unittest selection")
    _child(Path(sys.argv[2]), cast(dict[str, object], raw), Path(sys.argv[4]))
