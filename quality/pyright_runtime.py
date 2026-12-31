# SPDX-License-Identifier: BSD-3-Clause
"""Run the wheel's own Pyright JS with a preinstalled Node. Never invoke npm."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import importlib
from importlib.metadata import distribution
import json
import math
import os
from pathlib import Path
import shutil
import sys
from typing import cast

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
NODE = "26.15.1"
PYRIGHT = "1.1.414"
MAX_FILES = 200


def _environment() -> dict[str, str]:
    # NODE_OPTIONS and NODE_PATH can inject preloads or change heap limits.
    return {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("NODE_", "PYRIGHT_"))
    }


@dataclass(frozen=True)
class Runtime:
    node: Path
    script: Path


def resolve() -> Runtime:
    executable = shutil.which("node")
    if not executable:
        raise ValueError(f"install Node {NODE} before running quality")
    node = Path(executable).resolve(strict=True)
    actual = process.check_output(
        [str(node), "--version"], text=True, env=_environment(), timeout=10
    )
    if actual.strip() != "v" + NODE:
        raise ValueError(f"expected Node {NODE}, found {actual.strip()}")
    package = distribution("pyright")
    directory = Path(str(package.locate_file("pyright/dist"))).resolve(strict=True)
    manifest = json.loads((directory / "package.json").read_bytes())
    script = directory / "index.js"
    if (
        package.version != PYRIGHT
        or manifest.get("name") != "pyright"
        or manifest.get("version") != PYRIGHT
        or not script.is_file()
        or script.is_symlink()
    ):
        raise ValueError(f"expected bundled Pyright {PYRIGHT}")
    return Runtime(node, script)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected Pyright JSON object")
    return cast(dict[str, object], value)


def validate_report(
    payload: object, *, expected_version: str, expected_root_count: int
) -> dict[str, object]:
    """Check report structure independently of the caller's warning policy."""
    report = _object(payload)
    summary = _object(report.get("summary"))
    if (
        report.get("version") != expected_version
        or type(expected_root_count) is not int
        or expected_root_count < 1
        or type(summary.get("filesAnalyzed")) is not int
        or summary["filesAnalyzed"] != expected_root_count
    ):
        raise ValueError(f"Pyright coverage mismatch for {expected_root_count} sources")
    elapsed = summary.get("timeInSec")
    if not (
        (type(elapsed) is int and elapsed >= 0)
        or (type(elapsed) is float and elapsed >= 0 and math.isfinite(elapsed))
    ):
        raise ValueError("invalid Pyright timeInSec")
    diagnostics = report.get("generalDiagnostics")
    if not isinstance(diagnostics, list):
        raise ValueError("expected Pyright diagnostic array")
    totals = {"error": 0, "warning": 0, "information": 0}
    for row in cast(list[object], diagnostics):
        severity = _object(row).get("severity")
        if not isinstance(severity, str) or severity not in totals:
            raise ValueError("unknown Pyright diagnostic severity")
        totals[severity] += 1
    for name, observed in totals.items():
        count = summary.get(name + "Count")
        if type(count) is not int or count != observed:
            raise ValueError(f"Pyright {name} count disagrees with diagnostics")
    return summary


@dataclass(frozen=True)
class Batch:
    argv: tuple[str, ...]
    files: tuple[str, ...]

    def environment(self) -> dict[str, str]:
        return _environment()

    def validate(self, output: str) -> None:
        summary = validate_report(
            json.loads(output),
            expected_version=PYRIGHT,
            expected_root_count=len(self.files),
        )
        if summary["errorCount"] != 0:
            raise ValueError("Pyright reported errors")


def batches(
    runtime: Runtime, config: Path, files: Sequence[str], *, maximum: int = MAX_FILES
) -> Iterator[Batch]:
    """Yield one command per turn so consumers can archive diagnostics and release their slot."""
    if (
        type(maximum) is not int
        or not 1 <= maximum <= MAX_FILES
        or not files
        or len(files) != len(set(files))
    ):
        raise ValueError("invalid Pyright batch size or inventory")
    prefix = (
        str(runtime.node),
        "--max-old-space-size=2048",
        str(runtime.script),
        "--outputjson",
        "--pythonpath",
        sys.executable,
        "--project",
        str(config.resolve(strict=True)),
    )
    for index in range(0, len(files), maximum):
        subset = tuple(files[index : index + maximum])
        if any(not Path(name).is_absolute() for name in subset):
            raise ValueError("expected absolute Pyright source paths")
        yield Batch((*prefix, *subset), subset)
