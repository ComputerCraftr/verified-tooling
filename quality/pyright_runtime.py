# SPDX-License-Identifier: BSD-3-Clause
"""Run the wheel's own Pyright JS with a preinstalled Node. Never invoke npm."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import importlib
from importlib.metadata import distribution
import json
import os
from pathlib import Path
import shutil
import sys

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


@dataclass(frozen=True)
class Batch:
    argv: tuple[str, ...]
    files: tuple[str, ...]

    def environment(self) -> dict[str, str]:
        return _environment()

    def validate(self, output: str) -> None:
        report = json.loads(output)
        summary = report["summary"]
        if (
            report.get("version") != PYRIGHT
            or type(summary.get("filesAnalyzed")) is not int
            or summary["filesAnalyzed"] != len(self.files)
            or summary.get("errorCount") != 0
            or type(summary["errorCount"]) is not int
            or not isinstance(report.get("generalDiagnostics"), list)
        ):
            raise ValueError(
                f"Pyright coverage mismatch for {len(self.files)} sources: {summary}"
            )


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
