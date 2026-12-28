# SPDX-License-Identifier: BSD-3-Clause
"""Bootstrap the pinned pip wheel into a new isolated virtual environment.

The caller provides the wheel and an existing interpreter with pip's --python
support. The pinned wheel is copied to private temporary storage after digest
verification; no network or global installation is performed by this module.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import cast

from . import python_process as process

PIP_VERSION = "26.3.1"
PIP_WHEEL = "pip-26.3.1-py3-none-any.whl"
PIP_SHA256 = "5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb"
MAX_WHEEL_BYTES = 8 * 1024 * 1024


def wheel_bytes(wheel: Path) -> bytes:
    """Check the exact upstream wheel before creating the environment."""
    if wheel.name != PIP_WHEEL or wheel.is_symlink() or not wheel.is_file():
        raise ValueError("expected the pinned pip wheel as a regular file")
    with wheel.open("rb") as source:
        data = source.read(MAX_WHEEL_BYTES + 1)
    if len(data) > MAX_WHEEL_BYTES or hashlib.sha256(data).hexdigest() != PIP_SHA256:
        raise ValueError("pip wheel does not match the pinned SHA-256")
    return data


def bootstrap(destination: Path, wheel: Path, *, executable: str | None = None) -> Path:
    """Create one new venv and install the pinned wheel without bytecode."""
    data = wheel_bytes(wheel)
    if (
        not destination.is_absolute()
        or destination.exists()
        or destination.is_symlink()
    ):
        raise ValueError("venv destination must be a new absolute path")
    if destination.parent.resolve(strict=True) != destination.parent:
        raise ValueError("venv parent must be a canonical existing directory")
    interpreter = executable or sys.executable
    process.run(
        process.python_argv(
            "source",
            "-m",
            "venv",
            "--without-pip",
            str(destination),
            executable=interpreter,
        ),
        check=True,
        timeout=120,
    )
    target = destination / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    with tempfile.TemporaryDirectory(prefix="verified-pip-wheel-") as directory:
        local_wheel = Path(directory) / PIP_WHEEL
        local_wheel.write_bytes(data)
        command = process.pip_install_argv(
            "--no-index",
            "--no-deps",
            str(local_wheel),
            target_python=str(target),
            executable=interpreter,
        )
        process.run(command, check=True, timeout=120)
    info = process.check_output(
        process.python_argv(
            "isolated",
            "-c",
            "import json,pip,sys; print(json.dumps([pip.__version__,pip.__file__,sys.prefix]))",
            executable=str(target),
        ),
        text=True,
        timeout=30,
    )
    value: object = json.loads(info)
    if not isinstance(value, list):
        raise ValueError("invalid bootstrapped pip identity")
    items = cast(list[object], value)
    if len(items) != 3 or any(not isinstance(item, str) for item in items):
        raise ValueError("invalid bootstrapped pip identity")
    version, module, prefix = cast(list[str], items)
    if (
        version != PIP_VERSION
        or Path(prefix).resolve() != destination
        or not Path(module).resolve().is_relative_to(destination)
    ):
        raise ValueError("bootstrapped pip is not the pinned venv installation")
    if any(
        path.suffix in {".pyc", ".pyo"} or path.name == "__pycache__"
        for path in destination.rglob("*")
    ):
        raise ValueError("bootstrap unexpectedly created Python bytecode")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--venv", required=True, type=Path)
    parser.add_argument("--wheel", required=True, type=Path)
    args = parser.parse_args()
    print(bootstrap(args.venv, args.wheel))


if __name__ == "__main__":
    main()
