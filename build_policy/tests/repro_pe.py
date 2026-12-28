# SPDX-License-Identifier: BSD-3-Clause
"""Compile minimal PE imports to exercise the binary parser with real objects.

This no-CRT fixture does not prove an actual MSVC /MT toolchain or its C++
dependencies. The CRT-named DLL is a generated inert parser negative control.
"""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
import tempfile
from typing import Any, Protocol, cast

from ..elf import ArtifactError
from ..pe import validate_msvc_executable


class _Process(Protocol):
    def run(self, *args: Any, **kwargs: Any) -> Any: ...


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clang", required=True)
    parser.add_argument("--lld-link", required=True)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    args = parser.parse_args()
    package = __package__ or ""
    prefix = package.split(".build_policy", 1)[0] if ".build_policy" in package else ""
    process = cast(
        _Process,
        importlib.import_module(
            f"{prefix}.process.python_process" if prefix else "process.python_process"
        ),
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "main.c").write_text("int main(void) { return 0; }\n")
        (root / "dll.c").write_text(
            "__declspec(dllexport) int probe(void) { return 1; }\n"
        )
        (root / "import.c").write_text(
            "__declspec(dllimport) int probe(void); int main(void) { return probe(); }\n"
        )
        for name in ("main", "dll", "import"):
            process.run(
                [
                    args.clang,
                    "-target",
                    f"{args.arch}-pc-windows-msvc",
                    "-c",
                    str(root / f"{name}.c"),
                    "-o",
                    str(root / f"{name}.obj"),
                ],
                check=True,
            )
        process.run(
            [
                args.lld_link,
                "/entry:main",
                "/subsystem:console",
                "/nodefaultlib",
                f"/out:{root / 'static.exe'}",
                str(root / "main.obj"),
            ],
            check=True,
        )
        process.run(
            [
                args.lld_link,
                "/dll",
                "/noentry",
                "/nodefaultlib",
                f"/out:{root / 'vcruntime140.dll'}",
                f"/implib:{root / 'vcruntime140.lib'}",
                str(root / "dll.obj"),
            ],
            check=True,
        )
        process.run(
            [
                args.lld_link,
                "/entry:main",
                "/subsystem:console",
                "/nodefaultlib",
                f"/out:{root / 'dynamic.exe'}",
                str(root / "import.obj"),
                str(root / "vcruntime140.lib"),
            ],
            check=True,
        )
        from typing import Literal

        target = cast(Literal["x86_64", "aarch64"], args.arch)
        validate_msvc_executable(root / "static.exe", target)
        try:
            validate_msvc_executable(root / "dynamic.exe", target)
        except ArtifactError as error:
            if "dynamic VC runtime import" not in str(error):
                raise
        else:
            raise SystemExit("dynamic CRT-name control unexpectedly passed")
    print("real PE parser controls passed")


if __name__ == "__main__":
    main()
