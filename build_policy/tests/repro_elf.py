# SPDX-License-Identifier: BSD-3-Clause
"""Compile a tiny cross-ELF positive and two dynamic negative controls.

This uses no libc and proves only that the artifact parser sees actual ELF
headers; it does not establish musl or static C++ dependency provenance.
"""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
import tempfile
from typing import Any, Protocol, cast

from ..elf import ArtifactError, validate_static_musl_executable


class _Process(Protocol):
    def run(self, *args: Any, **kwargs: Any) -> Any: ...


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clang", required=True)
    parser.add_argument("--lld", required=True)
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
        (root / "entry.c").write_text("void _start(void) { for (;;) {} }\n")
        (root / "probe.c").write_text("int probe(void) { return 1; }\n")
        (root / "dynamic.c").write_text(
            "extern int probe(void); void _start(void) { (void)probe(); for (;;) {} }\n"
        )
        common = [
            args.clang,
            "-target",
            f"{args.arch}-unknown-linux-musl",
            f"-fuse-ld={args.lld}",
            "-nostdlib",
        ]
        process.run(
            [
                *common,
                "-static",
                "-Wl,-e,_start",
                str(root / "entry.c"),
                "-o",
                str(root / "static"),
            ],
            check=True,
        )
        process.run(
            [
                *common,
                "-shared",
                "-Wl,-soname,libprobe.so",
                str(root / "probe.c"),
                "-o",
                str(root / "libprobe.so"),
            ],
            check=True,
        )
        for name, link in (
            ("interp", "-Wl,-e,_start"),
            ("needed", "-Wl,-e,_start,--no-dynamic-linker"),
        ):
            process.run(
                [
                    *common,
                    link,
                    str(root / "dynamic.c"),
                    f"-L{root}",
                    "-lprobe",
                    "-o",
                    str(root / name),
                ],
                check=True,
            )
        from typing import Literal

        target = cast(Literal["x86_64", "aarch64"], args.arch)
        validate_static_musl_executable(root / "static", target)
        for name, expected in (("interp", "PT_INTERP"), ("needed", "DT_NEEDED")):
            try:
                validate_static_musl_executable(root / name, target)
            except ArtifactError as error:
                if expected not in str(error):
                    raise
            else:
                raise SystemExit(f"{name} control unexpectedly passed")
    print("real ELF parser controls passed")


if __name__ == "__main__":
    main()
