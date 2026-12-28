# SPDX-License-Identifier: BSD-3-Clause
"""Cross-build a small C++ archive and independently inspect the resulting ELF.

The fixture is no-libc and cannot prove real musl runtime or standard-library
provenance. It checks that a real C++ archive enters a static ELF and that an
otherwise comparable shared-library dependency is rejected.
"""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
import tempfile
from typing import Any, Literal, Protocol, cast

from ..elf import ArtifactError, validate_static_musl_executable


class _Process(Protocol):
    def run(self, *args: Any, **kwargs: Any) -> Any: ...


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clangxx", required=True)
    parser.add_argument("--lld", required=True)
    parser.add_argument("--ar", required=True)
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
        (root / "probe.cc").write_text('extern "C" int probe() { return 42; }\n')
        (root / "entry.cc").write_text(
            'extern "C" int probe(); extern "C" void _start() { volatile int result = probe(); (void) result; for (;;) {} }\n'
        )
        common = [
            args.clangxx,
            "-target",
            f"{args.arch}-unknown-linux-musl",
            "-O3",
            "-flto",
        ]
        process.run(
            [*common, "-c", str(root / "probe.cc"), "-o", str(root / "probe.o")],
            check=True,
        )
        process.run(
            [args.ar, "rcs", str(root / "libprobe.a"), str(root / "probe.o")],
            check=True,
        )
        link = [*common, f"-fuse-ld={args.lld}", "-nostdlib", "-Wl,-e,_start"]
        process.run(
            [
                *link,
                "-static",
                str(root / "entry.cc"),
                str(root / "libprobe.a"),
                "-o",
                str(root / "static"),
            ],
            check=True,
        )
        process.run(
            [
                *common,
                f"-fuse-ld={args.lld}",
                "-nostdlib",
                "-fPIC",
                "-shared",
                "-Wl,-soname,libprobe.so",
                str(root / "probe.cc"),
                "-o",
                str(root / "libprobe.so"),
            ],
            check=True,
        )
        process.run(
            [
                *link,
                "-Wl,--no-dynamic-linker",
                str(root / "entry.cc"),
                f"-L{root}",
                "-lprobe",
                "-o",
                str(root / "dynamic"),
            ],
            check=True,
        )
        arch = cast(Literal["x86_64", "aarch64"], args.arch)
        validate_static_musl_executable(root / "static", arch)
        try:
            validate_static_musl_executable(root / "dynamic", arch)
        except ArtifactError as error:
            if "DT_NEEDED" not in str(error):
                raise
        else:
            raise SystemExit("dynamic C++ dependency unexpectedly accepted")
    print("real C++ archive and dynamic-dependency controls passed")


if __name__ == "__main__":
    main()
