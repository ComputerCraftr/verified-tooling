# SPDX-License-Identifier: BSD-3-Clause
"""Build small real cross-linked ELF and PE parser controls in a caller-owned directory."""

from __future__ import annotations

from collections.abc import Sequence
import importlib
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, cast


class _Process(Protocol):
    def run(self, args: Sequence[str], *, check: bool) -> object: ...


def _process() -> _Process:
    package = __package__ or ""
    prefix = package.split(".build_policy", 1)[0] if ".build_policy" in package else ""
    return cast(
        _Process,
        importlib.import_module(
            f"{prefix}.process.python_process" if prefix else "process.python_process"
        ),
    )


def _require_empty(root: Path) -> None:
    if root.is_symlink() or not root.is_dir() or any(root.iterdir()):
        raise ValueError("fixture directory must be empty, existing and not a symlink")


class ElfFixtures(NamedTuple):
    static: Path
    interpreter: Path
    needed: Path


class PeFixtures(NamedTuple):
    static: Path
    dynamic: Path


def build_elf(
    root: Path, clang: str, lld: str, arch: Literal["x86_64", "aarch64"]
) -> ElfFixtures:
    """Build a no-libc static executable and PT_INTERP/DT_NEEDED negatives.

    The caller owns an empty existing directory. These files establish parser
    behavior, not musl provenance or the safety of a shipped executable.
    """
    _require_empty(root)
    process = _process()
    (root / "entry.c").write_text("void _start(void) { for (;;) {} }\n")
    (root / "probe.c").write_text("int probe(void) { return 1; }\n")
    (root / "dynamic.c").write_text(
        "extern int probe(void); void _start(void) { (void)probe(); for (;;) {} }\n"
    )
    common = [
        clang,
        "-target",
        f"{arch}-unknown-linux-musl",
        f"-fuse-ld={lld}",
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
    return ElfFixtures(root / "static", root / "interp", root / "needed")


def build_pe(
    root: Path, clang: str, lld_link: str, arch: Literal["x86_64", "aarch64"]
) -> PeFixtures:
    """Build a no-CRT executable and one importing an inert CRT-named DLL.

    The caller owns an empty existing directory. These controls do not prove
    that a production MSVC executable or C++ dependency uses the intended CRT.
    """
    _require_empty(root)
    process = _process()
    (root / "main.c").write_text("int main(void) { return 0; }\n")
    (root / "dll.c").write_text("__declspec(dllexport) int probe(void) { return 1; }\n")
    (root / "import.c").write_text(
        "__declspec(dllimport) int probe(void); int main(void) { return probe(); }\n"
    )
    for name in ("main", "dll", "import"):
        process.run(
            [
                clang,
                "-target",
                f"{arch}-pc-windows-msvc",
                "-c",
                str(root / f"{name}.c"),
                "-o",
                str(root / f"{name}.obj"),
            ],
            check=True,
        )
    process.run(
        [
            lld_link,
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
            lld_link,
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
            lld_link,
            "/entry:main",
            "/subsystem:console",
            "/nodefaultlib",
            f"/out:{root / 'dynamic.exe'}",
            str(root / "import.obj"),
            str(root / "vcruntime140.lib"),
        ],
        check=True,
    )
    return PeFixtures(root / "static.exe", root / "dynamic.exe")
