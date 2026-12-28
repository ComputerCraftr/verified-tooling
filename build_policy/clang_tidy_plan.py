# SPDX-License-Identifier: BSD-3-Clause
"""Strict compile-database and dependency planning for clang-tidy."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
from typing import cast


@dataclass(frozen=True)
class Command:
    directory: Path
    source: Path
    arguments: tuple[str, ...]
    flags: tuple[str, ...]
    target: str


def _target(flags: list[str], target: str) -> None:
    targets = [
        value.removeprefix("--target=")
        for value in flags
        if value.startswith("--target=")
    ]
    if targets != [target] or not re.fullmatch(r"[A-Za-z0-9_.+-]+", target):
        raise ValueError("compile command must specify the exact target once")
    if sum(value.startswith("-std=") for value in flags) != 1:
        raise ValueError("compile command must specify exactly one language standard")


def _checked_flags(flags: list[str]) -> None:
    takes_value = False
    for value in flags:
        if takes_value:
            if value.startswith("-"):
                raise ValueError("missing compiler flag operand")
            takes_value = False
        elif value in {
            "-I",
            "-isystem",
            "-isysroot",
            "-include",
            "-imacros",
            "-D",
            "-U",
            "-x",
        }:
            takes_value = True
        elif value in {
            "-nostdinc",
            "-nostdinc++",
            "-fPIC",
            "-fPIE",
            "-pedantic",
            "-pedantic-errors",
            "-pthread",
        }:
            continue
        elif value.startswith(("--target=", "--sysroot=", "-std=", "-I", "-D", "-U")):
            continue
        elif re.fullmatch(r"-O(?:[0-3sgz]|fast)?|-g(?:[0-3])?", value):
            continue
        elif value.startswith("-W") and not value.startswith(("-Wno", "-Wl,", "-Wp,")):
            continue
        else:
            raise ValueError("unsupported compiler flag: " + value)
    if takes_value:
        raise ValueError("missing compiler flag operand")


def _language(flags: list[str], source: Path) -> None:
    is_c = source.suffix == ".c"
    standards = [
        value.removeprefix("-std=") for value in flags if value.startswith("-std=")
    ]
    if len(standards) != 1 or (("++" in standards[0]) == is_c):
        raise ValueError("language standard does not match source type")
    positions = [index for index, flag in enumerate(flags) if flag == "-x"]
    if len(positions) > 1 or (
        positions and flags[positions[0] + 1] != ("c" if is_c else "c++")
    ):
        raise ValueError("explicit language does not match source type")


def _flags(
    arguments: list[str], source: Path, directory: Path, target: str
) -> tuple[str, ...]:
    if len(arguments) < 3 or any(
        not value or "\0" in value or "\n" in value for value in arguments
    ):
        raise ValueError("malformed compile arguments")
    if any(
        value.startswith(
            (
                "@",
                "-fplugin",
                "-Xclang",
                "-Xassembler",
                "-save-temps",
                "--config",
                "-wrapper",
                "-Wno",
                "-w",
            )
        )
        for value in arguments[1:]
    ):
        raise ValueError("unsupported compilation argument")
    if arguments.count("-o") > 1:
        raise ValueError("multiple compile outputs")
    if arguments.count("-c") != 1:
        raise ValueError("compile command must contain one -c")
    matches = [
        i
        for i, value in enumerate(arguments[1:], 1)
        if not value.startswith("-")
        and (directory / value).resolve(strict=False) == source
    ]
    if len(matches) != 1:
        raise ValueError("compile command source is missing or ambiguous")
    removed = {matches[0], arguments.index("-c")}
    for index, value in enumerate(arguments):
        if value == "-o":
            if index + 1 >= len(arguments) or index + 1 in removed:
                raise ValueError("malformed compile output")
            removed.update((index, index + 1))
    flags = [value for i, value in enumerate(arguments[1:], 1) if i not in removed]
    _checked_flags(flags)
    _target(flags, target)
    _language(flags, source)
    return tuple(flags)


def _command(
    value: object, root: Path, clang: Path, selected: set[Path], target: str
) -> Command | None:
    if not isinstance(value, dict):
        raise ValueError("invalid compile record")
    item = cast(dict[str, object], value)
    if set(item) - {"directory", "file", "arguments", "output"} or not {
        "directory",
        "file",
        "arguments",
    } <= set(item):
        raise ValueError("unsupported compile record")
    if "output" in item and not isinstance(item["output"], str):
        raise ValueError("invalid compile output")
    directory, file, argv = item["directory"], item["file"], item["arguments"]
    if (
        not isinstance(directory, str)
        or not isinstance(file, str)
        or not isinstance(argv, list)
        or any(not isinstance(x, str) for x in cast(list[object], argv))
    ):
        raise ValueError("invalid compile record fields")
    work = Path(directory)
    if (
        not work.is_absolute()
        or work.resolve(strict=True) != work
        or not work.is_relative_to(root)
    ):
        raise ValueError("compile directory must be an in-tree real directory")
    source = (work / file).resolve(strict=True)
    if source not in selected:
        return None
    args = cast(list[str], argv)
    if not args or (work / args[0]).resolve(strict=True) != clang:
        raise ValueError("compile command compiler differs")
    return Command(
        work, source, tuple(args), _flags(args, source, work, target), target
    )


def parse_commands(
    data: bytes, root: Path, clang: Path, targets: tuple[str, ...], target: str
) -> tuple[Command, ...]:
    """Accept only unambiguous argument arrays and explicit target translation units."""
    if len(data) > 8 * 1024 * 1024 or not targets or len(targets) != len(set(targets)):
        raise ValueError("invalid compile database bounds or selection")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate compile database field")
        return value

    raw: object = json.loads(data, object_pairs_hook=unique)
    if not isinstance(raw, list):
        raise ValueError("invalid compile database")
    rows = cast(list[object], raw)
    if len(rows) > 10000:
        raise ValueError("invalid compile database")
    selected = {(root / name).resolve(strict=True) for name in targets}
    result: list[Command] = []
    for value in rows:
        command = _command(value, root, clang, selected, target)
        if command is not None:
            result.append(command)
    if {item.source for item in result} != selected or len(
        {(item.source, item.flags) for item in result}
    ) != len(result):
        raise ValueError("missing or duplicate translation unit command")
    return tuple(sorted(result, key=lambda item: str(item.source)))


def dependency_paths(output: str, directory: Path) -> tuple[Path, ...]:
    """Read the compiler's make dependency output without invoking a shell."""
    if len(output) > 8 * 1024 * 1024 or not output.startswith("vt:"):
        raise ValueError("malformed compiler dependency output")
    text = output[3:].replace("\\\n", " ")
    names = shlex.split(text, comments=False, posix=True)
    if not names or len(names) > 100000:
        raise ValueError("empty or excessive dependencies")
    paths = tuple(Path(os.path.abspath(directory / value)) for value in names)
    if any(path.resolve(strict=True) != path for path in paths):
        raise ValueError("linked compiler dependency")
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate compiler dependency")
    return tuple(sorted(paths))
