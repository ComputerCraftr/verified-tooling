# SPDX-License-Identifier: BSD-3-Clause
"""Common fail-closed safeguards for selected clang source checks."""

from __future__ import annotations

import importlib
import os
from pathlib import Path, PurePosixPath

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
checkout = importlib.import_module(
    f"{_prefix}.git_support.checkout" if _prefix else "git_support.checkout"
)


def check_ignored(root: Path, names: tuple[str, ...]) -> None:
    """Reject ignore rules only when they match a selected path."""
    if not names:
        raise ValueError("empty selected C source set")
    for name in names:
        path = PurePosixPath(name)
        if (
            not name
            or "\\" in name
            or path.is_absolute()
            or str(path) != name
            or any(part in ("", ".", "..") for part in name.split("/"))
        ):
            raise ValueError("invalid selected C source path")
    result = process.run(
        ["git", "--no-replace-objects", "check-ignore", "--no-index", "-z", "--stdin"],
        cwd=root,
        env=checkout.git_environment(),
        input=b"".join(name.encode() + b"\0" for name in names),
        capture_output=True,
        timeout=30,
    )
    if result.returncode not in (0, 1) or result.stdout:
        raise ValueError("selected C source is ignored or ignore query failed")


def _format_enabled(data: bytes) -> None:
    """Parse only present style files; reject disabling or ambiguous YAML."""
    import yaml

    try:
        if any(
            isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
            for token in yaml.scan(data)
        ):
            raise ValueError("clang-format YAML aliases are unsupported")
        documents = list(yaml.compose_all(data, Loader=yaml.SafeLoader))
        if not documents:
            raise ValueError("empty clang-format configuration")
        for document in documents:
            if not isinstance(document, yaml.MappingNode):
                raise ValueError("clang-format configuration must be a mapping")
            seen: set[str] = set()
            for key, value in document.value:
                if (
                    not isinstance(key, yaml.ScalarNode)
                    or key.tag != "tag:yaml.org,2002:str"
                    or key.value in seen
                ):
                    raise ValueError("ambiguous clang-format configuration key")
                seen.add(key.value)
                if key.value.lower() == "disableformat":
                    if (
                        not isinstance(value, yaml.ScalarNode)
                        or value.tag != "tag:yaml.org,2002:bool"
                        or yaml.safe_load(value.value) is not False
                    ):
                        raise ValueError(
                            "clang-format disabling configuration is unsupported"
                        )
    except yaml.YAMLError as error:
        raise ValueError("invalid clang-format configuration") from error


def check_format_config(root: Path, names: tuple[str, ...]) -> None:
    """Reject scoped clang-format ignore files and disabling configurations."""
    directories = {root}
    for name in names:
        parent = (root / name).parent
        while parent != root:
            if not parent.is_relative_to(root):
                raise ValueError("selected source escapes root")
            directories.add(parent)
            parent = parent.parent
    for directory in directories:
        if os.path.lexists(directory / ".clang-format-ignore"):
            raise ValueError("clang-format ignore files are outside this strict scope")
        for filename in (".clang-format", "_clang-format"):
            style = directory / filename
            if os.path.lexists(style):
                if style.resolve(strict=True) != style or not style.is_file():
                    raise ValueError("linked or invalid clang-format configuration")
                if style.stat().st_size > 1024 * 1024:
                    raise ValueError("clang-format configuration exceeds bound")
                _format_enabled(style.read_bytes())


def check_format_content(data: bytes) -> None:
    """Refuse per-file clang-format suppression markers."""
    lowered = data.lower()
    if b"clang-format off" in lowered or b"clang-format on" in lowered:
        raise ValueError("source contains clang-format suppression")
