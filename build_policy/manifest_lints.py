# SPDX-License-Identifier: BSD-3-Clause
"""Resolve Cargo lint inheritance for the actual locked metadata selection."""

from pathlib import Path
import tomllib
from typing import Any


def _read(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        return tomllib.load(stream)


def _levels(table: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for tool in ("rust", "rustdoc", "clippy"):
        for name, value in table.get(tool, {}).items():
            key = ("" if tool == "rust" else tool + "::") + name.replace("-", "_")
            if key in result:
                raise ValueError(f"ambiguous Cargo lint {key}")
            level = value if isinstance(value, str) else value["level"]
            if level not in ("allow", "warn", "deny", "forbid"):
                raise ValueError(f"unknown Cargo level for {key}")
            result[key] = level
    return result


def _effective(package: dict[str, Any], workspace: dict[str, str]) -> dict[str, str]:
    if "package" not in package:
        raise ValueError("expected a selected Cargo package")
    local = package.get("lints", {})
    if "workspace" not in local:
        return _levels(local)
    if len(local) != 1 or local["workspace"] is not True:
        raise ValueError("invalid Cargo lint inheritance")
    return workspace


def missing_flags(
    manifest: Path, flags: list[str], *, members: tuple[Path, ...]
) -> list[str]:
    """Keep a flag unless every selected package enforces at least that level.

    Pass the workspace root manifest and nonempty package selection from Cargo
    metadata. Never infer package ownership by expanding workspace path globs.
    The caller still runs compiled controls for effective compiler behavior.
    """
    if not members or len(flags) % 2:
        raise ValueError("expected package manifests and lint pairs")
    root = _read(manifest)
    workspace = _levels(root.get("workspace", {}).get("lints", {}))
    packages = [
        _effective(root if member == manifest else _read(member), workspace)
        for member in members
    ]
    result: list[str] = []
    for flag, name in zip(flags[::2], flags[1::2], strict=True):
        if flag not in ("-D", "-F") or not name or name.startswith("-"):
            raise ValueError("invalid lint pair")
        actual = {package.get(name) for package in packages}
        allowed = {"forbid"} if flag == "-F" else {"forbid", "deny"}
        if actual - allowed - {None}:
            raise ValueError(f"weak Cargo level for {name}")
        if None in actual:
            result.extend((flag, name))
    return result
