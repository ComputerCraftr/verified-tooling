# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed typed Cargo configuration controls."""

from __future__ import annotations

import tomllib
from typing import Mapping, cast

from .policy import Contract, PolicyError


def _table(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be a TOML table")
    return cast(dict[str, object], value)


def validate_cargo_configs(contract: Contract, configs: Mapping[str, bytes]) -> None:
    """Check every Cargo config in the caller's resolved search path.

    Callers must inventory Cargo home and all ancestor/workspace configuration
    files and provide each file's original bytes; omission is not detectable by
    this function. The actual command and resolved compiler flags remain separate
    inputs. Unknown target-specific wrappers/flags and profile overrides refuse.
    """
    for name, content in configs.items():
        try:
            raw = tomllib.loads(content.decode("utf-8"))
        except (UnicodeError, tomllib.TOMLDecodeError) as error:
            raise PolicyError(f"malformed Cargo config: {name}") from error
        if set(raw) & {"profile", "env", "include", "unstable"}:
            raise PolicyError(
                f"inherited profile, env, include or unstable config: {name}"
            )
        build = _table(raw.get("build", {}), "build")
        if set(build) & {
            "target",
            "rustflags",
            "rustdocflags",
            "rustc",
            "rustc-wrapper",
            "rustc-workspace-wrapper",
        }:
            raise PolicyError(f"inherited Cargo build override: {name}")
        targets = _table(raw.get("target", {}), "target")
        for key, value in targets.items():
            options = _table(value, f"target.{key}")
            if set(options) - {"linker"}:
                raise PolicyError(
                    f"inherited target flags, runner or build override: {name}"
                )
            if "linker" in options:
                if (
                    key != contract.target
                    or contract.rust_linker is None
                    or options["linker"] != contract.rust_linker
                ):
                    raise PolicyError(f"unexpected target linker: {name}")
