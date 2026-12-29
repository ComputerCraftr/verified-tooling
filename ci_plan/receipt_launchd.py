# SPDX-License-Identifier: BSD-3-Clause
"""Generate a private macOS launchd template; never install or start it."""

from __future__ import annotations

from pathlib import Path
import plistlib
import re


def template(label: str, python: Path, driver: Path, config: Path, log: Path) -> bytes:
    """Return an explicit argv-only service definition for a locally trusted driver.

    The owner must authenticate the driver and config before installation. Stop
    with `launchctl bootout gui/<uid> <plist>`, which removes KeepAlive ownership.
    """
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}", label) is None:
        raise ValueError("invalid launchd label")
    paths = (python, driver, config, log)
    if any(not p.is_absolute() or ".." in p.parts or "\x00" in str(p) for p in paths):
        raise ValueError("launchd paths must be absolute and normalized")
    return plistlib.dumps(
        {
            "Label": label,
            "ProgramArguments": [str(python), "-B", str(driver), str(config)],
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
            "StandardErrorPath": str(log),
            "StandardOutPath": str(log),
            "ProcessType": "Background",
        },
        sort_keys=True,
    )
