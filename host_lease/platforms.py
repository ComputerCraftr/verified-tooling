# SPDX-License-Identifier: BSD-3-Clause
"""Recognize versioned and unversioned FreeBSD Python platforms."""


def supported(name: str) -> bool:
    return name in {"darwin", "linux", "freebsd"} or (
        name.startswith("freebsd") and name.removeprefix("freebsd").isdecimal()
    )
