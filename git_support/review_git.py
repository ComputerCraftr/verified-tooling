# SPDX-License-Identifier: BSD-3-Clause
"""Private resource-limited Git process for review-bundle verification."""

import os
import sys


def main() -> None:
    if os.name != "posix":
        raise SystemExit("review Git limits require POSIX")
    import resource

    for name, cap in (
        ("RLIMIT_CPU", 30),
        ("RLIMIT_FSIZE", 32 * 1024 * 1024),
        ("RLIMIT_AS", 768 * 1024 * 1024),
    ):
        limit = getattr(resource, name, None)
        if limit is None:
            if name != "RLIMIT_AS":
                raise SystemExit("required review limit unavailable")
            continue
        try:
            _, hard = resource.getrlimit(limit)
            soft = cap if hard == resource.RLIM_INFINITY else min(cap, hard)
            resource.setrlimit(limit, (soft, hard))
        except (OSError, ValueError):
            if name != "RLIMIT_AS":
                raise SystemExit("required review limit unavailable")
    os.execvp(
        "git",
        [
            "git",
            "--no-replace-objects",
            "-c",
            "core.deltaBaseCacheLimit=8m",
            "-c",
            "core.packedGitWindowSize=1m",
            "-c",
            "core.packedGitLimit=32m",
            *sys.argv[1:],
        ],
    )


if __name__ == "__main__":
    main()
