# SPDX-License-Identifier: BSD-3-Clause
"""Isolated subprocess payload for Isabelle registration tests on POSIX."""

import os
from pathlib import Path
import signal
import sys
import time


def main() -> None:
    if sys.platform == "win32":
        raise SystemExit("this fixture requires POSIX session isolation")
    pid = os.getpid()
    if os.getsid(0) != pid or os.getpgrp() != pid:
        raise SystemExit("fixture must run in its own session and process group")
    mode = os.environ["NC_FAKE_MODE"]
    if mode == "self-kill":
        os.killpg(pid, signal.SIGKILL)
        raise SystemExit("group signal unexpectedly returned")
    if mode in {"orphan", "timeout"}:
        with Path(os.environ["NC_FAKE_MARKER"]).open("x", encoding="ascii") as marker:
            marker.write(f"{pid}\n")
        time.sleep(30)
        return
    print("first output\nsecond output", flush=True)


if __name__ == "__main__":
    main()
