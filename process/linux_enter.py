# SPDX-License-Identifier: BSD-3-Clause
"""Trusted isolated gate for linux_guardian. No project imports before UID drop."""

import ctypes
import os
import sys
from pathlib import Path


def enter() -> None:
    if sys.platform != "linux":
        raise SystemExit(125)
    gate = int(sys.argv[-1])
    if os.read(gate, 1) != b"G":
        raise SystemExit(125)
    os.close(gate)
    uid, gid = int(sys.argv[1]), int(sys.argv[2])
    if min(uid, gid) <= 0 or ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise SystemExit(125)
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3 or os.getgroups():
        raise SystemExit(125)
    status = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
    )
    if (
        any(int(status[key], 16) for key in ("CapEff", "CapPrm", "CapInh", "CapAmb"))
        or int(status["NoNewPrivs"]) != 1
    ):
        raise SystemExit(125)
    with open(os.devnull, "rb") as null:
        os.dup2(null.fileno(), 0)
    os.umask(0o077)
    os.chdir(sys.argv[3])
    os.execv(sys.argv[4], sys.argv[4:-1])


if __name__ == "__main__":
    enter()
