# SPDX-License-Identifier: BSD-3-Clause
"""Leader, pipe writer and new-session reader for the Linux guardian control."""

import os
import sys
import time
import signal
from pathlib import Path

signal.alarm(6)
assert os.read(int(sys.argv[-1]), 1) == b"G"
root = Path(sys.argv[1])
r, w = os.pipe()
if not os.fork():
    os.close(r)
    os.write(w, b"x")
    time.sleep(5)
    os._exit(0)
os.close(w)
if not os.fork():
    os.setsid()
    signal.alarm(6)
    assert os.read(r, 1) == b"x"
    (root / "ready").write_text(str(os.getpid()))
    assert not os.read(r, 1)
    (root / "eof").touch()
    os._exit(0)
os.close(r)
time.sleep(5)
