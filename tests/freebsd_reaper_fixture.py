# SPDX-License-Identifier: BSD-3-Clause
"""Disposable subprocess roles for native FreeBSD reaper tests."""

import os
import signal
import sys
import time

from process import freebsd_reaper, python_process


def command(role: str) -> list[str]:
    return python_process.python_argv(
        "source", "-m", "tests.freebsd_reaper_fixture", role
    )


def grandchild() -> None:
    os.setsid()
    print("ready", flush=True)
    time.sleep(60)


def child() -> None:
    python_process.Popen(command("grandchild"))
    time.sleep(60)


def cleanup(*, signalled: bool) -> None:
    if not signalled and freebsd_reaper.descendants():
        freebsd_reaper.kill()
    deadline = time.monotonic() + 3
    while freebsd_reaper.descendants() and time.monotonic() < deadline:
        freebsd_reaper.reap()
        time.sleep(0.01)
    if freebsd_reaper.descendants():
        raise RuntimeError("descendants survived cleanup")
    freebsd_reaper.release()


def supervisor() -> None:
    def alarm(_signum: int, _frame: object) -> None:
        raise TimeoutError("fixture exceeded deadline")

    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(12)
    freebsd_reaper.acquire()
    process = None
    signalled = False
    try:
        process = python_process.Popen(
            command("child"), stdout=python_process.PIPE, text=True
        )
        if process.stdout is None or process.stdout.readline().strip() != "ready":
            raise RuntimeError("grandchild did not start")
        if freebsd_reaper.descendants() != 2:
            raise RuntimeError("expected child and changed-session grandchild")
        try:
            freebsd_reaper.release()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("released with live descendants")
        freebsd_reaper.kill()
        signalled = True
        process.wait(timeout=3)
    finally:
        cleanup(signalled=signalled)
        if process is not None:
            process.wait(timeout=3)
        signal.alarm(0)


def existing_child() -> None:
    process = python_process.Popen(command("grandchild"))
    try:
        try:
            freebsd_reaper.acquire()
        except RuntimeError:
            return
        raise RuntimeError("accepted an existing child")
    finally:
        process.terminate()
        process.wait(timeout=3)


def main() -> None:
    roles = {
        "supervisor": supervisor,
        "existing-child": existing_child,
        "child": child,
        "grandchild": grandchild,
    }
    if len(sys.argv) != 2 or sys.argv[1] not in roles:
        raise ValueError("unknown fixture role")
    roles[sys.argv[1]]()


if __name__ == "__main__":
    main()
