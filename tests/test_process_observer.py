# SPDX-License-Identifier: BSD-3-Clause
"""Independent controls for the optional process-observer contract."""

import os
import unittest

from process import python_process as process


class Observer:
    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []

    def begin_process(self, compatible: bool) -> int | None:
        self.events.append(("begin", compatible))
        return None

    def finish_process(self, fd: int | None, child: object | None) -> None:
        self.events.append(("finish", child))


class ObserverTests(unittest.TestCase):
    def test_registration_and_reaped_direct_child(self) -> None:
        observer = Observer()
        previous = process.set_process_observer(observer)
        try:
            child = process.Popen(
                process.python_argv("source", "-c", "print('ok')"),
                stdout=process.PIPE,
                text=True,
            )
            self.assertEqual(child.communicate(timeout=5)[0], "ok\n")
            self.assertEqual(child.returncode, 0)
        finally:
            process.set_process_observer(previous)
        self.assertEqual(observer.events[0], ("begin", os.name == "posix"))
        self.assertEqual(observer.events[1], ("finish", child))

    def test_failed_start_still_notifies_finish(self) -> None:
        observer = Observer()
        previous = process.set_process_observer(observer)
        try:
            with self.assertRaises(FileNotFoundError):
                process.run(["verified-tooling-impossible-command"], timeout=5)
        finally:
            process.set_process_observer(previous)
        self.assertEqual(
            observer.events, [("begin", os.name == "posix"), ("finish", None)]
        )


if __name__ == "__main__":
    unittest.main()
