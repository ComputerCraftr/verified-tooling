# SPDX-License-Identifier: BSD-3-Clause
"""Resolve the same supervisor under standalone and pinned imports."""

import importlib
from typing import Any, Protocol, cast


class _Groups(Protocol):
    GroupUnverified: type[RuntimeError]
    GroupInterrupted: type[InterruptedError]

    def run_group(self, command: list[str], **kwargs: Any) -> int: ...


class _Processes(Protocol):
    def check_output(self, *args: Any, **kwargs: Any) -> str: ...


_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
groups = cast(
    _Groups,
    importlib.import_module(
        f"{_prefix}.process.process_group" if _prefix else "process.process_group"
    ),
)
process = cast(
    _Processes,
    importlib.import_module(
        f"{_prefix}.process.python_process" if _prefix else "process.python_process"
    ),
)
