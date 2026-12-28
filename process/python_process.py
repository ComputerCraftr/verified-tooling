# SPDX-License-Identifier: BSD-3-Clause
"""Shared process entry points and explicit Python interpreter modes."""

from collections.abc import Callable, Mapping
from functools import wraps
import os
import math
import subprocess
import sys
from typing import Any, Literal, ParamSpec, Protocol, TypeVar, cast

PythonMode = Literal["source", "isolated", "remote", "control"]
P = ParamSpec("P")
R = TypeVar("R")


def python_argv(
    mode: PythonMode, *args: str, executable: str | None = None
) -> list[str]:
    interpreter = executable if executable is not None else sys.executable
    if mode == "source":
        return [interpreter, "-B", *args]
    if mode == "isolated":
        return [interpreter, "-I", "-B", *args]
    if mode == "remote":
        return [interpreter, "-B", *args]
    if mode == "control":
        return [interpreter, *args]
    raise ValueError(f"unknown Python execution mode: {mode}")


def python_env(
    env: Mapping[str, str] | None = None,
    *,
    mode: Literal["normal", "pip-regression"] = "normal",
) -> dict[str, str]:
    source = os.environ if env is None else env
    result = {
        key: value
        for key, value in source.items()
        if key.casefold() != "pythondontwritebytecode"
    }
    result["PYTHONDONTWRITEBYTECODE"] = "1"
    if mode == "normal":
        blocked = {"pip_compile", "pip_no_compile", "pip_config_file"}
        result = {
            key: value for key, value in result.items() if key.casefold() not in blocked
        }
        result["PIP_CONFIG_FILE"] = os.devnull
    elif mode != "pip-regression":
        raise ValueError(f"unknown environment mode: {mode}")
    return result


def pip_install_argv(
    *args: str, target_python: str | None = None, executable: str | None = None
) -> list[str]:
    """Build an explicit no-bytecode pip install, optionally targeting a venv.

    Normal process wrappers also disable inherited pip configuration. This
    helper does not interpret shell strings or rewrite unrelated subprocesses.
    """
    if not args or any(not value or "\0" in value for value in args):
        raise ValueError("pip install requires nonempty arguments")
    if any(
        len(option) > 2 and "--compile".startswith(option)
        for value in args
        if (option := value.partition("=")[0])
    ):
        raise ValueError("pip compile option conflicts with no-bytecode installs")
    if target_python is not None and (not target_python or "\0" in target_python):
        raise ValueError("invalid target Python")
    if executable is not None and (not executable or "\0" in executable):
        raise ValueError("invalid pip Python")
    command = python_argv("source", "-m", "pip", executable=executable)
    if target_python is not None:
        command.extend(["--python", target_python])
    return [*command, "install", "--no-compile", *args]


def run_pip_regression(
    command: list[str], *, env: Mapping[str, str], timeout: float | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the intentional inherited-pip-environment negative control."""
    return _observe(subprocess.run, regression=True)(
        command, env=env, capture_output=True, text=True, check=True, timeout=timeout
    )


class ProcessObserver(Protocol):
    def begin_process(self, compatible: bool) -> int | None: ...
    def finish_process(self, fd: int | None, child: object | None) -> None: ...


_observer: ProcessObserver | None = None


def set_process_observer(observer: ProcessObserver | None) -> ProcessObserver | None:
    global _observer
    previous = _observer
    _observer = observer
    return previous


def _with_env(function: Callable[P, R]) -> Callable[P, R]:
    # A unary decorator preserves the stdlib overloads for text and bytes.
    return _observe(function, regression=False)


def _observe(function: Callable[P, R], *, regression: bool) -> Callable[P, R]:
    @wraps(function)
    def invoke(*args: P.args, **kwargs: P.kwargs) -> R:
        options = cast(dict[str, Any], kwargs)
        timeout: object = options.get("timeout")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number")
        options["env"] = python_env(
            cast(Mapping[str, str] | None, options.get("env")),
            mode="pip-regression" if regression else "normal",
        )
        observer = _observer
        compatible = os.name == "posix" and options.get("close_fds") is not False
        fd = observer.begin_process(compatible) if observer is not None else None
        if fd is not None:
            passed = cast(tuple[int, ...], options.get("pass_fds", ()))
            options["pass_fds"] = (*passed, fd)
        child: object | None = None
        try:
            result = function(*args, **kwargs)
            if function is subprocess.Popen:
                child = result
            return result
        finally:
            if observer is not None:
                observer.finish_process(fd, child)

    return invoke


run = _with_env(subprocess.run)
Popen = _with_env(subprocess.Popen)
check_output = _with_env(subprocess.check_output)
check_call = _with_env(subprocess.check_call)
CalledProcessError = subprocess.CalledProcessError
CompletedProcess = subprocess.CompletedProcess
SubprocessError = subprocess.SubprocessError
PIPE = subprocess.PIPE
DEVNULL = subprocess.DEVNULL
STDOUT = subprocess.STDOUT
