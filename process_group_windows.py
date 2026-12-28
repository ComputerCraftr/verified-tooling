# SPDX-License-Identifier: BSD-3-Clause
"""Run a child in a Windows kill-on-close Job without acquiring a lease.

The Job is attached atomically in CreateProcess via PROC_THREAD_ATTRIBUTE_JOB_LIST.
A suspended child is never published outside the Job, including if this owner
is terminated during creation. Job-list support and nested Job compatibility are
required; unsupported hosts fail before an uncontained child is started.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import ctypes
from ctypes import wintypes
import importlib
import math
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
from typing import Protocol, cast


class _NativeFunction(Protocol):
    argtypes: list[object]
    restype: object

    def __call__(self, *args: object) -> int | None: ...


class _Kernel(Protocol):
    CreateJobObjectW: _NativeFunction
    SetInformationJobObject: _NativeFunction
    QueryInformationJobObject: _NativeFunction
    TerminateJobObject: _NativeFunction
    CreateProcessW: _NativeFunction
    ResumeThread: _NativeFunction
    WaitForSingleObject: _NativeFunction
    GetExitCodeProcess: _NativeFunction
    GetCurrentProcess: _NativeFunction
    GetStdHandle: _NativeFunction
    GetFileType: _NativeFunction
    DuplicateHandle: _NativeFunction
    CloseHandle: _NativeFunction
    InitializeProcThreadAttributeList: _NativeFunction
    UpdateProcThreadAttribute: _NativeFunction
    DeleteProcThreadAttributeList: _NativeFunction


class _Msvcrt(Protocol):
    def get_osfhandle(self, fd: int) -> int: ...


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("reserved", wintypes.LPWSTR),
        ("desktop", wintypes.LPWSTR),
        ("title", wintypes.LPWSTR),
        ("x", wintypes.DWORD),
        ("y", wintypes.DWORD),
        ("x_size", wintypes.DWORD),
        ("y_size", wintypes.DWORD),
        ("x_chars", wintypes.DWORD),
        ("y_chars", wintypes.DWORD),
        ("fill", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("show", wintypes.WORD),
        ("reserved_size", wintypes.WORD),
        ("reserved_data", ctypes.c_void_p),
        ("stdin", wintypes.HANDLE),
        ("stdout", wintypes.HANDLE),
        ("stderr", wintypes.HANDLE),
    ]


class _StartupInfoEx(ctypes.Structure):
    _fields_ = [("startup", _StartupInfo), ("attributes", ctypes.c_void_p)]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("process", wintypes.HANDLE),
        ("thread", wintypes.HANDLE),
        ("process_id", wintypes.DWORD),
        ("thread_id", wintypes.DWORD),
    ]


class _BasicLimit(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_int64),
        ("job_time", ctypes.c_int64),
        ("flags", wintypes.DWORD),
        ("min_working", ctypes.c_size_t),
        ("max_working", ctypes.c_size_t),
        ("active_limit", wintypes.DWORD),
        ("affinity", ctypes.c_size_t),
        ("priority", wintypes.DWORD),
        ("scheduling", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in (
            "read_ops",
            "write_ops",
            "other_ops",
            "read_bytes",
            "write_bytes",
            "other_bytes",
        )
    ]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [
        ("basic", _BasicLimit),
        ("io", _IoCounters),
        ("process_memory", ctypes.c_size_t),
        ("job_memory", ctypes.c_size_t),
        ("peak_process", ctypes.c_size_t),
        ("peak_job", ctypes.c_size_t),
    ]


class _Accounting(ctypes.Structure):
    _fields_ = [
        ("user_time", ctypes.c_int64),
        ("kernel_time", ctypes.c_int64),
        ("period_user", ctypes.c_int64),
        ("period_kernel", ctypes.c_int64),
        ("page_faults", wintypes.DWORD),
        ("total_processes", wintypes.DWORD),
        ("active_processes", wintypes.DWORD),
        ("terminated_processes", wintypes.DWORD),
    ]


def _api() -> _Kernel:
    if os.name != "nt":
        raise RuntimeError("Windows Job Object supervision requires Windows")
    loader = cast(Callable[..., _Kernel], getattr(ctypes, "WinDLL"))
    kernel = loader("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p
    dword = wintypes.DWORD
    specs: list[tuple[_NativeFunction, list[object], object]] = [
        (kernel.CreateJobObjectW, [pointer, wintypes.LPCWSTR], pointer),
        (
            kernel.SetInformationJobObject,
            [pointer, ctypes.c_int, pointer, dword],
            wintypes.BOOL,
        ),
        (
            kernel.QueryInformationJobObject,
            [pointer, ctypes.c_int, pointer, dword, pointer],
            wintypes.BOOL,
        ),
        (kernel.TerminateJobObject, [pointer, wintypes.UINT], wintypes.BOOL),
        (
            kernel.CreateProcessW,
            [
                wintypes.LPCWSTR,
                wintypes.LPWSTR,
                pointer,
                pointer,
                wintypes.BOOL,
                dword,
                pointer,
                wintypes.LPCWSTR,
                pointer,
                pointer,
            ],
            wintypes.BOOL,
        ),
        (kernel.ResumeThread, [pointer], dword),
        (kernel.WaitForSingleObject, [pointer, dword], dword),
        (kernel.GetExitCodeProcess, [pointer, pointer], wintypes.BOOL),
        (kernel.GetCurrentProcess, [], pointer),
        (kernel.GetStdHandle, [dword], pointer),
        (kernel.GetFileType, [pointer], dword),
        (
            kernel.DuplicateHandle,
            [pointer, pointer, pointer, pointer, dword, wintypes.BOOL, dword],
            wintypes.BOOL,
        ),
        (kernel.CloseHandle, [pointer], wintypes.BOOL),
        (
            kernel.InitializeProcThreadAttributeList,
            [pointer, dword, dword, pointer],
            wintypes.BOOL,
        ),
        (
            kernel.UpdateProcThreadAttribute,
            [
                pointer,
                dword,
                ctypes.c_size_t,
                pointer,
                ctypes.c_size_t,
                pointer,
                pointer,
            ],
            wintypes.BOOL,
        ),
        (kernel.DeleteProcThreadAttributeList, [pointer], None),
    ]
    for function, args, result in specs:
        function.argtypes = args
        function.restype = result
    return kernel


def _error(action: str) -> OSError:
    get_error = cast(Callable[[], int], getattr(ctypes, "get_last_error"))
    return OSError(get_error(), action)


def _checked(value: int | None, action: str) -> int:
    if not value:
        raise _error(action)
    return value


def _valid_argument(value: object) -> bool:
    return isinstance(value, str) and bool(value) and "\0" not in value


def _valid_descriptor(value: object) -> bool:
    return value is None or (
        isinstance(value, int) and not isinstance(value, bool) and value >= 0
    )


# A failed empty-Job check must not silently drop the last kill-on-close handle.
_unverified_jobs: list[int] = []


def run_group(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    cleanup_seconds: float = 3.0,
    check: Callable[[], None] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    stdout: int | None = None,
    stderr: int | None = None,
) -> int:
    """Run inherited streams and confirm the entire Job has exited before return."""
    prefix = f"{__package__}." if __package__ else ""
    group = importlib.import_module(prefix + "process_group")
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("supervision requires the main thread")
    if not command or any(not _valid_argument(part) for part in command):
        raise ValueError("command must contain nonempty strings without NUL")
    if not _valid_descriptor(stdout) or not _valid_descriptor(stderr):
        raise ValueError(
            "stdout and stderr must be nonnegative file descriptors or None"
        )
    for value in (timeout, cleanup_seconds):
        if value is not None and (
            isinstance(value, bool) or not math.isfinite(value) or value <= 0
        ):
            raise ValueError("timeout must be positive and finite")
    kernel = _api()
    pending: list[int] = []

    def on_signal(signum: int, _frame: object) -> None:
        if not pending:
            pending.append(signum)

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, on_signal)
    job = 0
    handles: list[int] = []
    attributes: ctypes.Array[ctypes.c_char] | None = None
    initialized = False
    child = _ProcessInformation()
    unsafe = False
    try:
        if check is not None:
            check()
        job = _checked(kernel.CreateJobObjectW(None, None), "CreateJobObjectW")
        limit = _ExtendedLimit()
        limit.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        _checked(
            kernel.SetInformationJobObject(
                job, 9, ctypes.byref(limit), ctypes.sizeof(limit)
            ),
            "SetInformationJobObject",
        )
        parent = _checked(kernel.GetCurrentProcess(), "GetCurrentProcess")
        crt = cast(_Msvcrt, importlib.import_module("msvcrt"))
        for std, descriptor in ((-10, None), (-11, stdout), (-12, stderr)):
            original = (
                kernel.GetStdHandle(std & 0xFFFFFFFF)
                if descriptor is None
                else crt.get_osfhandle(descriptor)
            )
            if (
                original is None
                or original in (0, -1)
                or original == ctypes.c_void_p(-1).value
            ):
                raise OSError("standard stream handle unavailable")
            # A stale standard handle may have been reused for the Job itself.
            # Never inherit non-file handles, particularly the kill-on-close Job.
            kind = kernel.GetFileType(original)
            if kind is None or kind & 0x7FFF not in (1, 2, 3):
                raise OSError("standard stream is not a file, pipe, or console")
            duplicate = wintypes.HANDLE()
            _checked(
                kernel.DuplicateHandle(
                    parent, original, parent, ctypes.byref(duplicate), 0, True, 2
                ),
                "DuplicateHandle",
            )
            handle = _checked(duplicate.value, "duplicated standard stream")
            handles.append(handle)
            duplicate_kind = kernel.GetFileType(handle)
            if duplicate_kind is None or duplicate_kind & 0x7FFF not in (1, 2, 3):
                raise OSError("duplicated stream is not a file, pipe, or console")
        size = ctypes.c_size_t()
        kernel.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
        if not size.value:
            raise _error("InitializeProcThreadAttributeList size")
        attributes = ctypes.create_string_buffer(size.value)
        ptr = ctypes.cast(attributes, ctypes.c_void_p)
        _checked(
            kernel.InitializeProcThreadAttributeList(ptr, 2, 0, ctypes.byref(size)),
            "InitializeProcThreadAttributeList",
        )
        initialized = True
        inherited = (wintypes.HANDLE * 3)(*handles)
        jobs = (wintypes.HANDLE * 1)(job)
        _checked(
            kernel.UpdateProcThreadAttribute(
                ptr,
                0,
                0x20002,
                ctypes.byref(inherited),
                ctypes.sizeof(inherited),
                None,
                None,
            ),
            "handle list",
        )
        _checked(
            kernel.UpdateProcThreadAttribute(
                ptr, 0, 0x2000D, ctypes.byref(jobs), ctypes.sizeof(jobs), None, None
            ),
            "creation-time Job list",
        )
        startup = _StartupInfoEx()
        startup.startup.cb = ctypes.sizeof(startup)
        startup.startup.flags = 0x100  # STARTF_USESTDHANDLES
        startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = handles
        startup.attributes = ptr.value
        environment = None
        if env is not None:
            if any(
                not key or "=" in key or "\0" in key or "\0" in value
                for key, value in env.items()
            ):
                raise ValueError("invalid environment")
            environment = ctypes.create_unicode_buffer(
                "\0".join(
                    f"{key}={value}"
                    for key, value in sorted(
                        env.items(), key=lambda pair: pair[0].upper()
                    )
                )
                + "\0\0"
            )
        command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
        _checked(
            kernel.CreateProcessW(
                None,
                command_line,
                None,
                None,
                True,
                0x00000004 | 0x00000400 | 0x00080000,
                environment,
                str(cwd) if cwd is not None else None,
                ctypes.byref(startup),
                ctypes.byref(child),
            ),
            "CreateProcessW with Job list",
        )
        if kernel.ResumeThread(child.thread) == 0xFFFFFFFF:
            raise _error("ResumeThread")
        if on_spawn is not None:
            on_spawn(child.process_id)
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if check is not None:
                check()
            if pending:
                raise group.GroupInterrupted(pending[0])
            state = kernel.WaitForSingleObject(child.process, 50)
            if state == 0:
                break
            if state != 0x102:
                raise _error("WaitForSingleObject")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("supervised child timed out")
        code = wintypes.DWORD()
        _checked(
            kernel.GetExitCodeProcess(child.process, ctypes.byref(code)),
            "GetExitCodeProcess",
        )
        result = int(code.value)
    finally:
        if job:
            # Also retire closed-descriptor descendants after normal leader exit.
            if not kernel.TerminateJobObject(job, 1):
                unsafe = True
            deadline_cleanup = time.monotonic() + cleanup_seconds
            while not unsafe:
                accounting = _Accounting()
                if not kernel.QueryInformationJobObject(
                    job, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None
                ):
                    unsafe = True
                    break
                if accounting.active_processes == 0:
                    break
                if time.monotonic() >= deadline_cleanup:
                    unsafe = True
                    break
                time.sleep(0.02)
        if initialized and attributes is not None:
            kernel.DeleteProcThreadAttributeList(
                ctypes.cast(attributes, ctypes.c_void_p)
            )
        for handle in handles:
            if not kernel.CloseHandle(handle):
                unsafe = True
        if child.thread:
            if not kernel.CloseHandle(child.thread):
                unsafe = True
        if child.process:
            if not kernel.CloseHandle(child.process):
                unsafe = True
        if job:
            if unsafe:
                _unverified_jobs.append(job)
            elif not kernel.CloseHandle(job):
                _unverified_jobs.append(job)
                unsafe = True
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if unsafe:
            raise group.GroupUnverified("Windows Job retirement could not be confirmed")
    if pending:
        raise group.GroupInterrupted(pending[0])
    return result
