# SPDX-License-Identifier: BSD-3-Clause
"""Fixed, disposable FreeBSD VM jail canary; not a protected-job backend.

Run only as root inside a disposable CI VM. This does not establish safe
retirement after supervisor death and does not authorize releasing leases.
"""

import os
from pathlib import Path
import platform
import re
import shlex
import stat
import sys
import tempfile
import time

from . import capture, freebsd_reaper, reporting

_ENV = {"PATH": "/sbin:/bin:/usr/sbin:/usr/bin", "HOME": "/nonexistent", "LC_ALL": "C"}
_SYSTEM = (
    "/bin",
    "/lib",
    "/libexec",
    "/usr/bin",
    "/usr/lib",
    "/usr/local",
    "/var/db/pkg",
)


def _check_system() -> None:
    for source in _SYSTEM:
        path = Path(source)
        info = path.lstat()
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise ValueError("untrusted system mount source")


def _run(argv: tuple[str, ...], *, check: bool = True) -> capture.TextResult:
    result = capture.run_text(
        argv,
        cwd=Path("/"),
        env=_ENV,
        timeout=10,
        # These fixed control utilities do not need a long TERM grace. Preserve
        # their full execution timeout and still fail if the group survives.
        cleanup_seconds=0.5,
        capture_output=True,
    )
    if (
        result.stdout is None
        or result.stderr is None
        or any(len(output) > 65536 for output in (result.stdout, result.stderr))
    ):
        raise RuntimeError("unbounded command evidence")
    if check and result.returncode:
        raise RuntimeError(
            f"jail canary {argv!r} exited {result.returncode}: {result.stderr[:512]!r}"
        )
    return result


def _mounts() -> dict[str, tuple[str, str, frozenset[str]]]:
    result = _run(("/sbin/mount", "-p"))
    mounts: dict[str, tuple[str, str, frozenset[str]]] = {}
    for line in (result.stdout or "").splitlines():
        fields = line.split()
        if len(fields) != 6 or fields[1] in mounts:
            raise RuntimeError("ambiguous mount inventory")
        mounts[fields[1]] = (fields[0], fields[2], frozenset(fields[3].split(",")))
    return mounts


def _jails() -> dict[str, str]:
    result = _run(("/usr/sbin/jls", "-n", "name", "path"))
    found: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        fields = shlex.split(line)
        if (
            len(fields) != 2
            or not fields[0].startswith("name=")
            or not fields[1].startswith("path=")
        ):
            raise RuntimeError("ambiguous jail inventory")
        name, path = fields[0][5:], fields[1][5:]
        if not name or not path or name in found:
            raise RuntimeError("ambiguous jail identity")
        found[name] = path
    return found


def mount_inventory() -> dict[str, tuple[str, str, frozenset[str]]]:
    """Observe the host mount table; callers independently validate identities."""
    return _mounts()


def jail_inventory() -> dict[str, str]:
    """Observe name-to-path associations without granting cleanup authority."""
    return _jails()


def _cleanup(root: Path, name: str, attempted: set[str], jail_attempted: bool) -> None:
    jails = _jails()
    if name in jails:
        if not jail_attempted or jails[name] != str(root):
            raise RuntimeError("jail identity changed; retain state")
        _run(("/usr/sbin/jail", "-r", name))
    if name in _jails():
        raise RuntimeError("jail remains; retain state")
    mounts = _mounts()
    for source in reversed(_SYSTEM):
        target = root / source.removeprefix("/")
        entry = mounts.get(str(target))
        if entry is not None:
            if source not in attempted or entry[:2] != (source, "nullfs"):
                raise RuntimeError("mount identity changed; retain state")
            _run(("/sbin/umount", str(target)))
        mounts = _mounts()
        if str(target) in mounts:
            raise RuntimeError("mount remains; retain state")
    for directory in (
        "home/nobody",
        "home",
        "tmp",
        "var/db/pkg",
        "var/db",
        "var",
        "usr/local",
        "usr/lib",
        "usr/bin",
        "usr",
        "libexec",
        "lib",
        "bin",
    ):
        path = root / directory
        if path.is_symlink():
            raise RuntimeError("unexpected cleanup symlink; retain state")
        if path.exists():
            path.rmdir()
    root.rmdir()


def _mount_system(root: Path, attempted: set[str]) -> None:
    mounts = _mounts()
    for source in _SYSTEM:
        target = root / source.removeprefix("/")
        if str(target) in mounts:
            raise RuntimeError("unexpected existing mount")
        attempted.add(source)
        _run(("/sbin/mount_nullfs", "-o", "ro", source, str(target)))
        mounts = _mounts()
        entry = mounts.get(str(target))
        if entry is None or entry[:2] != (source, "nullfs") or "ro" not in entry[2]:
            raise RuntimeError("read-only mount not confirmed")


def _layout(root: Path, uid: int, gid: int) -> None:
    # Only these newly created, root-owned parents need search permission.
    # Never chmod a mount or the host directories used as its source.
    for directory in ("usr", "var", "var/db", "home"):
        parent_dir = root / directory
        parent_dir.mkdir(mode=0o700)
        parent_dir.chmod(0o711)
    for source in _SYSTEM:
        (root / source.removeprefix("/")).mkdir(mode=0o700)
    for directory in ("tmp", "home/nobody"):
        path = root / directory
        path.mkdir(mode=0o700)
        os.chown(path, uid, gid)


def run_case(*, expected_failure: bool) -> None:
    print(
        f"FreeBSD jail: {'failure' if expected_failure else 'success'} case preflight",
        flush=True,
    )
    if (
        not freebsd_reaper.supported_platform()
        or re.fullmatch(r"15[.]1-RELEASE(?:-p[0-9]+)?", platform.release()) is None
        or os.geteuid() != 0
    ):
        raise PermissionError("disposable FreeBSD 15.1 root guest required")
    import pwd

    nobody = pwd.getpwnam("nobody")
    if (
        nobody.pw_uid <= 0
        or nobody.pw_gid <= 0
        or set(os.getgrouplist("nobody", nobody.pw_gid)) != {nobody.pw_gid}
    ):
        raise ValueError("unprivileged nobody account required")
    _check_system()
    parent = Path("/var/run")
    info = parent.lstat()
    if (
        parent.resolve(strict=True) != parent
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise ValueError("untrusted jail parent")
    freebsd_reaper.acquire()
    root: Path | None = None
    name_available = False
    attempted: set[str] = set()
    jail_attempted = False
    try:
        root = Path(tempfile.mkdtemp(prefix="vt-jail-", dir=parent))
        root.chmod(0o755)
        name = root.name.replace("-", "_")
        if name in _jails():
            raise RuntimeError("jail name collision")
        name_available = True
        _layout(root, nobody.pw_uid, nobody.pw_gid)
        print("FreeBSD jail: mount system", flush=True)
        _mount_system(root, attempted)
        jail_attempted = True
        print("FreeBSD jail: create and check", flush=True)
        _run(
            (
                "/usr/sbin/jail",
                "-c",
                f"name={name}",
                f"path={root}",
                "host.hostname=vt-canary",
                "ip4=disable",
                "ip6=disable",
                "sysvshm=new",
                "sysvsem=new",
                "sysvmsg=new",
                "persist",
            )
        )
        if _jails().get(name) != str(root):
            raise RuntimeError("jail identity not confirmed")
        result = _run(("/usr/sbin/jexec", "-u", "nobody", name, "/usr/bin/id", "-u"))
        if result.stdout != f"{nobody.pw_uid}\n":
            raise RuntimeError("jail did not run as unprivileged user")
        _run(
            (
                "/usr/sbin/jexec",
                "-u",
                "nobody",
                name,
                "/bin/sh",
                "-c",
                "cd /tmp && test -w . && test -w /home/nobody",
            )
        )
        if expected_failure:
            failure = _run(
                ("/usr/sbin/jexec", "-u", "nobody", name, "/usr/bin/false"),
                check=False,
            )
            if failure.returncode != 1:
                raise RuntimeError("deliberate failure did not return expected status")
    finally:
        try:
            freebsd_reaper.kill()
            deadline = time.monotonic() + 3
            while True:
                freebsd_reaper.reap()
                if not freebsd_reaper.descendants():
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("owned descendants remain; retain evidence")
                time.sleep(0.02)
            if root is not None:
                if name_available:
                    print("FreeBSD jail: verify teardown", flush=True)
                    _cleanup(
                        root, root.name.replace("-", "_"), attempted, jail_attempted
                    )
                else:
                    root.rmdir()
        finally:
            freebsd_reaper.reap()
            if freebsd_reaper.descendants():
                raise RuntimeError("owned descendants remain; retain evidence")
            freebsd_reaper.release()


def canary() -> None:
    """Run separate successful and deliberate-failure disposable jail cases."""
    run_case(expected_failure=False)
    run_case(expected_failure=True)


def main() -> None:
    if sys.argv[1:] != ["canary"]:
        raise ValueError("usage: python -m process.freebsd_jail canary")
    try:
        canary()
    except Exception as error:
        reporting.error("FreeBSD jail", str(error)[:700])
        raise
    print("FreeBSD jail success and failure controls retired", flush=True)


if __name__ == "__main__":
    main()
