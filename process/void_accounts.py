# SPDX-License-Identifier: BSD-3-Clause
"""Operator-only account creation on Void Linux. No service activation."""

import os
from pathlib import Path
import stat
import subprocess
import sys

from . import python_process
from .guardian_service import trusted
from .role_accounts import Account, Role, SHELL, parse

POLICY = Path("/etc/verified-tooling/void-accounts.json")
RECEIPT = POLICY.with_suffix(".installed")
HOME = Path(Role.AGY.home)
GROUP = "/usr/bin/groupadd"
USER = "/usr/bin/useradd"
STATUS = "/usr/bin/passwd"


def read_private(path: Path) -> bytes:
    trusted(path, False)
    info = path.stat()
    if info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1024:
        raise ValueError("unsafe account record")
    return path.read_bytes()


def require_unused(account: Account) -> None:
    import grp
    import pwd

    name = account.role.value
    for lookup in (
        lambda: pwd.getpwuid(account.uid),
        lambda: pwd.getpwnam(name),
        lambda: grp.getgrgid(account.gid),
        lambda: grp.getgrnam(name),
    ):
        try:
            lookup()
        except KeyError:
            continue
        raise ValueError(f"refusing existing identity for {name}")
    if any(u.pw_gid == account.gid for u in pwd.getpwall()) or any(
        name in g.gr_mem for g in grp.getgrall()
    ):
        raise ValueError(f"existing group membership for {name}")


def _invoke(*argv: str) -> bytes:
    result = python_process.run(
        list(argv),
        cwd="/",
        env={"PATH": "/usr/bin", "LC_ALL": "C", "HOME": "/"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=True,
    )
    return result.stdout


def create(account: Account) -> None:
    name = account.role.value
    require_unused(account)
    _invoke(GROUP, "-r", "-g", str(account.gid), name)
    _invoke(
        USER,
        "-r",
        "-M",
        "-N",
        "-u",
        str(account.uid),
        "-g",
        str(account.gid),
        "-d",
        account.role.home,
        "-s",
        SHELL,
        name,
    )
    if account.role is Role.AGY:
        HOME.mkdir(mode=0o700)
        os.chown(HOME, account.uid, account.gid, follow_symlinks=False)


def verify(account: Account) -> None:
    account.verify()
    name = account.role.value
    fields = _invoke(STATUS, "-S", name).split()
    if fields[:2] != [name.encode("ascii"), b"L"]:
        raise ValueError(f"locked password required for {name}")
    if account.role is Role.AGY:
        info = HOME.lstat()
        if (info.st_uid, info.st_gid, info.st_mode) != (
            account.uid,
            account.gid,
            stat.S_IFDIR | 0o700,
        ):
            raise ValueError("unsafe persistent home")


def provision(action: str) -> None:
    if action not in {"plan", "apply", "check"}:
        raise ValueError("expected plan, apply or check")
    data = read_private(POLICY)
    accounts = parse(data)
    trusted(HOME.parent)
    if os.path.lexists("/nonexistent"):
        raise ValueError("proof accounts cannot have a home")
    for program in (GROUP, USER, STATUS, SHELL):
        trusted(Path(program), False)
        if not os.access(program, os.X_OK):
            raise ValueError("missing executable")
    installed = os.path.lexists(RECEIPT)
    if installed:
        if read_private(RECEIPT) != data:
            raise ValueError("changed local account policy")
    else:
        if action == "check" or os.path.lexists(HOME):
            raise ValueError("unverified account state")
        for account in accounts:
            require_unused(account)
            print(
                f"create {account.role.value} uid={account.uid} gid={account.gid} home={account.role.home}"
            )
        if action == "plan":
            return
        for account in accounts:
            create(account)
    for account in accounts:
        verify(account)
    if not installed:
        with RECEIPT.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    print("Verified three locked local roles")


def main() -> None:
    if sys.platform != "linux" or os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit("Void root operator only: plan | apply | check")
    import fcntl

    os.umask(0o077)
    trusted(POLICY.parent)
    fd = os.open(POLICY.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        provision(sys.argv[1])
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
