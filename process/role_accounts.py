# SPDX-License-Identifier: BSD-3-Clause
"""Local Unix identities shared by provisioning and the guardian."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
import stat
import sys


class Role(Enum):
    AGY = "agy-receipt"
    PROOF = "nc-proof"
    VERIFIER = "nc-verifier"

    @property
    def home(self) -> str:
        if self is Role.AGY:
            return "/var/lib/agy-receipt"
        return "/nonexistent"


class GuestRole(Enum):
    PKTHERE_CI = "pkthere-ci"
    SIMPLETICKETS_CI = "simpletickets-ci"

    @property
    def home(self) -> str:
        return "/home/" + self.value


SHELL = "/usr/bin/nologin"


@dataclass(frozen=True)
class Account:
    role: Role | GuestRole
    uid: int
    gid: int

    def __post_init__(self) -> None:
        if (
            type(self.uid) is not int
            or type(self.gid) is not int
            or min(self.uid, self.gid) <= 0
        ):
            raise ValueError("positive local IDs required")
        if isinstance(self.role, Role) and self.uid != self.gid:
            raise ValueError("persistent role requires matching UID and GID")
        if type(self.role) not in (Role, GuestRole):
            raise ValueError("unknown local role")

    def verify(self) -> None:
        import grp
        import pwd

        user = pwd.getpwuid(self.uid)
        group = grp.getgrgid(self.gid)
        name = self.role.value
        shell = "/bin/sh" if isinstance(self.role, GuestRole) else SHELL
        if (
            user.pw_name != name
            or pwd.getpwnam(name).pw_uid != self.uid
            or user.pw_dir != self.role.home
            or user.pw_shell != shell
            or user.pw_gid != self.gid
            or set(os.getgrouplist(name, self.gid)) != {self.gid}
            or group.gr_name != name
            or grp.getgrnam(name).gr_gid != self.gid
            or group.gr_mem
        ):
            raise ValueError("dedicated account required")
        if any(u.pw_gid == self.gid and u.pw_name != name for u in pwd.getpwall()):
            raise ValueError("shared primary group")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate local policy key")
    return values


def _number(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 2147483647:
        raise ValueError("invalid local identity")
    return value


def parse(data: bytes) -> tuple[Account, ...]:
    values: dict[str, object] = json.loads(
        data.decode("utf-8"), object_pairs_hook=_unique
    )
    if type(values) is not dict or set(values) != {
        "controller",
        *(r.value for r in Role),
    }:
        raise ValueError("invalid local account policy")
    ids = {key: _number(value) for key, value in values.items()}
    if len(set(ids.values())) != len(ids):
        raise ValueError("overlapping identities")
    if any(not 100 <= ids[r.value] < 1000 for r in Role):
        raise ValueError("expected reserved system IDs")
    return tuple(Account(r, ids[r.value], ids[r.value]) for r in Role)


def create_guest(role: GuestRole, run: Callable[[tuple[str, ...]], object]) -> int:
    """Call once after authenticating guest inputs. VM destruction retires it."""
    if (
        role not in (GuestRole.PKTHERE_CI, GuestRole.SIMPLETICKETS_CI)
        or not sys.platform.startswith("freebsd")
        or os.geteuid() != 0
    ):
        raise PermissionError("disposable FreeBSD root guest required")
    import grp
    import pwd

    name = role.value
    home = Path(role.home)
    if os.path.lexists(home) or any(name in g.gr_mem for g in grp.getgrall()):
        raise ValueError("existing guest state")
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(name)
        except KeyError:
            continue
        raise ValueError("existing guest identity")
    extra: tuple[str, ...] = ()
    if role is GuestRole.SIMPLETICKETS_CI:
        skeleton = Path("/var/empty")
        info = skeleton.lstat()
        if (
            skeleton.resolve(strict=True) != skeleton
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or any(skeleton.iterdir())
        ):
            raise ValueError("empty root-owned skeleton required")
        extra = ("-k", str(skeleton))
    run(
        (
            "/usr/sbin/pw",
            "useradd",
            name,
            "-d",
            role.home,
            "-m",
            "-M",
            "0700",
            "-s",
            "/bin/sh",
            "-w",
            "no",
            *extra,
        )
    )
    user = pwd.getpwnam(name)
    Account(role, user.pw_uid, user.pw_gid).verify()
    info = home.lstat()
    if (info.st_uid, info.st_gid, info.st_mode) != (
        user.pw_uid,
        user.pw_gid,
        stat.S_IFDIR | 0o700,
    ):
        raise ValueError("unsafe disposable guest home")
    return user.pw_uid
