# SPDX-License-Identifier: BSD-3-Clause
"""Local Unix identities shared by provisioning and the guardian."""

from dataclasses import dataclass
from enum import Enum
import json
import os


class Role(Enum):
    AGY = "agy-receipt"
    PROOF = "nc-proof"
    VERIFIER = "nc-verifier"

    @property
    def home(self) -> str:
        if self is Role.AGY:
            return "/var/lib/agy-receipt"
        return "/nonexistent"


SHELL = "/usr/bin/nologin"


@dataclass(frozen=True)
class Account:
    role: Role
    uid: int
    gid: int

    def verify(self) -> None:
        import grp
        import pwd

        user = pwd.getpwuid(self.uid)
        group = grp.getgrgid(self.gid)
        name = self.role.value
        if (
            min(self.uid, self.gid) <= 0
            or user.pw_name != name
            or pwd.getpwnam(name).pw_uid != self.uid
            or user.pw_dir != self.role.home
            or user.pw_shell != SHELL
            or user.pw_gid != self.gid
            or os.getgrouplist(name, self.gid) != [self.gid]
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
