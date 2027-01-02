# SPDX-License-Identifier: BSD-3-Clause
"""Retirement requirements for protected local roles, not an evidence issuer.

Only trusted local code may construct evidence after authenticating its source.
This contract does not establish cgroup isolation or authenticate a receipt.
"""

from dataclasses import dataclass
from enum import Enum
import re

from .role_accounts import Role


class Capability(Enum):
    PROCESS_GROUP = "process-group"
    LINUX_CGROUP_FOREST = "linux-cgroup-forest"


@dataclass(frozen=True)
class Evidence:
    role: Role
    task: str
    generation: int
    request: str
    fence_sha256: str
    capability: Capability


def require_protected(
    evidence: Evidence,
    *,
    role: Role,
    task: str,
    generation: int,
    request: str,
    fence_sha256: str,
) -> None:
    """Require exact proof-role forest evidence before a protected release.

    Callers must first verify the trusted guardian's original fence, retirement
    record, and live generation. A label supplied by an untrusted job is not
    evidence. Other roles are intentionally unsupported pending integration.
    """
    if (
        type(evidence) is not Evidence
        or role is not Role.PROOF
        or evidence.role is not role
        or evidence.capability is not Capability.LINUX_CGROUP_FOREST
        or type(generation) is not int
        or generation <= 0
        or type(evidence.generation) is not int
        or evidence.generation != generation
        or any(
            type(value) is not str or re.fullmatch("[a-f0-9]{64}", value) is None
            for value in (task, request, fence_sha256)
        )
        or evidence.task != task
        or evidence.request != request
        or evidence.fence_sha256 != fence_sha256
    ):
        raise ValueError("protected retirement evidence is insufficient")
