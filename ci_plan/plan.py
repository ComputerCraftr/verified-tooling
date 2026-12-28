# SPDX-License-Identifier: BSD-3-Clause
"""Resolve dependencies and exact duplicates within one authenticated CI run.

The caller binds identities from checked checkout and toolchain observations.
Nothing is reused across separate executions, even if command lines match.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from graphlib import TopologicalSorter
from typing import Literal


@dataclass(frozen=True)
class Identity:
    revision: str
    tree: str
    links: tuple[tuple[str, str], ...]
    platform: str
    os_version: str
    arch: str
    target: str
    tools: tuple[tuple[str, str], ...]
    profile: str
    features: tuple[str, ...]
    artifact: str
    cap: int | None
    cwd: str
    environment_digest: str

    def __post_init__(self) -> None:
        for value in (
            self.revision,
            self.tree,
            self.environment_digest,
            *(pin for _, pin in self.links),
        ):
            if (
                len(value) not in (40, 64)
                or any(c not in "0123456789abcdef" for c in value)
                or not value.strip("0")
            ):
                raise ValueError("expected exact source or environment digest")
        if not all(
            (
                self.platform,
                self.os_version,
                self.arch,
                self.target,
                self.profile,
                self.artifact,
                self.cwd,
                self.tools,
            )
        ):
            raise ValueError("incomplete execution identity")
        for entries in (self.links, self.tools):
            if len(dict(entries)) != len(entries) or any(
                not key or not val for key, val in entries
            ):
                raise ValueError("ambiguous execution identity")
        if self.cap is not None and self.cap <= 0:
            raise ValueError("invalid capacity")


@dataclass(frozen=True)
class Step:
    name: str
    identity: Identity
    argv: tuple[str, ...]
    requires: tuple[str, ...] = ()
    share: Literal["never", "setup", "test"] = "never"


@dataclass(frozen=True)
class Outcome:
    name: str
    status: Literal["passed", "failed", "blocked", "reused"]
    owner: str


def schedule(steps: Sequence[Step]) -> tuple[Step, ...]:
    """Reject incomplete plans and cycles before starting any work."""
    index = {s.name: s for s in steps}
    if not index or len(index) != len(steps):
        raise ValueError("empty or repeated step name")
    for s in steps:
        if (
            not s.name
            or not s.argv
            or not s.argv[0]
            or s.share not in ("never", "setup", "test")
        ):
            raise ValueError("invalid step")
        if not set(s.requires).issubset(index) or len(set(s.requires)) != len(
            s.requires
        ):
            raise ValueError("invalid dependency")
    order = TopologicalSorter({s.name: s.requires for s in steps}).static_order()
    return tuple(index[name] for name in order)


def execute(steps: Sequence[Step], run: Callable[[Step], int]) -> tuple[Outcome, ...]:
    """Run independent diagnostics after a failed exit, propagate supervisor exceptions."""
    results: dict[str, Outcome] = {}
    owners: dict[tuple[Identity, tuple[str, ...], str, tuple[str, ...]], str] = {}
    for step in schedule(steps):
        deps = [results[name] for name in step.requires]
        key = (step.identity, step.argv, step.share, tuple(d.owner for d in deps))
        if any(d.status in ("failed", "blocked") for d in deps):
            outcome = Outcome(step.name, "blocked", step.name)
        elif step.share != "never" and key in owners:
            owner = owners[key]
            outcome = Outcome(
                step.name,
                "reused" if results[owner].status == "passed" else "failed",
                owner,
            )
        else:
            code = run(step)
            outcome = Outcome(step.name, "passed" if code == 0 else "failed", step.name)
            owners[key] = step.name
        results[step.name] = outcome
    return tuple(results.values())
