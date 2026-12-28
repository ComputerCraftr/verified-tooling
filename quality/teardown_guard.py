# SPDX-License-Identifier: BSD-3-Clause
"""Cross-module structural candidates for duplicated local teardown runners.

Uses the shared typed callable adapter; this is a bounded syntactic policy, not
proof of dynamically resolved behavior. Unresolved calls remain explicit.
"""

from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from source_ast.python_clones import Inventory
    from source_ast.clone_policy import CallableRecord


@dataclass(frozen=True)
class ExceptionEntry:
    """An explicitly reviewed callable, bound to its whole-source digest."""

    identity: str
    source_sha256: str
    reason: str


def _destructive(record: "CallableRecord") -> bool:
    # The adapter deliberately marks external and dynamic targets unresolved.
    return any(
        expression in {"shutil.rmtree", "os.remove", "os.unlink", "os.rmdir"}
        or expression.endswith((".unlink", ".rmdir", ".rmtree"))
        for expression in record.unresolved_calls
    )


def _validated_exceptions(
    inventory: "Inventory", exceptions: tuple[ExceptionEntry, ...]
) -> set[str]:
    hashes = dict(inventory.graph.source_sha256)
    allowed: set[str] = set()
    for exception in exceptions:
        matches = [
            item for item in inventory.records if item.identity == exception.identity
        ]
        if (
            len(matches) != 1
            or not exception.reason.strip()
            or hashes.get(matches[0].source_path) != exception.source_sha256
            or exception.identity in allowed
        ):
            raise ValueError("invalid teardown exception")
        allowed.add(exception.identity)
    return allowed


def duplicates(
    inventory: "Inventory", exceptions: tuple[ExceptionEntry, ...] = ()
) -> tuple[tuple[str, ...], ...]:
    """Find identical callable structures across modules, preserving exceptions.

    Exceptions are exact callable identities and exact source digests, not path
    globs; a stale, ambiguous or unused exception fails closed.
    """
    allowed = _validated_exceptions(inventory, exceptions)
    groups: dict[tuple[object, ...], list["CallableRecord"]] = defaultdict(list)
    for item in inventory.implementations():
        if _destructive(item):
            key = (
                item.language,
                item.adapter,
                item.adapter_version,
                item.normalization,
                item.signature,
                item.body,
                item.resolved_calls,
                item.unresolved_calls,
            )
            groups[key].append(item)
    groups_with_duplicates = [
        items
        for items in groups.values()
        if len({item.source_path for item in items}) > 1
    ]
    candidates = {item.identity for items in groups_with_duplicates for item in items}
    if not allowed <= candidates:
        raise ValueError("unused teardown exception")
    result: list[tuple[str, ...]] = []
    for items in groups_with_duplicates:
        remaining = [item for item in items if item.identity not in allowed]
        if len({item.source_path for item in remaining}) > 1:
            result.append(tuple(sorted(item.identity for item in remaining)))
    return tuple(sorted(result))
