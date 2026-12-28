# SPDX-License-Identifier: BSD-3-Clause
"""Typed Python structural facts. Scores are language-specific, not Clang diagnoses.

Count decisions (if, ternary, loop, except, match and comprehension clauses)
at one plus nesting. Count else and each short-circuit operator run once.
An elif continues its chain without another nesting level. Score nested callable
bodies independently. Class fields cover explicit annotated class declarations,
not dynamically installed attributes or inherited fields.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable

from .python_source import child_roles, parse_source
from .shared_provenance import Provenance
from .structural_catalog import AdapterFact, Catalog, Limits, catalog

_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
_DECISIONS = (
    ast.If,
    ast.IfExp,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.Match,
)


def cognitive(fn: _Function) -> int:
    body: Iterable[ast.AST] = [fn.body] if isinstance(fn, ast.Lambda) else fn.body
    pending: list[tuple[ast.AST, int, ast.AST | None]] = [
        (stmt, 0, None) for stmt in body
    ]
    score = 0
    while pending:
        node, depth, parent = pending.pop()
        if isinstance(node, (_Function, ast.ClassDef)):
            continue
        if isinstance(node, ast.BoolOp) and not (
            isinstance(parent, ast.BoolOp) and type(parent.op) is type(node.op)
        ):
            score += 1
        if isinstance(node, ast.comprehension):
            score += depth + 1 + (depth + 2) * len(node.ifs)
            depth += 1
        if isinstance(node, _DECISIONS):
            score += depth + 1
            depth += 1
        continuation: ast.AST | None = None
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)) and node.orelse:
            branch = node.orelse[0]
            if (
                isinstance(node, ast.If)
                and isinstance(branch, ast.If)
                and branch.col_offset == node.col_offset
            ):
                continuation = branch
            else:
                score += 1
        for child in ast.iter_child_nodes(node):
            pending.append((child, depth - int(child is continuation), node))
    return score


def typed_facts(tree: ast.Module, provenance: Provenance) -> tuple[AdapterFact, ...]:
    """Consume the exact native AST and occurrence receipt from parse_source."""
    pending: dict[tuple[str, ...], ast.AST] = {("root",): tree}
    facts: list[AdapterFact] = []
    for location in provenance.nodes:
        node = pending.pop(location.path, None)
        if node is None or type(node).__name__ != location.kind:
            raise ValueError("Python occurrence mismatch")
        for role, child in child_roles(node):
            pending[(*location.path, role)] = child
        path = location.path
        if isinstance(node, _Function):
            name = "<lambda>" if isinstance(node, ast.Lambda) else node.name
            facts.append(AdapterFact("function", path, name))
            facts.append(AdapterFact("cognitive", path, name, cognitive(node)))
        elif isinstance(node, ast.ImportFrom) and any(
            alias.name == "*" for alias in node.names
        ):
            facts.append(
                AdapterFact("wildcard", path, "." * node.level + (node.module or ""))
            )
        elif isinstance(node, ast.ClassDef):
            facts.extend(_declared_fields(node, path))
    if pending:
        raise ValueError("incomplete Python occurrences")
    return tuple(facts)


def _declared_fields(
    node: ast.ClassDef, path: tuple[str, ...]
) -> Iterable[AdapterFact]:
    for index, statement in enumerate(node.body):
        if isinstance(statement, ast.AnnAssign) and isinstance(
            statement.target, ast.Name
        ):
            yield AdapterFact("field", path, f"{index}:{statement.target.id}")


def inspect_source(path: str, source: bytes, limits: Limits = Limits()) -> Catalog:
    tree, receipt = parse_source(path, source)
    return inspect_parsed(source, tree, receipt, limits)


def inspect_parsed(
    source: bytes, tree: ast.Module, receipt: Provenance, limits: Limits = Limits()
) -> Catalog:
    return catalog(
        source,
        receipt,
        facts=typed_facts(tree, receipt),
        capabilities=frozenset({"function", "field", "wildcard", "cognitive"}),
        limits=limits,
    )


def main() -> int:
    """Emit an aggregate source-bound report for a committed Python tree."""
    import argparse
    from dataclasses import asdict
    import json
    from pathlib import Path
    from .git_inventory import snapshot_git
    from .python_clones import analyze_parsed, enforce

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--exclude-gitlink", action="append", default=[])
    args = parser.parse_args()
    inventory = snapshot_git(
        args.repo,
        args.revision,
        suffixes=(".py",),
        excluded_gitlinks=frozenset(args.exclude_gitlink),
    )
    if not inventory.files:
        parser.error("no Python files in pinned inventory")
    files: dict[str, tuple[bytes, ast.Module]] = {}
    reports: list[dict[str, object]] = []
    failures = 0
    for file in inventory.files:
        name = file.entry.path
        tree, receipt = parse_source(name, file.data)
        files[name] = file.data, tree
        result = inspect_parsed(file.data, tree, receipt)
        failures += len(result.findings)
        reports.append(
            {
                "source": name,
                "sha256": file.sha256,
                "mode": file.entry.mode,
                "oid": file.entry.oid,
                "adapter": receipt.adapter_version,
                "findings": [asdict(f) for f in result.findings],
                "unsupported": result.unsupported,
            }
        )
    calls = analyze_parsed(files)
    call_error = None
    try:
        enforce(calls)
    except ValueError as error:
        call_error = str(error)
        failures += 1
    print(
        json.dumps(
            {
                "schema": "python-structure-v1",
                "commit": inventory.revision,
                "excluded_gitlinks": [
                    asdict(link) for link in inventory.excluded_gitlinks
                ],
                "files": reports,
                "resolved": len(calls.graph.edges),
                "unresolved": len(calls.graph.unresolved),
                "callable_error": call_error,
                "failures": failures,
            },
            sort_keys=True,
        )
    )
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
