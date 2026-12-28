# SPDX-License-Identifier: BSD-3-Clause
"""Python structural candidates from the same parsed inventory as call resolution."""

from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, replace
import hashlib
import sys

from .clone_policy import CallableRecord, build_callable
from .python_call_graph import CallGraph, analyze_trees
from .python_source import parse_source

_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
_COMPLEX = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    ast.Global,
    ast.Nonlocal,
    ast.Import,
    ast.ImportFrom,
    ast.ExceptHandler,
    ast.Match,
    ast.comprehension,
    ast.TypeAlias,
)


@dataclass(frozen=True)
class Inventory:
    graph: CallGraph
    records: tuple[CallableRecord, ...]
    trivial: frozenset[str]

    def implementations(self) -> tuple[CallableRecord, ...]:
        """Exclude only empty declarations and constant lambdas from clone checks."""
        return tuple(
            record for record in self.records if record.identity not in self.trivial
        )


def _trivial(fn: _Function) -> bool:
    if isinstance(fn, ast.Lambda):
        return isinstance(fn.body, ast.Constant)
    if len(fn.body) != 1:
        return False
    stmt = fn.body[0]
    return isinstance(stmt, ast.Pass) or (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _describe(node: _Function) -> tuple[str, str, bool]:
    # Defaults, annotations and decorators evaluate outside the local body.
    # Preserve keyword-visible parameter names and every non-local name.
    signature = deepcopy(node)
    body: Sequence[ast.AST]
    if isinstance(signature, ast.Lambda):
        body = [signature.body]
        signature.body = ast.Constant(value=None)
    else:
        signature.name = "<callable>"
        body = signature.body
        signature.body = []
    nodes = [item for root in body for item in ast.walk(root)]
    safe = not getattr(node, "type_params", ()) and not any(
        isinstance(item, _COMPLEX)
        or (
            isinstance(item, ast.Name)
            and item.id in {"locals", "vars", "eval", "exec", "dir"}
        )
        for item in nodes
    )
    if safe:
        _rename_bindings(signature.args, nodes)
    return ast.dump(signature), repr(tuple(ast.dump(stmt) for stmt in body)), safe


def _rename_bindings(args: ast.arguments, nodes: list[ast.AST]) -> None:
    names: dict[str, str] = {}
    public = {
        a.arg for a in [*args.args, *args.kwonlyargs, args.kwarg, args.vararg] if a
    }
    for arg in args.posonlyargs:
        arg.arg = names.setdefault(arg.arg, f"$local{len(names)}")
    for item in nodes:
        if (
            isinstance(item, ast.Name)
            and isinstance(item.ctx, (ast.Store, ast.Del))
            and item.id not in public
        ):
            names.setdefault(item.id, f"$local{len(names)}")
    for item in nodes:
        if isinstance(item, ast.Name):
            item.id = names.get(item.id, item.id)


def analyze(files: Mapping[str, bytes]) -> Inventory:
    """Parse each file once. Retain all records; consumers select actionable groups."""
    return analyze_parsed(
        {path: (data, parse_source(path, data)[0]) for path, data in files.items()}
    )


def _line_starts(data: bytes) -> list[int]:
    offsets = [3 if data.startswith(b"\xef\xbb\xbf") else 0]
    offsets.extend(
        i + 1
        for i, b in enumerate(data)
        if b == 10 or (b == 13 and data[i + 1 : i + 2] != b"\n")
    )
    return offsets


def analyze_parsed(files: Mapping[str, tuple[bytes, ast.Module]]) -> Inventory:
    """Use trusted parser pairs directly from python_quality, without reparsing."""
    trees: dict[str, ast.Module] = {}
    hashes: list[tuple[str, str]] = []
    starts: dict[str, list[int]] = {}
    index: dict[tuple[str, int, int], _Function] = {}
    for path, (data, tree) in sorted(files.items()):
        trees[path] = tree
        hashes.append((path, hashlib.sha256(data).hexdigest()))
        offsets = _line_starts(data)
        starts[path] = offsets
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                index[path, node.lineno, node.col_offset] = node
    graph = replace(analyze_trees(trees), source_sha256=tuple(hashes))
    targets: dict[str, list[str]] = defaultdict(list)
    unknown: dict[str, list[str]] = defaultdict(list)
    for edge in graph.edges:
        targets[edge.caller].append(edge.callee)
    for unresolved in graph.unresolved:
        unknown[unresolved.caller].append(unresolved.expression)
    records: list[CallableRecord] = []
    trivial: set[str] = set()
    for symbol in graph.nodes:
        if symbol.kind not in ("lambda", "function", "async-function"):
            continue
        fn = index.pop((symbol.path, symbol.line, symbol.column))
        if fn.end_lineno is None or fn.end_col_offset is None:
            raise ValueError("missing callable source span")
        if _trivial(fn):
            trivial.add(symbol.identity)
        lines = starts[symbol.path]
        signature, body, safe = _describe(fn)
        records.append(
            build_callable(
                identity=symbol.identity,
                language="python",
                adapter="ast",
                adapter_version=f"1/{sys.version_info.major}.{sys.version_info.minor}",
                source_path=symbol.path,
                qualified_name=symbol.qualified_name,
                start_byte=lines[fn.lineno - 1] + fn.col_offset,
                end_byte=lines[fn.end_lineno - 1] + fn.end_col_offset,
                scope_key=repr((symbol.path, symbol.qualified_name.rpartition(".")[0])),
                configuration=(),
                signature=signature,
                body=body,
                normalization="alpha" if safe else "exact",
                resolved_calls=tuple(targets[symbol.identity]),
                unresolved_calls=tuple(unknown[symbol.identity]),
            )
        )
    if index:
        raise ValueError("unmapped callable nodes")
    return Inventory(graph, tuple(records), frozenset(trivial))


def enforce(inventory: Inventory) -> None:
    """Strict policy for projects forbidding resolved cycles and local structural clones."""
    from .clone_policy import call_components, group_candidates

    own = {r.identity: r.resolved_calls for r in inventory.records}
    result = call_components(inventory.records)
    if result.resolved_external_calls:
        raise ValueError("unmapped callable target")
    for group in result.components:
        if len(group) > 1 or any(name in own[name] for name in group):
            raise ValueError(f"recursive Python call group: {group}")
    candidates = group_candidates(inventory.implementations())
    if candidates:
        names = [tuple(r.identity for r in c.records) for c in candidates]
        raise ValueError(f"duplicate Python implementations: {names}")
