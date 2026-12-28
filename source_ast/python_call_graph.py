# SPDX-License-Identifier: BSD-3-Clause
"""Conservative lexical Python call graph; not a complete runtime call graph."""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import importlib
import os
from pathlib import Path, PurePosixPath
from typing import cast

from .python_source import parse_source

_process = importlib.import_module(
    f"{__package__.rsplit('.', 1)[0]}.python_process"
    if __package__ and "." in __package__
    else "python_process"
)
_git_snapshot = importlib.import_module(
    f"{__package__.rsplit('.', 1)[0]}.git_snapshot"
    if __package__ and "." in __package__
    else "git_snapshot"
)


@dataclass(frozen=True)
class Symbol:
    identity: str
    path: str
    qualified_name: str
    line: int
    column: int
    kind: str


@dataclass(frozen=True)
class Call:
    caller: str
    callee: str
    line: int
    column: int


@dataclass(frozen=True)
class UnresolvedCall:
    caller: str
    expression: str
    line: int
    column: int
    reason: str


@dataclass(frozen=True)
class CallGraph:
    nodes: tuple[Symbol, ...]
    edges: tuple[Call, ...]
    unresolved: tuple[UnresolvedCall, ...]
    source_sha256: tuple[tuple[str, str], ...] = ()
    revision: str | None = None
    excluded_gitlinks: tuple[tuple[str, str], ...] = ()

    def adjacency(self) -> dict[str, tuple[str, ...]]:
        """Return resolved edges only; unresolved calls remain separate."""
        result: dict[str, list[str]] = {node.identity: [] for node in self.nodes}
        for edge in self.edges:
            result[edge.caller].append(edge.callee)
        return {node: tuple(targets) for node, targets in result.items()}


@dataclass
class _Binding:
    kind: str
    value: str = ""
    expr: ast.expr | None = None
    scope: _Scope | None = None


def _new_bindings() -> dict[str, list[_Binding]]:
    return {}


@dataclass
class _Scope:
    path: str
    module: str
    prefix: str
    caller: str
    parent: _Scope | None
    is_class: bool = False
    is_comprehension: bool = False
    allow_class_parent: bool = False
    bindings: dict[str, list[_Binding]] = field(default_factory=_new_bindings)
    star_import: bool = False

    def add(self, name: str, binding: _Binding) -> None:
        self.bindings.setdefault(name, []).append(binding)


@dataclass(frozen=True)
class _Pending:
    caller: str
    scope: _Scope
    node: ast.Call


def _module_name(path: str) -> str:
    parsed = PurePosixPath(path)
    if (
        not path
        or "\\" in path
        or parsed.is_absolute()
        or str(parsed) != path
        or any(x in ("", ".", "..") for x in path.split("/"))
        or parsed.suffix != ".py"
    ):
        raise ValueError("Python source paths must be normalized relative .py files")
    parts = list(parsed.with_suffix("").parts)
    if parts[-1] == "__init__" and len(parts) > 1:
        parts.pop()
    if not parts or any(not part.isidentifier() for part in parts):
        return "@path:" + path
    return ".".join(parts)


def _position(node: ast.AST) -> tuple[int, int]:
    line = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    if type(line) is not int or type(col) is not int or line < 1 or col < 0:
        raise ValueError("AST node lacks a valid source position")
    return line, col


def _require_expression(value: object) -> ast.expr:
    if not isinstance(value, ast.expr):
        raise ValueError("missing expression")
    return value


def _targets(target: ast.expr) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for item in target.elts for name in _targets(item)]
    if isinstance(target, ast.Starred):
        return _targets(target.value)
    return []


class _Collector(ast.NodeVisitor):
    def __init__(self, path: str, module: str, root: _Scope) -> None:
        self.path: str = path
        self.module: str = module
        self.scope: _Scope = root
        self.nodes: list[Symbol] = []
        self.pending: list[_Pending] = []
        self.class_scopes: dict[str, _Scope] = {}
        self.lambda_ids: dict[ast.Lambda, str] = {}
        self.dynamic_attributes = False

    def _symbol(self, node: ast.AST, name: str, kind: str) -> Symbol:
        line, col = _position(node)
        qualified = f"{self.scope.prefix}.{name}" if self.scope.prefix else name
        ident = f"{self.path}::{qualified}@{line}:{col}"
        symbol = Symbol(ident, self.path, qualified, line, col, kind)
        self.nodes.append(symbol)
        return symbol

    def visit_Call(self, node: ast.Call) -> None:
        self.pending.append(_Pending(self.scope.caller, self.scope, node))
        self.generic_visit(node)

    def _parameters(self, args: ast.arguments, scope: _Scope) -> None:
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
            scope.add(arg.arg, _Binding("unknown"))
        if args.vararg:
            scope.add(args.vararg.arg, _Binding("unknown"))
        if args.kwarg:
            scope.add(args.kwarg.arg, _Binding("unknown"))

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        symbol = self._symbol(
            node,
            node.name,
            "async-function" if isinstance(node, ast.AsyncFunctionDef) else "function",
        )
        self.scope.add(
            node.name,
            _Binding("unknown" if node.decorator_list else "function", symbol.identity),
        )
        for item in [
            *node.decorator_list,
            *node.args.defaults,
            *[x for x in node.args.kw_defaults if x is not None],
        ]:
            self.visit(item)
        previous = self.scope
        type_parameters = cast(list[ast.AST], getattr(node, "type_params", []))
        annotation_scope = _Scope(
            self.path,
            self.module,
            previous.prefix,
            previous.caller,
            previous,
            allow_class_parent=True,
        )
        for parameter in type_parameters:
            name = getattr(parameter, "name", None)
            if isinstance(name, str):
                annotation_scope.add(name, _Binding("unknown"))
        self.scope = annotation_scope
        if node.returns:
            self.visit(node.returns)
        parameters = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        if node.args.vararg:
            parameters.append(node.args.vararg)
        if node.args.kwarg:
            parameters.append(node.args.kwarg)
        for argument in parameters:
            if argument.annotation:
                self.visit(argument.annotation)
        for parameter in type_parameters:
            self.visit(parameter)
        self.scope = previous
        local = _Scope(
            self.path, self.module, symbol.qualified_name, symbol.identity, previous
        )
        self._parameters(node.args, local)
        for parameter in type_parameters:
            name = getattr(parameter, "name", None)
            if isinstance(name, str):
                local.add(name, _Binding("unknown"))
        self.scope = local
        for statement in node.body:
            self.visit(statement)
        self.scope = previous

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        symbol = self._symbol(node, "<lambda>", "lambda")
        self.lambda_ids[node] = symbol.identity
        for item in [
            *node.args.defaults,
            *[x for x in node.args.kw_defaults if x is not None],
        ]:
            self.visit(item)
        previous = self.scope
        local = _Scope(
            self.path, self.module, symbol.qualified_name, symbol.identity, previous
        )
        self._parameters(node.args, local)
        self.scope = local
        self.visit(node.body)
        self.scope = previous

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        symbol = self._symbol(node, node.name, "class")
        previous = self.scope
        type_parameters = cast(list[ast.AST], getattr(node, "type_params", []))
        annotation_scope = _Scope(
            self.path,
            self.module,
            previous.prefix,
            previous.caller,
            previous,
            allow_class_parent=True,
        )
        for parameter in type_parameters:
            name = getattr(parameter, "name", None)
            if isinstance(name, str):
                annotation_scope.add(name, _Binding("unknown"))
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.scope = annotation_scope
        for item in [*type_parameters, *node.bases, *[x.value for x in node.keywords]]:
            self.visit(item)
        self.scope = previous
        local = _Scope(
            self.path,
            self.module,
            symbol.qualified_name,
            symbol.identity,
            annotation_scope if type_parameters else previous,
            is_class=True,
        )
        self.class_scopes[symbol.identity] = local
        self.scope.add(
            node.name,
            _Binding(
                "unknown"
                if node.decorator_list or node.bases or node.keywords
                else "class",
                symbol.identity,
            ),
        )
        self.scope = local
        for statement in node.body:
            self.visit(statement)
        self.scope = previous

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            bound = item.asname or item.name.split(".")[0]
            module = item.name if item.asname else item.name.split(".")[0]
            self.scope.add(bound, _Binding("module", module))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        package = (
            self.module.split(".")
            if self.path.endswith("/__init__.py")
            else self.module.split(".")[:-1]
        )
        if node.level > len(package) or (
            node.level and self.module.startswith("@path:")
        ):
            module = ""
        else:
            prefix = package[: len(package) - node.level + 1] if node.level else []
            module = ".".join([*prefix, *([node.module] if node.module else [])])
        for item in node.names:
            if item.name == "*":
                self.scope.star_import = True
            else:
                binding = (
                    _Binding("import", f"{module}:{item.name}")
                    if module
                    else _Binding("unknown")
                )
                self.scope.add(item.asname or item.name, binding)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            names = _targets(target)
            if not names:
                self.dynamic_attributes = True
            for name in names:
                self.scope.add(
                    name,
                    _Binding("alias", expr=node.value, scope=self.scope)
                    if len(names) == 1 and len(node.targets) == 1
                    else _Binding("unknown"),
                )
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value:
            self.visit(node.value)
        for name in _targets(node.target):
            self.scope.add(name, _Binding("unknown"))
        if not _targets(node.target):
            self.dynamic_attributes = True
        self.visit(node.annotation)
        self.visit(node.target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        for name in _targets(node.target):
            self.scope.add(name, _Binding("unknown"))
        if not _targets(node.target):
            self.dynamic_attributes = True
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        target_scope = self.scope
        while target_scope.is_comprehension and target_scope.parent is not None:
            target_scope = target_scope.parent
        for name in _targets(node.target):
            target_scope.add(name, _Binding("unknown"))
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self.scope.add(name, _Binding("unknown"))
            root = self.scope
            while root.parent is not None:
                root = root.parent
            if root is not self.scope:
                root.add(name, _Binding("unknown"))

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        for name in node.names:
            self.scope.add(name, _Binding("unknown"))
            parent = self.scope.parent
            while parent is not None and parent.parent is not None:
                if not parent.is_class:
                    parent.add(name, _Binding("unknown"))
                parent = parent.parent

    def visit_For(self, node: ast.For | ast.AsyncFor) -> None:
        for name in _targets(node.target):
            self.scope.add(name, _Binding("unknown"))
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit_For(node)

    def visit_With(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            if item.optional_vars:
                for name in _targets(item.optional_vars):
                    self.scope.add(name, _Binding("unknown"))
        self.generic_visit(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self.visit_With(node)

    def visit_TypeAlias(self, node: ast.AST) -> None:
        target: object = getattr(node, "name", None)
        if isinstance(target, ast.Name):
            self.scope.add(target.id, _Binding("unknown"))
        previous = self.scope
        self.scope = _Scope(
            self.path,
            self.module,
            previous.prefix,
            previous.caller,
            previous,
            allow_class_parent=True,
        )
        for parameter in cast(list[ast.AST], getattr(node, "type_params", [])):
            name = getattr(parameter, "name", None)
            if isinstance(name, str):
                self.scope.add(name, _Binding("unknown"))
        self.generic_visit(node)
        self.scope = previous

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.scope.add(node.name, _Binding("unknown"))
        self.generic_visit(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            names = _targets(target)
            for name in names:
                self.scope.add(name, _Binding("unknown"))
            if not names:
                self.dynamic_attributes = True
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.scope.add(node.name, _Binding("unknown"))
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self.scope.add(node.name, _Binding("unknown"))

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.scope.add(node.rest, _Binding("unknown"))
        self.generic_visit(node)

    def _comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
    ) -> None:
        previous = self.scope
        if not node.generators:
            raise ValueError("comprehension lacks a generator")
        self.visit(node.generators[0].iter)
        self.scope = _Scope(
            self.path,
            self.module,
            previous.prefix,
            previous.caller,
            previous,
            is_comprehension=True,
        )
        for index, generator in enumerate(node.generators):
            for name in _targets(generator.target):
                self.scope.add(name, _Binding("unknown"))
            if index:
                self.visit(generator.iter)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(_require_expression(node.value))
        else:
            self.visit(node.elt)
        self.scope = previous

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._comprehension(node)


def _lookup(scope: _Scope, name: str) -> _Binding | None:
    current: _Scope | None = scope
    initial = True
    while current:
        if not initial and current.is_class and not scope.allow_class_parent:
            current = current.parent
            continue
        matches = current.bindings.get(name, [])
        if matches:
            return matches[0] if len(matches) == 1 and not current.star_import else None
        if current.star_import:
            return None
        initial = False
        current = current.parent
    return None


def _lookup_local(scope: _Scope, name: str) -> _Binding | None:
    matches = scope.bindings.get(name, [])
    return matches[0] if len(matches) == 1 and not scope.star_import else None


def _resolve(
    expr: ast.expr,
    scope: _Scope,
    modules: Mapping[str, _Scope],
    classes: Mapping[str, _Scope],
    attributes_mutable: bool,
    lambda_ids: Mapping[ast.Lambda, str],
    trail: set[tuple[int, str]],
) -> _Binding | None:
    if isinstance(expr, ast.Lambda):
        identity = lambda_ids.get(expr)
        return _Binding("function", identity) if identity is not None else None
    if isinstance(expr, ast.Name):
        key = (id(scope), expr.id)
        if key in trail:
            return None
        trail = {*trail, key}
        binding = _lookup(scope, expr.id)
        if (
            binding
            and binding.kind == "alias"
            and binding.expr is not None
            and binding.scope is not None
        ):
            return _resolve(
                binding.expr,
                binding.scope,
                modules,
                classes,
                attributes_mutable,
                lambda_ids,
                trail,
            )
        if binding and binding.kind == "import":
            module, _, member = binding.value.partition(":")
            child = f"{module}.{member}" if module else member
            if child in modules:
                return _Binding("module", child)
            owner = modules.get(module)
            return _lookup(owner, member) if owner else None
        return binding
    if isinstance(expr, ast.Attribute):
        parent = _resolve(
            expr.value, scope, modules, classes, attributes_mutable, lambda_ids, trail
        )
        if not parent:
            return None
        if parent.kind == "module":
            child = f"{parent.value}.{expr.attr}"
            if child in modules or any(
                name.startswith(child + ".") for name in modules
            ):
                return _Binding("module", child)
            owner = modules.get(parent.value)
            return _lookup(owner, expr.attr) if owner else None
        if parent.kind == "class" and not attributes_mutable:
            owner = classes.get(parent.value)
            return _lookup_local(owner, expr.attr) if owner else None
    return None


def _is_module(value: object) -> bool:
    return isinstance(value, ast.Module)


def analyze_trees(files: Mapping[str, ast.Module]) -> CallGraph:
    """Analyze already-parsed modules; inputs and dynamic Python behavior are untrusted.

    Calls which cannot be resolved uniquely are retained as unresolved. Runtime
    rebinding, monkey-patching, inheritance, import hooks and reflection are not
    modeled; absence of an edge is not proof that a runtime call cannot occur.
    """
    modules: dict[str, _Scope] = {}
    collectors: list[_Collector] = []
    nodes: list[Symbol] = []
    for path, tree in files.items():
        module = _module_name(path)
        if module in modules or not _is_module(tree):
            raise ValueError("duplicate module identity or invalid AST")
        identity = f"{path}::<module>@1:0"
        root = _Scope(path, module, "", identity, None)
        modules[module] = root
        nodes.append(Symbol(identity, path, "<module>", 1, 0, "module"))
        collector = _Collector(path, module, root)
        collector.visit(tree)
        collectors.append(collector)
        nodes.extend(collector.nodes)
    if len({node.identity for node in nodes}) != len(nodes):
        raise ValueError("duplicate source identity")
    classes = {
        name: scope
        for collector in collectors
        for name, scope in collector.class_scopes.items()
    }
    mutable = any(collector.dynamic_attributes for collector in collectors)
    lambda_ids = {
        node: identity
        for collector in collectors
        for node, identity in collector.lambda_ids.items()
    }
    edges: list[Call] = []
    unresolved: list[UnresolvedCall] = []
    for collector in collectors:
        for pending in collector.pending:
            line, col = _position(pending.node)
            target = _resolve(
                pending.node.func,
                pending.scope,
                modules,
                classes,
                mutable,
                lambda_ids,
                set(),
            )
            if target and target.kind == "function":
                edges.append(Call(pending.caller, target.value, line, col))
            else:
                unresolved.append(
                    UnresolvedCall(
                        pending.caller,
                        ast.unparse(pending.node.func),
                        line,
                        col,
                        "dynamic, external, shadowed or ambiguous target",
                    )
                )
    return CallGraph(tuple(nodes), tuple(edges), tuple(unresolved))


def analyze_sources(files: Mapping[str, bytes]) -> CallGraph:
    """Parse source once per file using the shared provenance adapter."""
    trees: dict[str, ast.Module] = {}
    hashes: list[tuple[str, str]] = []
    for path, data in files.items():
        _module_name(path)
        tree, provenance = parse_source(path, data)
        trees[path] = tree
        hashes.append((path, provenance.source_sha256))
    return replace(analyze_trees(trees), source_sha256=tuple(hashes))


def analyze_git(
    root: Path, revision: str, *, excluded_gitlinks: frozenset[str] = frozenset()
) -> CallGraph:
    """Analyze one pinned Git tree, explicitly reporting any omitted gitlinks.

    Exclusions name exact paths, not verified submodule content; the graph makes
    no claims about excluded dependencies. Unlisted or absent links are refused.
    """
    root = root.resolve(strict=True)
    if not revision or revision.startswith("-"):
        raise ValueError("invalid Git revision")
    overrides = (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    )
    if any(name in os.environ for name in overrides):
        raise ValueError("Git repository or object overrides are unsupported")
    env = os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}
    checkout: str = _process.check_output(
        ["git", "rev-parse", "--show-toplevel"], cwd=root, env=env, text=True
    ).strip()
    if Path(checkout).resolve() != root:
        raise ValueError("repository must be the Git checkout root")
    commit: str = _process.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        cwd=root,
        env=env,
        text=True,
    ).strip()
    raw: bytes = _process.check_output(
        ["git", "ls-tree", "-r", "-z", commit], cwd=root, env=env
    )
    if raw and not raw.endswith(b"\0"):
        raise ValueError("unterminated Git tree")
    entries: list[tuple[str, str]] = []
    excluded: list[tuple[str, str]] = []
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        metadata, sep, name = entry.partition(b"\t")
        fields = metadata.split(b" ")
        if not sep or len(fields) != 3:
            raise ValueError("invalid Git tree record")
        mode, kind, oid = fields
        path = os.fsdecode(name)
        if mode == b"160000":
            if path not in excluded_gitlinks or kind != b"commit":
                raise ValueError("gitlink requires explicit excluded scope")
            excluded.append((path, oid.decode("ascii")))
            continue
        if path.endswith(".py"):
            if mode not in (b"100644", b"100755") or kind != b"blob":
                raise ValueError("unsafe Python source mode")
            entries.append((path, oid.decode("ascii")))
    if {path for path, _ in excluded} != set(excluded_gitlinks):
        raise ValueError("excluded gitlink not present in pinned tree")
    blobs: list[bytes] = _git_snapshot.read_objects(
        root,
        [oid for _, oid in entries],
        "blob",
        max_object_bytes=16 * 1024 * 1024,
        max_total_bytes=256 * 1024 * 1024,
    )
    files = {path: data for (path, _), data in zip(entries, blobs, strict=True)}
    if len(files) != len(entries):
        raise ValueError("duplicate Git source path")
    return replace(
        analyze_sources(files), revision=commit, excluded_gitlinks=tuple(excluded)
    )
