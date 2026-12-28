# SPDX-License-Identifier: BSD-3-Clause
"""Restricted single-file C++ facts from real Clang AST and clang-tidy output.

Caller serializes compiler runs. Headers, directives and macro-expanded source
locations are refused. This adapter does not claim general C++ coverage.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
from pathlib import Path
import tempfile
from typing import Any, cast

from .shared_provenance import Node, build_provenance
from .structural_catalog import AdapterFact, Catalog, Limits, catalog

_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
_process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
_FLAGS = (
    "--no-default-config",
    "--target=aarch64-unknown-linux-gnu",
    "-std=c++20",
    "-nostdinc",
    "-nostdinc++",
    "-Werror=date-time",
)
_FUNCTIONS = frozenset(
    {
        "FunctionDecl",
        "CXXMethodDecl",
        "CXXConstructorDecl",
        "CXXDestructorDecl",
        "CXXConversionDecl",
    }
)
_RECORDS = frozenset({"CXXRecordDecl", "RecordDecl"})


@dataclass(frozen=True)
class ClangReport:
    catalog: Catalog
    clang_sha256: str
    clang_tidy_sha256: str
    clang_version: str
    clang_tidy_version: str
    flags: tuple[str, ...]
    ast_flags: tuple[str, ...]
    tidy_options: str
    dependencies: tuple[str, ...]
    tidy_returncode: int
    tidy_stdout: str
    tidy_stderr: str


def _hash(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _position(value: object, source_len: int, *, end: bool) -> int | None:
    if not isinstance(value, dict):
        return None
    point = cast(dict[str, Any], value)
    if "spellingLoc" in point or "expansionLoc" in point or "includedFrom" in point:
        raise ValueError("macro or external source location is unsupported")
    offset = point.get("offset")
    if offset is None:
        return None
    length = point.get("tokLen", 0) if end else 0
    if (
        type(offset) is not int
        or type(length) is not int
        or not 0 <= offset <= offset + length <= source_len
    ):
        raise ValueError("invalid Clang source position")
    return offset + length


@dataclass
class _Occurrence:
    item: dict[str, Any]
    kind: str
    children: list[object]
    begin: int
    finish: int
    path: tuple[str, ...]
    parent_record: tuple[str, ...] | None

    def node(self) -> Node:
        return Node(self.path, self.kind, self.path[-1], self.begin, self.finish)


def _implicit(data: bytes, children: list[object]) -> None:
    pending = children.copy()
    while pending:
        descendant = pending.pop()
        if not isinstance(descendant, dict):
            raise ValueError("invalid Clang descendant")
        entry = cast(dict[str, Any], descendant)
        descendant_range = entry.get("range", {})
        if not isinstance(descendant_range, dict):
            raise ValueError("invalid Clang descendant range")
        descendant_range = cast(dict[str, Any], descendant_range)
        if (
            _position(descendant_range.get("begin"), len(data), end=False) is not None
            or _position(entry.get("loc"), len(data), end=False) is not None
        ):
            raise ValueError("unanchored parent has anchored descendant")
        nested = entry.get("inner", [])
        if not isinstance(nested, list):
            raise ValueError("invalid Clang descendant children")
        pending.extend(cast(list[object], nested))


def _occurrence(
    data: bytes,
    obj: object,
    path: tuple[str, ...],
    parent_record: tuple[str, ...] | None,
) -> _Occurrence | None:
    if len(path) > 512 or not isinstance(obj, dict):
        raise ValueError("invalid or excessive Clang AST")
    item = cast(dict[str, Any], obj)
    kind = item.get("kind")
    if not isinstance(kind, str) or not kind:
        raise ValueError("Clang AST node lacks kind")
    span = item.get("range", {})
    if not isinstance(span, dict):
        raise ValueError("invalid Clang range")
    span = cast(dict[str, Any], span)
    begin = _position(span.get("begin"), len(data), end=False)
    finish = _position(span.get("end"), len(data), end=True)
    if (begin is None) != (finish is None):
        raise ValueError("partial Clang source range")
    if begin is not None and finish is not None and begin > finish:
        raise ValueError("reversed Clang source range")
    children = item.get("inner", [])
    if not isinstance(children, list):
        raise ValueError("invalid Clang child list")
    # Implicit and external builtins without source locations do not carry
    # user-authored facts. Do not promote their descendants into this scope.
    if begin is None:
        if _position(item.get("loc"), len(data), end=False) is not None:
            raise ValueError("source node has no range")

        _implicit(data, cast(list[object], children))
        return None
    assert finish is not None
    return _Occurrence(
        item, kind, cast(list[object], children), begin, finish, path, parent_record
    )


def _facts(current: _Occurrence, facts: list[AdapterFact]) -> None:
    item, kind, children = current.item, current.kind, current.children
    begin, path, parent_record = current.begin, current.path, current.parent_record
    name = item.get("name")
    label = name if isinstance(name, str) and name else f"{kind}@{begin}"
    if kind == "UsingDirectiveDecl":
        facts.append(AdapterFact("wildcard", path, label))
    if (
        kind == "FieldDecl"
        and parent_record is not None
        and not item.get("isImplicit", False)
    ):
        facts.append(AdapterFact("field", parent_record, f"{begin}:{label}"))
    if (
        kind in _FUNCTIONS
        and not item.get("isImplicit", False)
        and any(
            isinstance(child, dict)
            and cast(dict[str, Any], child).get("kind")
            in ("CompoundStmt", "CXXTryStmt")
            for child in children
        )
    ):
        facts.append(AdapterFact("function", path, label))


def _children(
    children: list[object], path: tuple[str, ...], record: tuple[str, ...] | None
) -> list[tuple[object, tuple[str, ...], tuple[str, ...] | None]]:
    return [
        (children[i], (*path, f"inner[{i}]"), record)
        for i in reversed(range(len(children)))
    ]


def extract_clang_nodes(
    data: bytes, tree: object
) -> tuple[tuple[Node, ...], tuple[AdapterFact, ...]]:
    if (
        not isinstance(tree, dict)
        or cast(dict[str, Any], tree).get("kind") != "TranslationUnitDecl"
    ):
        raise ValueError("invalid Clang translation unit")
    nodes: list[Node] = []
    facts: list[AdapterFact] = []
    count = 0

    root = cast(dict[str, Any], tree)
    children = root.get("inner", [])
    if not isinstance(children, list):
        raise ValueError("invalid Clang root children")

    pending = _children(cast(list[object], children), ("root",), None)
    parents: list[_Occurrence] = []
    while pending or parents:
        # A sibling at the same depth closes the current occurrence. Preserve
        # the original postorder and expand enclosing spans across child ranges.
        if parents and (not pending or len(pending[-1][1]) <= len(parents[-1].path)):
            done = parents.pop()
            nodes.append(done.node())
            if parents:
                parent = parents[-1]
                parent.begin = min(parent.begin, done.begin)
                parent.finish = max(parent.finish, done.finish)
            continue
        count += 1
        if count > 500_000:
            raise ValueError("invalid or excessive Clang AST")
        current = _occurrence(data, *pending.pop())
        if current is None:
            continue
        _facts(current, facts)
        parents.append(current)
        if current.kind != "UsingShadowDecl":
            record = (
                current.path
                if current.kind in _RECORDS
                and current.item.get("completeDefinition") is True
                else current.parent_record
            )
            pending.extend(_children(current.children, current.path, record))
    nodes.append(Node(("root",), "TranslationUnitDecl", "root", 0, len(data)))
    return tuple(nodes), tuple(
        sorted(facts, key=lambda f: (f.node_path, f.kind, f.label))
    )


def inspect_source(
    path: str, data: bytes, *, clang: Path, clang_tidy: Path, limits: Limits = Limits()
) -> ClangReport:
    """Run Clang on a standalone C++20 translation unit with no headers.

    The conservative byte screen rejects preprocessor directive introducers,
    including those in comments/literals; it is a refusal gate, not a parser.
    The fixed Linux target is part of the reported flags. Exact cognitive
    scores are not inferred from absence of a tidy warning.
    """
    if len(data) > 65536 or any(marker in data for marker in (b"#", b"%:", b"??=")):
        raise ValueError("preprocessor directives are outside the standalone scope")
    data.decode("utf-8")
    clang = clang.resolve(strict=True)
    clang_tidy = clang_tidy.resolve(strict=True)
    before = (_hash(clang), _hash(clang_tidy))
    with tempfile.TemporaryDirectory(prefix="verified-clang-") as tmp:
        work = Path(tmp)
        (work / "input.cpp").write_bytes(data)
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(work),
            "TMPDIR": str(work),
            "LC_ALL": "C",
        }
        version: str = _process.check_output(
            [str(clang), "--version"], cwd=work, env=env, text=True, timeout=30
        )
        tidy_version: str = _process.check_output(
            [str(clang_tidy), "--version"], cwd=work, env=env, text=True, timeout=30
        )
        dep: str = _process.check_output(
            [str(clang), *_FLAGS, "-M", "-MT", "catalog", "input.cpp"],
            cwd=work,
            env=env,
            text=True,
            timeout=60,
        )
        if dep != "catalog: input.cpp\n":
            raise ValueError("external or unexpected compiler dependency")
        with tempfile.TemporaryFile() as output:
            _process.run(
                [
                    str(clang),
                    *_FLAGS,
                    "-fsyntax-only",
                    "-Xclang",
                    "-ast-dump=json",
                    "input.cpp",
                ],
                cwd=work,
                env=env,
                stdout=output,
                stderr=_process.PIPE,
                check=True,
                timeout=90,
            )
            if output.tell() > 32 * 1024 * 1024:
                raise ValueError("Clang AST exceeds budget")
            output.seek(0)
            tree: object = json.load(output)
        nodes, facts = extract_clang_nodes(data, tree)
        provenance = build_provenance(
            path,
            data,
            language="c++",
            adapter="clang-json-ast",
            adapter_version=f"{before[0]}:{version.strip()}",
            tokens=(),
            nodes=nodes,
        )
        report = catalog(
            data,
            provenance,
            facts=facts,
            capabilities=frozenset({"function", "field", "wildcard"}),
            limits=limits,
        )
        options = json.dumps(
            {
                "Checks": "-*,readability-function-cognitive-complexity",
                "CheckOptions": {
                    "readability-function-cognitive-complexity.Threshold": "25"
                },
            }
        )
        tidy = _process.run(
            [
                str(clang_tidy),
                "input.cpp",
                "--quiet",
                "--warnings-as-errors=readability-function-cognitive-complexity",
                f"--config={options}",
                "--",
                *_FLAGS,
            ],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        diagnostic = tidy.stdout + tidy.stderr
        marker = "[readability-function-cognitive-complexity"
        if (
            tidy.returncode not in (0, 1)
            or "[clang-diagnostic-error]" in diagnostic
            or (tidy.returncode == 1 and marker not in diagnostic)
            or (tidy.returncode == 0 and marker in diagnostic)
            or any(
                "error:" in line and marker not in line
                for line in diagnostic.splitlines()
            )
        ):
            raise ValueError("clang-tidy did not produce a supported threshold result")
        if (_hash(clang), _hash(clang_tidy)) != before:
            raise ValueError("Clang executable changed during inspection")
        return ClangReport(
            report,
            before[0],
            before[1],
            version.strip(),
            tidy_version.strip(),
            _FLAGS,
            ("-fsyntax-only", "-Xclang", "-ast-dump=json"),
            options,
            ("input.cpp",),
            tidy.returncode,
            tidy.stdout,
            tidy.stderr,
        )


def enforce_native(report: ClangReport) -> None:
    """Enforce namespace-import and native tidy checks for this bounded report."""
    if "wildcard" not in report.catalog.capabilities:
        raise ValueError("namespace import coverage unavailable")
    if any(fact.kind == "wildcard" for fact in report.catalog.facts):
        raise ValueError("namespace imports are forbidden")
    if report.tidy_returncode != 0:
        raise ValueError("native cognitive complexity threshold exceeded")
