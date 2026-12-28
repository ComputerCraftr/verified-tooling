# SPDX-License-Identifier: BSD-3-Clause
"""Bound source AST occurrences to exact Isabelle byte-list declarations.

This stages syntax only. The authenticated adapter, the consumer's semantic
lowering, theorem acceptance and actual Isabelle execution remain separate.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from source_ast.shared_provenance import Provenance

_prefix = (__package__ or "").rpartition(".")[0]
_provenance = importlib.import_module(
    f"{_prefix}.source_ast.shared_provenance"
    if _prefix
    else "source_ast.shared_provenance"
)

MARKER = b"{{PROJECTIONS}}"
MAX_SOURCE = 65536
MAX_TEMPLATE = 1048576
MAX_PROJECTIONS = 128

_SUPPORTED = {
    ("rust", "syn"): frozenset({"RustCallable"}),
    ("c++", "clang-json-ast"): frozenset(
        {"FunctionDecl", "CompoundStmt", "ReturnStmt", "IntegerLiteral"}
    ),
}


@dataclass(frozen=True)
class Requirement:
    name: str
    path: tuple[str, ...]
    kind: str
    role: str
    source_sha256: str
    term_sha256: str


@dataclass(frozen=True)
class StagedImport:
    theory: bytes
    receipt: bytes


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def byte_term(name: str, content: bytes) -> bytes:
    """Produce only a deterministic Isabelle nat-list declaration."""
    if not re.fullmatch(r"imp_[A-Za-z][A-Za-z0-9_]*", name):
        raise ValueError("invalid Isabelle identifier")
    if len(content) > MAX_SOURCE:
        raise ValueError("projection exceeds byte limit")
    values = ", ".join(str(value) for value in content)
    return f'definition {name} :: "nat list" where "{name} = [{values}]"\n'.encode(
        "ascii"
    )


def typed_term(name: str, content: bytes, kind: str) -> bytes:
    """Expose both exact source bytes and the checked AST kind to Isabelle."""
    if not kind.isascii() or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", kind):
        raise ValueError("invalid AST kind")
    return byte_term(name, content) + byte_term(name + "_kind", kind.encode("ascii"))


def stage(
    source: bytes,
    provenance: Provenance,
    template: bytes,
    *,
    expected_source_path: str,
    expected_source_sha256: str,
    expected_language: str,
    expected_adapter: str,
    expected_adapter_version: str,
    expected_template_sha256: str,
    requirements: tuple[Requirement, ...],
    selected: tuple[str, ...],
) -> StagedImport:
    """Require exact predeclared identities, coverage, source slices and terms."""
    if len(source) > MAX_SOURCE or len(template) > MAX_TEMPLATE:
        raise ValueError("proof import exceeds byte limit")
    if (
        provenance.source_path,
        provenance.source_sha256,
        provenance.language,
        provenance.adapter,
        provenance.adapter_version,
    ) != (
        expected_source_path,
        expected_source_sha256,
        expected_language,
        expected_adapter,
        expected_adapter_version,
    ):
        raise ValueError("source or adapter identity mismatch")
    checked = _provenance.build_provenance(
        provenance.source_path,
        source,
        language=provenance.language,
        adapter=provenance.adapter,
        adapter_version=provenance.adapter_version,
        tokens=provenance.tokens,
        nodes=provenance.nodes,
    )
    if checked != provenance:
        raise ValueError("source or provenance changed")
    if digest(template) != expected_template_sha256 or template.count(MARKER) != 1:
        raise ValueError("template identity or marker mismatch")
    if not requirements or len(requirements) > MAX_PROJECTIONS:
        raise ValueError("empty or excessive required projections")
    names = [requirement.name for requirement in requirements]
    if (
        len(set(names)) != len(names)
        or len(set(selected)) != len(selected)
        or set(selected) != set(names)
    ):
        raise ValueError("missing, repeated or unexpected projection")
    supported = _SUPPORTED.get((provenance.language, provenance.adapter))
    if supported is None or any(
        requirement.kind not in supported for requirement in requirements
    ):
        raise ValueError("unsupported adapter or AST fact")
    if set(names) & {name + "_kind" for name in names}:
        raise ValueError("projection identifier collision")
    nodes = {node.path: node for node in provenance.nodes}
    if len({requirement.path for requirement in requirements}) != len(requirements):
        raise ValueError("multiple projections select one AST occurrence")
    declarations: list[bytes] = []
    covered: list[dict[str, object]] = []
    for requirement in sorted(requirements, key=lambda item: item.name):
        node = nodes.get(requirement.path)
        if node is None or (node.kind, node.role) != (
            requirement.kind,
            requirement.role,
        ):
            raise ValueError("unknown or changed AST occurrence")
        content = source[node.start : node.end]
        declaration = typed_term(requirement.name, content, node.kind)
        if (
            digest(content) != requirement.source_sha256
            or digest(declaration) != requirement.term_sha256
        ):
            raise ValueError("source slice or emitted term changed")
        declarations.append(declaration)
        covered.append(
            {
                "name": requirement.name,
                "path": list(node.path),
                "kind": node.kind,
                "role": node.role,
                "sourceSha256": digest(content),
                "termSha256": digest(declaration),
            }
        )
    theory = template.replace(MARKER, b"\n".join(declarations))
    receipt = {
        "schema": "typed-isabelle-import-v1",
        "sourcePath": provenance.source_path,
        "sourceSha256": provenance.source_sha256,
        "provenanceSha256": digest(provenance.json_bytes()),
        "language": provenance.language,
        "adapter": provenance.adapter,
        "adapterVersion": provenance.adapter_version,
        "templateSha256": digest(template),
        "theorySha256": digest(theory),
        "projections": covered,
        "proofChecked": False,
    }
    return StagedImport(
        theory,
        (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "ascii"
        ),
    )


def verify_receipt(staged: StagedImport, receipt: bytes, theory: bytes) -> None:
    """Compare exact regenerated output; a staging receipt is not a proof receipt."""
    if receipt != staged.receipt or theory != staged.theory:
        raise ValueError("proof import or coverage receipt differs")


def bind_semantics(
    source_stage: StagedImport,
    semantic_projection: bytes,
    template: bytes,
    *,
    expected_source_receipt_sha256: str,
    expected_semantic_sha256: str,
    expected_template_sha256: str,
) -> StagedImport:
    """Bind a consumer-checked semantic lowering to a verified source stage.

    The consumer is responsible for verifying the lowering against its actual
    typed AST. This function checks exact immutable bytes, not that relationship.
    """
    source_marker = b"{{SOURCE_PROJECTIONS}}"
    semantic_marker = b"{{SEMANTIC_PROJECTION}}"
    if (
        len(template) > MAX_TEMPLATE
        or len(semantic_projection) > MAX_TEMPLATE
        or digest(source_stage.receipt) != expected_source_receipt_sha256
        or digest(semantic_projection) != expected_semantic_sha256
        or digest(template) != expected_template_sha256
        or template.count(source_marker) != 1
        or template.count(semantic_marker) != 1
    ):
        raise ValueError("semantic import identity or template mismatch")
    # The prior receipt must itself bind these source-projection bytes.
    raw_receipt: object = json.loads(source_stage.receipt)
    if not isinstance(raw_receipt, dict):
        raise ValueError("invalid source-stage receipt")
    receipt = cast(dict[str, object], raw_receipt)
    if (
        receipt.get("schema") != "typed-isabelle-import-v1"
        or receipt.get("proofChecked") is not False
        or receipt.get("theorySha256") != digest(source_stage.theory)
    ):
        raise ValueError("invalid source-stage receipt")
    theory = template.replace(source_marker, source_stage.theory).replace(
        semantic_marker, semantic_projection
    )
    result = {
        "schema": "typed-isabelle-semantic-import-v1",
        "sourceReceiptSha256": digest(source_stage.receipt),
        "semanticSha256": digest(semantic_projection),
        "templateSha256": digest(template),
        "theorySha256": digest(theory),
        "proofChecked": False,
    }
    return StagedImport(
        theory,
        (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "ascii"
        ),
    )
