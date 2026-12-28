# SPDX-License-Identifier: BSD-3-Clause
"""Read-only structural types shared by standalone and package imports."""

from typing import Protocol


class Node(Protocol):
    @property
    def path(self) -> tuple[str, ...]: ...

    @property
    def kind(self) -> str: ...

    @property
    def role(self) -> str: ...

    @property
    def start(self) -> int: ...

    @property
    def end(self) -> int: ...


class Provenance(Protocol):
    @property
    def source_path(self) -> str: ...

    @property
    def source_sha256(self) -> str: ...

    @property
    def source_bytes(self) -> int: ...

    @property
    def language(self) -> str: ...

    @property
    def adapter(self) -> str: ...

    @property
    def adapter_version(self) -> str: ...

    @property
    def tokens(self) -> tuple[object, ...]: ...

    @property
    def nodes(self) -> tuple[Node, ...]: ...

    def json_bytes(self) -> bytes: ...


class CallableRecord(Protocol):
    @property
    def identity(self) -> str: ...

    @property
    def adapter_version(self) -> str: ...

    @property
    def normalization(self) -> str: ...

    @property
    def resolved_calls(self) -> tuple[str, ...]: ...

    @property
    def unresolved_calls(self) -> tuple[str, ...]: ...

    @property
    def configuration(self) -> tuple[str, ...]: ...

    @property
    def start_byte(self) -> int: ...

    @property
    def end_byte(self) -> int: ...


class RustSynReport(Protocol):
    @property
    def source_path(self) -> str: ...

    @property
    def callables(self) -> tuple[CallableRecord, ...]: ...

    @property
    def unsupported_items(self) -> int: ...

    @property
    def unresolved_calls(self) -> int: ...

    @property
    def unresolved_value_paths(self) -> int: ...

    @property
    def unresolved_type_paths(self) -> int: ...

    @property
    def unresolved_attribute_contexts(self) -> int: ...

    @property
    def opaque_callables(self) -> int: ...
