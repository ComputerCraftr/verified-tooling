# SPDX-License-Identifier: BSD-3-Clause
"""Join controlled Cargo and emission observations; not a build sandbox.

The controller must capture complete source/dependency/toolchain inputs, run the
commands in the recorded environment, and prevent concurrent modifications. This
module validates and joins those observations; it cannot authenticate an
untrusted controller, compiler, build script, or omitted dependency.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Mapping

from . import cargo_events


@dataclass(frozen=True)
class FileIdentity:
    path: str
    sha256: str
    size: int
    mode: int


def file_identity(path: Path) -> FileIdentity:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("file must have an absolute canonical path")
    before = path.stat()
    if not path.is_file():
        raise ValueError("not a regular file")
    data = path.read_bytes()
    after = path.stat()
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ) or len(data) != after.st_size:
        raise ValueError("file changed during reading")
    return FileIdentity(
        str(path), hashlib.sha256(data).hexdigest(), len(data), after.st_mode
    )


def _values(values: tuple[str, ...]) -> None:
    if not values or any(not item or "\0" in item for item in values):
        raise ValueError("missing command or invalid argument")


# Exact allowlist avoids silently inheriting Cargo, compiler, loader, or proxy
# overrides. Values remain private; receipts contain only names and a digest.
_ALLOWED_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "LC_ALL",
        "LANG",
    }
)


def environment_identity(values: tuple[tuple[str, str], ...]) -> dict[str, object]:
    if not values or tuple(sorted(values)) != values:
        raise ValueError("environment must be sorted and nonempty")
    keys = [key for key, _ in values]
    if len(keys) != len(set(keys)) or any(
        key not in _ALLOWED_ENV or "\0" in value for key, value in values
    ):
        raise ValueError("environment includes unsupported or duplicate keys")
    encoded = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )
    return {"keys": keys, "sha256": hashlib.sha256(encoded).hexdigest()}


@dataclass(frozen=True)
class Context:
    """Complete input closure as observed by the trusted controller."""

    source_revision: str
    source_tree: str
    source: tuple[FileIdentity, ...]
    dependencies: tuple[FileIdentity, ...]
    toolchain: tuple[FileIdentity, ...]
    environment: tuple[tuple[str, str], ...]
    build_argv: tuple[str, ...]

    def verify(self) -> None:
        for value in (self.source_revision, self.source_tree):
            if len(value) not in (40, 64) or any(
                c not in "0123456789abcdef" for c in value
            ):
                raise ValueError("invalid source identity")
        _values(self.build_argv)
        if (
            not self.source
            or not self.dependencies
            or not self.toolchain
            or not self.environment
        ):
            raise ValueError("incomplete controller input inventory")
        paths = [
            item.path
            for group in (self.source, self.dependencies, self.toolchain)
            for item in group
        ]
        if len(paths) != len(set(paths)):
            raise ValueError("duplicate input")
        environment_identity(self.environment)
        for group in (self.source, self.dependencies, self.toolchain):
            for item in group:
                if file_identity(Path(item.path)) != item:
                    raise ValueError("input changed")


def selected_executable(
    events: str, plan: Mapping[cargo_events.Target, bool], selected: cargo_events.Target
) -> FileIdentity:
    return file_identity(cargo_events.selected_executable(events, dict(plan), selected))


def _verify_outputs(outputs: Mapping[str, FileIdentity]) -> None:
    if len({item.path for item in outputs.values()}) != len(outputs):
        raise ValueError("duplicate output path")
    for name, identity in outputs.items():
        path = PurePosixPath(name)
        if (
            path.is_absolute()
            or str(path) != name
            or any(p in ("", ".", "..") for p in name.split("/"))
            or "\\" in name
        ):
            raise ValueError("invalid output name")
        if file_identity(Path(identity.path)) != identity or identity.size == 0:
            raise ValueError("output changed or empty")


def seal(
    before: Context,
    after: Context,
    events: str,
    plan: Mapping[cargo_events.Target, bool],
    selected: cargo_events.Target,
    artifact: FileIdentity,
    emission_argv: tuple[str, ...],
    emission_environment: tuple[tuple[str, str], ...],
    exit_code: int,
    outputs: Mapping[str, FileIdentity],
) -> bytes:
    """Validate controlled observations and return a stable receipt.

    Calling this does not itself execute or attest either command. The caller
    must bind these arguments to observations captured by its trusted supervisor.
    """
    before.verify()
    after.verify()
    args = before.build_argv
    if (
        Path(args[0]).name not in ("cargo", "cargo.exe")
        or "build" not in args
        or "--locked" not in args
        or "--message-format=json" not in args
        or not any(
            args[i : i + 2] == ("--bin", selected.name) for i in range(len(args) - 1)
        )
    ):
        raise ValueError("build invocation does not select the locked binary")
    if before != after or selected_executable(events, plan, selected) != artifact:
        raise ValueError("build context or executable changed")
    _values(emission_argv)
    if emission_argv[0] != artifact.path or exit_code != 0 or not outputs:
        raise ValueError("incomplete or failed emission")
    emission_env = environment_identity(emission_environment)
    _verify_outputs(outputs)
    before.verify()
    if file_identity(Path(artifact.path)) != artifact:
        raise ValueError("executable changed during sealing")
    if any(file_identity(Path(item.path)) != item for item in outputs.values()):
        raise ValueError("output changed during sealing")
    payload = {
        "schema": "controlled-cargo-producer-observation-v1",
        "trust": "trusted-controller-and-complete-input-closure-required",
        "source_revision": before.source_revision,
        "source_tree": before.source_tree,
        "source": [vars(x) for x in before.source],
        "dependencies": [vars(x) for x in before.dependencies],
        "toolchain": [vars(x) for x in before.toolchain],
        "build_argv": before.build_argv,
        "build_environment": environment_identity(before.environment),
        "cargo_events_sha256": hashlib.sha256(events.encode()).hexdigest(),
        "target": vars(selected),
        "executable": vars(artifact),
        "emission_argv": emission_argv,
        "emission_environment": emission_env,
        "outputs": {k: vars(v) for k, v in sorted(outputs.items())},
    }
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
