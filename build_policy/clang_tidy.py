# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed clang-tidy checks on selected Git sources and compile contexts.

The caller authenticates compiler installation, target/sysroot and external
header authority and excludes concurrent writers. This is not an execution or
semantic-equivalence proof. Only explicit source/header selection is claimed.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from . import clang_safeguards
from .clang_tidy_plan import Command, dependency_paths, parse_commands

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)
checkout: Any = importlib.import_module(
    f"{_prefix}.git_support.checkout" if _prefix else "git_support.checkout"
)

SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".hxx")


@dataclass(frozen=True)
class TidyReceipt:
    revision: str
    target: str
    compiler_sha256: str
    tidy_sha256: str
    preset_sha256: str
    compiler_version: str
    tidy_version: str
    resource_directory: str
    selection_sha256: str
    enabled_checks_sha256: str
    compilation_database_sha256: str
    selected_sha256: tuple[tuple[str, str], ...]
    jobs: tuple[dict[str, object], ...]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def selection_digest(
    revision: str,
    target: str,
    translation_units: tuple[str, ...],
    headers: tuple[str, ...],
    links: frozenset[str],
) -> str:
    """Canonical intended scope; the expected digest must be externally pinned."""
    value = {
        "schema": "clang-tidy-selection-v1",
        "revision": revision,
        "target": target,
        "translation_units": sorted(translation_units),
        "headers": sorted(headers),
        "excluded_gitlinks": sorted(links),
    }
    return _sha(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    )


def _read(path: Path, limit: int) -> bytes:
    if (
        path.resolve(strict=True) != path
        or not path.is_file()
        or path.stat().st_size > limit
    ):
        raise ValueError("missing, linked or oversized input: " + str(path))
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError("input changed or exceeded bound")
    return data


def _version(path: Path, root: Path, environment: dict[str, str]) -> str:
    output: str = process.check_output(
        [str(path), "--version"], cwd=root, env=environment, text=True, timeout=30
    )
    if not output.strip() or len(output) > 16384:
        raise ValueError("missing or excessive tool version output")
    return output.strip()


def _resource_directory(clang: Path, root: Path, environment: dict[str, str]) -> Path:
    output: str = process.check_output(
        [str(clang), "--no-default-config", "-print-resource-dir"],
        cwd=root,
        env=environment,
        text=True,
        timeout=30,
    )
    value = output.strip()
    if not value or "\n" in value or len(value) > 4096:
        raise ValueError("invalid compiler resource directory")
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("linked or missing compiler resource directory")
    return path


def _same_toolchain(compiler_version: str, tidy_version: str) -> None:
    pattern = r"\bversion\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
    compiler = re.search(pattern, compiler_version.splitlines()[0])
    tidy = re.search(pattern, tidy_version.splitlines()[0])
    if compiler is None or tidy is None or compiler.group(1) != tidy.group(1):
        raise ValueError("compiler and clang-tidy versions are incompatible")


def _source_snapshot(
    root: Path, revision: str, selected: tuple[str, ...], links: frozenset[str]
) -> Any:
    snap = inventory.snapshot_git(
        root, revision, targets=frozenset(selected), excluded_gitlinks=links
    )
    checkout.require_clean(root, snap.revision)
    if len(snap.files) != len(selected):
        raise ValueError("source selection is incomplete")
    for file in snap.files:
        path = root / file.entry.path
        if _read(path, 16 * 1024 * 1024) != file.data:
            raise ValueError("selected source differs from Git snapshot")
        clang_safeguards.check_format_content(file.data)
        lowered = file.data.lower()
        if (
            b"nolint" in lowered
            or b"clang-tidy off" in lowered
            or re.search(rb"#\s*pragma\s+(?:clang|gcc)\s+diagnostic", lowered)
            is not None
            or b"system_header" in lowered
            or b"_pragma" in lowered
        ):
            raise ValueError("source contains formatting or tidy suppression")
    clang_safeguards.check_ignored(root, selected)
    clang_safeguards.check_format_config(root, selected)
    return snap


def _run_output(
    argv: list[str], cwd: Path, environment: dict[str, str]
) -> tuple[bytes, bytes]:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        result = process.run(
            argv, cwd=cwd, env=environment, stdout=stdout, stderr=stderr, timeout=90
        )
        if stdout.tell() > 8 * 1024 * 1024 or stderr.tell() > 8 * 1024 * 1024:
            raise ValueError("compiler or tidy output exceeds bound")
        stdout.seek(0)
        stderr.seek(0)
        out, err = stdout.read(), stderr.read()
    if result.returncode != 0:
        raise ValueError(
            "native tool failed: "
            + (out + err).decode("utf-8", errors="replace")[:4000]
        )
    return out, err


def _check_preset(
    tidy: Path, preset: Path, root: Path, environment: dict[str, str]
) -> str:
    options = f"--config-file={preset}"
    verified, errors = _run_output(
        [str(tidy), "--verify-config", options], root, environment
    )
    if not verified.strip() or errors.strip():
        raise ValueError("clang-tidy did not verify its config")
    output, errors = _run_output(
        [str(tidy), "--list-checks", options], root, environment
    )
    required = {
        "google-build-using-namespace",
        "readability-function-cognitive-complexity",
        "misc-include-cleaner",
        "misc-no-recursion",
    }
    found = set(output.decode("utf-8").splitlines())
    if errors.strip() or not {"    " + name for name in required} <= found:
        raise ValueError("clang-tidy is missing required checks")
    return _sha(output)


def _subject_flags(command: Command, header: bool) -> list[str]:
    flags = list(command.flags)
    if header:
        flags += ["-x", "c-header" if command.source.suffix == ".c" else "c++-header"]
    return flags


def _deps(
    command: Command,
    clang: Path,
    environment: dict[str, str],
    subject: Path,
    header: bool,
    resource: Path,
) -> tuple[tuple[Path, ...], list[str], str]:
    argv = [
        str(clang),
        "--no-default-config",
        f"-resource-dir={resource}",
        *_subject_flags(command, header),
        "-M",
        "-MT",
        "vt",
        str(subject),
    ]
    out, err = _run_output(argv, command.directory, environment)
    if err:
        raise ValueError("compiler dependency scan produced diagnostics")
    dependencies = dependency_paths(out.decode("utf-8"), command.directory)
    if subject not in dependencies:
        raise ValueError("subject absent from dependency output")
    return dependencies, argv, _sha(out)


def _verify_dependencies(
    deps: tuple[Path, ...],
    root: Path,
    selected: dict[Path, str],
    external: dict[Path, str],
) -> None:
    for path in deps:
        expected = (
            selected.get(path) if path.is_relative_to(root) else external.get(path)
        )
        if expected is None or _sha(_read(path, 64 * 1024 * 1024)) != expected:
            raise ValueError("unlisted or changed compiler dependency: " + str(path))


def _run_tidy(
    tidy: Path,
    preset: Path,
    command: Command,
    subject: Path,
    header: bool,
    root: Path,
    environment: dict[str, str],
    resource: Path,
) -> dict[str, object]:
    flags = _subject_flags(command, header)
    argv = [
        str(tidy),
        str(subject),
        "--quiet",
        "--warnings-as-errors=*",
        f"--config-file={preset}",
        "--header-filter=^" + re.escape(str(root)) + "/",
        "--system-headers",
        "--",
        "--no-default-config",
        f"-resource-dir={resource}",
        *flags,
    ]
    out, err = _run_output(argv, command.directory, environment)
    if out.strip() or err.strip():
        raise ValueError("clang-tidy produced diagnostics or unsupported output")
    return {
        "subject": str(subject.relative_to(root)),
        "owner": str(command.source.relative_to(root)),
        "header": header,
        "cwd": str(command.directory),
        "argv": argv,
        "stdout_sha256": _sha(out),
        "stderr_sha256": _sha(err),
        "status": 0,
    }


def _header_job(
    command: Command,
    header: Path,
    root: Path,
    source_hashes: dict[Path, str],
    external_dependencies: dict[Path, str],
    clang: Path,
    tidy: Path,
    preset: Path,
    resource: Path,
    environment: dict[str, str],
) -> tuple[dict[str, object], tuple[Path, ...]]:
    deps, argv, digest = _deps(command, clang, environment, header, True, resource)
    _verify_dependencies(deps, root, source_hashes, external_dependencies)
    job = _run_tidy(tidy, preset, command, header, True, root, environment, resource)
    job["compile_arguments"] = command.arguments
    job["dependency_argv"] = argv
    job["dependency_output_sha256"] = digest
    job["dependencies"] = tuple(
        (str(p), source_hashes.get(p, external_dependencies.get(p))) for p in deps
    )
    return job, deps


def _external_paths(dependencies: tuple[Path, ...], root: Path) -> set[Path]:
    return {path for path in dependencies if not path.is_relative_to(root)}


def _paths(root: Path, names: tuple[str, ...]) -> set[Path]:
    return {root / name for name in names}


def _dependency_receipt(
    deps: tuple[Path, ...], selected: dict[Path, str], external: dict[Path, str]
) -> tuple[tuple[str, str | None], ...]:
    return tuple((str(p), selected.get(p, external.get(p))) for p in deps)


def _run_jobs(
    commands: tuple[Command, ...],
    root: Path,
    headers: tuple[str, ...],
    source_hashes: dict[Path, str],
    external_dependencies: dict[Path, str],
    clang: Path,
    clang_tidy: Path,
    preset: Path,
    resource: Path,
) -> tuple[list[dict[str, object]], set[Path]]:
    environment = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LC_ALL": "C"}
    jobs: list[dict[str, object]] = []
    seen_headers: set[Path] = set()
    seen_external: set[Path] = set()
    if len(commands) > 1024:
        raise ValueError("too many compilation contexts")
    for command in commands:
        deps, dependency_argv, dependency_sha256 = _deps(
            command, clang, environment, command.source, False, resource
        )
        _verify_dependencies(deps, root, source_hashes, external_dependencies)
        seen_external.update(_external_paths(deps, root))
        owners = sorted(set(deps) & _paths(root, headers))
        seen_headers.update(owners)
        if len(jobs) + len(owners) + 1 > 4096:
            raise ValueError("too many clang-tidy jobs")
        job = _run_tidy(
            clang_tidy,
            preset,
            command,
            command.source,
            False,
            root,
            environment,
            resource,
        )
        job["compile_arguments"] = command.arguments
        job["dependency_argv"] = dependency_argv
        job["dependency_output_sha256"] = dependency_sha256
        job["dependencies"] = _dependency_receipt(
            deps, source_hashes, external_dependencies
        )
        jobs.append(job)
        for header in owners:
            header_job, header_deps = _header_job(
                command,
                header,
                root,
                source_hashes,
                external_dependencies,
                clang,
                clang_tidy,
                preset,
                resource,
                environment,
            )
            seen_external.update(_external_paths(header_deps, root))
            jobs.append(header_job)
    if seen_headers != _paths(root, headers) or seen_external != set(
        external_dependencies
    ):
        raise ValueError("unowned selected header or unused external dependency")
    return jobs, seen_external


def _validate_selection(
    revision: str,
    target: str,
    translation_units: tuple[str, ...],
    headers: tuple[str, ...],
    excluded_gitlinks: frozenset[str],
    expected: str,
) -> str:
    selected = (*translation_units, *headers)
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
        raise ValueError("an exact source commit is required")
    selection = selection_digest(
        revision, target, translation_units, headers, excluded_gitlinks
    )
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or selection != expected:
        raise ValueError("source selection differs from independent authority")
    if (
        not translation_units
        or len(selected) > 256
        or len(selected) != len(set(selected))
        or any(not n.endswith(SOURCE_SUFFIXES) for n in translation_units)
        or any(not n.endswith(HEADER_SUFFIXES) for n in headers)
    ):
        raise ValueError("invalid or empty translation-unit/header selection")
    return selection


def check_snapshot(
    root: Path,
    *,
    revision: str,
    excluded_gitlinks: frozenset[str],
    translation_units: tuple[str, ...],
    headers: tuple[str, ...],
    compile_database: Path,
    expected_database_sha256: str,
    expected_selection_sha256: str,
    expected_compiler_sha256: str,
    expected_tidy_sha256: str,
    expected_preset_sha256: str,
    clang: Path,
    clang_tidy: Path,
    compiler_version: str,
    tidy_version: str,
    target: str,
    external_dependencies: dict[Path, str],
) -> TidyReceipt:
    """Run TU and each owning-header context on exact authenticated inputs."""
    if os.name != "posix":
        raise ValueError("clang-tidy snapshot checking currently requires POSIX")
    root = root.resolve(strict=True)
    selected = (*translation_units, *headers)
    selection = _validate_selection(
        revision,
        target,
        translation_units,
        headers,
        excluded_gitlinks,
        expected_selection_sha256,
    )
    snap = _source_snapshot(root, revision, selected, excluded_gitlinks)
    source_hashes = {root / item.entry.path: item.sha256 for item in snap.files}
    clang, clang_tidy = clang.resolve(strict=True), clang_tidy.resolve(strict=True)
    preset = Path(__file__).resolve().parent / "presets/.clang-tidy"
    database = compile_database.resolve(strict=True)
    if database != compile_database or database.is_relative_to(root):
        raise ValueError("compile database must be external and nonlinked")
    before = tuple(
        _sha(_read(p, 256 * 1024 * 1024)) for p in (clang, clang_tidy, preset, database)
    )
    expected_tools = (
        expected_compiler_sha256,
        expected_tidy_sha256,
        expected_preset_sha256,
    )
    if (
        any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in expected_tools)
        or before[:3] != expected_tools
    ):
        raise ValueError("native tools or preset differ from independent authority")
    if (
        not re.fullmatch(r"[0-9a-f]{64}", expected_database_sha256)
        or before[3] != expected_database_sha256
    ):
        raise ValueError("compile database differs from independent authority")
    environment = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LC_ALL": "C"}
    cv, tv = _version(clang, root, environment), _version(clang_tidy, root, environment)
    if cv != compiler_version or tv != tidy_version:
        raise ValueError("compiler or clang-tidy version differs")
    _same_toolchain(cv, tv)
    resource = _resource_directory(clang, root, environment)
    enabled_checks = _check_preset(clang_tidy, preset, root, environment)
    commands = parse_commands(
        _read(database, 8 * 1024 * 1024), root, clang, translation_units, target
    )
    if any(
        p.is_relative_to(root)
        or p.resolve(strict=True) != p
        or not re.fullmatch(r"[0-9a-f]{64}", h)
        for p, h in external_dependencies.items()
    ):
        raise ValueError("invalid external dependency manifest")
    jobs, seen_external = _run_jobs(
        commands,
        root,
        headers,
        source_hashes,
        external_dependencies,
        clang,
        clang_tidy,
        preset,
        resource,
    )
    if (
        not jobs
        or _source_snapshot(root, revision, selected, excluded_gitlinks) != snap
        or before
        != tuple(
            _sha(_read(p, 256 * 1024 * 1024))
            for p in (clang, clang_tidy, preset, database)
        )
    ):
        raise ValueError("source or native tools changed during checking")
    _verify_dependencies(
        tuple(sorted(seen_external)), root, source_hashes, external_dependencies
    )
    return TidyReceipt(
        snap.revision,
        target,
        before[0],
        before[1],
        before[2],
        cv,
        tv,
        str(resource),
        selection,
        enabled_checks,
        before[3],
        tuple(sorted((str(p.relative_to(root)), h) for p, h in source_hashes.items())),
        tuple(jobs),
    )
