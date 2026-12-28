# SPDX-License-Identifier: BSD-3-Clause
"""One tracked inventory and explicit strict tool configs for a Python project."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable, Mapping
import configparser
import hashlib
import importlib
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib
from typing import Any

from . import pyright_runtime

_prefix = (__package__ or "").rpartition(".")[0]
process = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
source = importlib.import_module(
    f"{_prefix}.source_ast.python_source" if _prefix else "source_ast.python_source"
)


def tracked_python(root: Path) -> list[str]:
    """One NUL-safe index read. A gitlink's sources have their own quality gate."""
    raw: bytes = process.run(
        ["git", "ls-files", "--stage", "-z", "--", "*.py", "*.pyi"],
        cwd=root,
        check=True,
        stdout=process.PIPE,
    ).stdout
    records = raw.split(b"\0")
    if records.pop() or not records:
        raise ValueError("empty or unterminated Python inventory")
    files: list[str] = []
    for item in records:
        header, name = item.split(b"\t", 1)
        mode, _, stage = header.split()
        path = name.decode("utf-8")
        target = root / path
        if (
            mode not in (b"100644", b"100755")
            or stage != b"0"
            or not target.is_file()
            or target.resolve() != root.resolve() / path
        ):
            raise ValueError(f"missing, linked or unmerged Python source: {path}")
        files.append(path)
    if len(set(files)) != len(files):
        raise ValueError("duplicate Python source")
    return files


def _enforce_structure(
    name: str, data: bytes, tree: ast.Module, receipt: object
) -> None:
    adapter = importlib.import_module(
        f"{_prefix}.source_ast.python_structure"
        if _prefix
        else "source_ast.python_structure"
    )
    report = adapter.inspect_parsed(data, tree, receipt)
    if report.findings:
        details = [
            f"{name} {finding.metric} {finding.label!r} observed={finding.observed} limit={finding.limit} at {finding.node_path!r}"
            for finding in report.findings
        ]
        raise ValueError("\n".join(details))


def parse_inventory(
    root: Path,
    files: list[str],
    visit: Callable[[str, ast.Module], None] | None = None,
    *,
    collect: Callable[[str, bytes, ast.Module], None] | None = None,
    structure: bool = False,
) -> str:
    digest = hashlib.sha256()
    for name in sorted(files):
        data = (root / name).read_bytes()
        tree, receipt = source.parse_source(name, data)
        digest.update(receipt.json_bytes())
        if structure:
            _enforce_structure(name, data, tree, receipt)
        if collect is not None:
            collect(name, data, tree)
        if visit is not None:
            visit(name, tree)
    return digest.hexdigest()


def _only(settings: Mapping[str, Any], allowed: set[str], tool: str) -> None:
    extra = set(settings) - allowed
    if extra:
        raise ValueError(f"unreviewed {tool} overlay: {sorted(extra)}")


def configs(root: Path) -> tuple[Path, Path, Path]:
    project = root / "pyproject.toml"
    tools: dict[str, dict[str, Any]] = (
        tomllib.loads(project.read_text(encoding="utf-8")).get("tool", {})
        if project.exists()
        else {}
    )
    mypy = root / "mypy.ini"
    if mypy.exists():
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(mypy.read_text(encoding="utf-8"))
        if parser.defaults() or not parser.getboolean("mypy", "strict", fallback=False):
            raise ValueError("mypy strict required")
        _only(
            parser["mypy"],
            {
                "strict",
                "python_version",
                "platform",
                "mypy_path",
                "explicit_package_bases",
            },
            "mypy",
        )
        for name in parser.sections():
            if name != "mypy" and (
                not name.startswith("mypy-")
                or dict(parser[name]) != {"follow_untyped_imports": "True"}
            ):
                raise ValueError(f"unreviewed mypy section {name}")
    else:
        mypy = project
        settings = tools.get("mypy", {})
        if settings.get("strict") is not True:
            raise ValueError("mypy strict required")
        _only(
            settings,
            {
                "strict",
                "files",
                "exclude",
                "python_version",
                "platform",
                "explicit_package_bases",
                "mypy_path",
            },
            "mypy",
        )

    pyright = root / "pyrightconfig.json"
    if pyright.exists():
        settings = json.loads(pyright.read_text(encoding="utf-8"))
    else:
        pyright = project
        settings = tools.get("pyright", {})
    if settings.get("typeCheckingMode") != "strict":
        raise ValueError("Pyright strict required")
    _only(
        settings,
        {
            "typeCheckingMode",
            "include",
            "exclude",
            "extraPaths",
            "venvPath",
            "venv",
            "pythonVersion",
            "pythonPlatform",
        },
        "Pyright",
    )

    ruff = root / "ruff.toml"
    if ruff.exists():
        settings = tomllib.loads(ruff.read_text(encoding="utf-8"))
    else:
        ruff = project
        settings = tools.get("ruff", {})
    _only(
        settings,
        {"lint", "line-length", "target-version", "extend-exclude", "exclude", "src"},
        "Ruff",
    )
    lint = settings.get("lint", {})
    _only(lint, {"select", "extend-select", "preview"}, "Ruff lint")
    required = {"E4", "E7", "E9", "F"}
    if not required.issubset(lint.get("select", required)):
        raise ValueError("Ruff baseline required")
    return ruff, mypy, pyright


def verify_output_summary(action: str, output: str, paths: list[str]) -> None:
    count = len(paths)
    unit = "file" if count == 1 else "files"
    if action == "inventory":
        observed = output.splitlines()
        if count and len(observed) == count and set(observed) == set(paths):
            return
    elif (
        count
        and output.strip()
        == {
            "format": f"{count} {unit} already formatted",
            "lint": "All checks passed!",
            "types": f"Success: no issues found in {count} source {unit}",
        }[action]
    ):
        return
    raise ValueError(
        f"{action} tool coverage mismatch for {count} files: {output[:300]!r}"
    )


def check(
    root: Path,
    files: list[str],
    *,
    verify_output: bool = False,
    settings: tuple[Path, Path, Path] | None = None,
) -> None:
    if not files or len(files) != len(set(files)):
        raise ValueError("empty or repeated Python source")
    ruff, mypy, pyright = settings or configs(root)
    paths = [str((root / name).absolute()) for name in files]
    steps = [
        ("format", "ruff", ["format", "--check", "--config", str(ruff.resolve())]),
        ("lint", "ruff", ["check", "--config", str(ruff.resolve())]),
        ("types", "mypy", ["--config-file", str(mypy.resolve())]),
    ]
    if verify_output:
        steps.insert(
            0,
            (
                "inventory",
                "ruff",
                ["check", "--show-files", "--config", str(ruff.resolve())],
            ),
        )
    for action, module, args in steps:
        print(
            f"Checking {len(files)} sources with {module} {version(module)}", flush=True
        )
        try:
            result = process.run(
                process.python_argv("source", "-m", module, *args, *paths),
                cwd=root,
                check=True,
                stdout=process.PIPE if verify_output else None,
                text=True,
                timeout=300,
            )
        except subprocess.CalledProcessError as exc:
            if exc.stdout:
                print(exc.stdout, flush=True)
            raise
        if verify_output:
            verify_output_summary(action, result.stdout, paths)

    check_pyright(root, pyright, files)


def check_pyright(root: Path, config: Path, files: list[str]) -> None:
    """Pyright 1.1.414 skips hidden descendants even with explicit argv."""
    runtime = pyright_runtime.resolve()
    groups: dict[Path, list[str]] = {}
    for name in files:
        path = root / name
        if (
            Path(name).is_absolute()
            or ".." in Path(name).parts
            or path.parent.resolve() != root.resolve() / Path(name).parent
        ):
            raise ValueError("invalid Python source path")
        base = root
        for part in Path(name).parents:
            if part.name.startswith("."):
                base = root / part
                break
        groups.setdefault(base, []).append(str(path.absolute()))
    for base, paths in groups.items():
        if base == root:
            _pyright(runtime, root, config, paths)
            continue
        # Keep original paths, package roots, configured interpreter and strictness.
        settings = (
            json.loads(config.read_bytes())
            if config.suffix == ".json"
            else tomllib.loads(config.read_text("utf-8"))["tool"]["pyright"]
        )
        extra = [
            str((root / item).resolve()) for item in settings.get("extraPaths", [])
        ]
        with tempfile.NamedTemporaryFile(
            dir=base, suffix=".json", delete=False
        ) as handle:
            temporary = Path(handle.name)
        try:
            temporary.write_text(
                json.dumps(
                    {
                        "extends": str(config.resolve()),
                        "extraPaths": [str(root.resolve()), *extra],
                    }
                ),
                encoding="utf8",
            )
            _pyright(runtime, root, temporary, paths)
        finally:
            temporary.unlink(missing_ok=True)


def _pyright(
    runtime: pyright_runtime.Runtime, root: Path, config: Path, paths: list[str]
) -> None:
    for batch in pyright_runtime.batches(runtime, config, paths):
        print(
            f"Checking {len(batch.files)} sources with pyright {pyright_runtime.PYRIGHT} on Node {pyright_runtime.NODE}",
            flush=True,
        )
        try:
            result = process.run(
                list(batch.argv),
                env=batch.environment(),
                cwd=root,
                check=True,
                stdout=process.PIPE,
                text=True,
                timeout=300,
            )
        except subprocess.CalledProcessError as error:
            print(error.stdout, flush=True)
            raise
        batch.validate(result.stdout)


def run(
    root: Path,
    visit: Callable[[str, ast.Module], None] | None = None,
    *,
    collect: Callable[[str, bytes, ast.Module], None] | None = None,
    structure: bool = False,
) -> list[str]:
    files = tracked_python(root)
    print(
        "Python AST inventory SHA-256",
        parse_inventory(root, files, visit, collect=collect, structure=structure),
    )
    check(root, files)
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path.cwd())
    parser.add_argument("--structure", action="store_true")
    options = parser.parse_args()
    run(options.root.resolve(), structure=options.structure)
