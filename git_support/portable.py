# SPDX-License-Identifier: BSD-3-Clause
"""Bind a reviewed unit-suite capability to a published pytest inventory."""

from __future__ import annotations

from dataclasses import dataclass
import ast
import hashlib
import importlib
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import tomllib
from typing import cast

from .checkout import git_bytes, process, require_clean
from .source_revision import Repository, wire

_prefix = (__package__ or "").rpartition(".")[0]
_plan = importlib.import_module(
    f"{_prefix}.ci_plan.plan" if _prefix else "ci_plan.plan"
)
_matrix = importlib.import_module(
    f"{_prefix}.ci_plan.platform_matrix" if _prefix else "ci_plan.platform_matrix"
)
_inventory = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)
_receipt = importlib.import_module(
    f"{_prefix}.ci_plan.unit_receipt" if _prefix else "ci_plan.unit_receipt"
)


def templates(input_variable: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """One local adapter shape independent of project, host and test names."""
    source = [
        "{runtime}",
        "-IB",
        "-m",
        "verified_tooling.git_support.source_revision",
        "--repo",
        "{project}",
        "--origin",
        "{origin}",
        "--anchor",
        "{anchor}",
        "--unit-policy",
        "{selection}",
    ]
    worker = [*source, "--input-env", input_variable]
    return {"source_argv": source}, {
        "argv": [*worker, "unit"],
        "validator": [*worker, "validate", "{output}"],
    }


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Selection:
    driver: str
    selectors: tuple[str, ...]
    expected: int | None
    collection: str | None
    python: str
    interpreter: str
    declaration: str


def _collection(raw: str) -> tuple[str, str, str]:
    data = json.loads(raw)
    if set(data) != {"prefix", "collector_sha256", "anchor_cases"}:
        raise ValueError("unexpected collection authority")
    prefix, collector, cases = (
        data["prefix"],
        data["collector_sha256"],
        data["anchor_cases"],
    )
    if not isinstance(prefix, str) or not re.fullmatch("[a-z_]{1,64}", prefix):
        raise ValueError("invalid property namespace")
    if not all(
        isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
        for v in (collector, cases)
    ):
        raise ValueError("invalid collector or anchor digest")
    return prefix, collector, cases


def _anchor_names(repo: Repository, selectors: tuple[str, ...]) -> set[tuple[str, str]]:
    snapshot = _inventory.snapshot_git(
        repo.root,
        repo.anchor,
        targets=frozenset(selectors),
        excluded_gitlinks=frozenset({"verified_tooling"}),
    )
    return {
        (f.entry.path, node.name)
        for f in snapshot.files
        for node in ast.parse(f.data).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    }


def select(root: Path, source: str, declaration: str) -> Selection:
    """Only an operator may name a driver and targets. Repository data can narrow them."""
    raw = json.loads(declaration)
    if (
        not isinstance(raw, dict)
        or json.dumps(raw, sort_keys=True, separators=(",", ":")) != declaration
    ):
        raise ValueError("noncanonical unit declaration")
    data = cast(dict[str, object], raw)
    if set(data) != {
        "driver",
        "driver_sha256",
        "manifest_sha256",
        "selectors",
        "expected",
        "python",
        "interpreter",
    }:
        raise ValueError("unexpected unit authority")
    driver, paths, count = data["driver"], data["selectors"], data["expected"]
    collection = None
    if isinstance(count, dict):
        collection = json.dumps(count, sort_keys=True, separators=(",", ":"))
        _, collector, _ = _collection(collection)
        if digest(git_bytes(root, "show", source + ":tests/conftest.py")) != collector:
            raise ValueError("unapproved collection harness")
        count = None
    elif type(count) is not int or count <= 0:
        raise ValueError("missing unit targets")
    if not isinstance(driver, str) or not re.fullmatch(
        r"[a-z_]\w*(?:\.[a-z_]\w*)+", driver, re.ASCII
    ):
        raise ValueError("invalid unit adapter")
    if not isinstance(paths, list) or not 1 <= len(cast(list[object], paths)) <= 32:
        raise ValueError("missing unit targets")
    if not all(isinstance(p, str) for p in cast(list[object], paths)):
        raise ValueError("test paths must be strings")
    selectors = tuple(cast(list[str], paths))
    if any(
        not re.fullmatch(r"(?:[\w-]+/)+test_[\w-]+\.py", p, re.ASCII) for p in selectors
    ) or len(set(selectors)) != len(selectors):
        raise ValueError("invalid test selector")
    _verify_tree(root, source, driver, selectors, data)
    python, interpreter = data["python"], data["interpreter"]
    if (
        not isinstance(python, str)
        or not isinstance(interpreter, str)
        or not re.fullmatch("[0-9a-f]{64}", interpreter)
    ):
        raise ValueError("missing interpreter authority")
    _matrix.Platform("linux", "host", python, "python", "unit").row()
    return Selection(
        driver,
        selectors,
        count,
        collection,
        python,
        interpreter,
        digest(declaration.encode()),
    )


def _verify_tree(
    root: Path,
    source: str,
    driver: str,
    selectors: tuple[str, ...],
    data: dict[str, object],
) -> None:
    entry = driver.replace(".", "/") + ".py"
    required = frozenset((*selectors, entry, "pyproject.toml"))
    snapshot = _inventory.snapshot_git(
        root,
        source,
        targets=required,
        excluded_gitlinks=frozenset({"verified_tooling"}),
    )
    files = {item.entry.path: item for item in snapshot.files}
    if (
        snapshot.revision != source
        or files.keys() != required
        or files[entry].sha256 != data["driver_sha256"]
        or files["pyproject.toml"].sha256 != data["manifest_sha256"]
    ):
        raise ValueError("unit authority differs from approved tree")
    roots = tomllib.loads(files["pyproject.toml"].data.decode())["tool"]["pytest"][
        "ini_options"
    ]["testpaths"]
    if not isinstance(roots, list) or any(
        not any(
            str(Path(p).parent) == r or p.startswith(r + "/")
            for r in cast(list[str], roots)
        )
        for p in selectors
    ):
        raise ValueError("selection outside declared test roots")


def checkout_detached(cache: Path, root: Path, source: str) -> None:
    git_bytes(
        cache,
        "-c",
        "core.hooksPath=/dev/null",
        "clone",
        "--quiet",
        "--shared",
        "--no-checkout",
        "--no-recurse-submodules",
        "--",
        str(cache),
        str(root),
    )
    git_bytes(
        root,
        "-c",
        "core.hooksPath=/dev/null",
        "checkout",
        "--quiet",
        "--detach",
        source,
    )


def _clean(root: Path, ids: dict[str, str]) -> None:
    require_clean(root, ids["source"])
    require_clean(root / "verified_tooling", ids["pin"])


def _report(scratch: Path) -> bytes:
    report = scratch / "unit-output" / "unit.xml"
    if (
        report.resolve(strict=True) != report
        or not report.is_file()
        or not 0 < report.stat().st_size <= 8388608
    ):
        raise ValueError("invalid unit receipt")
    return report.read_bytes()


def _run(
    repo: Repository,
    ids: dict[str, str],
    policy: Selection,
    scratch: Path,
    timeout: int,
) -> None:
    python = repo.root.parent / "python" / "bin" / "python"
    if digest(python.read_bytes()) != policy.interpreter:
        raise ValueError("unapproved project interpreter")
    row = _matrix.Platform("linux", "host", policy.python, "python", "unit").row()
    if sys.platform != "linux" or platform.machine() != row["arch"]:
        raise ValueError("wrong execution platform")
    with tempfile.TemporaryDirectory(dir=scratch) as folder:
        root = Path(folder) / "source"
        checkout_detached(repo.root, root, ids["source"])
        checkout_detached(
            repo.root / "verified_tooling", root / "verified_tooling", ids["pin"]
        )
        _clean(root, ids)
        env = dict(
            HOME=folder,
            PATH=str(python.parent) + ":/usr/bin:/bin",
            TMPDIR=folder,
            PYTHONPATH=str(root / "src"),
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONNOUSERSITE="1",
        )
        version = process.check_output(
            [
                str(python),
                "-IB",
                "-c",
                "import sys;print('%s.%s'%sys.version_info[:2])",
            ],
            env=env,
            timeout=10,
            text=True,
        )
        if version.strip() != policy.python:
            raise ValueError("unexpected project Python")
        identity = _plan.Identity(
            ids["source"],
            ids["tree"],
            (("verified_tooling", ids["pin"]),),
            sys.platform,
            platform.release(),
            platform.machine(),
            policy.declaration,
            (("python", policy.interpreter),),
            "unit",
            policy.selectors,
            "unit.xml",
            timeout,
            str(root),
            digest(wire(env)),
        )
        flags = tuple(a for p in policy.selectors for a in ("--select", p))
        argv = (
            str(python),
            "-B",
            "-m",
            policy.driver,
            "--suite",
            "unit",
            *flags,
            "--output-dir",
            str(scratch / "unit-output"),
        )
        step = _plan.Step("unit", identity, argv)

        def invoke(_: object) -> int:
            return int(
                process.run(
                    argv, cwd=root, env=env, stdout=sys.stderr, timeout=timeout
                ).returncode
            )

        if _plan.execute((step,), invoke)[0].status != "passed":
            try:
                detail = _receipt.failure_site(_report(scratch), policy.selectors)
            except (OSError, ValueError):
                detail = "no readable JUnit receipt"
            raise ValueError(f"unit suite failed: {detail}")
        _clean(root, ids)
    if root.exists():
        raise ValueError("unit source scratch survived")


def execute(
    repo: Repository, raw: bytes, declaration: str, output: Path | None
) -> dict[str, object]:
    ids = repo.check(raw, fetch=output is None)
    policy = select(repo.root, ids["source"], declaration)
    scratch = Path(os.environ["TMPDIR"])
    if (
        not scratch.is_absolute()
        or scratch.resolve(strict=True) != scratch
        or scratch.stat().st_uid != os.getuid()
        or scratch.stat().st_mode & 0o077
    ):
        raise ValueError("private leased scratch required")
    if output is None:
        _run(repo, ids, policy, scratch, json.loads(raw)["timeout"])
    data = _report(scratch)
    manifest = None
    if policy.collection is not None:
        cases, manifest, passed = _receipt.verify_collection(
            data,
            policy.selectors,
            _receipt.Collection(*_collection(policy.collection)),
            ids["source"],
            ids["tree"],
            _anchor_names(repo, policy.selectors),
        )
    else:
        cases = _receipt.verify(data, policy.selectors, policy.expected)
        passed = policy.expected
    result: dict[str, object] = dict(
        schema="portable-unit-v1",
        **ids,
        request=digest(raw),
        declaration=policy.declaration,
        cases=cases,
        passed=passed,
        python=policy.python,
    )
    if manifest is not None:
        result.update(schema="portable-unit-v2", collection=manifest)
    if output is not None and output.read_bytes() != wire(result):
        raise ValueError("unit validation disagreement")
    return result
