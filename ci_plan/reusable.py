# SPDX-License-Identifier: BSD-3-Clause
"""Run an authenticated caller-owned focused Rust plan through shared CI."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, cast

from .focused import run_focused
from .change_scope import ScopePolicy, parse_policy, select
from .libtest import passing_libtest_summary

_prefix = (__package__ or "").rpartition(".")[0]
process: Any = importlib.import_module(
    f"{_prefix}.process.python_process" if _prefix else "process.python_process"
)
preflight: Any = importlib.import_module(
    f"{_prefix}.git_support.workflow_preflight"
    if _prefix
    else "git_support.workflow_preflight"
)

WORKFLOW_REPOSITORY = "ComputerCraftr/verified-tooling"
WORKFLOW_FILE = ".github/workflows/rust-focused.yml"
PLAN_PATH = ".github/ci/rust-focused.json"
OUTPUT_LIMIT = 8 * 1024 * 1024


@dataclass(frozen=True)
class FocusedPlan:
    release: bool
    selectors: tuple[str, ...]
    scalar: bool
    scope: ScopePolicy | None


def parse_plan(data: bytes) -> FocusedPlan:
    """Parse a closed schema, not executable commands or arbitrary environment."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate plan field")
        return result

    raw: object = json.loads(data, object_pairs_hook=unique)
    if not isinstance(raw, dict):
        raise ValueError("invalid focused plan")
    plan = cast(dict[str, object], raw)
    fields = {"schema", "profile", "selectors", "environment"}
    if not fields <= set(plan) <= fields | {"scope"}:
        raise ValueError("unexpected focused plan fields")
    if plan["schema"] != "rust-focused-plan-v1" or plan["profile"] not in (
        "test",
        "release",
    ):
        raise ValueError("unsupported focused plan profile")
    value = plan["selectors"]
    if not isinstance(value, list):
        raise ValueError("selectors must be a list")
    selectors = cast(list[object], value)
    if not 1 <= len(selectors) <= 32 or any(
        not isinstance(item, str)
        or not item
        or len(item) > 256
        or not item.isascii()
        or any(not (character.isalnum() or character in "_:") for character in item)
        for item in selectors
    ):
        raise ValueError("invalid focused selectors")
    names = cast(list[str], selectors)
    if len(set(names)) != len(names):
        raise ValueError("duplicate focused selector")
    environment = plan["environment"]
    if environment not in ({}, {"ASIMPLELIFE_HASHLIFE_KERNEL": "scalar"}):
        raise ValueError("unsupported focused environment")
    scope = parse_policy(plan["scope"]) if "scope" in plan else None
    return FocusedPlan(
        plan["profile"] == "release", tuple(names), bool(environment), scope
    )


def authorize(root: Path, trusted: Path, env: dict[str, str]) -> FocusedPlan:
    """Bind executing workflow, caller checkout, gitlink and tracked plan."""
    repository = env.get("CALLER_REPOSITORY", "")
    workflow_ref = env.get("CALLER_WORKFLOW_REF", "")
    prefix = repository + "/"
    name, separator, _ref = workflow_ref.partition("@")
    caller_job = env.get("CALLER_JOB", "")
    context_value: object = json.loads(env.get("WORKFLOW_CONTEXT_JSON", "{}"))
    if not isinstance(context_value, dict):
        raise ValueError("invalid reusable workflow context")
    context = cast(dict[str, object], context_value)
    if (
        not repository
        or repository.count("/") != 1
        or not name.startswith(prefix)
        or not separator
        or not caller_job
        or len(caller_job) > 100
        or not caller_job.isascii()
        or any(not (c.isalnum() or c in "_-") for c in caller_job)
        or context.get("workflow_repository") != WORKFLOW_REPOSITORY
        or context.get("workflow_file_path") != WORKFLOW_FILE
    ):
        raise ValueError("unexpected workflow identity")
    caller = env.get("CALLER_SHA", "")
    workflow_sha = context.get("workflow_sha")
    if not isinstance(workflow_sha, str):
        raise ValueError("invalid reusable workflow SHA")
    authority = preflight.verify(
        root,
        caller_commit=caller,
        workflow_path=name.removeprefix(prefix),
        job=caller_job,
        plan_path=PLAN_PATH,
        plan_sha256=None,
        expected_workflow="rust-focused.yml",
    )
    if authority.tooling_commit != workflow_sha:
        raise ValueError("executing workflow differs from caller tooling gitlink")
    preflight.require_clean(trusted.resolve(strict=True), workflow_sha)
    plan = (root / PLAN_PATH).read_bytes()
    if hashlib.sha256(plan).hexdigest() != authority.plan_sha256:
        raise ValueError("focused plan changed after authentication")
    return parse_plan(plan)


def run_checked(command: list[str]) -> object:
    # Reject excessive output after the child exits and require one positive
    # libtest result in addition to the child process exit code.
    with tempfile.TemporaryFile() as output:
        result = process.run(command, stdout=output, timeout=900)
        output.seek(0)
        data: bytes = output.read(OUTPUT_LIMIT + 1)
    if len(data) > OUTPUT_LIMIT:
        raise ValueError("focused test output exceeds limit")
    text = data.decode("utf-8")
    print(text, end="", flush=True)
    summaries = [line for line in text.splitlines() if line.startswith("test result:")]
    if len(summaries) != 1 or not passing_libtest_summary(summaries[0]):
        raise ValueError("missing, repeated or failing libtest result")
    return result


def verify_toolchain() -> None:
    for tool in ("cargo", "rustc"):
        version: str = process.check_output([tool, "--version"], text=True, timeout=30)
        if not version.startswith(f"{tool} 1.101.0 "):
            raise ValueError(f"unexpected {tool} version")


def main() -> None:
    if sys.argv[1:] not in (["verify"], ["run"]):
        raise ValueError("usage: python -m ci_plan.reusable verify|run")
    root = Path.cwd().resolve(strict=True)
    trusted = Path(__file__).resolve().parents[1]
    plan = authorize(root, trusted, dict(os.environ))
    selected = (
        select(
            root,
            os.environ.get("BASE_SHA", ""),
            os.environ.get("CALLER_SHA", ""),
            plan.scope,
        )
        if plan.scope is not None
        else None
    )
    docs = selected is not None and selected.mode == "docs"
    if selected is not None:
        print(
            f"Change scope: {selected.mode}; {selected.reason}; domains={selected.affected}; platform obligations={selected.platforms}",
            flush=True,
        )
    if sys.argv[1] == "verify" and "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"run_rust={'false' if docs else 'true'}\n")
    if sys.argv[1] == "run":
        if docs:
            print(
                "Checked changed documentation as UTF-8; no Rust selector was skipped for a source change.",
                flush=True,
            )
            return
        if sys.platform != "linux" or os.environ.get("RUSTUP_TOOLCHAIN") != "1.101.0":
            raise ValueError("expected the pinned Linux Rust toolchain")
        verify_toolchain()
        if plan.scalar:
            os.environ["ASIMPLELIFE_HASHLIFE_KERNEL"] = "scalar"
        elif "ASIMPLELIFE_HASHLIFE_KERNEL" in os.environ:
            raise ValueError("unexpected inherited kernel override")
        base = ["cargo", "test", "--locked", "--lib"]
        if plan.release:
            base.append("--release")
        run_focused(
            [[*base, selector, "--", "--nocapture"] for selector in plan.selectors],
            links=frozenset({"verified_tooling"}),
            run=run_checked,
        )


if __name__ == "__main__":
    main()
