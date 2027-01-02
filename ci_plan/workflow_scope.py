# SPDX-License-Identifier: BSD-3-Clause
"""Recompute the hosted docs/full selection from a clean event checkout."""

from hashlib import sha256
import importlib
import json
import os
import re
from pathlib import Path
import sys

from .change_scope import ScopePolicy, select
from .verdict import SelectedPlan, evaluate, parse_job_specs, parse_needs, selected_plan

_prefix = (__package__ or "").rpartition(".")[0]
_git = f"{_prefix}.git_support" if _prefix else "git_support"
checkout = importlib.import_module(f"{_git}.checkout")
commits = importlib.import_module(f"{_git}.commit_policy")


def plan(
    root: Path,
    base: str,
    revision: str,
    platforms: tuple[str, ...],
    *,
    gitlink: str = "",
    readmes: tuple[str, ...] = (),
) -> SelectedPlan:
    checkout.require_clean(root, revision)
    tree: bytes = checkout.git_bytes(root, "rev-parse", "HEAD^{tree}")
    if gitlink not in ("", "verified_tooling") or any(
        not name.endswith("/README.md") for name in readmes
    ):
        raise ValueError("invalid documentation declaration")
    links = frozenset({gitlink}) if gitlink else frozenset[str]()
    policy = ScopePolicy(True, (), (), platforms, links, frozenset(readmes))
    selection = select(root, base, revision, policy)
    jobs = parse_job_specs(
        [
            {"name": "selection", "kind": "selection"},
            {"name": "docs", "kind": "docs"},
            *({"name": name, "kind": "platform"} for name in platforms),
        ]
    )
    body = json.dumps(
        [
            base,
            revision,
            tree.decode().strip(),
            platforms,
            gitlink,
            readmes,
            selection.mode,
        ]
    )
    return selected_plan(
        revision=revision,
        plan_sha256=sha256(body.encode()).hexdigest(),
        mode=selection.mode,
        jobs=jobs,
    )


def check_docs(root: Path, base: str, selected: SelectedPlan) -> None:
    if selected.mode != "docs":
        raise ValueError("documentation check requires a docs-only diff")
    checkout.git_bytes(
        root, "diff", "--check", "--no-ext-diff", base, selected.revision
    )
    for path in ("README.md", "docs/index.md"):
        data: bytes = checkout.git_bytes(root, "show", f"{selected.revision}:{path}")
        if not data.decode("utf-8").startswith("# "):
            raise ValueError(f"missing documentation title in {path}")

    index: bytes = checkout.git_bytes(
        root, "show", f"{selected.revision}:docs/index.md"
    )
    for target in re.findall(r"\]\(([^)]+)\)", index.decode("utf-8")):
        path = target.partition("#")[0]
        if path and "://" not in path:
            linked = (root / "docs" / path).resolve(strict=True)
            if not linked.is_relative_to(root) or not linked.is_file():
                raise ValueError("invalid local documentation index link")


def main() -> None:
    action, *platforms = sys.argv[1:]
    root = Path.cwd()
    base, _ = commits.event_range(root, dict(os.environ))
    selected = plan(
        root,
        base,
        os.environ["GITHUB_SHA"],
        tuple(platforms),
        gitlink=os.environ.get("CI_SCOPE_LINK", ""),
        readmes=tuple(os.environ.get("CI_SCOPE_READMES", "").split()),
    )
    print(
        json.dumps(
            {
                "base": base,
                "revision": selected.revision,
                "mode": selected.mode,
                "digest": selected.plan_sha256,
                "selected": [job.name for job in selected.jobs if job.selected],
            }
        )
    )
    if action == "select":
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"mode={selected.mode}\n")
    elif action == "docs":
        check_docs(root, base, selected)
    elif action == "verdict":
        results = parse_needs(os.environ["CI_NEEDS_JSON"])
        verdict = evaluate(selected, results)
        if set(results) != {job.name for job in selected.jobs} or not verdict.passed:
            raise ValueError(f"incomplete or failed selection: {verdict.failures}")
    else:
        raise ValueError("unknown workflow phase")


if __name__ == "__main__":
    main()
