# SPDX-License-Identifier: BSD-3-Clause
"""Resolve authenticated CI coverage references and stage a FreeBSD checkout."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import cast

from . import python_process as process

# First pushes have no parent event. Anchor them at a qualified main that
# includes the reviewed transfer of scheduler controls to Dispatch Core.
BOOTSTRAP = "257afbe8018ec9e9b5ad412a0e33a8229ab97c6e"
BUNDLE = "process-coverage.bundle"
CONTEXT = "process-coverage.json"


def oid(value: str) -> str:
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value) is None:
        raise ValueError("expected full lowercase Git object ID")
    return value


def git(root: Path, *args: str) -> str:
    return process.check_output(
        ["git", *args],
        cwd=root,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        text=True,
        timeout=60,
    ).strip()


def verified_head(root: Path, env: dict[str, str]) -> str:
    """Bind an Actions event to the checked-out commit without Git overrides."""
    if any(
        name in os.environ
        for name in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        )
    ):
        raise ValueError("Git repository overrides are unsupported")
    head = oid(env.get("GITHUB_SHA", ""))
    if git(root, "rev-parse", "--verify", "HEAD^{commit}") != head:
        raise ValueError("CI checkout does not match GITHUB_SHA")
    return head


def resolve(root: Path, env: dict[str, str]) -> tuple[str, str]:
    """Use the actual checkout and event's before/base, with explicit bootstrap."""
    head = verified_head(root, env)
    event = env.get("GITHUB_EVENT_NAME")
    if event == "push":
        before = oid(env.get("COVERAGE_PUSH_BEFORE", ""))
        base = BOOTSTRAP if set(before) == {"0"} else before
    elif event == "pull_request":
        base = oid(env.get("COVERAGE_PR_BASE", ""))
    else:
        raise ValueError("unsupported CI event")
    if git(root, "rev-parse", "--verify", f"{base}^{{commit}}") != base:
        raise ValueError("coverage reference is not an exact commit")
    process.run(
        ["git", "merge-base", "--is-ancestor", base, head],
        cwd=root,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        check=True,
        timeout=60,
    )
    return head, base


def stage(root: Path, env: dict[str, str]) -> None:
    """Bundle the verified HEAD and its reviewed ancestor for guest transport."""
    root = root.resolve(strict=True)
    head, base = resolve(root, env)
    bundle, context = root / BUNDLE, root / CONTEXT
    if bundle.exists() or context.exists():
        raise ValueError("guest coverage staging already exists")
    try:
        process.run(
            ["git", "bundle", "create", str(bundle), "HEAD"],
            cwd=root,
            env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
            check=True,
            timeout=120,
        )
        context.write_text(
            json.dumps(
                {"schema": "verified-process-guest-v1", "head": head, "base": base}
            ),
            encoding="utf-8",
        )
    except BaseException:
        bundle.unlink(missing_ok=True)
        context.unlink(missing_ok=True)
        raise


def transfer(root: Path, env: dict[str, str], *, application: bool = False) -> None:
    """Send the verified bundle only after the source-free image is prepared."""
    stage(root, env)
    print("FreeBSD prepared image exact hit:", env["PREPARED_HIT"], flush=True)
    remote = "/tmp/vt-coverage"
    action = "guest-application" if application else "guest"
    process.run(
        ["ssh", "freebsd", "mkdir", "-m", "700", remote], check=True, timeout=60
    )
    process.run(
        [
            "rsync",
            "--rsync-path=/usr/local/bin/rsync",
            "-Rtp",
            BUNDLE,
            CONTEXT,
            "process/__init__.py",
            "process/ci_coverage.py",
            "process/python_process.py",
            f"freebsd:{remote}/",
        ],
        cwd=root,
        check=True,
        timeout=120,
    )
    try:
        process.run(
            [
                "ssh",
                "freebsd",
                f"cd {remote} && exec python3.12 -B -m process.ci_coverage {action}",
            ],
            check=True,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as error:
        from . import reporting

        detail = (error.stderr or b"")[-1500:].decode("utf-8", "replace")
        reporting.error("", f"FreeBSD guest returned {error.returncode}: {detail}")
        raise


def guest(
    root: Path, *, verify_native: bool = False, application: bool = False
) -> None:
    """Clone only the host-authenticated bundle and run its exact test plan."""
    root = root.resolve(strict=True)
    context_path = root / CONTEXT
    if (
        context_path.is_symlink()
        or not context_path.is_file()
        or context_path.stat().st_size > 4096
    ):
        raise ValueError("missing or oversized guest coverage context")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate guest context field")
            result[key] = value
        return result

    raw: object = json.loads(context_path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(raw, dict):
        raise ValueError("malformed guest coverage context")
    context = cast(dict[str, object], raw)
    if (
        set(context) != {"schema", "head", "base"}
        or context["schema"] != "verified-process-guest-v1"
        or not isinstance(context["head"], str)
        or not isinstance(context["base"], str)
    ):
        raise ValueError("malformed guest coverage context")
    head, base = oid(context["head"]), oid(context["base"])
    bundle = root / BUNDLE
    if (
        bundle.is_symlink()
        or not bundle.is_file()
        or bundle.stat().st_size > 256 * 1024 * 1024
    ):
        raise ValueError("missing guest Git bundle")
    with tempfile.TemporaryDirectory(prefix="verified-process-guest-") as directory:
        checkout = Path(directory) / "source"
        process.run(
            ["git", "clone", "--quiet", "--no-local", str(bundle), str(checkout)],
            check=True,
            timeout=120,
        )
        if git(checkout, "rev-parse", "HEAD^{commit}") != head:
            raise ValueError("guest checkout does not match staged candidate")
        process.run(
            ["git", "merge-base", "--is-ancestor", base, head],
            cwd=checkout,
            check=True,
            timeout=60,
        )
        if application:
            process.run(
                process.python_argv(
                    "source", "-m", "ci_plan.guest_application", "canary"
                ),
                cwd=checkout,
                check=True,
                timeout=600,
            )
            return
        if verify_native:
            process.run(
                process.python_argv("source", "-m", "build_policy.native_identity"),
                cwd=checkout,
                check=True,
            )
            process.run(
                process.python_argv(
                    "source",
                    "-m",
                    "ci_plan.guest_cache_control",
                    "--root",
                    str(checkout),
                    "--revision",
                    head,
                ),
                cwd=checkout,
                check=True,
                timeout=240,
            )
            jail_deadline = time.monotonic() + 180
            for mask in (0o077, 0o022):
                process.run(
                    process.python_argv(
                        "source", "-m", "process.freebsd_jail", "canary"
                    ),
                    cwd=checkout,
                    check=True,
                    umask=mask,
                    timeout=jail_deadline - time.monotonic(),
                )
        process.run(
            process.python_argv(
                "source", "-m", "process.process_checks", "--reference", base
            ),
            cwd=checkout,
            check=True,
        )


def main() -> None:
    import sys

    if sys.argv[1:] == ["stage"]:
        stage(Path.cwd(), dict(os.environ))
    elif sys.argv[1:] == ["transfer"]:
        transfer(Path.cwd(), dict(os.environ))
    elif sys.argv[1:] == ["transfer-application"]:
        transfer(Path.cwd(), dict(os.environ), application=True)
    elif sys.argv[1:] == ["guest-application"]:
        guest(Path.cwd(), application=True)
    elif sys.argv[1:] == ["guest"]:
        guest(Path.cwd(), verify_native=True)
    else:
        raise SystemExit("usage: python -m process.ci_coverage stage|transfer|guest")


if __name__ == "__main__":
    main()
