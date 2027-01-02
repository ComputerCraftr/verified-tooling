# SPDX-License-Identifier: BSD-3-Clause
"""Fixed source-bound container build and isolated test action support."""

from __future__ import annotations

import io
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import tarfile
import tempfile
from uuid import uuid4

from . import python_process as process
from .container_lifecycle import ContainerIdentity, observe, stop_owned, verify_terminal


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.defpath,
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(root: Path, *args: str) -> str:
    return process.check_output(
        ["git", "-C", str(root), "-c", "core.fsmonitor=false", *args],
        text=True,
        timeout=30,
        env=_git_env(),
    ).strip()


def _field(name: str, pattern: str) -> str:
    value = os.environ[name]
    if re.fullmatch(pattern, value, re.ASCII) is None:
        raise ValueError(f"invalid {name}")
    return value


def archive_source(root: Path, revision: str, dest: Path) -> None:
    data = process.check_output(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.fsmonitor=false",
            "archive",
            "--format=tar",
            revision,
        ],
        timeout=60,
        env=_git_env(),
    )
    if len(data) > 128 * 1024 * 1024:
        raise ValueError("source archive too large")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        entries = archive.getmembers()
        if (
            len(entries) > 20000
            or sum(item.size for item in entries) > 128 * 1024 * 1024
        ):
            raise ValueError("source archive exceeds limits")
        if any(not (item.isfile() or item.isdir()) for item in entries):
            raise ValueError("source archive contains a link or special file")
        archive.extractall(dest, members=entries, filter="data")


def _target_policy(
    relative: str,
    target: str,
    build_mode: str,
    write: str,
    writer: str,
    repository: str,
    ref: str,
    event: str,
) -> None:
    if target not in {"frontend-build", "tools", "runtime", "scaffold"}:
        raise ValueError("invalid build target")
    if relative != ("Dockerfile.init" if target == "scaffold" else "Dockerfile"):
        raise ValueError("Dockerfile differs from fixed target policy")
    if (target == "runtime" and build_mode not in {"dev", "prod"}) or (
        target != "runtime" and build_mode
    ):
        raise ValueError("invalid target build mode")
    if writer and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", writer) is None:
        raise ValueError("invalid cache writer repository")
    if write == "true" and not (
        writer and repository == writer and ref == "refs/heads/main" and event == "push"
    ):
        raise ValueError("cache write requires the approved main repository")


def _scaffold_export(runner_temp: str) -> str:
    root = Path(runner_temp)
    if not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("invalid runner temporary directory")
    destination = root / "scaffold"
    if (
        destination.exists()
        or destination.is_symlink()
        or any(char in str(destination) for char in (",", "=", "\n", "\r"))
    ):
        raise ValueError("unsafe scaffold export destination")
    return f"type=local,dest={destination}"


def build_options(
    *,
    mode: str,
    relative: str,
    tag: str,
    scope: str,
    write: str,
    target: str,
    build_mode: str,
    setup: str,
    writer: str,
    repository: str,
    ref: str,
    event: str,
    runner_temp: str,
) -> dict[str, str]:
    """Select only the fixed build modes and their cache/export policy."""
    if (
        mode not in {"build-only", "isolated-user-test", "target-build"}
        or write not in {"true", "false"}
        or re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,127}", tag, re.ASCII) is None
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", scope, re.ASCII) is None
        or setup not in {"true", "false"}
        or (mode == "isolated-user-test" and write != "false")
    ):
        raise ValueError("invalid builder selection")
    if mode != "target-build":
        if target or build_mode or writer or setup != "true":
            raise ValueError("target settings require target-build")
        cache = mode == "build-only"
        return {
            "setup": setup,
            "target": "",
            "build_args": "",
            "export": "",
            "load": "true",
            "build_tag": tag,
            "cache_from": f"type=gha,scope={scope}" if cache else "",
            "cache_to": f"type=gha,mode=max,scope={scope}"
            if cache and write == "true"
            else "",
        }
    _target_policy(relative, target, build_mode, write, writer, repository, ref, event)
    suffix = f"{target}-{build_mode}" if build_mode else target
    cache_scope = f"{scope}-{suffix}"
    export = _scaffold_export(runner_temp) if target == "scaffold" else ""
    return {
        "setup": setup,
        "target": target,
        "build_args": f"BUILD_MODE={build_mode}" if build_mode else "",
        "export": export,
        "load": str(target != "scaffold").lower(),
        "build_tag": "" if target == "scaffold" else tag,
        "cache_from": f"type=gha,scope={cache_scope}",
        "cache_to": f"type=gha,mode=max,scope={cache_scope}" if write == "true" else "",
    }


def prepare() -> dict[str, str]:
    mode = _field("CI_CONTAINER_MODE", r"build-only|isolated-user-test|target-build")
    tag = _field("CI_CONTAINER_TAG", r"[a-z0-9][a-z0-9_.-]{0,127}")
    scope = _field("CI_CONTAINER_SCOPE", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
    write = _field("CI_CONTAINER_WRITE", r"true|false")
    relative = _field("CI_CONTAINER_FILE", r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
    if any(part in (".", "..") for part in Path(relative).parts):
        raise ValueError("invalid Dockerfile path")
    if mode == "isolated-user-test" and write != "false":
        raise ValueError("isolated mode cannot write the cache")
    options = build_options(
        mode=mode,
        relative=relative,
        tag=tag,
        scope=scope,
        write=write,
        target=os.environ.get("CI_CONTAINER_TARGET", ""),
        build_mode=os.environ.get("CI_CONTAINER_BUILD_MODE", ""),
        setup=os.environ.get("CI_CONTAINER_SETUP", "true"),
        writer=os.environ.get("CI_CONTAINER_WRITER", ""),
        repository=os.environ.get("GITHUB_REPOSITORY", ""),
        ref=os.environ.get("GITHUB_REF", ""),
        event=os.environ.get("GITHUB_EVENT_NAME", ""),
        runner_temp=os.environ.get("RUNNER_TEMP", ""),
    )
    source = _field("GITHUB_SHA", r"[a-f0-9]{40}")
    root = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    tooling = root / "verified_tooling"
    pin = _git(root, "rev-parse", "HEAD:verified_tooling")
    if (
        _git(root, "rev-parse", "HEAD") != source
        or re.fullmatch(r"[a-f0-9]{40}", pin) is None
        or tooling.resolve(strict=True) != tooling
        or _git(tooling, "rev-parse", "HEAD") != pin
        or _git(root, "status", "--porcelain", "--untracked-files=no")
        or _git(tooling, "status", "--porcelain", "--untracked-files=no")
        or _git(root, "ls-files", "--error-unmatch", "--", relative) != relative
        or (root / relative).resolve(strict=True) != root / relative
        or not (root / relative).is_file()
    ):
        raise ValueError("source, tooling or Dockerfile differs from reviewed checkout")
    if mode == "isolated-user-test":
        temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        context = Path(tempfile.mkdtemp(prefix="vt-container-", dir=temporary))
        try:
            archive_source(root, source, context)
            (context / "verified_tooling").mkdir(exist_ok=True)
            archive_source(tooling, pin, context / "verified_tooling")
        except BaseException:
            shutil.rmtree(context)
            raise
    else:
        context = root
    return {
        "context": str(context),
        "file": str(context / relative),
        "tag": tag,
        "scope": scope,
        "tooling": pin,
        "temporary": str(mode == "isolated-user-test").lower(),
    } | options


def _output(*args: str) -> str:
    return process.check_output(list(args), text=True, timeout=30).strip()


def run_isolated() -> None:
    state = {"running": False, "cancelled": False}

    def interrupted(_signum: int, _frame: object) -> None:
        state["cancelled"] = True
        if state["running"]:
            raise InterruptedError("container test interrupted")

    previous = {
        number: signal.signal(number, interrupted)
        for number in (signal.SIGTERM, signal.SIGINT)
    }
    try:
        _run_isolated(state)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def _run_isolated(signals: dict[str, bool]) -> None:
    tag = _field("CI_CONTAINER_TAG", r"[a-z0-9][a-z0-9_.-]{0,127}")
    revision = _field("GITHUB_SHA", r"[a-f0-9]{40}")
    tooling = _field("CI_TOOLING_REVISION", r"[a-f0-9]{40}")
    expected_image = _field("CI_CONTAINER_IMAGE_ID", r"sha256:[a-f0-9]{64}")
    context = _output("docker", "context", "show")
    engine = _output("docker", "--context", context, "info", "--format", "{{.ID}}")
    image = _output(
        "docker", "--context", context, "image", "inspect", "--format", "{{.Id}}", tag
    )
    if image != expected_image:
        raise ValueError("built image identity differs from the tag")
    for key, expected in (
        ("org.opencontainers.image.revision", revision),
        ("org.verified-tooling.revision", tooling),
    ):
        actual = _output(
            "docker",
            "--context",
            context,
            "image",
            "inspect",
            "--format",
            '{{index .Config.Labels "' + key + '"}}',
            image,
        )
        if actual != expected:
            raise ValueError("built image source label mismatch")
    label = uuid4().hex
    ContainerIdentity(context, engine, "0" * 64, "verified.ci.run", label)
    with tempfile.TemporaryDirectory(prefix="vt-container-cid-") as folder:
        cidfile = Path(folder) / "cid"
        command = [
            "docker",
            "--context",
            context,
            "run",
            "--cidfile",
            str(cidfile),
            "--label",
            f"verified.ci.run={label}",
            "--init",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "128",
            "--memory",
            "2g",
            "--cpus",
            "2",
            "--user",
            "45123:45124",
            "--env",
            f"CI_TEST_REVISION={revision}",
            image,
        ]
        error: BaseException | None = None

        if signals["cancelled"]:
            raise InterruptedError("container test interrupted before launch")
        signals["running"] = True
        try:
            try:
                result = process.run(command, timeout=900, check=False)
            except BaseException as caught:
                result = None
                error = caught
        finally:
            signals["running"] = False
        if not cidfile.is_file() or cidfile.is_symlink() or cidfile.stat().st_size > 65:
            raise ValueError(
                "container identity unavailable; retain for investigation"
            ) from error
        cid = cidfile.read_text().strip()
        identity = ContainerIdentity(context, engine, cid, "verified.ci.run", label)
        state = observe(identity)
        if state == "active":
            if not stop_owned(identity, expected_label_key="verified.ci.run"):
                raise ValueError("container stop was not verified") from error
            state = observe(identity)
        if state != "terminal":
            raise ValueError("container retirement is unverified") from error
        inspected = _output("docker", "--context", context, "container", "inspect", cid)
        waited = _output("docker", "--context", context, "container", "wait", cid)
        if (
            _output("docker", "--context", context, "info", "--format", "{{.ID}}")
            != engine
        ):
            raise ValueError("container engine changed") from error
        try:
            verify_terminal(cid, {"verified.ci.run": label}, inspected, waited)
            if (
                signals["cancelled"]
                or error is not None
                or result is None
                or result.returncode != 0
            ):
                raise ValueError("container client failed") from error
        finally:
            if observe(identity) != "terminal":
                raise ValueError("container retirement changed before removal")
            if _output("docker", "--context", context, "container", "rm", cid) != cid:
                raise ValueError("container removal was not confirmed")
            if observe(identity) != "absent":
                raise ValueError("removed container absence is unverified")
        if signals["cancelled"]:
            raise InterruptedError("container test interrupted during retirement")


def cleanup() -> None:
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    path = Path(os.environ["CI_CONTAINER_CONTEXT"])
    if (
        path.parent != root
        or not path.name.startswith("vt-container-")
        or path.is_symlink()
    ):
        raise ValueError("unsafe source context")
    shutil.rmtree(path)


def main() -> None:
    if sys.argv[1:] == ["prepare"]:
        outputs = prepare()
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf8") as stream:
            for key, value in outputs.items():
                if "\n" in value or "\r" in value:
                    raise ValueError("unsafe action output")
                stream.write(f"{key}={value}\n")
    elif sys.argv[1:] == ["run"]:
        run_isolated()
    elif sys.argv[1:] == ["cleanup"]:
        cleanup()
    else:
        raise ValueError("unknown container action")


if __name__ == "__main__":
    main()
