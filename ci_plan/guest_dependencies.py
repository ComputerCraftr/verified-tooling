# SPDX-License-Identifier: BSD-3-Clause
"""Prepare reviewed Stack and npm dependencies in a disposable FreeBSD guest.

The trusted caller authenticates source revision/tree and gitlink, creates the
dedicated childless FreeBSD reaper, and owns the VM until its destruction.
Only the five owner-approved input digests enter this stage. This module does
not authorize application source or prove cache custody after it returns.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import stat
from typing import Any, cast
from urllib.parse import urlsplit

from . import guest

_INPUTS = frozenset(
    {
        "stack.yaml",
        "stack.yaml.lock",
        "package.yaml",
        "frontend/package.json",
        "frontend/package-lock.json",
    }
)
_WORK = Path("/work")
_SOURCE = Path("/var/run/vt-application/source")
INERT_PLACEHOLDERS = {
    "app/main.hs": b"main = pure ()\n",
    "test/Spec.hs": b"main = pure ()\n",
    "sql/postgres_indexes.sql": b"",
    "sql/report.sql": b"",
    "sql/membership_rules.sql": b"",
}
_PACKAGES = {
    "ghc910": "9.10.3",
    "hs-stack": "3.11.1",
    "node26": "26.15.0",
    "npm-node26": "12.0.2_1",
    "postgresql19-server": "19.0_1",
    "postgresql19-client": "19.0",
}
_TOOLS = {
    "/usr/local/bin/ghc": ("--numeric-version", "9.10.3"),
    "/usr/local/bin/stack": ("--numeric-version", "3.11.1"),
    "/usr/local/bin/node": ("--version", "v26.15.0"),
    "/usr/local/bin/npm": ("--version", "12.0.2"),
    "/usr/local/bin/postgres": ("--version", "postgres (PostgreSQL) 19.0"),
}
_COMMANDS = (
    (
        _WORK / "frontend",
        ("/usr/local/bin/npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"),
        1800,
    ),
    (
        _WORK,
        (
            "/usr/local/bin/stack",
            "--system-ghc",
            "--no-install-ghc",
            "build",
            "--fast",
            "--only-dependencies",
            "--test",
            "--no-run-tests",
        ),
        5400,
    ),
)
_WRAPPER = (
    "import locale,os,sys\nu=int(sys.argv[1]); g=int(sys.argv[2])\n"
    "if not (os.getuid()==os.geteuid()==u and os.getgid()==os.getegid()==g "
    "and set(os.getgroups()) <= {g}): raise SystemExit('unprivileged identity mismatch')\n"
    "if locale.setlocale(locale.LC_ALL, '') != 'en_US.UTF-8' or locale.getencoding() != 'UTF-8': raise SystemExit('invalid dependency locale')\n"
    "os.execve(sys.argv[3],sys.argv[3:],dict(os.environ))"
)


def _module(name: str) -> Any:
    prefix = (__package__ or "").rpartition(".")[0]
    return importlib.import_module(".".join(filter(None, (prefix, name))))


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate npm lock key")
        result[key] = value
    return result


def _integrity(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha512-"):
        return False
    try:
        return len(base64.b64decode(value[7:], validate=True)) == 64
    except ValueError:
        return False


def _registry(value: object) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlsplit(value)
    return (
        parsed.scheme == "https"
        and parsed.netloc == "registry.npmjs.org"
        and parsed.path.startswith("/")
        and not parsed.query
        and not parsed.fragment
    )


def _npm_package(name: str, raw_entry: object, entries: dict[str, object]) -> None:
    if (
        not name.startswith("node_modules/")
        or "\\" in name
        or any(part in ("", ".", "..") for part in name.split("/"))
        or not PurePosixPath(name).parts
        or not isinstance(raw_entry, dict)
    ):
        raise ValueError("invalid npm package path")
    entry = cast(dict[str, object], raw_entry)
    if entry.get("link"):
        raise ValueError("npm links are not allowed")
    if entry.get("inBundle") is True:
        parent = name.rpartition("/node_modules/")[0]
        outer = entries.get(parent)
        if (
            parent == name
            or not isinstance(outer, dict)
            or not _registry(cast(dict[str, object], outer).get("resolved"))
            or not _integrity(cast(dict[str, object], outer).get("integrity"))
            or "resolved" in entry
            or "integrity" in entry
        ):
            raise ValueError("unbound npm bundled package")
    elif not _registry(entry.get("resolved")) or not _integrity(entry.get("integrity")):
        raise ValueError("npm package lacks a pinned registry artifact")


def validate_npm_lock(raw: bytes) -> None:
    """Require registry SHA-512 artifacts or entries inside a pinned bundle."""
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("npm lock exceeds size limit")
    value: object = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(value, dict):
        raise ValueError("invalid npm lock")
    data = cast(dict[str, object], value)
    packages = data.get("packages")
    if data.get("lockfileVersion") != 3 or not isinstance(packages, dict):
        raise ValueError("npm lock version or packages invalid")
    entries = cast(dict[str, object], packages)
    if (
        not isinstance(entries.get(""), dict)
        or len(entries) < 2
        or len(entries) > 100000
    ):
        raise ValueError("npm package inventory invalid")
    for name, entry in entries.items():
        if name:
            _npm_package(name, entry, entries)


def _private_directory(
    path: Path, owner: int, *, empty: bool, group: int | None = None
) -> None:
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner
        or (group is not None and info.st_gid != group)
        or stat.S_IMODE(info.st_mode) != 0o700
        or (empty and next(path.iterdir(), None) is not None)
    ):
        raise ValueError("guest preparation directory is not private and empty")


def source_inputs(
    source: Path, expected: Mapping[str, str]
) -> tuple[str, str, str, dict[str, bytes]]:
    if frozenset(expected) != _INPUTS or any(
        type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None
        for digest in expected.values()
    ):
        raise ValueError("invalid approved dependency input manifest")
    inventory = _module("source_ast.git_inventory")
    checkout = _module("git_support.checkout")
    revision = (
        checkout.git_bytes(source, "rev-parse", "HEAD^{commit}").strip().decode("ascii")
    )
    guest.source_identity(source, revision, frozenset({"verified_tooling"}))
    snapshot = inventory.snapshot_git(
        source,
        revision,
        targets=_INPUTS,
        excluded_gitlinks=frozenset({"verified_tooling"}),
    )
    files = {item.entry.path: item.data for item in snapshot.files}
    if frozenset(files) != _INPUTS or any(
        item.sha256 != expected[item.entry.path]
        or item.entry.mode != "100644"
        or (source / item.entry.path).is_symlink()
        or (source / item.entry.path).read_bytes() != item.data
        for item in snapshot.files
    ):
        raise ValueError("dependency inputs differ from approved Git blobs")
    validate_npm_lock(files["frontend/package-lock.json"])
    return revision, snapshot.tree, snapshot.excluded_gitlinks[0].oid, files


def _trusted_tool(path: Path) -> str:
    target = path.resolve(strict=True)
    for item in (path, *path.parents, target, *target.parents):
        info = item.lstat()
        if info.st_uid != 0 or (
            not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022
        ):
            raise ValueError("untrusted guest executable path")
    if not target.is_file() or not os.access(target, os.X_OK):
        raise ValueError("guest executable missing")
    with target.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tool_environment() -> dict[str, str]:
    """The npm global and user configurations must have distinct empty paths."""
    home = Path("/home/simpletickets-ci")
    return {
        "PATH": "/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "USER": "simpletickets-ci",
        "LOGNAME": "simpletickets-ci",
        "TMPDIR": "/tmp",
        "LC_ALL": "en_US.UTF-8",
        "LANG": "en_US.UTF-8",
        "STACK_ROOT": str(home / ".stack"),
        "npm_config_cache": str(home / ".npm"),
        "npm_config_userconfig": "/dev/null",
        "npm_config_globalconfig": "/var/empty/guest.npmrc",
        "npm_config_registry": "https://registry.npmjs.org/",
        "GIT_TERMINAL_PROMPT": "0",
    }


def verify_toolchain(env: dict[str, str], uid: int, gid: int) -> dict[str, str]:
    process = _module("process.python_process")
    if (
        type(uid) is not int
        or type(gid) is not int
        or min(uid, gid) <= 0
        or env != tool_environment()
    ):
        raise ValueError("expected dedicated guest user")

    def version(command: list[str]) -> str:
        output: str = process.check_output(
            command,
            text=True,
            env=env,
            timeout=30,
            cwd="/",
            user=uid,
            group=gid,
            extra_groups=[],
        )
        return output.strip()

    result: dict[str, str] = {}
    for name in ("/usr/sbin/pkg", "/usr/bin/su", "/usr/local/bin/python3.12"):
        result[name] = _trusted_tool(Path(name))
    python_version = version(
        [
            "/usr/local/bin/python3.12",
            "-IB",
            "-c",
            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')",
        ],
    )
    if python_version.strip() != "3.12":
        raise ValueError("guest Python version mismatch")
    if version(["/usr/bin/locale", "charmap"]) != "UTF-8":
        raise ValueError("guest does not provide the required UTF-8 locale")
    for name, expected in _PACKAGES.items():
        actual = version(["/usr/sbin/pkg", "query", "%v", name])
        if actual.strip() != expected:
            raise ValueError(f"guest package version mismatch for {name}")
        result["package:" + name] = expected
    for name, (flag, expected) in _TOOLS.items():
        digest = _trusted_tool(Path(name))
        actual = version([name, flag])
        if actual.strip() != expected:
            raise ValueError(f"guest tool version mismatch for {name}")
        result[name] = digest
    return result


def _stage(files: Mapping[str, bytes], uid: int, gid: int) -> None:
    frontend = _WORK / "frontend"
    frontend.mkdir(mode=0o700)
    for name in ("src", "app", "test", "sql", "sql/migrations"):
        (_WORK / name).mkdir(mode=0o700)
    for name, data in (dict(files) | INERT_PLACEHOLDERS).items():
        path = _WORK / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o444)
            stream.write(data)
    for name in ("frontend", "src", "app", "test", "sql", "sql/migrations"):
        os.chown(_WORK / name, uid, gid)
    os.chown(_WORK, uid, gid)


def verify_staged_inputs(files: Mapping[str, bytes]) -> None:
    """Recheck fixed files through no-follow directory descriptors."""
    if frozenset(files) != _INPUTS:
        raise ValueError("unexpected staged input set")
    root_fd = os.open(_WORK, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, expected in (dict(files) | INERT_PLACEHOLDERS).items():
            parts = PurePosixPath(name).parts
            directory = os.dup(root_fd)
            try:
                for part in parts[:-1]:
                    next_fd = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=directory,
                    )
                    os.close(directory)
                    directory = next_fd
                fd = os.open(
                    parts[-1],
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=directory,
                )
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_nlink != 1
                        or info.st_size != len(expected)
                        or stream.read(len(expected) + 1) != expected
                    ):
                        raise ValueError("staged dependency input changed")
            finally:
                os.close(directory)
    finally:
        os.close(root_fd)


def prepare(
    source: Path, uid: int, gid: int, *, expected_inputs: Mapping[str, str]
) -> str:
    """Prepare only approved inputs and return their toolchain/path identity digest.

    A trusted caller independently verifies source identity and owns an acquired,
    exclusive FreeBSD reaper. The caller must verify UID quiescence, retain
    exclusive cache custody, run the application offline and destroy the VM.
    """
    if (
        platform.system() != "FreeBSD"
        or re.fullmatch(r"15[.]1-RELEASE(?:-p[0-9]+)?", platform.release()) is None
        or platform.machine() not in {"amd64", "x86_64"}
        or os.geteuid() != 0
        or type(uid) is not int
        or type(gid) is not int
        or uid <= 0
        or gid <= 0
        or source != _SOURCE
        or source.resolve(strict=True) != source
    ):
        raise PermissionError("trusted FreeBSD preparation boundary required")
    freebsd_reaper = _module("process.freebsd_reaper")
    process_group = _module("process.process_group")
    role_accounts = _module("process.role_accounts")
    application = _module("process.freebsd_application")
    role = role_accounts.GuestRole.SIMPLETICKETS_CI
    role_accounts.Account(role, uid, gid).verify()
    home = Path("/home/simpletickets-ci")
    if role.value != "simpletickets-ci" or Path(role.home) != home:
        raise ValueError("guest preparation account identity mismatch")
    host_home = application.host_home()
    _private_directory(source.parent, 0, empty=False)
    _private_directory(source, 0, empty=False)
    _private_directory(_WORK, 0, empty=True, group=0)
    _private_directory(host_home, uid, empty=True, group=gid)
    if freebsd_reaper.descendants():
        raise ValueError("preparation reaper is not empty")
    expected = dict(expected_inputs)
    revision, tree, tooling, files = source_inputs(source, expected)
    env = tool_environment()
    tools = verify_toolchain(env, uid, gid)
    freebsd_reaper.reap()
    if freebsd_reaper.descendants():
        raise ValueError("source or tool preflight retained descendants")
    identity = {
        "schema": "verified-guest-dependencies-v1",
        "revision": revision,
        "tree": tree,
        "tooling": tooling,
        "preparer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "inputs": dict(sorted(expected.items())),
        "tools": tools,
        "system": platform.release(),
        "locale": env["LC_ALL"],
        "arch": platform.machine(),
        "uid": uid,
        "gid": gid,
        "work": str(_WORK),
        "home": str(home),
        "host_home": str(host_home),
        "stack_root": str(home / ".stack"),
        "npm_cache": str(home / ".npm"),
    }
    _stage(files, uid, gid)
    for cwd, command, timeout in _COMMANDS:
        wrapper = shlex.join(
            (
                "/usr/local/bin/python3.12",
                "-IB",
                "-c",
                _WRAPPER,
                str(uid),
                str(gid),
                *command,
            )
        )
        status = process_group.run_group(
            ("/usr/bin/su", "-m", role.value, "-c", wrapper),
            cwd=cwd,
            env=env,
            timeout=timeout,
        )
        freebsd_reaper.reap()
        if status != 0 or freebsd_reaper.descendants():
            raise RuntimeError(
                "guest dependency preparation failed or retained descendants"
            )
        verify_staged_inputs(files)
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
