# SPDX-License-Identifier: BSD-3-Clause
"""Offline installed-pair adapter. Only the leased results volume is writable."""

from __future__ import annotations

import hashlib
import shutil
import json
import os
from pathlib import Path
import platform
import stat
import sys
from typing import cast

from .checkout import git_bytes, git_environment, process
from .portable import digest
from .source_revision import wire


def isolate_objects(root: Path, base: str | None = None) -> None:
    """Copy only HEAD, its trees and blobs out of a disposable shared clone."""
    alt = root / ".git/objects/info/alternates"
    if alt.resolve(strict=True) != alt or not alt.is_file():
        raise ValueError("expected staged shared checkout")
    head = git_bytes(root, "rev-parse", "HEAD", "HEAD^{tree}")
    entries = git_bytes(root, "ls-tree", "-rtz", "HEAD").split(b"\0")
    objects = set(head.splitlines())
    if base is not None:
        git_bytes(root, "merge-base", "--is-ancestor", base, "HEAD")
        objects.update(git_bytes(root, "rev-list", base + "..HEAD").splitlines())
        objects.add(base.encode("ascii"))
    for entry in entries[:-1]:
        _, kind, oid = entry.split(b"\t", 1)[0].split()
        if kind in (b"blob", b"tree"):
            objects.add(oid)
    # The pack lives outside the bind mount. Never expose the source cache.
    pack = root.parent / (root.name + ".head.pack")
    try:
        with pack.open("xb") as out:
            process.run(
                ["git", "pack-objects", "--threads=1", "--stdout"],
                cwd=root,
                env=git_environment(),
                check=True,
                timeout=60,
                input=b"\n".join(sorted(objects)) + b"\n",
                stdout=out,
            )
        alt.unlink()
        with pack.open("rb") as stream:
            process.run(
                ["git", "index-pack", "--threads=1", "--stdin"],
                cwd=root,
                env=git_environment(),
                check=True,
                timeout=60,
                stdin=stream,
                stdout=process.DEVNULL,
            )
        if git_bytes(root, "rev-parse", "HEAD", "HEAD^{tree}") != head:
            raise ValueError("changed staged checkout")
    finally:
        pack.unlink(missing_ok=True)


def read_capture(base: Path, relative: str) -> str:
    path = base / relative
    if path.resolve(strict=True) != path:
        raise ValueError("redirected wheel evidence")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or not 0 < info.st_size <= 1048576
        ):
            raise ValueError("invalid wheel evidence")
        raw = stream.read(1048577)
        if info.st_size != len(raw):
            raise ValueError("changed wheel evidence")
        return raw.decode()


def _binary(path: Path, expected: object) -> None:
    info = path.stat()
    if (
        not path.is_absolute()
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o6022
        or digest(path.read_bytes()) != expected
    ):
        raise ValueError("unapproved installed-pair runtime")


def _files(folder: Path, *, archives: bool = False) -> dict[str, str]:
    if (
        not folder.is_absolute()
        or folder.resolve(strict=True) != folder
        or not folder.is_dir()
    ):
        raise ValueError("unsafe input directory")
    result: dict[str, str] = {}
    for p in folder.rglob("*"):
        if p.is_symlink() or p.resolve(strict=True) != p:
            raise ValueError("linked build input")
        if p.is_dir():
            continue
        if not p.is_file() or (archives and (p.parent != folder or p.suffix != ".whl")):
            raise ValueError("non-file build input")
        with p.open("rb") as stream:
            result[p.relative_to(folder).as_posix()] = hashlib.file_digest(
                stream, "sha256"
            ).hexdigest()
    if not result:
        raise ValueError("empty build inputs")
    return result


def _artifacts(scratch: Path, roles: dict[str, str], report: bytes) -> None:
    for role, text in roles.items():
        record = json.loads(text)
        folder = scratch / f"evidence/package-{role}/checks/package_release"
        relative = (folder / "installed/environment/bin/python").relative_to(scratch)
        (wheel,) = folder.glob("*.whl")
        info = wheel.lstat()
        if (
            wheel.resolve(strict=True) != wheel
            or info.st_nlink != 1
            or not stat.S_ISREG(info.st_mode)
            or record["wheel"] != wheel.name
            or record["wheel_file_identity"]
            != [info.st_dev, info.st_ino, info.st_ctime_ns]
            or record["installed_python"] != str(scratch / relative)
            or json.loads(report)[role]["installed_python"] != str(relative)
        ):
            raise ValueError("wheel identity mismatch")
        with wheel.open("rb") as stream:
            if (
                hashlib.file_digest(stream, "sha256").hexdigest()
                != record["wheel_sha256"]
            ):
                raise ValueError("wheel archive digest mismatch")


def run(
    root: Path, scratch: Path, options: dict[str, object], runtime: dict[str, object]
) -> bytes:
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.getuid() == 0:
        raise ValueError("unprivileged Linux x86_64 worker required")
    for directory in (root, scratch):
        if directory.resolve(strict=True) != directory or not directory.is_dir():
            raise ValueError("noncanonical workspace")
    if root.parent != scratch.parent or root == scratch or any(scratch.iterdir()):
        raise ValueError("invalid leased scratch")
    python = Path(str(runtime["interpreter"]))
    venv = python.parent.parent
    helper = Path(str(runtime["helper"]))
    sandbox = Path("/usr/bin/bwrap")
    compiler = Path("/usr/bin/c++")
    if (
        venv.resolve(strict=True) != venv
        or not (venv / "pyvenv.cfg").is_file()
        or python != venv / "bin/python"
        or helper.resolve(strict=True) != helper
        or not python.resolve(strict=True).is_relative_to("/usr/bin")
        or helper.is_relative_to(root.parent)
        or venv.is_relative_to(root.parent)
    ):
        raise ValueError("untrusted installed-pair runtime location")
    for path, key in (
        (python, "interpreter"),
        (sandbox, "bwrap"),
        (compiler, "compiler"),
    ):
        _binary(path, runtime[key + "_sha256"])
    wheelhouse = Path(str(runtime["wheelhouse"]))
    if (
        wheelhouse.is_relative_to(root.parent)
        or digest(wire(_files(wheelhouse, archives=True)))
        != runtime["wheelhouse_sha256"]
        or digest(wire(_files(helper.parent))) != runtime["helper_sha256"]
    ):
        raise ValueError("unverified offline bundle")
    kernels = root / str(runtime["overlay"])
    if (
        not kernels.is_relative_to(root)
        or kernels == root
        or kernels.resolve(strict=True) != kernels
    ):
        raise ValueError("invalid source overlay")
    original = _files(kernels)
    overlay = shutil.copytree(kernels, scratch.parent / "overlay")
    isolate_objects(root, str(runtime["anchor"]))
    isolate_objects(root / "verified_tooling")
    argv = [
        str(sandbox),
        "--unshare-all",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
    ]
    for name in (
        "bin",
        "lib",
        "lib64",
        "usr/bin",
        "usr/lib",
        "usr/lib64",
        "usr/libexec",
        "usr/share",
        "usr/include",
    ):
        if Path("/", name).exists():
            argv.extend(["--ro-bind", "/" + name, "/" + name])
    for path in (root, venv, helper.parent, wheelhouse):
        argv.extend(["--ro-bind", str(path), str(path)])
    argv.extend(
        [
            "--bind",
            str(overlay),
            str(kernels),
            "--bind",
            str(scratch),
            str(scratch),
            "--chdir",
            str(scratch),
        ]
    )
    env = dict(
        HOME=str(scratch),
        TMPDIR=str(scratch),
        PATH=str(venv / "bin") + ":/usr/bin:/bin",
        PIP_NO_INDEX="1",
        PIP_FIND_LINKS=str(wheelhouse),
        PIP_CONFIG_FILE="/dev/null",
        PYTHONDONTWRITEBYTECODE="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_NOSYSTEM="1",
        LC_ALL="C.UTF-8",
    )
    for key, value in env.items():
        argv.extend(["--setenv", key, value])
    argv.extend(["--", str(python), "-IB", str(helper), "run"])
    request = {key: options[key] for key in ("source", "tree", "pin", "selectors")}
    request.update(root=str(root), scratch=str(scratch))
    with (scratch.parent / "report.json").open("xb+") as stream:
        process.run(
            argv,
            input=wire(request),
            cwd=scratch,
            env={"PATH": os.defpath},
            stdout=stream,
            stderr=sys.stderr,
            check=True,
            timeout=cast(int, options["timeout"]),
        )
        stream.seek(0)
        raw = stream.read(1048577)
    if not 0 < len(raw) <= 1048576 or wire(json.loads(raw)) != raw:
        raise ValueError("invalid wheel report")
    evidence = scratch / "evidence"
    roles = {
        role: read_capture(
            evidence, f"package-{role}/checks/package_release/verification.json"
        )
        for role in ("native", "pure")
    }
    if _files(overlay) != original:
        raise ValueError("native source stage not retired")
    _artifacts(scratch, roles, raw)
    return wire(
        dict(
            report=json.loads(raw),
            junit=read_capture(evidence, "unit.xml"),
            manifest=read_capture(evidence, "manifest.json"),
            **roles,
        )
    )
