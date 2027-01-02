# SPDX-License-Identifier: BSD-3-Clause
"""Single-use application transfer for the reviewed FreeBSD application profile."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import shlex
import stat
import sys
import tarfile
from pathlib import Path

from . import guest, guest_transport, plan

_INPUTS = {
    "stack.yaml": "4934c181b4e3ced2b44bd5cfcfe10e6bd01ccbb12c5c27b6128f105f2a7f70dc",
    "stack.yaml.lock": "9bdd0475052e90354dc29de20233f25930fe948f5dcfdc56f2b11585f08989ff",
    "package.yaml": "bb94a710856793019ed5cd72ddc11260054c258a1f889007e94c93551c9eb0d7",
    "frontend/package.json": "3d7e9e3edfb5a58c2f4596c3fac616d988da5a41288b76ca926dbe297e842a50",
    "frontend/package-lock.json": "691db1fe409b15ec0ab1bb3f3697ae47b19b15dccdd425ef8b4f063b117374bf",
}
_ROOT = Path("/var/run/vt-application")
_SOURCE = _ROOT / "source"
_TOOLING = _SOURCE / "verified_tooling"
_LINKS = frozenset({"verified_tooling"})
_MARKER = "vt-application-source.json"
_RECEIPT = _ROOT / "receipt.json"
_LAYOUT = guest_transport.Transport(
    "freebsd", str(_ROOT), str(_SOURCE), str(_TOOLING / "ci_plan/guest_application.py")
)


def binding(identity: plan.Identity) -> str:
    if len(identity.links) != 1 or identity.links[0][0] != "verified_tooling":
        raise ValueError("expected exactly the reviewed tooling checkout")
    payload = (identity.revision, identity.tree, identity.links)
    return hashlib.sha256(
        json.dumps(payload, separators=(",", ":")).encode()
    ).hexdigest()


def check_inputs(root: Path) -> None:
    for relative in ("ci_freebsd.py", "verified_tooling/ci_plan/guest_application.py"):
        path = root / relative
        if not path.is_file() or path.resolve(strict=True) != path:
            raise ValueError("missing or redirected application entrypoint")


def transfer(root: Path) -> None:
    """Stage a clean trusted push in a fresh VM. Never send the host .git directory."""
    if (
        os.environ.get("GITHUB_REPOSITORY") != "ComputerCraftr/SimpleTickets"
        or os.environ.get("GITHUB_EVENT_NAME") != "push"
        or os.environ.get("GITHUB_REF")
        not in {"refs/heads/main", "refs/heads/codex/native-jail-receipt"}
        or sys.platform != "linux"
    ):
        raise PermissionError("expected trusted application workflow")
    source = guest.source_identity(root, os.environ["GITHUB_SHA"], _LINKS)
    token = binding(source)

    def run(argv: list[str]) -> None:
        guest.process.run(argv, timeout=300, check=True)

    guest_transport.stage(
        root,
        source,
        _LAYOUT,
        pin_marker=_MARKER,
        markers={},
        validate_inputs=check_inputs,
        run=run,
    )
    argv = [
        "/usr/bin/env",
        "-i",
        "HOME=/root",
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
        "LC_ALL=C",
        "/usr/local/bin/python3.12",
        "-B",
        "-m",
        "ci_plan.guest_application",
        "guest",
        token,
    ]
    command = f"cd {_TOOLING} && exec {shlex.join(argv)}"
    ssh = ["ssh", "-o", "ForwardAgent=no", "-o", "BatchMode=yes", _LAYOUT.peer]
    guest.process.run([*ssh, command], check=True, timeout=18000)
    data: bytes = guest.process.check_output([*ssh, f"/bin/cat {_RECEIPT}"], timeout=30)
    guest.authenticate_checkout(root, source)
    verify_receipt(data, token)
    print(data.decode("ascii"), flush=True)


def staged(token: str) -> plan.Identity:
    if (
        platform.system() != "FreeBSD"
        or platform.machine() != "amd64"
        or not re.fullmatch(r"15\.1-RELEASE(?:-p\d+)?", platform.release())
        or os.geteuid() != 0
        or Path.cwd() != _TOOLING
        or _ROOT.resolve(strict=True) != _ROOT
        or os.path.lexists(_RECEIPT)
    ):
        raise PermissionError("fresh FreeBSD application guest required")
    info = _ROOT.lstat()
    if info.st_uid != 0 or info.st_mode != stat.S_IFDIR | 0o700:
        raise PermissionError("guest controller checkout is not private")
    source_info = _SOURCE.lstat()
    if (
        source_info.st_uid != 0
        or not stat.S_ISDIR(source_info.st_mode)
        or source_info.st_mode & 0o022
    ):
        raise PermissionError("unsafe source directory")
    _SOURCE.chmod(0o700)
    identity = guest_transport.verify_staged_source(_SOURCE, _MARKER, _LINKS)
    if binding(identity) != token:
        raise ValueError("application checkout differs from producer")
    check_inputs(_SOURCE)
    return identity


def source_archive(root: Path, identity: plan.Identity) -> bytes:
    """Export tracked, regular blobs only, including the exact tooling link."""
    from git_support.guardian_export import regular_files

    binding(identity)
    pin = identity.links[0][1]
    tree, files = regular_files(root, identity.revision, pin)
    if (
        tree != identity.tree
        or "ci_freebsd.py" not in files
        or "ci-result.json" in files
    ):
        raise ValueError("unexpected guest source tree")
    _, tooling = regular_files(root / "verified_tooling", pin, None)
    files.update({"verified_tooling/" + key: value for key, value in tooling.items()})
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, (mode, content) in sorted(files.items()):
            item = tarfile.TarInfo(name)
            item.mode = mode | 0o200
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
    return data.getvalue()


def materialize(data: bytes, uid: int, gid: int) -> None:
    if min(uid, gid) < 1 or type(uid) is not int or type(gid) is not int:
        raise PermissionError("dedicated guest identity required")
    guest.process.run(
        ["/usr/bin/tar", "-xUf", "-"],
        cwd="/work",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        input=data,
        user=uid,
        group=gid,
        extra_groups=[],
        umask=0o077,
        check=True,
        timeout=90,
    )


def canonical(payload: object) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def parse_object(data: bytes) -> dict[str, object]:
    if not 0 < len(data) <= 4096:
        raise ValueError("invalid receipt size")
    result: dict[str, object] = json.loads(data.decode("ascii"))
    if type(result) is not dict or canonical(result) != data:
        raise ValueError("expected a single canonical receipt")
    return result


def counts(data: bytes) -> dict[str, object]:
    result = parse_object(data)
    if (
        result.get("postgres_sql") != 1
        or set(result)
        != {"haskell", "vitest", "asset_export", "avatar_worker", "postgres_sql"}
        or any(
            type(value) is not int or not 1 <= value <= 1_000_000
            for value in result.values()
        )
    ):
        raise ValueError("missing or invalid application evidence")
    return result


def verify_receipt(data: bytes, token: str) -> None:
    result = parse_object(data)
    if (
        set(result) != {"source", "dependencies", "tests", "retired"}
        or result["source"] != token
        or result["retired"] is not True
        or not re.fullmatch("[a-f0-9]{64}", str(result["dependencies"]))
        or type(result["dependencies"]) is not str
        or result["dependencies"] == "0" * 64
    ):
        raise ValueError("unverified guest receipt")
    counts(canonical(result["tests"]))


def execute(token: str) -> None:
    identity = staged(token)
    from process.freebsd_application import run_application

    from .guest_dependencies import prepare

    data = source_archive(_SOURCE, identity)
    cache = ""

    def provision(uid: int, gid: int) -> None:
        nonlocal cache
        if cache:
            raise RuntimeError("duplicate application preparation")
        cache = prepare(_SOURCE, uid, gid, expected_inputs=_INPUTS)
        materialize(data, uid, gid)

    result = run_application(provision, "ci-result.json", timeout=9000)
    guest.authenticate_checkout(_SOURCE, identity)
    payload = canonical(
        {
            "source": token,
            "dependencies": cache,
            "tests": counts(result),
            "retired": True,
        }
    )
    verify_receipt(payload, token)
    with _RECEIPT.open("xb") as stream:
        stream.write(payload)


def canary() -> None:
    """Exercise the fixed jailed entrypoint without loading any application input."""
    from process.freebsd_application import run_application

    root = Path(__file__).resolve().parents[1]
    fixture = (root / "tests/jail_application_fixture.py").read_bytes()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        item = tarfile.TarInfo("ci_freebsd.py")
        item.size = len(fixture)
        item.mode = 0o600
        archive.addfile(item, io.BytesIO(fixture))

    def install(uid: int, gid: int) -> None:
        os.chown("/work", uid, gid)
        materialize(stream.getvalue(), uid, gid)

    if run_application(install, "ci-result.json", timeout=480) != canonical(
        {"fixture": True}
    ):
        raise ValueError("missing application fixture receipt")
    print(
        "Verified disposable application jail and local SQL fixture teardown",
        flush=True,
    )


def main() -> None:
    if sys.argv[1:] == ["transfer"]:
        transfer(Path.cwd())
    elif sys.argv[1:] == ["canary"]:
        canary()
    elif (
        len(sys.argv) == 3
        and sys.argv[1] == "guest"
        and re.fullmatch("[0-9a-f]{64}", sys.argv[2])
    ):
        execute(sys.argv[2])
    else:
        raise ValueError("expected the fixed application transfer")


if __name__ == "__main__":
    main()
