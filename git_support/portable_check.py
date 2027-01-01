# SPDX-License-Identifier: BSD-3-Clause
"""Run fixed unit checks against an authenticated checkout in leased scratch."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
from typing import cast

from . import candidate_stage, portable
from .checkout import require_clean
from .source_revision import Repository, oid, wire


def templates(input_variable: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    return candidate_stage.check_templates(input_variable, "portable_check")


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return cast(dict[str, object], value)


def _private_file(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or not 0 < info.st_size <= limit
    ):
        raise ValueError("invalid private check file")
    return path.read_bytes()


def _runtime(repo: Repository, driver: str) -> dict[str, object]:
    path = repo.root.parent / "portable-runtime.json"
    settings = _object(json.loads(_private_file(path, 8192)))
    if driver == "installed-wheels":
        if set(settings) != {
            "interpreter",
            "helper",
            "interpreter_sha256",
            "helper_sha256",
            "wheelhouse",
            "wheelhouse_sha256",
            "compiler_sha256",
            "bwrap_sha256",
        }:
            raise ValueError("invalid installed wheel runtime")
        return settings
    binaries = {"interpreter"} if driver == "unittest" else {"cargo", "rustc"}
    required = binaries | {name + "_sha256" for name in binaries}
    if driver == "cargo":
        required.add("cargo_home")
    if set(settings) != required:
        raise ValueError("wrong operator runtime fields")
    for name in binaries:
        binary = Path(str(settings[name]))
        if (
            not binary.is_absolute()
            or not os.access(binary, os.X_OK)
            or binary.stat().st_mode & 0o022
            or binary.stat().st_uid not in (0, os.getuid())
        ):
            raise ValueError("untrusted runtime")
        if portable.digest(binary.read_bytes()) != settings.pop(name + "_sha256"):
            raise ValueError("changed runtime")
    return settings


def _selection(declaration: str) -> dict[str, object]:
    data = _object(json.loads(declaration))
    if wire(data).rstrip() != declaration.encode():
        raise ValueError("noncanonical test declaration")
    fields = {"driver", "caps", "pin"}
    if data["driver"] == "unittest":
        fields.update(
            ("modules", "expected_count", "ids_sha256", "python", "dependency")
        )
    elif data["driver"] == "installed-wheels":
        fields.update(
            (
                "python",
                "selectors",
                "expected_ids",
                "property_prefix",
                "extensions",
                "overlay",
                "command_timeout",
                "role",
                "paths",
                "helper_sha256",
            )
        )
    elif data["driver"] == "cargo":
        fields.update(("rust", "lock_sha256", "features", "selectors", "lib_prefix"))
        if "role" in data:
            fields.update(("role", "paths"))
    else:
        raise ValueError("unknown test driver")
    if data.get("inventory_mode") == "source-v2":
        if data["driver"] not in ("cargo", "unittest") or "role" in data:
            raise ValueError("expected a published test profile")
        fields.update(("inventory_mode", "approved_pin", "tooling_origin"))
        oid(str(data["approved_pin"]))
        if not isinstance(data["tooling_origin"], str) or not data["tooling_origin"]:
            raise ValueError("invalid tooling origin")
    caps = _object(data["caps"])
    if (
        set(data) != fields
        or set(caps) != {"cpu", "memory", "disk", "timeout"}
        or not all(type(n) is int and n > 0 for n in caps.values())
    ):
        raise ValueError("invalid test declaration")
    oid(str(data["pin"]))
    return data


def verify_selection(declaration: str, caps: object, attachment: bool) -> None:
    """Require exact agreement between the scheduler envelope and the driver."""
    data = _selection(declaration)
    if wire(data["caps"]) != wire(caps) or ("role" in data) != attachment:
        raise ValueError("portable policy scope mismatch")
    from . import portable_cargo, portable_unittest

    if data["driver"] == "installed-wheels":
        from . import portable_wheels
        import re

        if (
            not isinstance(data["overlay"], str)
            or not re.fullmatch(r"[A-Za-z_]\w*(?:/[A-Za-z_]\w*)+", data["overlay"])
            or not attachment
            or not isinstance(data["helper_sha256"], str)
            or not re.fullmatch("[a-f0-9]{64}", data["helper_sha256"])
        ):
            raise ValueError("missing installed wheel authority")
        portable_wheels.validate_options(_adapter_options(data))
        return
    adapter = portable_cargo if data["driver"] == "cargo" else portable_unittest
    adapter.validate_options(_adapter_options(data))


def _adapter_options(data: dict[str, object]) -> dict[str, object]:
    result = {
        k: v
        for k, v in data.items()
        if k
        not in {
            "driver",
            "caps",
            "pin",
            "role",
            "paths",
            "lib_prefix",
            "helper_sha256",
            "overlay",
            "inventory_mode",
            "approved_pin",
            "tooling_origin",
        }
    }
    if data["driver"] == "installed-wheels":
        result["timeout"] = _object(data["caps"])["timeout"]
    if data["driver"] == "cargo":
        result["timeout"] = _object(data["caps"])["timeout"]
        result["jobs"] = _object(data["caps"])["cpu"]
        owners = _object(result["selectors"]).copy()
        names = owners["lib"]
        if not isinstance(names, list) or not all(
            isinstance(i, str) for i in cast(list[object], names)
        ):
            raise ValueError("invalid lib selectors")
        owners["lib"] = [str(data["lib_prefix"]) + i for i in cast(list[str], names)]
        result["selectors"] = owners
    return result


def _candidate(
    repo: Repository, data: dict[str, object]
) -> candidate_stage.Policy | None:
    if "role" not in data:
        return None
    authority = {k: data[k] for k in ("role", "paths", "caps")}
    return candidate_stage.Policy.parse(repo, wire(authority).decode().rstrip())


def identify(repo: Repository, declaration: str, source: str | None) -> dict[str, str]:
    data = _selection(declaration)
    policy = _candidate(repo, data)
    if policy is not None:
        identity = policy.candidate.produce(source)
    else:
        identity = repo.current() if source is None else repo.identify(source)
    verify_tooling_pin(repo, data, identity["pin"])
    if data.get("inventory_mode") == "source-v2" and data["driver"] == "unittest":
        from . import portable_unittest

        portable_unittest.source_git_options(
            repo.root,
            repo.anchor,
            identity["source"],
            _adapter_options(data) | {"interpreter": "/unused"},
        )
    return identity


def verify_tooling_pin(repo: Repository, data: dict[str, object], pin: str) -> None:
    if data.get("inventory_mode") != "source-v2":
        if pin != data["pin"]:
            raise ValueError("unapproved tooling pin")
        return
    tooling = Repository(
        repo.root / "verified_tooling", str(data["tooling_origin"]), str(data["pin"])
    )
    main = tooling.refresh()
    approved = str(data["approved_pin"])
    for older, newer in ((str(data["pin"]), pin), (pin, approved), (approved, main)):
        tooling.git("merge-base", "--is-ancestor", oid(older), oid(newer))


def _count(options: dict[str, object], driver: str) -> int:
    if driver == "unittest":
        return cast(int, options["expected_count"])
    if driver == "installed-wheels":
        return len(cast(list[str], options["expected_ids"]))
    groups = cast(dict[str, list[str]], options["selectors"])
    return sum(len(v) for v in groups.values())


def _evidence(
    repo: Repository,
    data: dict[str, object],
    ids: dict[str, str],
    options: dict[str, object],
    runtime: dict[str, object],
    stage: Path,
    output: Path | None,
) -> bytes:
    root = stage / "source"
    scratch = stage.parent
    driver = str(data["driver"])
    from . import (
        portable_cargo,
        portable_unittest,
        portable_wheels,
        portable_wheel_sandbox,
    )

    adapter = portable_cargo if driver == "cargo" else portable_unittest
    if data.get("inventory_mode") == "source-v2" and driver == "unittest":
        options.update(
            portable_unittest.source_options(root, repo.root, repo.anchor, options)
        )
    if driver == "installed-wheels":
        options.update({k: ids[k] for k in ("source", "tree", "pin")})
    evidence_path = scratch / "portable.evidence"
    if output is None:
        isolated = stage / "run"
        isolated.mkdir(mode=0o700)
        if driver == "installed-wheels":
            evidence = portable_wheel_sandbox.run(
                root,
                isolated,
                options,
                runtime | {"anchor": repo.anchor, "overlay": data["overlay"]},
            )
        else:
            evidence = adapter.run(root, isolated, options)
        with evidence_path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(evidence)
    elif output.parent != scratch:
        raise ValueError("receipt outside lease")
    evidence = _private_file(evidence_path, 1048576)
    if driver == "installed-wheels":
        portable_wheels.validate(root, options, evidence)
    else:
        adapter.validate(root, options, evidence)
    return evidence


def request(identity: dict[str, str]) -> dict[str, str]:
    """Expose only a safe subject and canonical opaque bytes to the scheduler."""
    if set(identity) != {"source", "tree", "pin", "bundle"}:
        raise ValueError("invalid published identity")
    return {
        "subject": oid(identity["source"]),
        "request": wire(identity).rstrip().hex(),
    }


def unpack(raw: bytes, data: dict[str, object]) -> bytes:
    """Accept the original v1 wire for replay, or the bounded public adapter envelope."""
    outer = _object(json.loads(raw))
    if "request" not in outer:
        return raw
    caps = _object(data["caps"])
    payload = outer["request"]
    if (
        data.get("inventory_mode") != "source-v2"
        or not isinstance(payload, str)
        or not 0 < len(payload) <= 2048
        or wire(outer).rstrip() != raw
    ):
        raise ValueError("invalid portable request")
    items = _object(json.loads(bytes.fromhex(payload)))
    if not all(isinstance(value, str) for value in items.values()):
        raise ValueError("invalid portable identity")
    identity = cast(dict[str, str], items)
    if wire(request(identity) | caps).rstrip() != raw:
        raise ValueError("changed subject, payload or limits")
    return wire(identity | caps).rstrip()


def execute(
    repo: Repository, declaration: str, raw: bytes, scratch: Path, output: Path | None
) -> dict[str, object]:
    data = _selection(declaration)
    policy = _candidate(repo, data)
    owner = candidate_stage.scratch_identity(scratch)
    original = raw
    raw = unpack(raw, data)
    params = _object(json.loads(raw))
    if any(
        type(params[k]) is not int or params[k] != v
        for k, v in _object(data["caps"]).items()
    ) or (data.get("inventory_mode") != "source-v2" and params["pin"] != data["pin"]):
        raise ValueError("unapproved caps or tooling")
    driver = str(data["driver"])
    runtime = _runtime(repo, driver)
    options = _adapter_options(data)
    if driver == "installed-wheels":
        verify_selection(declaration, data["caps"], policy is not None)
        if data["helper_sha256"] != runtime["helper_sha256"]:
            raise ValueError("wheel helper identity mismatch")
    else:
        options.update(runtime)
    with tempfile.TemporaryDirectory(prefix="portable-", dir=scratch) as temp:
        stage = Path(temp)
        root = stage / "source"
        if policy is not None:
            if output is None:
                repo.refresh()
            ids = policy.candidate.stage(raw, stage, policy.caps)
        else:
            ids = repo.check(raw, fetch=output is None)
            portable.checkout_detached(repo.root, root, ids["source"])
        verify_tooling_pin(repo, data, ids["pin"])
        portable.checkout_detached(
            repo.root / "verified_tooling", root / "verified_tooling", ids["pin"]
        )
        require_clean(root, ids["source"])
        require_clean(root / "verified_tooling", ids["pin"])
        evidence = _evidence(repo, data, ids, options, runtime, stage, output)
        require_clean(root, ids["source"])
        require_clean(root / "verified_tooling", ids["pin"])
    if (
        os.path.lexists(stage)
        or not os.path.samestat(owner, scratch.lstat())
        or runtime != _runtime(repo, driver)
    ):
        raise ValueError("check lease or runtime changed")
    receipt: dict[str, object] = dict(
        schema="portable-check-v1",
        **ids,
        request=portable.digest(original),
        declaration=portable.digest(declaration.encode()),
        driver=driver,
        evidence_sha256=portable.digest(evidence),
        passed=_count(options, driver),
    )
    if data.get("inventory_mode") == "source-v2":
        # Cargo validates each full (target, name) against a real --list and
        # exact execution before the independently checked receipt is emitted.
        receipt["ids_sha256"] = (
            portable.digest(wire(options["selectors"]))
            if driver == "cargo"
            else options["ids_sha256"]
        )
    if driver == "installed-wheels":
        receipt["ids_sha256"] = portable.digest(wire(options["expected_ids"]))
        report = _object(_object(json.loads(evidence))["report"])
        receipt["wheels"] = {
            role: _object(report[role])["wheel_sha256"] for role in ("native", "pure")
        }
    if output is not None and _private_file(output, 1048576) != wire(receipt):
        raise ValueError("portable receipt mismatch")
    return receipt


def main() -> None:
    parser = candidate_stage.check_parser(__doc__)
    args = parser.parse_args()
    repo = Repository(args.repo, args.origin, args.anchor)
    if args.mode in ("current", "verify"):
        identity = identify(repo, args.selection, getattr(args, "source", None))
        result: object = (
            request(identity)
            if _selection(args.selection).get("inventory_mode") == "source-v2"
            else identity
        )
    else:
        if args.input_env != "DISPATCH_PARAMETERS_FILE":
            raise ValueError("unbound parameters")
        scratch = Path(os.environ["TMPDIR"])
        path = Path(os.environ[args.input_env])
        if path.parent != scratch:
            raise ValueError("request outside lease")
        result = execute(
            repo,
            args.selection,
            _private_file(path, 32000),
            scratch,
            getattr(args, "output", None),
        )
    print(wire(result).decode().rstrip())


if __name__ == "__main__":
    main()
