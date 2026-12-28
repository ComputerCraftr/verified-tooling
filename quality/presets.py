# SPDX-License-Identifier: BSD-3-Clause
"""Consumer metadata over pinned defaults. Never rewrite a consumer checkout."""

from collections.abc import Generator
from contextlib import contextmanager
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import tempfile
import tomllib
from typing import cast

MANIFEST = "verified-quality.toml"
DONOR = Path(__file__).resolve().parents[1]
_LOCAL = frozenset(
    {
        "ruff.toml",
        ".ruff.toml",
        "mypy.ini",
        ".mypy.ini",
        "pyrightconfig.json",
        ".clang-format",
        "_clang-format",
        ".clang-tidy",
        ".clangd",
        "clippy.toml",
        ".clippy.toml",
    }
)


def _pending(manifest: bytes) -> dict[str, str]:
    section = tomllib.loads(manifest.decode()).get("pending_native")
    if section is None:
        return {}
    if not isinstance(section, dict) or set(cast(dict[str, object], section)) != {
        "owner",
        "reason",
        "expires",
        "files",
    }:
        raise ValueError("missing native migration metadata")
    meta = cast(dict[str, object], section)
    for field in ("owner", "reason"):
        value = meta[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError("missing migration owner or reason")
    expiry = meta["expires"]
    if not isinstance(expiry, str) or date.fromisoformat(expiry) <= date.today():
        raise ValueError("expired native migration")
    files = meta["files"]
    if not isinstance(files, dict) or not files:
        raise ValueError("empty native migration")
    pending: dict[str, str] = {}
    for name, digest in cast(dict[str, object], files).items():
        if (
            name not in {".clang-format", ".clang-tidy", ".clangd"}
            or not isinstance(digest, str)
            or not re.fullmatch("[a-f0-9]{64}", digest)
        ):
            raise ValueError("invalid pending native preset")
        pending[name] = digest
    return pending


def guard(
    paths: set[str], project: bytes, *, python_only: dict[str, bytes] | None = None
) -> dict[str, str]:
    """Only a Python-only transaction may retain reviewed native inputs."""
    pending: dict[str, str] = {}
    if python_only is not None:
        pending = _pending(python_only[MANIFEST])
        for name, digest in pending.items():
            if (
                name not in paths
                or name not in python_only
                or hashlib.sha256(python_only[name]).hexdigest() != digest
            ):
                raise ValueError("pending native preset drift")
    copies = sorted(
        name for name in paths if Path(name).name in _LOCAL and name not in pending
    )
    tools = tomllib.loads(project.decode()).get("tool", {})
    if copies or {"mypy", "ruff", "pyright"}.intersection(tools):
        raise ValueError(f"local quality presets conflict with pinned policy: {copies}")
    return pending


def _values(data: dict[str, object], key: str, pattern: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list):
        raise ValueError("expected metadata list")
    items = cast(list[object], value)
    valid = [x for x in items if isinstance(x, str) and re.fullmatch(pattern, x)]
    if len(set(valid)) != len(items):
        raise ValueError("invalid or repeated metadata")
    return valid


def _metadata(root: Path) -> tuple[list[str], list[str], list[str], str | None]:
    raw = (root / MANIFEST).read_bytes()
    _pending(raw)
    data = tomllib.loads(raw.decode())
    if (
        set(data)
        - {
            "version",
            "pending_native",
            "follow_untyped",
            "import_roots",
            "extend_select",
            "python_version",
        }
        or type(data.get("version")) is not int
        or data["version"] != 1
    ):
        raise ValueError("unsupported quality metadata")
    deps = _values(data, "follow_untyped", r"[a-zA-Z_]\w*(?:\.\w+)*")
    extra = _values(data, "extend_select", r"[A-Z]+[0-9]*")
    paths: list[str] = []
    for name in _values(data, "import_roots", r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*"):
        path = root / name
        if not path.is_dir() or path.resolve() != path:
            raise ValueError("invalid import root")
        paths.append(str(path))
    version = data.get("python_version")
    if version is not None and (
        not isinstance(version, str) or not re.fullmatch(r"3\.1[0-9]", version)
    ):
        raise ValueError("invalid Python target")
    return deps, extra, paths, version


@contextmanager
def configured(root: Path) -> Generator[tuple[Path, Path, Path], None, None]:
    deps, extra, paths, version = _metadata(root)
    with tempfile.TemporaryDirectory(prefix="vt-quality-") as folder:
        ruff, mypy, pyright = (
            Path(folder) / n for n in ("ruff.toml", "mypy.ini", "pyrightconfig.json")
        )
        flags = (DONOR / "mypy.ini").read_text("utf8")
        options = json.loads((DONOR / "pyrightconfig.json").read_bytes())
        style = (DONOR / "ruff.toml").read_text("utf8")
        if version:
            flags += f"\npython_version = {version}\n"
            options["pythonVersion"] = version
            style = f'target-version = "py{version.replace(".", "")}"\n' + style
        if paths:
            flags += "\nmypy_path = " + ",".join(paths) + "\n"
        options["extraPaths"] = [str(root), *paths]
        for dep in deps:
            flags += f"\n[mypy-{dep}.*]\nfollow_untyped_imports = True\n"
        mypy.write_text(flags, "utf8")
        ruff.write_text(style + "\nextend-select = " + json.dumps(extra) + "\n", "utf8")
        pyright.write_text(json.dumps(options), "utf8")
        yield ruff, mypy, pyright
