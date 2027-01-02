# SPDX-License-Identifier: BSD-3-Clause
"""Fixed SimpleTickets CI application jail in an explicitly disposable VM.

The trusted controller owns source authentication and the prepare callback.
This is not crash-proof containment or evidence for protected lease release.
"""

from collections.abc import Callable
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import tempfile
import time

from . import capture, freebsd_jail, freebsd_reaper, process_group, role_accounts

_WORK = Path("/work")
_HOME = Path("/home/simpletickets-ci")
_MARKER = Path("/var/run/vt-disposable-guest")
_SYSTEM = (
    "/bin",
    "/sbin",
    "/lib",
    "/libexec",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/include",
    "/usr/share",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/usr/local/libexec",
    "/usr/local/include",
    "/usr/local/share",
    "/var/db/pkg",
)
_ENV = {"PATH": "/sbin:/bin:/usr/sbin:/usr/bin", "HOME": "/nonexistent", "LC_ALL": "C"}


def _control(argv: tuple[str, ...], *, check: bool = True) -> capture.TextResult:
    result = capture.run_text(
        argv,
        cwd=Path("/"),
        env=_ENV,
        timeout=10,
        cleanup_seconds=0.5,
        capture_output=True,
    )
    if (
        result.stdout is None
        or result.stderr is None
        or max(len(result.stdout), len(result.stderr)) > 65536
    ):
        raise RuntimeError("invalid control output")
    if check and result.returncode:
        raise RuntimeError(
            f"control {argv[0]} exited {result.returncode}: {result.stderr[:512]!r}"
        )
    return result


def _preflight(timeout: int, result_name: str) -> None:
    if (
        not freebsd_reaper.supported_platform()
        or os.geteuid() != 0
        or re.fullmatch(r"15[.]1-RELEASE(?:-p[0-9]+)?", platform.release()) is None
    ):
        raise PermissionError("disposable FreeBSD 15.1 root VM required")
    marker = _MARKER.lstat()
    if (
        not stat.S_ISREG(marker.st_mode)
        or marker.st_uid != 0
        or marker.st_nlink != 1
        or stat.S_IMODE(marker.st_mode) != 0o600
        or marker.st_size != 31
        or _MARKER.read_bytes() != b"verified-tooling-disposable-v1\n"
    ):
        raise PermissionError("missing disposable VM assertion")
    if (
        type(timeout) is not int
        or not 1 <= timeout <= 9000
        or result_name != "ci-result.json"
    ):
        raise ValueError("invalid fixed application limits")
    if os.path.lexists(_WORK):
        raise ValueError("work path already exists")
    for source in _SYSTEM:
        path = Path(source)
        info = path.lstat()
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise ValueError("untrusted runtime source")


def _children_empty() -> None:
    freebsd_reaper.reap()
    if freebsd_reaper.descendants():
        freebsd_reaper.kill()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            freebsd_reaper.reap()
            if not freebsd_reaper.descendants():
                break
            time.sleep(0.02)
        raise RuntimeError("unexpected descendants; application not admitted")


def _no_user_processes(uid: int) -> None:
    result = _control(("/bin/ps", "-U", str(uid), "-o", "pid="), check=False)
    if (
        result.returncode not in (0, 1)
        or result.stdout is None
        or result.stdout.strip()
    ):
        raise RuntimeError("dedicated guest identity has processes")


def _dir(path: Path, uid: int, gid: int) -> tuple[int, int]:
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISDIR(info.st_mode)
        or (info.st_uid, info.st_gid) != (uid, gid)
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("unsafe application directory")
    return info.st_dev, info.st_ino


def host_home() -> Path:
    parent = Path("/home")
    if parent.lstat().st_uid != 0:
        raise ValueError("untrusted home alias")
    resolved = parent.resolve(strict=True)
    if resolved not in (Path("/home"), Path("/usr/home")):
        raise ValueError("unexpected home alias")
    info = resolved.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("untrusted home directory")
    return resolved / "simpletickets-ci"


def _parent() -> Path:
    parent = Path("/var/run")
    info = parent.lstat()
    if (
        parent.resolve(strict=True) != parent
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise ValueError("untrusted jail parent")
    return parent


def _lock_root(root: Path, identity: tuple[int, int]) -> None:
    current = root.lstat()
    if (
        (current.st_dev, current.st_ino) != identity
        or not stat.S_ISDIR(current.st_mode)
        or current.st_uid != 0
    ):
        raise ValueError("jail root identity changed")
    root.chmod(0o700)


def _mount(
    source: str, target: Path, attempted: list[tuple[str, Path, str]], *, readonly: bool
) -> None:
    table = freebsd_jail.mount_inventory()
    if str(target) in table:
        raise ValueError("mount target already occupied")
    attempted.append((source, target, "nullfs"))
    _control(
        ("/sbin/mount_nullfs", "-o", "ro" if readonly else "rw", source, str(target))
    )
    entry = freebsd_jail.mount_inventory().get(str(target))
    if (
        entry is None
        or entry[:2] != (source, "nullfs")
        or ("ro" if readonly else "rw") not in entry[2]
    ):
        raise RuntimeError("mount identity or mode mismatch")


def _ruleset() -> int:
    output = _control(("/sbin/devfs", "rule", "showsets")).stdout
    assert output is not None
    if any(not line.isdecimal() for line in output.splitlines()):
        raise ValueError("invalid devfs ruleset inventory")
    used = {int(line) for line in output.splitlines()}
    choices = tuple(value for value in range(20000, 20100) if value not in used)
    if not choices:
        raise RuntimeError("no free devfs ruleset")
    return secrets.choice(choices)


def _rules(root: Path, number: int, attempted: list[bool]) -> None:
    dev = root / "dev"
    if str(dev) in freebsd_jail.mount_inventory():
        raise ValueError("devfs target already occupied")
    attempted.append(True)
    _control(("/sbin/mount", "-t", "devfs", "devfs", str(dev)))
    entry = freebsd_jail.mount_inventory().get(str(dev))
    if entry is None or entry[:2] != ("devfs", "devfs"):
        raise RuntimeError("devfs mount unverified")
    _control(("/sbin/devfs", "-m", str(dev), "ruleset", str(number)))
    _control(("/sbin/devfs", "-m", str(dev), "rule", "add", "hide"))
    for name in ("null", "zero", "random", "urandom"):
        _control(("/sbin/devfs", "-m", str(dev), "rule", "add", "path", name, "unhide"))
    _control(("/sbin/devfs", "-m", str(dev), "rule", "applyset"))
    visible = {path.name for path in dev.iterdir()}
    if not {"null", "random"} <= visible or visible - {
        "null",
        "zero",
        "random",
        "urandom",
    }:
        raise RuntimeError("devfs exposes unexpected devices")
    for name in visible:
        node = dev / name
        if node.is_symlink() and (
            name != "urandom" or os.readlink(node) not in ("random", "/dev/random")
        ):
            raise RuntimeError("unexpected devfs device alias")
        local, host = node.stat(), (Path("/dev") / name).stat()
        if (
            not stat.S_ISCHR(local.st_mode)
            or not stat.S_ISCHR(host.st_mode)
            or local.st_rdev != host.st_rdev
        ):
            raise RuntimeError("devfs device identity mismatch")


def _receipt(uid: int) -> bytes:
    path = _WORK / "ci-result.json"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != uid
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o600
            or not 0 < before.st_size <= 4096
        ):
            raise ValueError("unsafe application result")
        data = os.read(fd, 4097)
        after = os.fstat(fd)
        if len(data) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("application result changed")
        return data
    finally:
        os.close(fd)


def _absent_result() -> None:
    if os.path.lexists(_WORK / "ci-result.json"):
        raise ValueError("pre-existing application result")


def _delete_entry(
    current: Path,
    visited: bool,
    device: int,
    pending: list[tuple[Path, bool]],
    deadline: float,
) -> None:
    info = current.lstat()
    if info.st_dev != device:
        raise ValueError("cleanup crossed a filesystem")
    if stat.S_ISDIR(info.st_mode):
        if visited:
            current.rmdir()
        else:
            pending.append((current, True))
            with os.scandir(current) as entries:
                for entry in entries:
                    if len(pending) >= 1000000 or time.monotonic() >= deadline:
                        raise TimeoutError("bounded cleanup exceeded")
                    pending.append((Path(entry.path), False))
    elif (
        stat.S_ISREG(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or stat.S_ISSOCK(info.st_mode)
        or stat.S_ISFIFO(info.st_mode)
    ):
        current.unlink()
    else:
        raise ValueError("unexpected cleanup object")


def _delete_tree(path: Path, identity: tuple[int, int], deadline: float) -> None:
    root = path.lstat()
    if (root.st_dev, root.st_ino) != identity or not stat.S_ISDIR(root.st_mode):
        raise ValueError("cleanup root changed")
    if any(
        mount == str(path) or mount.startswith(str(path) + "/")
        for mount in freebsd_jail.mount_inventory()
    ):
        raise ValueError("cleanup root contains a mount")
    pending = [(path, False)]
    count = 0
    while pending:
        if time.monotonic() >= deadline or count >= 1000000:
            raise TimeoutError("bounded cleanup exceeded")
        current, visited = pending.pop()
        _delete_entry(current, visited, root.st_dev, pending, deadline)
        count += 1


def _delete_user(account: role_accounts.Account) -> None:
    import grp
    import pwd

    account.verify()
    _no_user_processes(account.uid)
    _control(("/usr/sbin/pw", "userdel", "-n", account.role.value))
    try:
        pwd.getpwnam(account.role.value)
    except KeyError:
        pass
    else:
        raise RuntimeError("guest user remains")
    try:
        group = grp.getgrnam(account.role.value)
    except KeyError:
        return
    if (
        group.gr_gid != account.gid
        or group.gr_mem
        or any(user.pw_gid == account.gid for user in pwd.getpwall())
    ):
        raise ValueError("guest group changed")
    _control(("/usr/sbin/pw", "groupdel", "-n", account.role.value))
    try:
        grp.getgrnam(account.role.value)
    except KeyError:
        return
    raise RuntimeError("guest group remains")


def _dispose_account(
    account: role_accounts.Account,
    work_id: tuple[int, int] | None,
    home: Path | None,
    home_id: tuple[int, int] | None,
) -> None:
    _no_user_processes(account.uid)
    if work_id is not None:
        _delete_tree(_WORK, work_id, time.monotonic() + 120)
    if home_id is not None and home is not None:
        _delete_tree(home, home_id, time.monotonic() + 120)
    _delete_user(account)


def _parents(root: Path, relative: str) -> Path:
    current = root
    for part in Path(relative).parts:
        current /= part
        current.mkdir(mode=0o700, exist_ok=True)
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
            raise ValueError("unsafe jail layout")
        current.chmod(0o711)
    return current


def _etc(root: Path, uid: int, gid: int) -> None:
    etc = _parents(root, "etc")
    master = etc / "master.passwd"
    master.write_text(
        "root:*:0:0::0:0:root:/root:/usr/sbin/nologin\n"
        f"simpletickets-ci:*:{uid}:{gid}::0:0:CI:/home/simpletickets-ci:/bin/sh\n",
        encoding="ascii",
    )
    master.chmod(0o600)
    group = etc / "group"
    group.write_text(f"wheel:*:0:root\nsimpletickets-ci:*:{gid}:\n", encoding="ascii")
    group.chmod(0o644)
    nss = etc / "nsswitch.conf"
    nss.write_text("passwd: files\ngroup: files\nhosts: files\n", encoding="ascii")
    nss.chmod(0o644)
    _control(("/usr/sbin/pwd_mkdb", "-p", "-d", str(etc), str(master)))


def _clear_rules(dev: Path, number: int) -> None:
    output = _control(("/sbin/devfs", "rule", "showsets")).stdout
    assert output is not None
    if any(not line.isdecimal() for line in output.splitlines()):
        raise ValueError("invalid devfs ruleset inventory")
    if number not in {int(line) for line in output.splitlines()}:
        return
    shown = _control(
        ("/sbin/devfs", "-m", str(dev), "rule", "-s", str(number), "show")
    ).stdout
    assert shown is not None
    rules = [re.sub(r"^[0-9]+\s+", "", line.strip()) for line in shown.splitlines()]
    expected = [
        "hide",
        *(f"path {name} unhide" for name in ("null", "zero", "random", "urandom")),
    ]
    if rules != expected[: len(rules)]:
        raise ValueError("devfs ruleset identity changed")
    _control(("/sbin/devfs", "-m", str(dev), "ruleset", "0"))
    _control(("/sbin/devfs", "-m", str(dev), "rule", "-s", str(number), "delset"))
    after = _control(("/sbin/devfs", "rule", "showsets")).stdout
    assert after is not None
    if any(not line.isdecimal() for line in after.splitlines()) or number in {
        int(line) for line in after.splitlines()
    }:
        raise RuntimeError("devfs ruleset remains")


def _retire(
    root: Path,
    name: str,
    mounts: list[tuple[str, Path, str]],
    dev_attempted: bool,
    number: int | None,
    jail_attempted: bool,
) -> None:
    jails = freebsd_jail.jail_inventory()
    if name in jails:
        if not jail_attempted or jails[name] != str(root):
            raise ValueError("jail identity changed")
        _control(("/usr/sbin/jail", "-r", name))
    if name in freebsd_jail.jail_inventory():
        raise RuntimeError("jail remains")
    dev = root / "dev"
    entry = freebsd_jail.mount_inventory().get(str(dev))
    if entry is not None:
        if not dev_attempted or entry[:2] != ("devfs", "devfs") or number is None:
            raise ValueError("devfs identity changed")
        _clear_rules(dev, number)
        _control(("/sbin/umount", str(dev)))
    if str(dev) in freebsd_jail.mount_inventory():
        raise RuntimeError("devfs remains")
    for source, target, filesystem in reversed(mounts):
        entry = freebsd_jail.mount_inventory().get(str(target))
        if entry is not None:
            if entry[:2] != (source, filesystem):
                raise ValueError("mount identity changed")
            _control(("/sbin/umount", str(target)))
        if str(target) in freebsd_jail.mount_inventory():
            raise RuntimeError("mount remains")


def run_application(
    prepare: Callable[[int, int], None],
    result_name: str = "ci-result.json",
    *,
    timeout: int,
) -> bytes:
    """Run the fixed CI module. A trusted callback stages inputs and source offline.

    Callback runs before the jail. The controller must ensure it never exposes
    root-only source or credentials to the guest UID during dependency prep.
    Raw result bytes return only after verified teardown. Uncertainty retains
    resources for destruction of the disposable VM.
    """
    _preflight(timeout, result_name)
    if not callable(prepare):
        raise TypeError("trusted local preparation callback required")
    import pwd

    freebsd_reaper.acquire()
    account: role_accounts.Account | None = None
    work_id: tuple[int, int] | None = None
    home_id: tuple[int, int] | None = None
    guest_home: Path | None = None
    root: Path | None = None
    root_id: tuple[int, int] | None = None
    name = ""
    mounts: list[tuple[str, Path, str]] = []
    dev_attempted: list[bool] = []
    number: int | None = None
    jail_attempted = False
    result: bytes | None = None
    try:
        role = role_accounts.GuestRole.SIMPLETICKETS_CI
        uid = role_accounts.create_guest(role, lambda argv: _control(argv))
        account = role_accounts.Account(role, uid, pwd.getpwnam(role.value).pw_gid)
        account.verify()
        guest_home = host_home()
        home_id = _dir(guest_home, account.uid, account.gid)
        if any(guest_home.iterdir()):
            raise ValueError("guest home is not empty")
        _no_user_processes(account.uid)
        _WORK.mkdir(mode=0o700)
        _WORK.chmod(0o700)
        work_id = _dir(_WORK, 0, os.getegid())
        if any(_WORK.iterdir()):
            raise ValueError("work directory not empty")
        _children_empty()
        prepare(account.uid, account.gid)
        _children_empty()
        _no_user_processes(account.uid)
        _absent_result()
        if (
            _dir(_WORK, account.uid, account.gid) != work_id
            or host_home() != guest_home
            or _dir(guest_home, account.uid, account.gid) != home_id
        ):
            raise ValueError("prepared directories changed")
        parent = _parent()
        root = Path(tempfile.mkdtemp(prefix="vt-app-jail-", dir=parent))
        root.chmod(0o700)
        info = root.lstat()
        root_id = (info.st_dev, info.st_ino)
        name = root.name.replace("-", "_")
        if name in freebsd_jail.jail_inventory():
            raise ValueError("jail name collision")
        _etc(root, account.uid, account.gid)
        for source, relative, readonly in (
            *((source, source.removeprefix("/"), True) for source in _SYSTEM),
            (str(_WORK), "work", False),
            (str(guest_home), "home/simpletickets-ci", False),
        ):
            target = _parents(root, relative)
            _mount(source, target, mounts, readonly=readonly)
        tmp = _parents(root, "tmp")
        tmp.chmod(0o700)
        os.chown(tmp, account.uid, account.gid)
        _dir(tmp, account.uid, account.gid)
        _parents(root, "dev")
        number = _ruleset()
        _rules(root, number, dev_attempted)
        root.chmod(0o755)
        jail_attempted = True
        _control(
            (
                "/usr/sbin/jail",
                "-c",
                f"name={name}",
                f"path={root}",
                "host.hostname=vt-app-ci",
                "ip4=disable",
                "ip6=disable",
                "sysvshm=new",
                "sysvsem=new",
                "sysvmsg=new",
                "persist",
            )
        )
        if freebsd_jail.jail_inventory().get(name) != str(root):
            raise RuntimeError("jail identity unverified")
        command = (
            "/usr/sbin/jexec",
            "-u",
            role.value,
            name,
            "/usr/bin/env",
            "-i",
            "HOME=/home/simpletickets-ci",
            "TMPDIR=/tmp",
            "LC_ALL=en_US.UTF-8",
            "LANG=en_US.UTF-8",
            "STACK_ROOT=/home/simpletickets-ci/.stack",
            "npm_config_cache=/home/simpletickets-ci/.npm",
            "PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
            "LD_LIBRARY_PATH=/usr/local/lib:/usr/local/lib/postgresql",
            "/bin/sh",
            "-c",
            "cd /work && exec /usr/local/bin/python3.12 -B -m ci_freebsd",
        )
        status = process_group.run_group(
            command, cwd=Path("/"), env=_ENV, timeout=timeout, cleanup_seconds=3
        )
        if status != 0:
            raise RuntimeError("application CI failed")
        _children_empty()
        _no_user_processes(account.uid)
        result = _receipt(account.uid)
    finally:
        freebsd_reaper.kill()
        deadline = time.monotonic() + 5
        while True:
            freebsd_reaper.reap()
            if not freebsd_reaper.descendants():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("guest descendants remain; retain VM")
            time.sleep(0.02)
        if account is not None:
            _no_user_processes(account.uid)
        if root is not None and root_id is not None:
            _lock_root(root, root_id)
            _retire(root, name, mounts, bool(dev_attempted), number, jail_attempted)
            _delete_tree(root, root_id, time.monotonic() + 120)
        if account is not None:
            _dispose_account(account, work_id, guest_home, home_id)
        freebsd_reaper.reap()
        if freebsd_reaper.descendants():
            raise RuntimeError("cleanup descendants remain; retain VM")
        freebsd_reaper.release()
    return result
