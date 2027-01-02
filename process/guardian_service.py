# SPDX-License-Identifier: BSD-3-Clause
"""Linux only. One root-authorized, fixed sandbox per runit invocation."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import stat
import struct
import sys
import time
import tempfile
from dataclasses import replace
from . import guardian_seal, retirement
from .role_accounts import Account, Role

from . import linux_guardian as guardian

STATE = Path("/var/lib/dispatch-guardian")
SLOT = STATE / "leases"
RUNTIME = Path("/opt/dispatch-guardian/rootfs")
SOCKET = Path("/run/dispatch-guardian/request")
BOOT = Path("/proc/sys/kernel/random/boot_id")
LIMIT = 12 << 30


def trusted(path: Path, directory: bool = True) -> None:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("noncanonical guardian path")
    for part in (path, *path.parents):
        info = part.lstat()
        kind = stat.S_ISDIR if directory or part != path else stat.S_ISREG
        if info.st_uid or info.st_mode & 0o022 or not kind(info.st_mode):
            raise ValueError("unsafe guardian path")


@dataclass(frozen=True)
class Permit:
    task: str
    generation: int
    boot: str
    owner: int
    ticks: int
    request: str
    deadline_ns: int
    runtime: str
    snapshot: str

    def check(self, peer: int, ticks: int, packet: bytes, boot: str) -> None:
        if (
            any(
                type(v) is not str or not re.fullmatch("[a-f0-9]{64}", v)
                for v in (self.runtime, self.snapshot)
            )
            or type(self.task) is not str
            or not re.fullmatch("[0-9a-f]{64}", self.task)
            or type(self.request) is not str
            or not re.fullmatch("[0-9a-f]{64}", self.request)
            or self.request.encode() != packet
            or self.boot != boot
            or self.owner != peer
            or self.ticks != ticks
            or any(
                type(v) is not int or not 0 < v < 2**63
                for v in (self.owner, self.ticks, self.generation, self.deadline_ns)
            )
            or self.deadline_ns <= time.monotonic_ns()
        ):
            raise ValueError("unmatched or expired guardian authority")


def _stored() -> Permit:
    path = STATE / "fences/permit"
    trusted(path, False)
    with path.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("oversized permit")
    result = Permit(**json.loads(raw))
    if json.dumps(asdict(result), sort_keys=True).encode() != raw:
        raise ValueError("noncanonical permit")
    return result


def _revoked(item: Permit) -> Path:
    if (
        not re.fullmatch("[a-f0-9]{64}", item.task)
        or type(item.generation) is not int
        or item.generation <= 0
    ):
        raise ValueError("invalid revocation identity")
    return STATE / "fences" / f"{item.task}-{item.generation}.revoked"


def _live(item: Permit) -> Permit:
    try:
        _revoked(item).lstat()
    except FileNotFoundError:
        return item
    raise PermissionError("revoked guardian generation")


def permit() -> Permit:
    return _live(_stored())


def revoke_authorized(item: Permit) -> None:
    """Fence one identity across renewals. Never remove charge or retirement evidence."""
    import fcntl

    _authority()
    store = STATE / "fences"
    trusted(store)
    with (store / "issuance.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = _stored()
        if replace(item, deadline_ns=current.deadline_ns) != current:
            raise PermissionError("different guardian generation")
        marker = _revoked(current)
        raw = json.dumps(asdict(current), sort_keys=True).encode()
        try:
            record(marker, raw)
        except FileExistsError:
            trusted(marker, False)
            if marker.read_bytes() != raw:
                raise ValueError("conflicting revocation")


def record(path: Path, data: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _authority() -> None:
    if os.geteuid() != 0:
        raise PermissionError("trusted admission authority required")


def publish_authorized(item: Permit, *, renew: bool) -> None:
    """Called only by the root admission authority after authenticating a lease."""
    import fcntl

    _authority()
    store = STATE / "fences"
    trusted(store)
    with (store / "issuance.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        item.check(
            item.owner, item.ticks, item.request.encode(), BOOT.read_text().strip()
        )
        _live(item)
        target = store / "permit"
        raw = json.dumps(asdict(item), sort_keys=True).encode()
        if not renew:
            if (store / "active").exists() or (
                store / f"{item.task}-{item.generation}"
            ).exists():
                raise ValueError("unsettled slot or used generation")
            record(target, raw)
            return
        previous = permit()
        if (
            previous.deadline_ns <= time.monotonic_ns()
            or item.deadline_ns <= previous.deadline_ns
            or replace(item, deadline_ns=previous.deadline_ns) != previous
        ):
            raise ValueError("changed or lapsed renewal")
        with tempfile.TemporaryDirectory(dir=store) as tmp:
            source = Path(tmp) / "permit"
            record(source, raw)
            os.replace(source, target)
            fd = os.open(store, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def verify_seal(item: Permit) -> None:
    path = Path("/etc/dispatch-guardian/runtime.sha256")
    trusted(path, False)
    if path.read_bytes() != (item.runtime + "\n").encode():
        raise ValueError("runtime not enrolled")
    guardian_seal.verify(
        RUNTIME,
        SLOT / "input",
        item.runtime,
        item.snapshot,
        deadline_ns=item.deadline_ns,
    )


def sandbox() -> list[str]:
    return [
        "/usr/bin/bwrap",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--disable-userns",
        "--assert-userns-disabled",
        "--die-with-parent",
        "--clearenv",
        "--ro-bind",
        str(RUNTIME),
        "/",
        "--ro-bind",
        str(SLOT / "input"),
        "/input",
        "--bind",
        str(SLOT / "work"),
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--chdir",
        "/work",
        "--setenv",
        "HOME",
        "/work",
        "--setenv",
        "TMPDIR",
        "/work",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--",
        "/bin/entry",
    ]


def peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    """Require the Linux credential socket option; never infer it on another OS."""
    option: object = getattr(socket, "SO_PEERCRED", None)
    if sys.platform != "linux" or type(option) is not int:
        raise ValueError("Linux peer credentials required")
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, option, 12))


def peer_fd(conn: socket.socket, uid: int) -> tuple[int, int]:
    if platform.machine() != "x86_64":
        raise ValueError("requires Linux x86_64 SO_PEERPIDFD")
    pid, actual, _ = peer_credentials(conn)
    if pid <= 1 or actual != uid:
        raise PermissionError("wrong controller")
    fd = conn.getsockopt(socket.SOL_SOCKET, 77)  # Linux x86_64 SO_PEERPIDFD
    os.set_inheritable(fd, False)
    return pid, fd


def verify_input(path: Path, packet: bytes) -> None:
    trusted(path, False)
    with path.open("rb") as f:
        data = f.read(1048577)
    if (
        not 0 < len(data) <= 1048576
        or hashlib.sha256(data).hexdigest().encode() != packet
    ):
        raise ValueError("unmatched input snapshot")


def check_slot(uid: int, gid: int) -> None:
    for path in (SLOT, SLOT / "input", RUNTIME):
        trusted(path)
    trusted(RUNTIME / "bin/entry", False)
    trusted(Path("/usr/bin/bwrap"), False)
    mounts = [
        line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
    ]
    roots = [m for m in mounts if m[4] == str(SLOT)]
    if (
        len(roots) != 1
        or roots[0][3] != "/"
        or roots[0][-3] not in ("ext4", "xfs")
        or not {"rw", "nodev", "nosuid", "noexec"} <= set(roots[0][5].split(","))
        or any(m[4].startswith(str(SLOT) + "/") for m in mounts)
    ):
        raise ValueError("dedicated durable slot mount required")
    work = SLOT / "work"
    info = work.lstat()
    volume = SLOT.stat()
    size = os.statvfs(SLOT)
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o700
        or (info.st_uid, info.st_gid) != (uid, gid)
        or info.st_dev != volume.st_dev
        or (SLOT / "input").stat().st_dev != volume.st_dev
        or volume.st_dev == STATE.stat().st_dev
        or not 0 < size.f_blocks * size.f_frsize <= LIMIT
        or any(work.iterdir())
    ):
        raise ValueError("requires a clean private workdir on a bounded volume")


def _execution_identity(item: Permit, raw: bytes) -> bytes:
    return item.request.encode() + b":" + hashlib.sha256(raw).hexdigest().encode()


def _exit_record(store: Path, name: str, item: Permit) -> bytes:
    raw = (store / (name + ".fence")).read_bytes()
    if raw != (store / (name + ".retired")).read_bytes():
        raise ValueError("retirement fence mismatch")
    fields = json.loads(raw)
    claim = guardian.Claim(**fields.pop("claim"))
    fence = guardian.Fence(claim=claim, **fields)
    if (
        claim.name() != name
        or fence.boot != item.boot
        or any(
            type(n) is not int or n <= 0
            for n in (fence.inode, fence.guardian_pid, fence.start_ticks)
        )
        or json.dumps(asdict(fence), sort_keys=True).encode() != raw
    ):
        raise ValueError("wrong retirement identity")
    retirement.require_protected(
        retirement.Evidence(
            Role.PROOF,
            claim.task,
            claim.generation,
            item.request,
            hashlib.sha256(raw).hexdigest(),
            retirement.Capability.LINUX_CGROUP_FOREST,
        ),
        role=Role.PROOF,
        task=item.task,
        generation=item.generation,
        request=item.request,
        fence_sha256=hashlib.sha256(raw).hexdigest(),
    )
    return _execution_identity(item, raw)


def serve(conn: socket.socket, control: int, uid: int, gid: int, pids: int) -> int:
    conn.settimeout(3)
    pid, fd = peer_fd(conn, control)
    try:
        packet = conn.recv(65)
        ticks = int(
            Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()[19]
        )
        first = permit()
        boot = BOOT.read_text().strip()
        first.check(pid, ticks, packet, boot)
        claim = guardian.Claim(first.task, first.generation, 4, 6 << 30, pids, 680)
        name = claim.name()
        check_slot(uid, gid)
        verify_input(SLOT / "input/request", packet)
        verify_seal(first)
        store = STATE / "fences"
        active = store / "active"
        if (store / name).exists():
            raise ValueError("generation already admitted")
        record(active, json.dumps(asdict(first), sort_keys=True).encode())
        record(store / name, b"reserved")

        previous = first.deadline_ns

        def deadline() -> float:
            nonlocal previous
            current = permit()
            if time.monotonic_ns() >= previous or current.deadline_ns < previous:
                raise TimeoutError("lease lapsed or regressed")
            previous = current.deadline_ns
            current.check(pid, ticks, packet, boot)
            if replace(current, deadline_ns=first.deadline_ns) != first:
                raise ValueError("changed generation")
            return current.deadline_ns / 1e9

        def persist(fence: guardian.Fence) -> None:
            record(
                store / (name + ".fence"),
                json.dumps(asdict(fence), sort_keys=True).encode(),
            )

        def retired(fence: guardian.Fence) -> None:
            record(
                store / (name + ".retired"),
                json.dumps(asdict(fence), sort_keys=True).encode(),
            )

        status = guardian.supervise(
            control,
            claim,
            fd,
            deadline,
            uid,
            gid,
            Path("/"),
            sandbox(),
            persist,
            retired,
        )
        if status == 0:
            import fcntl

            # Serialize the final live-generation check and exit observation
            # with permit renewal, revocation and verifier publication.
            with (store / "issuance.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                evidence = _exit_record(store, name, first)
                deadline()
                record(store / (name + ".exit-zero"), evidence)
        return status
    finally:
        os.close(fd)


def host_policy() -> tuple[int, int, int, int]:
    """Check fixed local policy before either system entry point can admit work."""
    if (
        sys.platform != "linux"
        or platform.machine() != "x86_64"
        or os.getresuid() != (0, 0, 0)
    ):
        raise PermissionError("requires the isolated Linux system authority")
    policy = Path("/etc/dispatch-guardian/policy")
    trusted(policy, False)
    info = policy.stat()
    if info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 128:
        raise PermissionError("unsafe guardian identity policy")
    control, uid, gid, pids = map(int, policy.read_text(encoding="ascii").split())
    if min(control, uid, gid, pids) <= 0 or uid == control or pids > 65535:
        raise ValueError("invalid local identities or process limit")
    Account(Role.PROOF, uid, gid).verify()
    return control, uid, gid, pids


def service(
    handler: Callable[[socket.socket, int, int, int, int], int],
    *,
    ready: Callable[[int], None],
) -> None:
    import fcntl

    if os.geteuid() != 0 or sys.platform != "linux":
        raise PermissionError("system service only")
    os.umask(0o077)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    control, uid, gid, pids = host_policy()
    trusted(STATE / "fences")
    SOCKET.parent.mkdir(mode=0o711, exist_ok=True)
    trusted(SOCKET.parent)
    os.chmod(SOCKET.parent, 0o711)
    with (
        (STATE / "fences/lock").open("a") as lock,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server,
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (STATE / "fences/active").exists():
            raise RuntimeError("pending retirement or quarantine")
        group = Path(f"/sys/fs/cgroup/dispatch-{control}/control")
        trusted(group)
        (group / "cgroup.procs").write_text(str(os.getpid()))
        if SOCKET.exists():
            if not stat.S_ISSOCK(SOCKET.lstat().st_mode):
                raise ValueError("unexpected socket path")
            SOCKET.unlink()
        server.bind(str(SOCKET))
        os.chmod(SOCKET, 0o600)
        os.chown(SOCKET, control, -1)
        server.listen(1)
        server.settimeout(3)
        ready(control)
        conn, _ = server.accept()
        with conn:
            status = handler(conn, control, uid, gid, pids)
            conn.sendall(b"exit-zero" if status == 0 else b"failed")


def submit(request: bytes) -> None:
    """Run in the enrolled non-root owner. Exit status is never proof evidence."""
    if not os.geteuid():
        raise PermissionError("unprivileged client required")
    if not 0 < len(request) <= 1048576:
        raise ValueError("invalid request length")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(690)
        conn.connect(str(SOCKET))
        if peer_credentials(conn)[1] != 0:
            raise PermissionError("untrusted service")
        conn.sendall(hashlib.sha256(request).hexdigest().encode())
        if conn.recv(32) != b"exit-zero":
            raise SystemExit(1)


def _active_name(store: Path, item: Permit) -> str:
    item.check(item.owner, item.ticks, item.request.encode(), BOOT.read_text().strip())
    if permit() != item:
        raise ValueError("unbound review")
    active = Permit(**json.loads((store / "active").read_bytes()))
    if replace(active, deadline_ns=item.deadline_ns) != item:
        raise ValueError("changed active generation")
    return f"{item.task}-{item.generation}"


def running_execution(item: Permit) -> bytes:
    """Pin the live forest fence at the protected session setup event."""
    _authority()
    store = STATE / "fences"
    trusted(store)
    name = _active_name(store, item)
    raw = (store / (name + ".fence")).read_bytes()
    if os.path.lexists(store / (name + ".retired")):
        raise ValueError("setup after retirement")
    return _execution_identity(item, raw)


def _retired(store: Path, item: Permit) -> bytes:
    name = _active_name(store, item)
    record_bytes = (store / (name + ".exit-zero")).read_bytes()
    if record_bytes != _exit_record(store, name, item):
        raise ValueError("unretired or unsuccessful generation")
    return record_bytes


def retired_execution(item: Permit) -> bytes:
    """Bind native capture to the same protected exit evidence as final review."""
    import fcntl

    _authority()
    store = STATE / "fences"
    trusted(store)
    with (store / "issuance.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        return _retired(store, item)


def accept_review(item: Permit, *, report_sha256: str, group: int) -> None:
    """Trusted verifier only, after independent kernel, audit and AFP checks.

    Results are root-staged by the verifier, never copied from the writable
    sandbox. Only publish the final marker against a retired live generation.
    """
    import fcntl

    _authority()
    if group <= 0:
        raise PermissionError("restricted verifier required")
    store = STATE / "fences"
    trusted(store)
    with (store / "issuance.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _retired(store, item)
        if not re.fullmatch("[a-f0-9]{64}", report_sha256):
            raise ValueError("unbound review")
        folder = STATE / "results" / item.request
        trusted(folder)
        if (
            folder.stat().st_gid != group
            or stat.S_IMODE(folder.stat().st_mode) != 0o750
        ):
            raise ValueError("private results required")
        data = dict(
            request=item.request,
            task=item.task,
            generation=item.generation,
            report=report_sha256,
        )
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            source = Path(tmp) / "accepted"
            with source.open("xb") as f:
                f.write(
                    (
                        json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n"
                    ).encode()
                )
                f.flush()
                os.fchown(f.fileno(), 0, group)
                os.fchmod(f.fileno(), 0o640)
                os.fsync(f.fileno())
            if os.path.lexists(folder / "accepted"):
                raise ValueError("already reviewed")
            os.rename(source, folder / "accepted")
            fd = os.open(folder, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        raise SystemExit("trusted bound controller required")
    elif sys.argv[1:] == ["launch"]:
        submit(sys.stdin.buffer.read(1048577))
    else:
        raise SystemExit(2)
