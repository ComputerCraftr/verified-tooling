# Prepare cgroup v2 on Void Linux

This optional host procedure prepares an empty hierarchy for the
[protected Linux guardian](guardian-service.md). Ordinary user-scoped
Dispatch and restricted AGY login do not require it. It creates no users,
starts no service and grants no delegation. Keep protected admission and
the guardian disabled until the separate installation and retirement
checks pass.

## Review before changing the host

Use a trusted local root console in the host PID, mount and cgroup
namespaces. Review the [account plan](void-accounts.md) first. Use the
existing controller login and its positive numeric UID. Match that UID to
`controller` in the local account plan and the first field of the reviewed
guardian policy. Do not use a proof, verifier or AGY identity. Inspecting the mount
does not require creating an account.

Check the unified mount and its root controller policy with util-linux
and the standard Void command-line tools.

```sh
findmnt -n -M /sys/fs/cgroup -o TARGET,FSTYPE,FSROOT,OPTIONS
cat /sys/fs/cgroup/cgroup.controllers
cat /sys/fs/cgroup/cgroup.subtree_control
```

Require a writable `cgroup2` mount at that exact path with filesystem root
`/`. Both lists must contain `cpu`, `memory` and `pids`. If any are missing
from the first list, stop and review the kernel and mount configuration.
If available but disabled at the root, stop for a host-wide policy review.
Only the host hierarchy owner may arrange to enable those controllers
before this stanza runs. Enabling them at the root affects other subtrees.
If approved for a dedicated fresh host, the hierarchy owner can place
`printf '%s\n' '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control`
in the root controller policy after the unified mount is ready. Recheck
both lists. Do not change other workloads, move processes or take over
a managed tree.

## Boot setup

[Void runit sources /etc/rc.local in stage 2](https://docs.voidlinux.org/config/rc-files.html).
Preserve the existing file and permissions. Require a root-owned regular file
and trusted ancestors without group or other write access. After operator
approval, add the following block once before any early return. Replace both
placeholders with reviewed local literals. Check the file with `sh -n /etc/rc.local`.
Never source the whole file to test this block.

```sh
(
    PATH=/usr/bin:/bin:/usr/sbin:/sbin
    export PATH
    controller='REPLACE_WITH_LOGIN'
    uid='REPLACE_WITH_UID'
    case "$uid" in ''|0*|*[!0-9]*) exit 1 ;; esac
    [ "$(id -u)" = 0 ] && [ "$(id -u -- "$controller")" = "$uid" ] || exit 1
    root=/sys/fs/cgroup
    [ "$(findmnt -n -M "$root" -o FSTYPE)" = cgroup2 ] || exit 1
    [ "$(findmnt -n -M "$root" -o FSROOT)" = / ] || exit 1
    domain="$root/dispatch-$uid"
    for name in cpu memory pids; do
        grep -qw "$name" "$root/cgroup.subtree_control" || exit 1
    done
    mkdir "$domain" || exit 1
    printf '%s\n' '+cpu +memory +pids' > "$domain/cgroup.subtree_control" || exit 1
    mkdir "$domain/control" "$domain/jobs" || exit 1
    printf '%s\n' '+cpu +memory +pids' > "$domain/jobs/cgroup.subtree_control" || exit 1
) || printf '%s\n' 'Guardian hierarchy incomplete. Keep the service disabled.' >&2
```

The block is for a fresh hierarchy on each boot. It deliberately refuses an
existing domain. If it already exists, check it without reapplying the block.
For an approved first setup on a running, idle host with no domain, the
operator can run just the reviewed block once. A diagnostic does not stop
runit. Keep the guardian disabled independently, including on partial setup.

## Verify while idle

Repeat after boot, before enabling any guardian. Set the same reviewed
numeric UID in this separate read-only check.

```sh
(
    uid='REPLACE_WITH_UID'
    case "$uid" in ''|0*|*[!0-9]*) exit 1 ;; esac
    domain="/sys/fs/cgroup/dispatch-$uid"
    for dir in "$domain" "$domain/control" "$domain/jobs"; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
        [ "$(cat "$dir/cgroup.type")" = domain ] || exit 1
        grep -qx 'populated 0' "$dir/cgroup.events" || exit 1
        for name in cpu memory pids; do
            grep -qw "$name" "$dir/cgroup.controllers" || exit 1
            if [ "$dir" != "$domain/control" ]; then
                grep -qw "$name" "$dir/cgroup.subtree_control" || exit 1
            fi
        done
    done
    enabled=$(cat "$domain/control/cgroup.subtree_control") || exit 1
    [ -z "$enabled" ] || exit 1
    find "$domain" -type d -print || exit 1
    find "$domain" \( ! -uid 0 -o -perm /022 \) -print || exit 1
    for file in cpu.max memory.max memory.swap.max pids.max cgroup.kill; do
        [ -f "$domain/jobs/$file" ] || exit 1
    done
)
```

Require successful exit, exactly the three expected directories from the
first `find` and no output from the second. Inspect any extra controllers,
mounts, owners, writable files or unexpected descendants before proceeding.
Do not grant write access to clients, job accounts or the controller UID.
The [kernel hierarchy rules](https://docs.kernel.org/admin-guide/cgroup-v2.html)
require empty internal domains. Only the trusted service moves itself into
`control`. The guardian creates individual job leaves below `jobs`.

This check cannot prove pidfd support, forest retirement or scratch safety.
Follow the [guardian qualification gates](linux-guardian.md#retirement)
before any protected use.

## Stop and roll back

On failure, keep admission closed. Preserve any fences, charges and scratch.
Never kill processes or delete job leaves to make these checks pass. With
the service stopped, remove only this block from `/etc/rc.local` and check shell
syntax again. Preserve unrelated edits. After confirming
exclusive ownership, no pending recovery and an empty hierarchy, remove only
directories created by this procedure, using `rmdir` on `control`, then
`jobs`, then their parent. Stop on any refusal. Leave root controller
policy and unrelated cgroups untouched.
