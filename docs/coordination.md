# Process coordination

## Process supervision and native CI

Call `process.process_group.run_group(argv, timeout=seconds)` on the main thread.
It returns the direct exit status after retirement. Pass open nonnegative
file descriptors as `stdout` or `stderr`, or inherit the streams by default.
For large captures, use a caller-owned file, close it after return, then
read the result. Pipe sentinels are rejected. Keep scratch and ownership
on `GroupUnverified`, including when cleanup fails during exception handling.

On POSIX, the supervisor requires exclusive reaping, the default SIGCHLD
disposition and waitid with WNOWAIT. It signals only while the leader PID
is pinned, then requires an absent process group after reaping. A descendant
that changes its session or group is outside that guarantee. If a command
can detach, require a separate trustworthy containment mechanism before
deleting its workspace. A dead supervisor alone cannot certify retirement.

On Windows the native backend uses creation-time Job membership and
kill-on-close. It checks active Job members before returning. Hosts that
refuse Job membership must fail before the command can execute.

Run `python3 -B -m process.process_checks` to check native process behavior. Missing
or skipped required suites fail. CI uses native macOS and Windows runners,
a FreeBSD guest and the Linux full suite. The workflow defines the checks.
Consult the run for the exact commit before claiming platform coverage.

### Archive validation

`ci_plan.guest_cache_retirement.locked_crate` verifies a regular file against
the authenticated checkout, target and lockfile. The receipt does not grant
permission to delete the file. The caller owns storage and resource limits.


For an explicitly owned Docker run, `process.container_lifecycle` provides
`ContainerIdentity`, `observe`, and `stop_owned`. The identity includes the
full container ID, context, engine ID and exact ownership label. The caller
must durably record that identity, supervise the client process separately,
and control clients that could restart a stopped container. Observation
returns `unknown` when identity or terminal state cannot be verified.
`stop_owned(identity, expected_label_key=...)` requires the caller's trusted
label key and a verified active observation; it requests stop but never
removes a container or proves termination. Re-observe before release.
