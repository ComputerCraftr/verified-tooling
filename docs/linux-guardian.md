# Linux guardian integration

The system integrator calls `verified_tooling.process.linux_guardian.supervise`
in a dedicated, single-threaded, childless process for each authorized
generation. Dispatch retains the authenticated assignment, renewal, journal,
scratch and release decisions. There is no network endpoint or command
dispatcher in this library.

## Operator prerequisites

* On Void Linux, follow the [cgroup boot and idle checks](void-cgroups.md).
* Use the host PID and cgroup namespaces, mounted procfs and unified cgroup v2
  with pidfds, cgroup.kill, memory.swap.max and cpu, memory and pids enabled
  through the jobs parent. Keep the domain, control and jobs directories
  root-owned and inaccessible for writes by clients and job accounts.
* A reviewed root-owned runit service must enter
  `/sys/fs/cgroup/dispatch-<control_uid>/control` before creating guardians.
  Keep its interpreter, venv, wheel, launcher, configuration and parent
  directories root-owned and free of untrusted writes. Use isolated Python
  with a sanitized environment and default SIGCHLD. Supply /dev/null for
  stdin and bounded output descriptors. Never load project hooks as root.
* Authenticate the local client on a restricted Unix socket. Resolve the
  authenticated claim to a fixed installed command and a private scratch
  directory in trusted policy. Enforce aggregate admission, disk quota,
  unique generation and non-overlapping job accounts before calling.
  Never accept peer-provided argv, filesystem paths, process IDs or limits.
  Use distinct unprivileged UIDs and GIDs for concurrent jobs, separate from
  the controller, with no administrative groups, migration rights or access
  to privileged sockets. The launcher clears supplementary groups, drops
  credentials and checks no-new-privileges and zero capabilities before exec.
* Pin the authenticated owner with a pidfd before admission. Keep it open
  throughout supervision. Supply a nonblocking monotonic lease deadline
  updated only on authenticated renewal. Persist the complete fence durably
  before returning from the persist callback. Never reuse a task generation.

## Retirement

An owner exit or missed renewal stops the private group. The guardian also
kills the exact leaf and waits for zero population and no waitable or live
children. Treat the retired callback as evidence of process retirement only.
Validate the command result separately. Delete scratch after retirement,
then atomically settle the corresponding charge once. On missing evidence,
retain the reservation and scratch. Reconciliation requires an authentic
persisted fence and exclusive recovery authority. It refuses a present
guardian or mismatched identity. Even an emptied orphan leaf stays charged
because a replacement cannot attest its predecessor's waits.

Before enabling this path, exercise two simultaneous disposable jobs on a
dedicated host. Crash A's owner while a pipeline and separate-session child
remain live. Verify A's kernel population, reaping, scratch order and single
release while B and an outside sentinel stay responsive. Repeat with lost
renewal and separately with guardian loss, which must quarantine A.
The unprivileged suite simulates controller files and does not authorize
installation. Enable a reviewed service only after those checks and review
of the system launcher. This library supplies no root service by itself.
