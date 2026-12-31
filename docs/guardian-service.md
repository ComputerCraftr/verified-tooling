# Void Linux guardian service review

This is the process boundary for one exclusive Linux x86_64 slot. The
trusted controller calls guardian_service.service with its bound handler
and a readiness callback. The old standalone serve command refuses to start
without this handoff. Leave deploy/linux/run disabled. The controller releases
the pinned client only after listen and rechecks the enrolled UID. VT accepts
one connection within three seconds and retains its original process supervisor.
The unprivileged deploy/linux/launch digest client is not a proof adapter.

Seal measurement checks the earlier of the lease and 30 seconds at directory
entries and 1 MiB read boundaries. Runtime and input share the time budget.
Each tree is limited to 131072 entries and 12 GiB. These are cooperative
checks on local immutable storage. A stalled kernel read still requires an
independent outer deadline. No scan timeout authorizes a partial digest.

On lease loss the authority calls revoke_authorized under the issuance lock.
The generation marker blocks later reads, renewal and final acceptance. It
preserves permit, active reservation and retirement evidence. A failed write
requires quarantine. The supervisor still enforces the last local deadline.

## Gates before any host changes

* Require review of the wheel, all three entrypoints, a sealed minimal rootfs and
  the authority integration. The last two are separate release requirements.
  Do not create accounts, fabricate permits, or enable service supervision
  to work around missing integration.
* Require Linux x86_64 with working SO_PEERPIDFD, unprivileged user namespaces
  and non-setuid /usr/bin/bwrap supporting all sandbox flags. Follow
  [the guardian prerequisites](linux-guardian.md). The existing root-owned
  domain /sys/fs/cgroup/dispatch-CONTROL_UID needs control and jobs children.
  Only the service moves itself. Do not delegate cgroup writes.
* The authenticated admission component must exclusively stage an immutable
  source snapshot and canonical request on a private, durable ext4 or XFS
  volume of at most 12 GiB, mounted rw,nodev,nosuid,noexec at
  /var/lib/dispatch-guardian/leases. Reject extra mounts, unrelated files,
  symlinks, hardlinks outside the snapshot, device files and shared writers.
  Require input and input/request root-owned, accessible read-only to the
  job. Require empty work mode 0700 owned by the dedicated job UID and GID.
  The job account must have no other sessions or background jobs.
* Bind the snapshot to independently checked source, tree, pin, manifest,
  authorized session list, immutable runtime, 300-second session limits and
  a clean registered cache. Keep Git metadata, keys, host sockets, persistent
  writable heaps and supervisor state outside the sandbox. The only host
  write bind is work. The sealed rootfs must contain mount points for input,
  work, proc and dev and the fixed executable /bin/entry. No shell strings
  or code from staged sources may be evaluated by the service.
* The trusted authority generates fences/permit under the state directory
  by atomic replacement on local root-only storage. It uses json.dumps with
  sort_keys=True and no trailing newline. Permit fields are task (64 lower
  hex), generation (positive number), boot (kernel boot ID), owner (client
  process ID preserved across exec), ticks (its proc stat start time),
  request (lowercase SHA-256 of input/request), runtime and snapshot
  (approved tree digests), deadline_ns (local monotonic
  nanoseconds). Only authenticated timely renewals may advance the deadline.
  Withhold a permit on any ownership, capacity or verification uncertainty.
  Keep inputs immutable until retirement. No manual per-job files.
* Dispatch must continue accounting for 4 CPUs, 6 GiB RAM, 12 GiB disk
  and a 680-second total deadline across staging, execution and validation.
  The system guardian also sets zero swap and requires a reviewed PID limit.
  It will not begin another generation while fences/active exists.
  Keep reserved names permanently. Compare the durable fence and retired
  records, verify actual waits and empty leaf, separately validate outputs,
  retire the lease and settle the journal once before the trusted authority
  clears active. On interruption or missing evidence retain the charge and
  follow the shared reconciliation procedure. Never clear active by hand.

## Proof integration

Keep the fixed locked nc-proof account and its dedicated group. The service
checks its account name and numeric identity, home, shell and supplemental groups.
The account lock is an operator prerequisite. Do not recycle an identity or
signal all of its processes. See [donor attribution](guardian-donor.md).

The runtime is a dedicated read-only nodev,nosuid SquashFS mount. Flatten
links when assembling the approved image. The image and immutable input
must contain only root:root regular files and directories without set-ID bits,
shared writes or hard links. The trusted build system computes the
process.guardian_seal.measure digest over the unpacked tree. Approve its
lowercase hex plus LF in /etc/dispatch-guardian/runtime.sha256 independently
of requests. Verify the image before mounting. No image is included here.

The root authority calls process.guardian_service.publish_authorized after
authenticating the exact claim and staging the immutable snapshot. Use
renew=False for issuance and renew=True only on confirmed renewal. The
lease must remain current while measuring the tree. The snapshot digest
covers input/request and every staged source. The request is the exact
canonical proof_job run request, including unique controller scratch paths.
The broker integration must enroll the precise proof-launch process before
its connection. No remote data may select a path, executable or identity.

Use deploy/linux/proof-launch as the hash-bound proof_job adapter alongside
the controller's number-compiler repository. It accepts run or validate.
The independently trusted verifier must review real kernel results, AFP,
theory inventory, dependency closure, tool pins and time bounds. It stages
a fresh results/REQUEST_SHA256 directory owned by root, mode 0750 with a
private controller group, containing root-owned 0640 records. Derive these
from the verifier's own observations. Never promote job-written assertions.
Use canonical sorted compact JSON plus one LF as in git_support.source_revision.wire.

* All records contain task, generation and request digest under request.
* audit also contains kind=dependencies, source, tree, pin, ordered sessions
  and passed=true.
* For each zero-based session index N, N.kernel and N.afp additionally
  contain kind=kernel or afp, name, the exact ordered theories and passed=true.
* After reviewing and independently hashing the canonical proof_job report,
  call accept_review with the current permit, report_sha256 and group. It
  checks the still-live lease, original ownership, successful exit and
  matching retirement fence before publishing accepted. The adapter reopens
  the records for validation and reconstructs the report independently.
  Do not clear the lease until validation finishes. If review fails,
  withhold acceptance and retain the charge until safe retirement.

The interfaces do not supply a trusted Isabelle/AFP observer, runtime image
or Dispatch-to-root authorizer. Leave production disabled until those parts
and their native isolation tests are independently qualified.

## Root-only fresh installation after approval

Use a root-controlled release directory with a separately authenticated
SHA256SUMS covering the wheel, all three entrypoints, and a hash-locked
requirements file guardian.lock pointing only to that local wheel. Verify
the signing identity and reviewed digests independently before using the
release. Never execute from a user checkout. A root-owned offline Python
3.12+ with venv and bundled pip is required. Set CONTROL_UID and PID_LIMIT
from independently approved host policy. Require the job account name and
all installation paths to be unused. Stop for any mismatch.

~~~sh
set -eu
test "$(id -u)" = 0
: "${CONTROL_UID:?}" "${PID_LIMIT:?}"
test "$CONTROL_UID" -gt 0
test "$PID_LIMIT" -gt 0
test "$PID_LIMIT" -le 65535
sha256sum --check --strict SHA256SUMS
base=/var/lib/dispatch-guardian
app=/opt/dispatch-guardian
unit=/etc/sv/dispatch-guardian
for item in "$base" "$app" "$unit" /etc/dispatch-guardian /var/service/dispatch-guardian /run/dispatch-guardian
do
    test ! -e "$item" && test ! -L "$item" || exit 1
done
getent passwd nc-proof && exit 1
getent group nc-proof && exit 1
umask 022
groupadd --system nc-proof
useradd --system --gid nc-proof --no-create-home --home-dir /nonexistent --shell /usr/bin/nologin nc-proof
passwd -l nc-proof
test "$(id -G nc-proof)" = "$(id -g nc-proof)"
test "$(id -u nc-proof)" != "$CONTROL_UID"
install -d -m 0755 "$app" "$unit"
install -d -m 0711 "$base" "$base/leases" "$base/results"
install -d -m 0700 "$base/fences" /etc/dispatch-guardian
/usr/bin/python3 -I -B -m venv "$app/venv"
"$app/venv/bin/python" -I -B -m pip --isolated install --no-index --no-compile --only-binary=:all: --require-hashes -r guardian.lock
install -m 0755 deploy/linux/run "$unit/run"
install -m 0755 deploy/linux/launch "$app/launch"
install -d -m 0755 "$base/nc" "$base/nc/proof"
install -m 0755 deploy/linux/proof-launch "$base/nc/proof/launch"
install -m 0600 /dev/null "$unit/down"
umask 077
printf '%s %s %s %s\n' "$CONTROL_UID" "$(id -u nc-proof)" "$(id -g nc-proof)" "$PID_LIMIT" > /etc/dispatch-guardian/policy
~~~

Install the separately authenticated read-only runtime at
/opt/dispatch-guardian/rootfs and mount the approved volume before connecting
the service. Verify owners, permissions and immutable contents, including
all ancestors, and exclude mounts inside the rootfs. Never bind the host root.
With an isolated fixture-only authority, register the down-marked unit using
`ln -sT /etc/sv/dispatch-guardian /var/service/dispatch-guardian`. After
runsv attaches, use `sv once /var/service/dispatch-guardian` for a single
inert acceptance. This service exits after one request. Keep it down between
fixture trials. Use the A/B, owner loss, lost renewal and guardian loss
controls in linux-guardian.md. Verify a wrong UID, changed request, wrong
generation and missing mount cannot start a child. Verify private namespaces,
read-only source, blocked credential canaries and quota enforcement from
inside the fixture. Do not enable production before independent review of
these results and automated admission and retirement. To withdraw, disable
new admission, drain, verify retirement and leave the unit down.
