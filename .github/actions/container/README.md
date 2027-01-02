# Source-bound container action

`build-only` preserves a caller's workspace build context, including any
generated artifacts. The caller must authenticate those artifacts independently.
It uses the host build network and a caller-approved cache scope; only this mode
can write the cache. The action checks the tracked checkout, Dockerfile and
Verified Tooling gitlink before building. Its inputs are `mode`, `dockerfile`,
`tag`, `cache-scope` and `cache-write`; no caller command or build flags are
accepted.

`isolated-user-test` builds a bounded Git archive of the exact checkout and
tooling gitlink, uses default build networking, and never writes cache. It runs
the built image ID with its own fixed entrypoint, UID/GID 45123:45124, no
network, dropped capabilities, no new privileges and fixed resource limits.
The sole source parameter is `CI_TEST_REVISION`. The image owns its test
selection and must fail when required evidence is missing. A successful Docker
exit does not by itself prove the image's test inventory or source semantics.

The action binds a unique label and full CID to the current Docker engine,
checks the build output image ID and source labels, and requires a clean exit
and verified removal. It assumes a trusted, isolated runner whose other Docker
clients cannot restart the owned container. An unknown CID, engine change or
unverified retirement fails closed. A killed runner can leave a container for
operator investigation; it does not produce a successful qualification.
