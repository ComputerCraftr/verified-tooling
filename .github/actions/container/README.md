# Source-bound container action

`build-only` preserves a caller's workspace build context, including any
generated artifacts. The caller must authenticate those artifacts independently.
It uses the host build network and a caller-approved cache scope.
The action checks the tracked checkout, Dockerfile and
Verified Tooling gitlink before building. Its common inputs are `mode`, `dockerfile`,
`tag`, `cache-scope` and `cache-write`. The action accepts no caller
commands or unrestricted build flags.

`target-build` uses the tracked root Dockerfile and repository-root context
with default build networking. Its `build-target` is one of `frontend-build`,
`tools`, `runtime`, or `scaffold`. Set `build-mode` to `dev` or `prod` only
for `runtime`. No other build arguments are accepted. The first three targets
load the requested local image tag. `scaffold` instead requires the tracked
root `Dockerfile.init` and exports to the previously absent
`RUNNER_TEMP/scaffold` directory without loading an image. The caller owns the
workspace contents and must independently ensure its build context excludes
secrets and unwanted generated files.

Cache scopes are derived from the requested scope, target, and optional build
mode. Cache writes require `cache-write: 'true'`, a matching explicitly named
`cache-writer-repository`, and a push to that repository's main branch.
Set `setup-builder: 'false'` on subsequent target-build calls only when an
earlier step in the same job has already established the builder. The default
is `true`. Target-build does not run the resulting image.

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
operator investigation. That run cannot qualify.

## Disposable Compose projects

Use [DisposableCompose](../../../process/compose_lifecycle.py) on an isolated
local runner with exclusive control of the Docker client. Record a fresh
`vtci-` project name with 32 lowercase hexadecimal digits before entry. Bind
the trusted engine, context and file digests in `ComposeProfile`. Verify
transitive inputs and generated files in the calling application.

Entering the session checks for conflicting resources and starts no services.
Use `session.prefix()` and `session.environment()` for supervised local
commands. Bind overrides through `session.add_file()` before use and retain
all files through teardown. Call `session.observe()` to check live ownership.
The caller validates application results separately.

On ordinary exit or application failure, the session runs Compose teardown
and checks for remaining project resources. A cleanup receipt covers only
the completed body and verified absence. External resources, an unverified
process group or loss of the runner require separate operator review.
