# Native build policy

This release policy is not a replacement for separate Miri or sanitizer test modes. SIMD and sanitizer flags are not categorically forbidden; the caller must validate each actual release invocation and artifact.

The `Contract` declares a supported target, artifact kind, pinned Rust toolchain and MSRV, lock format and exact lock/toolchain digests, explicit release debug/strip choices, and an optional exact target linker. `validate_rust_inputs` checks supplied Cargo TOML, lock and toolchain files, inherited environment, target and host compiler flags, and the actual `rustc --print cfg` and version outputs, and a controlled locked Cargo build argv. `validate_cargo_configs` checks the caller's complete resolved Cargo configuration inventory. The caller must ensure that inventory and effective flags are complete, the requested `cargo ... --locked` command actually runs, and the inputs remain unchanged throughout the build. These functions do not emulate Cargo or authenticate the caller's evidence.

Release C++ inputs require `-O3` and full `-flto`, or MSVC `/O2`, `/GL` and `/LTCG`. For MSVC executables the Rust target flags and rustdoc target flags must explicitly enable `crt-static`; C++ uses `/MT` (or `/MTd` for diagnostics) and the matching CMake `MSVC_RUNTIME_LIBRARY`. For musl executables the effective Rust target must report static CRT, and effective C++ link flags require `-static`. The artifact inspection below supplies a separate check, not a proof that the declared compiler flags were used. GNU, macOS and FreeBSD contracts do not require static linkage. Target CRT flags must not be forced onto host plugin flags.

Python extensions are separate loadable artifacts, not fully static executables. POSIX C++ extension objects require PIC; Rust musl/MSVC extension flags disable static CRT, and MSVC C++ extensions use `/MD` or diagnostic `/MDd`. A caller must explicitly attest that it has audited the CPython ABI and allocator ownership boundary. This declaration is not a proof of either property.

`validate_static_musl_executable` checks ELF64 machine, executable structure, absence of `PT_INTERP`, and absence of `DT_NEEDED` in the program dynamic table. ELF alone does not identify libc, authenticate the compiler, or establish dependency provenance. `validate_elf_extension` separately checks shared-object structure and refuses text relocations or an executable interpreter; it does not prove PIC for every contributing object or perform an actual CPython import. `validate_msvc_executable` checks PE32+ machine and import names, allowing ordinary Windows DLLs while rejecting known dynamic VC/UCRT imports and unsupported delay imports. It does not establish transitive DLL safety or prove actual `/MT` compilation. Both parsers fail closed on malformed or unsupported structures.

Portable controls: `python3 -B -m unittest discover -s build_policy/tests`. Optional small reproducible cross-object controls use installed explicit tools, do not download dependencies, and execute neither output:

```
python3 -B -m build_policy.tests.repro_elf --clang /path/to/clang --lld /path/to/ld.lld
python3 -B -m build_policy.tests.repro_pe --clang /path/to/clang --lld-link /path/to/lld-link
python3 -B -m build_policy.tests.repro_cpp --clangxx /path/to/clang++ --lld /path/to/ld.lld --ar /path/to/llvm-ar
```

All three repros also accept `--arch aarch64`; the C++ repro links a small actual static archive and checks an equivalent dynamic-dependency negative. The fixtures omit libc and use a generated inert CRT-named DLL for the negative import control. They verify parser behavior only. Native Windows MSVC, complete musl C++ dependencies, extension ABI boundaries, and shipped artifacts still require target-specific independent validation.

Integration tests can reuse `build_policy.tests.real_fixtures.build_elf` and
`build_pe` with an empty caller-owned directory and explicit compiler/linker
paths. They return paths to the actual cross-linked controls; they do not claim
that those controls establish a production binary's libc or CRT provenance.

Rustdoc consumers may call `build_policy.rustdoc.run(manifest, toolchain=..., control_parent=...)` after their normal setup. It verifies the selected compiler, runs real good and broken intra-doc link controls, and checks nonempty generated HTML for authenticated workspace targets in a fresh private target directory. Pass `extra_flags=("-C", "target-feature=+crt-static")` only where the consumer requires it; other inherited Rustdoc flags and a configured cross target are refused. The fresh target favors a verifiable result over reuse of an existing documentation cache.

`clang_format.check_snapshot` formats the nonempty tracked C/C++ source set and
`.c.in` / `.h.in` templates from an authenticated Git snapshot against the shared
preset. It requires an exact caller-supplied formatter version, rejects staged,
missing, symlinked or modified selected inputs, and reports source-inventory,
invoked formatter and preset SHA-256 digests. Template inputs are formatted using
their corresponding `.c` or `.h` filename. The formatter digest identifies the
invoked executable; if that executable is a launcher, it does not authenticate a
separate binary or runtime loaded by the launcher. The caller owns toolchain
provenance and checkout isolation.

`clang_tidy.check_snapshot` is an opt-in, POSIX-oriented gate for an explicitly
selected set of tracked C/C++ translation units and headers. The caller supplies
an exact commit, an independently authenticated `selection_digest`, and
separately pinned compilation-database, compiler, tidy and preset SHA-256
digests. Each selected translation unit
must have at least one distinct argument-array compile context with an explicit
matching `--target` and `-std`; shell commands, response files, plugins,
suppression flags and unrecognized flags are refused. The compiler and tidy
executable hashes, exact version strings, resource directory, original and
actual arguments, dependency outputs, source hashes and nonempty per-job
receipts are returned. Compiler and tidy version numbers must match.

The compiler discovers dependencies for each translation unit and for each
selected header in every owning context. Every in-tree dependency must be in the
Git-selected source inventory; every external dependency needs an exact caller
SHA-256, and unused external entries and unowned headers are errors. The checker
runs the canonical preset's real clang-tidy on each TU and header context, with
warnings as errors and cognitive threshold 25. Header runs append an explicit
header language; dependency and tidy invocations also add `--no-default-config`
and an authenticated compiler resource directory. It rejects source suppression
markers, ignored selected files, format-disable settings, symlinks, stale inputs,
unknown diagnostics and incomplete tool output. A caller must still authenticate
the tools, expected plan, flags and external manifest, and exclude concurrent
source or tool writers. The receipt covers only the explicitly selected contexts;
it does not prove total project coverage, runtime behavior, generated code or
that an executable's dynamically loaded components are trustworthy.

`quality --clang-plan /absolute/plan.json --clang-plan-sha256 SHA256` opts into
this gate. The plan is an external UTF-8 JSON object with exact `revision`,
`selection_sha256`, `compile_database_sha256`, `compiler_sha256`, `tidy_sha256`,
`preset_sha256`, `translation_units`, `headers`,
`compile_database`, `clang`, `clang_tidy`, `compiler_version`, `tidy_version`,
`target` and `external_dependencies` fields. The independently pinned plan
hash binds the intended selection and database hash; constructing both from an
untrusted database and accepting the result as its own authority is insufficient.
The plan and database must be regular non-symlink files outside the checkout.
The existing clang-format gate is separate and its behavior is unchanged.

`cargo_metadata.observe` records a locked offline Cargo metadata graph, checks
its packages against `Cargo.lock`, captures every reported package tree and
observes Cargo and rustc binaries and versions. This includes reported
`custom-build` and `proc-macro` targets. The returned file identities can be
added to a producer context by a trusted controller. The observation is not a
complete build dependency closure: it excludes Git bookkeeping, cannot detect
undeclared reads, does not authenticate registry contents against an independent
source, and does not cover compiler sysroot or linker dependencies. It is not a
sandbox or permission to admit generated files to another checker.
