# Native quality presets

`.clang-format` is copied from the BSD-3-Clause ASimpleLife project at
`.clang-format` (repository revision 652b368f).
The explicit style path avoids loading a caller's local Clang configuration.
`clippy.toml` supplies the shared cognitive threshold of 25 through
`CLIPPY_CONF_DIR`; inherited overrides are refused before the runner starts.

The Clang source adapter is intentionally limited to standalone C++ without
headers or macros. Its native tidy threshold is not a general C++ semantic
proof. Compiled controls require the caller's serialized native tool slot.

`.clang-tidy` is an original BSD-3-Clause shared preset for the separate
compile-context checker. It enables namespace, analyzer, bug-prone, performance,
include, recursion, portability and readability checks with warnings as errors;
its cognitive-complexity threshold is 25. An explicit config path prevents
caller-local tidy configuration from silently changing these checks. This is a
new shared policy and is not an assertion of equivalence to a consumer's prior
preset.
