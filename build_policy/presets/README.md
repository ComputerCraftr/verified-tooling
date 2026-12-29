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

Select `profile="llvm80"` in `build_policy.clang_format.check_snapshot` or
`format_source` for LLVM formatting with four-space indentation, four-column
tab stops and an 80-column limit. `format_preset("llvm80")` provides the same
absolute path for native CLI adapters. The default profile keeps the existing
unlimited line width. Both use the same tracked inventory and suppression
checks. The shared tidy preset also checks single-character variable and
parameter names without the default loop counter or name exclusions.
