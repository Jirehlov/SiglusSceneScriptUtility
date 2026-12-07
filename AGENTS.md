# Repository Rules

1. Use CRLF except in lock files and `LICENSE`, which may use LF. Manually inspect line endings after each change; do not enforce them through configuration or CI. Keep lock files in their tool-generated format.
2. Remove dead code, including code unreachable from the CLI. Unused constants in `const.py` are exempt.
3. No unit or integration test code. Preserve the existing CLI `test` command and CI PCK regression checks. PCK regression CI exercises the Rust backend only.
4. Before each developer build, refresh relevant lock files to the latest compatible dependency versions and explain blocked updates. CI need not refresh locks. Offline or `--locked` builds alone do not count as a refresh.
5. Ask before creating files unless the user already explicitly requested their creation. Editing existing files needs no separate approval.
6. Prefer mainstream packages and minimize the total package count, including transitive dependencies.
7. Align directly user-observable behavior across supported platforms, except native filesystem path behavior. Allow differences when alignment would require unusually complex or lengthy code, or code that violates another repository rule. Define Unicode-sensitive behavior with fixed code-point ranges and mappings in the repository. Keep results independent of Unicode packages and system or runtime Unicode data. In `path_policy.py`, check selected multi-file inputs using the frozen Windows 11 26H2 (26300.9974) BMP case mapping, without platform branches or runtime Unicode casing. Ambiguous automatic file selection only warns. Single-file inputs and outputs follow native filesystem rules. Internal behavior and CLI wording may differ.
8. Keep corresponding Rust and Python implementations behaviorally aligned.
9. Keep both language versions of the manuals aligned with the implementation and with each other.
10. For every diff, manually run and pass all lint checks defined in CI.
11. Code comments are prohibited.
12. Do not document scripts/ or CI in either manual or in future changelog entries. They are outside the project's scope.
13. Apply changelog rules only to new entries. Do not audit or modify changelog entries for released versions.
14. Avoid pure forwarding functions with only a few references.
15. Unsafe Rust is prohibited.
16. Do not duplicate constants defined in `const.py` elsewhere; always reference their definitions in `const.py`.
17. Limit PCK compatibility work and parsing accuracy guarantees to combinations of on-disk layout, metadata, and payload encodings that this project can produce through a supported generation path using valid inputs and supported options. Flix resource PCKs are the sole exception and have read-only support. Successful parsing or extraction of an unsupported PCK is permitted, with no accuracy guarantee. Skip work aimed solely at cataloging unsupported variants, improving their decoding, or adding checks to identify or reject them.
18. Record only major changes in future changelog entries.
19. Use Python's built-ins, the Python standard library, or the Rust standard library to interact with the operating system. High-level cross-platform Python APIs such as psutil are allowed. Project code must not call platform OS APIs directly through FFI or low-level bindings.
20. Handle PCKs using general rules based on the supported format, engine profile, and script semantics. Do not special-case specific PCKs or games by title, path, filename, scene name, user-defined command or macro, content fingerprint, or any other sample-specific identifier.
