# Changelog

All notable changes to this project will be documented in this file.


## [v0.6.1] - 2026-12-22

- Expanded support for early SiglusEngine and mobile FlixEngine builds. Several engine profiles were split or renumbered. When upgrading from 0.6.0, check saved `--const-profile` arguments and the VS Code setting `siglusSS.constProfile` against the [profile table](manual.md#4-engine-constant-profiles---const-profile).
- The language server now uses the active engine profile for built-in command signatures in completions and hover text.
- `-s --play` now lists tracks in `#BGM` ID order when playing a directory. Registrations that share an audio file keep their own start and loop points. When multiple formats are available, the player picks one file in order of preference (PCM WAV, NWA, OGG, OWP).


## [v0.6.0] - 2026-12-18

- Celebrating the release of Summer Pockets Sunnyside Stories!
- Added FlixEngine profiles `12` and `13` for scripts that omit both selection markers or emit only the start marker. FlixEngine resource archives support extraction and single-file analysis only.
- Sped up G00 extraction with a new lossless PNG encoder and batched writes for multi-cut files. Without `--trim`, Type 0 and Type 2 PNGs can be larger because the encoder stores pixel data uncompressed and compresses long gaps between tiles.


## [v0.5.10] - 2026-12-08

- In memory of Jun Maeda.
- Added `-c --check` to validate scene sources, `Gameexe.ini`, and global command linking without writing build artifacts.
- Added constant profile `11` for compiling and decompiling empty global `#property` declarations.
- Improved `-k` voice collection across custom dialogue commands, message windows, and backlog records. The CSV keeps distinct speaker and dialogue pairs for each voice number.
- Improved `-a --word` counting for dialogue produced by user-defined commands. The command now reports partial counts for scenes with unresolved dialogue. The bundled Unicode 18.0.0 character data is distributed under Unicode-3.0.
- PCK extraction now saves available embedded sources and writes encrypted scene data as `.enc` files when no usable decryption key is available.


## [v0.5.9] - 2026-11-24

- Added LSP requests `siglus/setReadFlag` and `siglus/setReadFlags` to mark individual flags or batches as read or unread in `read.sav`.
- Applied the same filename collision checks to selected multi-file inputs across platforms and staged compilation outputs before publishing them.


## [v0.5.8] - 2026-10-31

- Added `-a --read-flags` to export unread flag indices to JSON, optionally validate them against a scene PCK and include original source lines, and report compatibility according to the engine's scene-name and flag-count rules. LSP accepts `--read-sav` and exposes individual saved states and precise compiler-derived source ranges through hover and `siglus/readFlags`, preserving separate flags on the same line, mapping macro expansions to their source origins, and reporting mismatches explicitly.
- Added Rust implementations of scene disassembly and decompilation, used automatically when the native extension is available. Payload comparison reuses the native disassembly pipeline; `--legacy-full` selects the Python implementations.
- Added `test --decompile` for decompile/recompile payload checks under a required explicit `--const-profile`, without profile or charset fallback. Successful decompile tests report `PAYLOAD_SAME`; JSON reports record the successful profile. Recompilation uses `--no-lzss` to skip scene compression and original-source generation.


## [v0.5.7] - 2026-10-14

- Improved LSP.


## [v0.5.6] - 2026-10-11

- Reworked `-x --decompile` to reconstruct `.ss` / `.inc` from disassembly traces and package metadata without consulting embedded original sources, including scene PCKs without an OS section.
- Removed `-t` / `--tutorial`, the static graph generator, and its HTML viewer.


## [v0.5.5] - 2026-10-06

- Fixed duplicate macro parameter precedence in both compiler backends by sorting parameter replacements by name length before reversing their order.
- Fixed `-m --apply` to return failure and leave the affected DAT unchanged when CSV mappings cannot be applied, while accepting rows whose translations are already present.


## [v0.5.4] - 2026-09-29

- Fixed `-a --word` source counting to stop at DOS EOF (U+001A), matching compilation without modifying embedded source bytes.
- Changed `-a --word` to return exit code `1` when individual files fail, retain successful results, and mark totals as complete or partial.
- Added an `error` column to word-count CSVs and detailed failure messages on stderr. Failed or unavailable counts are now empty in CSV and shown as `N/A` in the terminal.
- Preserved completed `.dat` counts when embedded sources are missing, truncated, or undecodable, with an `ss` diagnostic row marked `unavailable`. PCKs without embedded sources remain valid and report `ss_status=not_embedded`.


## [v0.5.3] - 2026-09-28

- Speed up.


## [v0.5.2] - 2026-09-27

- Added const profile 10 as an extensive reconstruction of FlixEngine (mobile SiglusEngine), with independent definitions shared by Python and Rust and automatic round-trip fallback. Six mobile PCK samples pass payload comparison across 1364 scenes; the manuals document the recovered API coverage and unresolved object type codes.
- Added compile option `--allow-invalid` to replace invalid source bytes with U+FFFD under the selected encoding while keeping `--charset` unchanged and strict decoding as the default. Both compiler backends share this behavior, preserve embedded source bytes, and invalidate incremental caches when the option changes.


## [v0.5.1] - 2026-09-25

- Reviewed by Opus 5.5 Max.
- Expanded `--payload` comparison to cover all bytecode operands, complete string pools, label and read-flag tables, and scene/package metadata. Identifier names preserve empty entries, NULs, and original UTF-16 code units; native scans fall back to Python when a package name contains an isolated surrogate.
- Fixed payload false positives by ignoring debug-only `namae_list` differences and unused trailing zero entries in Z-label tables while preserving meaningful label numbers and offsets. Invalid branch labels or targets, negative argument counts, and bytecode after `CD_EOF` now report `INCOMPLETE`.
- Standardized Shift-JIS aliases and resource text handling on fixed CP932, including DBS extension characters and GAN names. Documented how deterministic CP932 key derivation can differ from official Windows conversion and how to supply raw keys for compatibility.
- Preserved `key.txt` in embedded original sources when an empty `暗号.dat` leaves it as the active key source. Scene builds that write encrypted `Gameexe.dat` now also write `EXE_ANGOU.h` in the temporary directory.


## [v0.5.0] - 2026-09-21
- Bundled `const.py` in native wheels, pure-Python wheels, and source distributions. Constants now follow the installed package version and work offline without a separate download.
- Removed `init` / `--init`, the const manager, GitHub download and version-ref discovery, and the external-file SHA-512 allowlist. Existing user-data copies are ignored and left untouched.


## [v0.4.3] - 2026-09-21
- Added const profile 9 for Rewrite Harvest festa!, with complete independent configuration tables. It exposes the legacy `global.world` property as `worldlist` at element code 47 instead of the `global.msgbtn` command; all other rules match profile 2, and profiles 0-8 remain unchanged. Python and Rust consume the same definitions without compiler backend changes.


## [v0.4.2] - 2026-09-20
- Added const profile 8 for the Rewrite trial, with independent tables, legacy form codes, plain scene strings, a 100-entry z-label table, command-external local properties, and integer-reference preservation for the `key_skip` argument of `wipe` and `mask_wipe`. Python and Rust share the parameter rules; profiles 0-7 remain unchanged.
- Separated Rust semantic type IDs from bytecode form codes so legacy aliases such as profile 8's `intlist` and `intlistref` remain distinct during member lookup and type checking while retaining their shared output code.
- Added const profile 7 for Rurumi and Yamiiro, with independent configuration tables, equal left-associative `&&` / `||` precedence, a 100-entry z-label table, `void` `counter.wait_key`, local properties outside commands, and selection calls without block markers. Python and Rust share these settings, while profiles 0-6 retain their existing rules.
- Added automatic original-source layout detection with SMD5 validation, including the non-interleaved layout used by the Rewrite trial. Extraction, analysis, and round-trip testing now report missing, truncated, or undecodable source sections explicitly.
- Added const profile 6 for local `property` declarations outside `command`, with full independent configuration tables and round-trip fallback. Every profile explicitly controls this rule; profiles 0-5 reject it and profiles 6-8 accept it in both Python and Rust.
- Added const profile 5 for nanami/Kisaragi, with `void` return types for `global.wait_wipe`, `global.exkoe`, `global.exkoe_play_wait_key`, `counter.wait_key`, `pcmch.wait_fade_key`, and `mov.play_wait_key`, and no automatic message blocks before `global.ruby` calls. Profile 3 retains its original return types and message-block rules for TheGodofDeath HD.
- Fixed DOS EOF handling across platforms by ending compile text at the first U+001A character in the selected encoding, without mistaking bytes inside UTF-16/UTF-32 characters for EOF. Invalid bytes after EOF are ignored, complete original source bytes and hashes are preserved, and older compile caches are invalidated.


## [v0.4.1] - 2026-09-16
- Added const profile 4 for the original Rewrite, with older command return types, selection calls without block markers, and round-trip fallback. All profiles now define their selection-command rules separately.
- Added const profile 3 for older scenes with plain UTF-16LE strings and no read-flag field on `global.koe`, including round-trip fallback and consistent profile settings in comparison workers. Explicit string XOR multipliers override profile defaults.
- Added global `--string-xor-multiplier` for engine variants with different scene-string XOR keys, including plain UTF-16LE strings, with matching Python/Rust behavior and compile-cache invalidation.
- Fixed incremental compilation so both backends hash the exact source snapshots they compile, invalidate caches after failed or interrupted builds, and handle case-only source renames without linking stale data. Failure to remove stale cached scenes now stops the build.
- Fixed Python original-source embedding to include dot-prefixed `.ss` and `.inc` files, matching the Rust backend and preserving them for extraction and recompilation.
- Fixed LSP definition and reference lookup for label targets in `gosub` and `gosubstr` expressions. Older cached indexes are rebuilt to apply the fix.
- Changed `-a --payload` to report `INCOMPLETE` and fail for truncated scene bytecode, missing `CD_EOF`, or invalid string-table indices, including identical and one-sided PCK scenes, rather than treating partial parses as complete payloads.
- Stopped generating an empty `Gameexe.dat` when `Gameexe.ini` is missing; normal and `--gei` compilation now warn and skip that output.
- Added overwrite confirmation to video extraction and creation, protected same-file video conversion from premature truncation, and rejected colliding output paths before batch DBS compilation.
- Fixed DBS comparisons to detect changed string contents even when their offsets are unchanged; preserved isolated UTF-16 surrogates in scene text maps and fixed CSV handling on Windows Python 3.12.
- Tightened CLI option validation and numeric bounds, rejected abbreviated long options, and added consistent `--` handling for positional paths beginning with `-`.
- Updated Python and Rust dependencies, refreshed both lockfiles, and upgraded CI and wheel-building actions to current stable releases.


## [v0.4.0] - 2026-07-14
- Reviewed by Fable 5 and GPT-5.6 Terra and GPT-5.6 Sol.
- Added reversible language patching with six-field JSON configurations, atomic full-patch application, byte-identical `--revert`, and explicit `--allow-partial` recovery.
- Added dual-license metadata and a `LICENSE` file for the Unlicense or 0BSD.
- Replaced source `.ss` text mapping with compiled scene `.dat` text mapping; `--apply` now preserves the original encryption and LZSS state.
- Aligned the Python and Rust compilers with official scene-local command and Windows CP932 behavior, made both backends compile the same normalized Unicode source snapshot, and accepted explicit Python codecs through `--charset`.
- Migrated persistent compile and LSP caches plus analysis and payload digests to SHA-256; existing caches are invalidated, and compile-cache compatibility now includes the package version.
- Changed `siglus-ssu test` results to `EXACT` and `PAYLOAD_SAME`; `--test-shuffle` now returns failure when later-scene verification fails while retaining the built output.
- Removed quadratic native LSP token-validation and overlap-tracking paths, bounded its casefold cache, serialized writers of an explicit compile `--tmp` cache, and hardened Windows-compatible path lookup and collision handling.
- Tightened failure handling for missing scene input, undecodable required encrypted data, incompatible options, invalid output directories, and failed `-a --disam` writes.
- Fixed G00 type2 merging to preserve straight-alpha RGB and use the selected cut's center coordinates.
- Fixed tutorial graph generation and viewer rendering for self-loops, cyclic routes, and zero-valued scene identifiers.


## [v0.3.7] - 2026-07-07
- Better LSP.
- Added a Rust native compile backend for `siglus-ssu -c`, used automatically when available and supported by the selected compile options, with Python fallback.
- Added Rust native acceleration for `siglus-ssu -a --payload` semantic scene-bytecode comparison, with automatic Python fallback when native payload scanning is unavailable.
- Changed compile-mode scene-name packing to mirror the official compiler's ASCII-only lowercase normalization, preserving non-ASCII letters such as fullwidth `ＥＤ` in rebuilt `.pck` scene tables.
- Changed global `--legacy` to force only the Python compile backend while keeping native helpers such as LZSS enabled.
- Added global `--legacy-full` to restore the old full-legacy behavior that disables all Rust native acceleration.
- Changed `.dat` disassembly so `--disam` writes only `.dat.txt`; use `siglus-ssu -x --decompile <input_pck>` to additionally emit reconstructed `decompiled/*.ss` output from a complete `.pck`.
- Changed `siglus-ssu -m --disam <dir>` and `--disam-apply <dir>` to resolve the scene key candidates once for the input directory and reuse them for every `.dat` file in the scan.


## [v0.3.6] - 2026-06-14
- Security updates.
- Added --angou for more modes.
- Added `siglus-ssu -g --x --trim` to crop extracted PNG transparent or fully opaque background-color edges and JPEG background-color edges, preserving untrimmed JPEG payloads and skipping type2 JSON sidecars because trimmed images are not rebuild layouts.
- Added `siglus-ssu -g --m --trim` to crop transparent or opaque-background edges from merged G00 PNG output.
- Changed `siglus-ssu -a` `.pck` comparison output to keep non-OS section rows before original-source rows instead of interleaving both groups during ID sorting.


## [v0.3.5] - 2026-06-01
- Happy birthday, Koyomi!
- Fixed `siglus-ssu -k` `koe_master.csv` speaker inference so rows only use same-line trace metadata, anonymous voiced text no longer inherits nearby or same-`koe_no` speakers, callsites whose OVK entry is missing keep their known `koe_no`, and all CSV rows remain sorted by `koe_no`.


## [v0.3.4] - 2026-05-28

- Improved LSP protocol compatibility by negotiating client position encodings, returning range-aware completion edits, normalizing completion item kinds to client capabilities, supporting work-done progress cancellation, and validating document URIs and request shapes more defensively.
- Hardened LSP workspace indexing by matching overlay paths case-insensitively where the platform does, validating persistent cache payloads more strictly, deriving cache files from input signatures, isolating protocol stdout from worker output, and terminating process-pool workers promptly when scans are cancelled.
- Added `duration_sec` to `koe_master.csv`, using OVK entry sample counts and Ogg sample rates to write per-KOE voice durations in seconds, including rows generated by `--stats-only`.
- Updated the English and Chinese manuals for the LSP protocol behavior and the new `koe_master.csv` duration column.
- Changed `siglus-ssu -c --tmp` to reject incompatible compile options: `--debug`, `--dat-repack`, `--no-angou`, `--no-lzss`, `--set-shuffle`, `--test-shuffle`, `--csv`, `--gei`, and global `--const-profile`.
- Changed `siglus-ssu -c --tmp` to reuse cached `.lzss` outputs for unchanged `.ss` files when `.inc` files are unchanged.
- Removed `siglus-ssu -c --lzss-level`; LZSS compression now uses the fixed default level.
- Changed `siglus-ssu -a --readall` and `siglus-ssu -a --apply` to create a non-overwriting `.bak` backup before rewriting `.sav` files.
- Changed `siglus-ssu -a --gei` to reject incompatible analyze flags instead of silently ignoring them.
- Added a `SCENE_SCRIPT_ID`/`ID` column to `siglus-ssu -a` `.pck` analysis and `.pck` comparison tables for embedded `.ss` source chunks, and made `.pck` comparisons treat source IDs as comparison data.
- Simplified `siglus-ssu -k` OVK selection to the flat top-level `.ovk` layout used by Siglus voice archives.


## [v0.3.3] - 2026-05-17

- Fixed LSP cold workspace scans after package upgrades by flushing standard streams before starting scan worker processes.


## [v0.3.1] - 2026-05-17

- Fixed duplicate buffered output parallel workers started, and added a regression test for flushing standard streams before process-pool startup.
- Added `siglus-ssu -c --test-shuffle --csv <seed_csv>` to write per-script initial and final MSVC shuffle seeds while rebuilding matched scene scripts.
- Changed `siglus-ssu -a --angou <value>` to accept a literal angou string directly when the argument is not an existing path.
- Added `siglus-ssu -s --x --trim` support for `.nwa` BGM extraction, trimming decoded PCM to `.wav` from Gameexe loop points and requiring `ffmpeg` only when `.owp` files are trimmed.


## [v0.3.0] - 2026-05-04

- Changed `siglus-ssu -p --lang` to remove the old `chs`/`eng`/JSON patcher and add fixed `cjk` and `cjk-path` presets using PE string relocation for active language and path references.


## [v0.2.8] - 2026-04-28

- Added `siglus-ssu -a --apply <global.sav>` support to read the sibling `global.txt` and write supported `G`, `Z`, `cg_table`, `bgm_table`, and `chrkoe.look_flag` entries back into `global.sav` in-place.
- Aligned LSP with 3.17 standards.


## [v0.2.7] - 2026-04-27

- Optimized LSP.
- Changed `-k --koe` to preserve multiple dialogue texts that share the same `koe_no`, write separate `koe_master.csv` rows per `koe_no`/text pair, and report `KOE multi-text` summary counts with the affected `koe_no` values.
- Added `-a --angou <Scene.pck>` support to extract embedded `暗号.dat` from the `.pck` original-source area before deriving the `exe_el` key.
- Added `siglus-ssu test <input_pck|input_dir>` to extract, in-place recompile with `const-profile` fallback, payload-compare with focused failure output, report total/summary step timings, and clean up round-trip tests for `.pck` files with embedded original sources.


## [v0.2.6] - 2026-04-24

- Added `-s --a <old.ovk> <new.ovk>` support to compare OVK archives by KOE number, size, sample count, and decoded Ogg payload content.
- Changed `-a --payload` for `.pck` and `.dat` comparisons to split payload differences into `text_only` resolved-text changes and `real_diff` non-text scene-bytecode changes, while keeping the original full payload hash semantics for equal versus non-equal payloads.


## [v0.2.5] - 2026-04-23

- Added `-t` / `--tutorial` mode to build a conservative static tutorial graph JSON from `Scene.pck`, write a sibling `tutorial_viewer.html`, print generation progress, and try to auto-open the viewer in the default browser.
- Added `siglus-ssu -a --readall <global.sav>` support. It now unlocks engine-managed global collection fields in-place, including `cg_table`, `bgm_table`, and `chrkoe.look_flag`, while leaving unrelated generic global flag arrays untouched.
- Added `siglus-ssu -p --info <input_exe>` to print a read-only preview of patchable `ALTKEY`, `LANG`, and `LOC` slots without writing a file.
- Changed built-in `-p --lang chs` / `eng` presets to use explicit `charset1` / `charset2` pairs, rewrite standalone locale/code/path slots more conservatively, rewrite all fixed-length `Gameexe.dat` hits so user-facing prompt text stays in sync, and refuse unknown charset-slot layouts instead of guessing.


## [v0.2.4] - 2026-04-19

- Added `-s --play` support for legacy `.nwa` BGM files.
- Changed the compile summary heading from `Stage Timings` to `Compiling Stats`, and added `inc_files`, `scene_files`, `compiled_scene_files`, full-compile macro totals/unused counts for `#replace`, `#define`, `#define_s`, `#macro`, plus `read_flags`, `read_flags_scenes`, and `top5_read_flags_scenes`.
- Added `.pck` analyze output for `read_flags`, `read_flags_scenes`, and `top5_read_flags_scenes`, using the decoded scene `.dat` payloads inside the archive.


## [v0.2.3] - 2026-04-12

- Changed `-s --play` to use a full-screen terminal UI with a live progress bar, a scrollable playlist view, full-path header display, and cleaner in-place redraws instead of interleaved `player>` prompt printing.


## [v0.2.2] - 2026-04-12

- Changed compile mode to remove `--parallel`, keep parallel compilation as the default, add `siglus-ssu -c --serial` to force serial compilation, and remove the unused internal `stop_after` stage cutoff hook from the compiler pipeline.
- Changed LSP workspace scanning to run in parallel by default, and added `siglus-ssu -lsp --serial` to force serial scanning when needed.
- Added `patch --loc` support to toggle SiglusEngine region detection, locating the guard routine through PE imports and call flow instead of relying on fixed Japanese-only strings.
- Changed `const.py` loading to prefer packaged `src/siglus_ssu/const.py` before the external data directory, allow direct use when a packaged const is present, bind `siglus_ssu.const` on import, and report the actual search paths on load failure.
- Added and expanded sound-mode `--play` for looped BGM preview: it now accepts a single `.owp`/`.ogg` file or a directory playlist, accepts either `Gameexe.dat` or `Gameexe.ini`, auto-detects a nearby Gameexe source when omitted, skips files without matching `#BGM.*` entries, and uses `ffplay` to start at `start` before looping the `repeat` → `end` region indefinitely.


## [v0.2.1] - 2026-04-06

- Changed `.pck` analysis so word counting no longer runs implicitly. Use `-a --word <input_pck> [output_csv]` to generate word-count output and CSV files, with one row per decoded scene `.dat` and one row per embedded `.ss` source.
- Added a deterministic built-in word-count rule so mixed CJK and non-CJK text is counted consistently across platforms.
- Added `-k --stats-only` to collect KOE statistics and write CSV output without extracting audio files.
- Added `-k --single <koe_no>` to extract only one specific KOE entry.
- `.pck` analysis now also prints the angou data file when an embedded or adjacent source is available, matching compile-mode summary output.


## [v0.2.0] - 2026-04-05

- Improved LSP mode.


## [v0.1.15] - 2026-04-05

- **New Mode:** Added `-lsp` stdio language-server mode for SiglusSceneScript. The new server provides compiler-backed diagnostics, completions, hover, go-to-definition, references, rename, semantic tokens, and document symbols for `.ss` and `.inc` files.
- Renamed the Python package namespace from `siglus_scene_script_utility` to `siglus_ssu`. The `siglus-ssu` console entry point stays the same, but Python imports, the Rust extension module path, and pure-wheel packaging now use the new package name.
- Changed `const.py` loading to validate the installed file on load, reload cleanly when the selected `--const-profile` changes, and resolve package version metadata through the renamed `siglus_ssu` package path.
- `-k --koe` now reports total referenced voice duration together with counted and failed duration items. This is backed by new Ogg duration parsing helpers and OVK sample-count exposure.


## [v0.1.14] - 2026-03-28

- Added a scene decompiler and shared decompile-hints pipeline. `-x --disam` and `-a --disam` now emit readable `.dat.txt` output together with reconstructed `decompiled/*.ss` scripts and `decompiled/__decompiled.inc`, and print separate disassembly / hints / decompile timing totals.
- Expanded `.dat` trace and disassembly metadata with scene IDs and names, `namae` and read-flag definitions, richer `CD_TEXT` and `CD_NAME` string linkage, and annotated command-call metadata. These traces now back decompilation, semantic payload comparison, and trace-based KOE collection.
- Changed `-a --payload` for `.dat` and `.pck` comparisons to use normalized decoded `scn_bytes` semantics instead of a raw decoded-payload SHA-1, so string-pool ID differences no longer count as changes when the resolved text is the same.
- Added `.pck` analyze statistics for `scene_files`, `CD_TEXT`-based dialogue line and character totals, `.ss`-based dialogue totals when embedded original sources are present, and partial-parse counters such as `parsed_scene_files` and `ss_failed_files`.
- Added `.ss` textmap `kind` classification in exported CSVs: `1 = dialogue`, `2 = speaker name`, `3 = other text`.
- Changed KOE collection to operate on disassembly traces instead of `.ss` text scanning, and added direct `.pck` input support.
- Fixed scene decryption key resolution to prefer the current `.pck`'s embedded original sources before falling back to sibling files in the same directory, and generalized local `.pck` probing so it no longer depends on the filename being exactly `Scene.pck`.
- `init` now preserves verified downloaded `const.py` bytes exactly instead of rewriting normalized text.
- Added `scripts/eval_all_pcks_payload.py` for batch end-to-end payload regression evaluation across `.pck` files.
- Updated GitHub Actions workflows to newer `checkout`, `setup-python`, `upload-artifact`, and `download-artifact` action versions.


## [v0.1.13] - 2026-03-18

- Added built-in const profiles, `--const-profile`, and version-aware `init` ref resolution.
- Added `--no-lzss`, `-x --disam <input_dir> [output_dir]`, and optional default output directories for extract mode.
- Added `-a --payload` scene comparison for `.dat` and `.pck`, now defined as comparing the SHA-1 hash of decoded/decompressed `scn_bytes`.
- Reworked disassembly metadata and scene logging, including scene SSID display, richer `.dat` disassembly context, and updated compare/extract statistics.


## [v0.1.12] - 2026-03-08

- `-g --c` now supports true create mode: create new `.g00` files directly from PNG/JPEG/type2 JSON inputs (type0/type2/type3).
- `init` now verifies downloaded `const.py` against a built-in SHA-512 allowlist before writing.
- Release workflow now publishes an additional pure-Python wheel artifact (`py3-none-any`).
- Textmapping mode is now more robust.


## [v0.1.11] - 2026-03-04

- **New Mode:** `-p` (Patch Tool) for patching `SiglusEngine.exe` (altkey/lang translation).
- **New Mode:** `-d` (DB Tool) for exporting, applying, and analyzing `.dbs` database files.
- Completed OMV video format support, including metadata extraction and `.ogv` to `.omv` packing.
- Added `-s --c` mode for repacking audio formats.
- Added manual files.
