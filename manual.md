# siglus-ssu Manual

> **CLI only:** This project supports only the `siglus-ssu` command-line interface, provides no support for direct Python module imports or calls, and accepts no responsibility for any resulting issues.

**Version:** 0.6.1

**Repository:** [GitHub](https://github.com/Jirehlov/SiglusSceneScriptUtility)

**Chinese Manual:** [manual_cn.md](manual_cn.md)

`siglus-ssu` (SiglusSceneScriptUtility) is a command-line utility for compiling, extracting, disassembling, decompiling, semantically comparing, and serving LSP diagnostics for **SiglusEngine** SceneScript scripts, as well as handling game assets (`.g00` images, `.nwa`/`.ovk`/`.owp` audio, `.omv` video, `.dbs` databases, `.sav` save files, `Gameexe.dat`, and executable patches).

Its core design goal is a **definition-level compatible** compiler frontend and bytecode backend that reproduces official SiglusEngine script behavior as closely as possible while providing a complete toolchain for localization, script authoring, and asset verification.

- **High performance with pure-Python fallback**: Includes pure safe Rust native acceleration extensions enabled automatically when available; if native acceleration is unavailable or `--legacy` / `--legacy-full` is passed, execution falls back seamlessly to a behaviorally aligned pure-Python implementation.
- **Compatibility scope**: Full parsing and compilation guarantees cover combinations of on-disk `.pck` layout, metadata, and payload encodings that `siglus-ssu` can produce through supported generation paths using valid inputs and options; **FlixEngine** resource `.pck` archives are supported as a special read-only case for single-file analysis (`-a`) and extraction (`-x`).

---

## Table of Contents

- [1. Installation and Requirements](#1-installation-and-requirements)
- [2. CLI Conventions and Global Options](#2-cli-conventions-and-global-options)
- [3. Encryption Keys and `--angou`](#3-encryption-keys-and---angou)
- [4. Engine Constant Profiles (`--const-profile`)](#4-engine-constant-profiles---const-profile)
  - [4.1 Behavior by Profile](#41-behavior-by-profile)
  - [4.2 Profile Differences and Example Titles](#42-profile-differences-and-example-titles)
- [5. Modes Reference](#5-modes-reference)
  - [5.1 Compile Mode (`-c` / `--compile`)](#51-compile-mode--c----compile)
  - [5.2 Extract, Disassemble, and Decompile Mode (`-x` / `--extract`)](#52-extract-disassemble-and-decompile-mode--x----extract)
  - [5.3 Analyze and Compare Mode (`-a` / `--analyze`)](#53-analyze-and-compare-mode--a----analyze)
  - [5.4 Language Server Mode (`-lsp`)](#54-language-server-mode--lsp)
  - [5.5 Database Mode (`-d` / `--db`)](#55-database-mode--d----db)
  - [5.6 Voice Collection Mode (`-k` / `--koe`)](#56-voice-collection-mode--k----koe)
  - [5.7 Text Mapping Mode (`-m` / `--textmap`)](#57-text-mapping-mode--m----textmap)
  - [5.8 Image Mode (`-g` / `--g00`)](#58-image-mode--g----g00)
  - [5.9 Audio Mode (`-s` / `--sound`)](#59-audio-mode--s----sound)
  - [5.10 Video Mode (`-v` / `--video`)](#510-video-mode--v----video)
  - [5.11 Engine Patch Mode (`-p` / `--patch`)](#511-engine-patch-mode--p----patch)
  - [5.12 Engine Debug Launch Mode (`-e` / `--exec` / `--execute`)](#512-engine-debug-launch-mode--e----exec----execute)
  - [5.13 Round-Trip Test Mode (`test`)](#513-round-trip-test-mode-test)
- [6. Intentional Differences from Official Tools and Compatibility](#6-intentional-differences-from-official-tools-and-compatibility)
- [7. SiglusSS Language Specification](#7-siglusss-language-specification)
  - [7.1 Source Files, Encoding, and Preprocessing](#71-source-files-encoding-and-preprocessing)
  - [7.2 Lexical Tokens](#72-lexical-tokens)
  - [7.3 Include Declarations (`.inc` and `#inc_start`..`#inc_end`)](#73-include-declarations-inc-and-inc_startinc_end)
  - [7.4 Scene Grammar](#74-scene-grammar)
  - [7.5 Form System, Name Resolution, and Semantic Rules](#75-form-system-name-resolution-and-semantic-rules)
  - [7.6 Complete Example](#76-complete-example)
- [8. Common Workflows](#8-common-workflows)
- [9. License](#9-license)

---

## 1. Installation and Requirements

### Prerequisites

- **Python**: `>= 3.12`
- **Required runtime dependencies**: None (script compilation, extraction, analysis, LSP, database, text mapping, voice collection, video, executable patching, and round-trip testing depend only on the Python standard library and the bundled native extension).

### Installation Methods

#### Option 1: Install from PyPI (Recommended)

```bash
pip install siglus-ssu
```

Or install globally as a CLI tool with `uv`:

```bash
uv tool install siglus-ssu
```

Prebuilt platform wheels on PyPI bundle the Rust native acceleration extension; a pure-Python universal wheel is also published.

#### Option 2: Run and Build from Source

Requires `uv` and a Rust `>= 1.88` toolchain. From the repository root:

```bash
uv sync
uv run siglus-ssu --help
```

You can then invoke commands via `uv run siglus-ssu ...` or install locally with `pip install .`.

After installation, both CLI entry points are supported:

```bash
siglus-ssu --version
python -m siglus_ssu --version
```

### Optional Dependencies and External Tools

The following components are only required when using specific media features:

| Component | Kind | Required Modes & Cases | Installation / Setup |
| :--- | :--- | :--- | :--- |
| `pillow` | Python package | `-g` (`.g00` image extraction, merge, create, and update; not needed for `-g --a` analysis or Type 3 JPEG extraction without `--trim`) | `pip install pillow` |
| `psutil` | Python package | `-s --play` (suspending and resuming `ffplay` processes) | `pip install psutil` |
| `ffmpeg` | External tool | `-s --x --trim` when re-encoding trimmed `.owp` (`libvorbis -q:a 6`); `ffmpeg` is not required for trimming `.nwa` | Add to system `PATH` |
| `ffplay` | External tool | `-s --play` terminal BGM loop player | Add to system `PATH` |

---

## 2. CLI Conventions and Global Options

### Basic Syntax

```text
siglus-ssu [-h] [-V|--version] [--legacy] [--legacy-full] [--const-profile N] [--string-xor-multiplier N] (-lsp|-c|-x|-a|-d|-k|-e|-m|-g|-s|-v|-p|test) [args]
```

### Global Options

Place global options before `--`, on either side of the mode flag. Both `--const-profile=N` and `--string-xor-multiplier=N` are supported; **all long options must be spelled in full—option abbreviations are rejected**.

| Option | Description |
| :--- | :--- |
| `-h`, `--help`, `help` | Print global help and exit (`siglus-ssu help`, `help` right after a mode such as `siglus-ssu -c help`, and `-h`/`--help` anywhere before `--` all display this help). |
| `-V`, `--version`, `version` | Print `siglus-ssu <version>` and exit (`siglus-ssu version` and `-V`/`--version` anywhere before `--` are accepted). |
| `--legacy` | Use the Python compiler for `-c` and for recompilation during `test`. Rust helpers for LZSS, XOR and disassembly remain available. |
| `--legacy-full` | Disable all Rust native acceleration (implicitly enables `--legacy`) and run pure Python end-to-end. |
| `--const-profile N` | Select the engine constant profile (`0`–`18`, default `0`). See [Section 4](#4-engine-constant-profiles---const-profile). Incompatible with `-c --tmp`; disables automatic profile fallback in `test`; mandatory for `test --decompile`. |
| `--string-xor-multiplier N` | Override the per-index scene string table XOR multiplier (`0`..`0xFFFF`, decimal or `0x` hex). Defaults to `0` for profiles `6`, `7`, `15`, and `18` and `0x7087` for all others; see [details below](#--string-xor-multiplier-details). |
| `--` | After a mode (and any required sub-action), treat all subsequent arguments as positional (e.g., `siglus-ssu test -- --sample.pck`). All options must precede `--`; if an **option argument** starts with `-`, use an absolute path or prefix `./`. |

### `--string-xor-multiplier` Details

In a `.dat` scene string table, SiglusEngine XORs every UTF-16LE code unit of string index `i` by `(multiplier * i) & 0xFFFF`.

- **`0` means plain UTF-16LE**: This per-index XOR is independent of LZSS compression and outer encryption; `--no-angou` does **not** disable scene-string XOR.
- **Scope and consistency**: A single multiplier applies to all scenes and comparison inputs in one invocation. Extracted directories do not persist this setting, so keep the same `--const-profile` and multiplier across extraction, editing, comparison, and recompilation of the same title.
- **Caching and mode support**: Changing the multiplier invalidates `-c --tmp` caches. It takes effect only in modes that read or write scene strings: `-c` (excluding `--gei` and `--dat-repack`), `-x --disam`/`--decompile`, `-a --disam`/`--payload`/`--word`, `-k` (excluding `--single`), `-m`, and `test`. Plain extraction, `--dat-repack`, and `--gei` ignore it, and unsupported operations emit a warning when `--string-xor-multiplier` is explicitly given.

```bash
# Typical workflow for titles with plain UTF-16LE string tables
siglus-ssu --string-xor-multiplier 0 -x --disam Scene.pck
siglus-ssu --string-xor-multiplier 0 -m extracted/chapter1.dat
siglus-ssu --string-xor-multiplier 0 -m --apply extracted/chapter1.dat
siglus-ssu --string-xor-multiplier 0 -c src_dir translated.pck
```

### Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success (or help/version printed; note that `-a` two-file comparison also returns `0` when differences exist without incomplete parsing). |
| `1` | Runtime error, invalid input format, verification/test failure, or I/O failure. |
| `2` | Invalid command-line syntax, mutually exclusive options, invalid abbreviated options, or missing required arguments. |

### Path Case Policy, Write Safety, and Lock Directories

- **Cross-platform multi-file collision checks**: Across all platforms, selected multi-file inputs (compile directories, extraction directories, batch runs, multi-layer merges, comparisons, etc.) detect filename collisions using a frozen **Windows 11 26H2 (26300.9974) BMP case-folding table**, independent of host filesystem case sensitivity or OS locale. Collisions among mandatory inputs fail immediately; ambiguous auxiliary file auto-discovery emits a warning and prefers exact spelling. Single-file inputs and output paths follow host OS filesystem rules.
- **Write safety and non-hardlink filesystems**: Output paths are checked not to overwrite any input file; writes use staged temporary files and atomic replacement (with staged publish and rollback on failure). On Linux/macOS filesystems that do not support hard links, copying staged files when overwrite is disallowed can leave an incomplete destination file if forcefully terminated mid-copy.
- **In-place verification and stale lock directories**: In-place translation (`-m --apply`), save editing (`-a --readall`/`--apply`), in-place EXE patching (`-p --inplace`), and in-place G00 updates (`-g --c --refer`) verify that the original file did not change externally before replacing it. If a run is aborted abnormally, verify **no corresponding operation is active** before removing stale lock directories:
  - `.siglus-update.lockdir`: directory containing general in-place updated files;
  - `.siglus-publish.lockdir`: staged publish directory of compile output and of OVK extraction (`-s --x`);
  - `_compile.lockdir`: `-c --tmp` incremental compile cache directory;
  - `.siglus-g00.lockdir`: `-g --c --refer` target output directory.
- **Parallel workers**: Default worker counts and `--max-workers` limits are documented under [Section 5.1 Compile Mode](#51-compile-mode--c----compile).

---

## 3. Encryption Keys and `--angou`

### Encryption Layers and Key Derivation

Encrypted SiglusEngine `Scene.pck` archives (header `scn_data_exe_angou_mod != 0`) and encrypted `Gameexe.dat` files use a 16-byte engine key `exe_el`:

- **Scene data**: `plain .dat` → LZSS compression → cycling XOR with built-in simple XOR key → cycling XOR with `exe_el` (when enabled).
- **`Gameexe.dat`**: UTF-16LE text → LZSS compression → cycling XOR with built-in config XOR key → cycling XOR with `exe_el` (when package encryption mode is non-zero).
- **`exe_el` derivation** uses the first line of `暗号.dat` or `angou=<text>`, including trailing spaces. Encoding as **CP932** skips unrepresentable characters. At least 8 encoded bytes are required. The tool XORs those bytes with the engine's built-in template to produce the 16-byte `exe_el`. See [Section 6](#6-intentional-differences-from-official-tools-and-compatibility) for differences from the official Windows conversion.

### `--angou VALUE` Specification

> **Important constraint**: `--angou VALUE` must be the **final two arguments** on the command line (or immediately before `--`, after other options and any preceding positional arguments—e.g., `siglus-ssu -x Scene.pck --angou key.txt` or `siglus-ssu -x --angou key.txt -- Scene.pck`), and must pass a single separate non-empty, non-option argument separated by whitespace (`--angou=VALUE` is rejected). Leading and trailing whitespace in file or directory paths is treated as part of the path.

`VALUE` accepts 4 forms:

| Form | Parsing and Example |
| :--- | :--- |
| `key=<bytes>` | Supply 16 key bytes directly. Explicit `0xNN` hex is strongly recommended to avoid ambiguity, e.g.: `--angou "key=0xA9,0x86,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00"`. |
| `angou=<text>` | Derive key from literal first-line `暗号.dat` text (including trailing spaces, >= 8 bytes in CP932), e.g.: `--angou "angou=literal_angou_string"`. |
| Single key-source file | Read from `暗号.dat`, `key.txt`, `SiglusEngine*.exe` (scanning PE32 `.text`), or a `.pck` archive (reading key files from its embedded original-source OS section). |
| Directory path | Search only the **immediate children** (non-recursive) in order: `Scene.pck` → `Scene*.pck` → `.siglus-ssu-keys/暗号.dat` → `暗号.dat` → `key.txt` → `SiglusEngine*.exe` (case collision handling per [Section 2](#path-case-policy-write-safety-and-lock-directories)). `-p --altkey` does not accept directories. |

### `key.txt` and Embedded `暗号.dat` Parsing Details

- If `key.txt` is **exactly 16 bytes**, it is read directly as raw binary.
- For any other text content, the parser checks three patterns in order and takes the **first 16 values** from the first pattern yielding at least 16 values: ① `0xNN` hex tokens; ② standalone two-digit hex word tokens; ③ standalone 1–3 digit decimal word tokens parsed via the built-in fixed Unicode decimal table. Therefore, sixteen bare `10` tokens match rule ② first and parse as `0x10`; always use `0xNN` when writing `key.txt` manually.
- `暗号.dat` files embedded in a `.pck` original-source section support UTF-16 and UTF-32 with BOM.

### Automatic Key Discovery Order and Validation

When decrypting `.pck`, `.dat`, or `Gameexe.dat`, candidate keys are tried in the following order until decryption succeeds:

1. Explicit `--angou`;
2. Key files inside the input `.pck`'s own embedded original-source (OS) section;
3. The input file's directory;
4. The parent of the input file's directory (skipped if a file/directory `--angou` already yielded at least one key).

- **Failure fallback**: During `-x` on `.pck` and `.dat` directory disassembly, an invalid explicit key source or unreadable key directory emits a warning and falls back to remaining candidates; other commands require an explicit `--angou` source to yield a key. If one candidate fails to decrypt the payload, the next candidate is tried automatically.
- To validate a scene key, the tool checks the decoded `.dat` header, section boundaries, and UTF-16 string indices. For an encrypted `.pck`, at least one scene must pass these checks with the candidate key. `--dat-repack` applies the same checks to every input scene.
- For **encrypted `Gameexe.dat`**, each candidate key must decode a complete LZSS stream of the declared size. An empty final group is allowed after a full group of eight tokens. After comments are stripped, each non-empty line must be an INI assignment such as `#WINDOW_XSIZE=640`. The optional `#` precedes a key that starts with an ASCII letter, digit or `_` and can also contain `.`, `[]`, `+`, `-`, spaces or tabs. Values may contain Unicode. If candidate keys produce different valid INI texts, decryption stops with an error.

### `.siglus-ssu-keys/暗号.dat` Collision Avoidance

If a title contains a scene named `暗号` (producing a scene `暗号.dat`), the extractor automatically places the embedded key file `暗号.dat` under `<extract_dir>/.siglus-ssu-keys/暗号.dat` to prevent scene and key files from overwriting each other. Both the compiler (`-c`) and key discovery automatically check `.siglus-ssu-keys/`.

---

## 4. Engine Constant Profiles (`--const-profile`)

Use the global `--const-profile N` option to select a SiglusEngine or FlixEngine profile for the target title. The default is `0`. Use the same profile for compilation, disassembly, decompilation, LSP, and payload comparison. Keep the XOR multiplier consistent when reading or writing scene strings.

### 4.1 Behavior by Profile

Profiles `0`, `1`, and `2` share the baseline behavior below. Each row lists all exceptions, including inherited ones. For type codes, system properties, command codes, signatures, and return types, see [Section 4.2](#42-profile-differences-and-example-titles).

| Behavior | Baseline | Exceptions |
| :--- | :--- | :--- |
| Scene-string XOR multiplier | `0x7087` | `6`, `7`, `15`, and `18` use `0` for plain UTF-16LE. |
| Scene string pool order | Shuffled | `6`, `7`, `15`, and `18` keep source order. |
| Double-quoted strings in global `.inc` files | Preserve case | Only `18` converts ASCII `A`–`Z` to `a`–`z` before macro expansion. |
| Z-label slots | 1000 slots numbered `0`–`999` | `3`, `4`, `6`, `7`, `14`, `15`, `16`, and `18` use 100 slots numbered `0`–`99`. |
| Z-label digits | 1 to 3 digits within the slot range | Only `4` requires exactly two digits, as in `#z01`. |
| Logical operator precedence | `&&` binds tighter than `\|\|` | `4`, `6`, and `14` give both operators equal precedence and left associativity. |
| Call-local `property` | Declarations only inside `command` bodies | `4`, `6`, `11`, `14`, `15`, and `18` also allow declarations outside them. |
| Empty global `#property` | Rejected | Only `12` accepts it and reserves an `int` slot named `U+0000`. |
| Selection commands in expressions | Restricted in conditions, `case` values, arguments, and subscripts | `4`, `6`, `14`, `15`, and `18` lift these restrictions. |
| Selection block markers | Emit `CD_SEL_BLOCK_START` and `CD_SEL_BLOCK_END` | `10` emits only the start marker. `4`, `6`, `9`, `14`, `15`, `16`, and `18` omit both. |
| Automatic message blocks | Insert before dialogue, speaker names, and designated commands | `7` and `15` exclude only `global.ruby`. `18` omits all automatic blocks. |
| Read flags | Allocate for dialogue and designated commands | `6`, `7`, `14`, `15`, and `18` exclude `global.koe`. `6` also excludes `global.koe_play_wait`. |
| Named `int` arguments | Pass by value | `15` preserves integer variable references for `key_skip` in `global.wipe` and `global.mask_wipe`. `18` accepts positional arguments only. |
| Bytecode layout | `CD_COMMAND` stores the named argument count and IDs. `CD_ASSIGN` stores the argument list ID. | Only `18` omits these fields and references call-local properties directly. |

`--string-xor-multiplier` overrides only the XOR multiplier. Both `-c --set-shuffle` and `-c --test-shuffle` enable shuffling. `--serial` leaves the profile's shuffle setting unchanged.

- **Selection commands** are `sel`, `sel_cancel`, `selmsg`, `selmsg_cancel`, and `sel_image` on `global`. Profiles `9` and `16` omit the markers and retain the expression restrictions.
- **Message blocks** apply by default to `koe`, `set_face`, `set_namae`, `print`, `ruby`, `nl`, and `nli` on both `global` and `mwnd`.
- **Read flags** apply by default to `print`, `koe`, `koe_play_wait`, `koe_play_wait_key`, `sel`, `sel_cancel`, `selmsg`, and `selmsg_cancel` on both `global` and `mwnd`, plus `selbtn`, `selbtn_cancel`, `selbtn_start`, and `sel_image` on `global`.

### 4.2 Profile Differences and Example Titles

The table lists changes from each reference profile and representative titles. See [const.py](src/siglus_ssu/const.py) for the full definitions.

| Profile `N` | Reference | Differences from Reference | Engine / Game Examples |
| :---: | :---: | :--- | :--- |
| `0` | `1` | Adds `syscom.msg_back_get_chr_no`, `syscom.msg_back_get_koe_no`, `syscom.msg_back_get_message`, `syscom.msg_back_get_name`. | Modern SiglusEngine; **default profile**. |
| `1` | `2` | Adds forms `joypad=1530`, `joystick=1540`, `joytrigger=1550`, `keyboard=1560` along with keyboard/gamepad input, button-query, and gamepad-mode interfaces; renames `keylist.clear`, `keylist.next`, `keylist.wait`, `keylist.wait_force` to `__clear`, `__next`, `__wait`, `__wait_force` on the same type. | Official engine `1.1.140.4`. |
| `2` | — | Uses baseline behavior and the names `keylist.clear`, `keylist.next`, `keylist.wait`, and `keylist.wait_force`. Lacks the forms and input interfaces added in profile `1`. | Official engine `1.1.137.0`. |
| `3` | `2` | Uses 100 Z-label slots. Accepts both observed return forms of the same `global.exkoe` command code. The decompiler uses `exkoe` for `int` and the utility-defined alias `exkoe_void` for `void`. | Later 100-slot builds, including *はつゆきパズル*, *ましろサマー*, and the *異種族の虜姫* trial. |
| `4` | `14` | Allocates a read flag for `global.koe`. Requires two digits for Z-labels (`#z00`–`#z99`). | Original *Rewrite*, *Rurumi*, *Yamiiro*, *ChihayaRolling*. |
| `5` | `0` | Removes the `steam` form and its interfaces. Adds 64 mobile forms and the shared FlixEngine interfaces described below. Uses `googleplay.check_item_in_hand` and its `_result`, `_status`, and `_error_msg` members. Emits both `CD_SEL_BLOCK_START` and `CD_SEL_BLOCK_END`. | *FlixEngine*, *Little Busters! SS* Vol. 5, *planetarian* for iOS 1.0.3 (Japanese and English), the *Angel Beats! -Operation Wars-* iOS downloader, *Rewrite Ignis Memoria* for Android, the 2019 mobile release of *Summer Pockets*, and *Summer Pockets REFLECTION BLUE* for iOS. |
| `6` | `14` | Stores plain UTF-16LE strings in source order (default XOR multiplier `0`). `global.koe_play_wait` also omits the read flag. | *ムコ取り十番勝負！*, *TheGodofDeath HD*, *ChihayaRolling WE Ver. 1.01*. |
| `7` | `2` | Uses 100 Z-label slots. Stores plain UTF-16LE strings in source order (default XOR multiplier `0`). `global.koe` allocates no read flag. Changes return form from `int` to `void` for `global.wait_wipe`, `global.exkoe`, `global.exkoe_play_wait_key`, `counter.wait_key`, `pcmch.wait_fade_key`, `mov.play_wait_key`. Omits message-block insertion before `global.ruby`. | *nanami* / *Kisaragi* (キサラギ). |
| `8` | `5` | Uses `googleplay.check_item_in_hand_v2` and its `_result`, `_status`, and `_error_msg` members at the same codes as the earlier names. Adds `acknowledge_item`, `acknowledge_item_status`, and `acknowledge_item_error_msg`. Keeps both selection markers. | *FlixEngine*, *LOOPERS*, later builds of *Summer Pockets*, *LUNARiA*, and *Summer Pockets REFLECTION BLUE* for Android. |
| `9` | `5` | Uses 1000 Z-label slots. Omits both `CD_SEL_BLOCK_START` and `CD_SEL_BLOCK_END`. Selection-command expression restrictions still apply. | *FlixEngine*, *Little Busters! SS* Vol. 1–3. |
| `10` | `5` | Emits `CD_SEL_BLOCK_START` only. Selection-command expression restrictions still apply. | *FlixEngine*, *Little Busters! SS* Vol. 4, *planetarian* for iOS 1.0.2 (Japanese and English). |
| `11` | `2` | Allows declaring call-local `property` outside `command` bodies. | *Karumaruka*. |
| `12` | `0` | Allows an empty global `#property` declaration to reserve an `int` property slot named `U+0000` (decompiler also emits an empty `#property`). | *星逢のプリズムギア*. |
| `13` | `8` | Changes the return type of `googleplay` commands `check_item_in_hand_v2`, `get_item_info`, `purchase_item`, and `use_item` from `void` to `int`. Changes the `global.keyboard` element code from `0x000000A7` to `0x01000020`. The `keyboard` form code remains `1560`. Revises some JSON interfaces, adds five mobile forms, and extends the UI, resource, App Store verification, and Photon Chat interfaces. | *FlixEngine*, the *偽りのアリス* launcher and main archive. |
| `14` | `2` | Uses 100 Z-label slots. `global.wait_wipe`, `global.koe_wait_key`, `global.exkoe`, `counter.wait_key`, `pcmch.wait_key`, and `pcmch.wait_fade_key` return `void`. Omits selection blocks and selection-command expression restrictions. `global.koe` allocates no read flag. Allows call-local `property` outside `command`. Gives `&&` and `\|\|` equal precedence with left-to-right evaluation. | *Rewrite* Trial Ver. 2.00. |
| `15` | `7` | Uses type codes `frameaction=1212` and `intlistref=11`. Allows call-local `property` outside `command`. Preserves integer variable references for `global.wipe(key_skip=...)` and `global.mask_wipe(key_skip=...)`. Other integer expressions still pass by value. `pcmch.wait_key` returns `void`. Omits selection blocks and selection-command expression restrictions. | *姫剣士エステル* trial, early *Rewrite* trial. |
| `16` | `9` | Reduces the Z-label table to 100 slots. Omits selection markers and retains selection-command expression restrictions. | *FlixEngine*, *planetarian* for iOS 1.0.0–1.0.1 (Japanese). |
| `17` | `2` | Assigns element code `47` to `global.world` property of form `worldlist`, replacing `global.msgbtn`. | *Rewrite Harvest festa!*. |
| `18` | `15` | Lowercases ASCII letters in double-quoted strings in global `.inc` files. Uses early bytecode with positional arguments only, direct references to call-local properties, global `l`, and no automatic message blocks. Changes the signatures or codes of wipe, frame action, window, wait, child allocation and load commands. | *メアメアメアSP* Trial. |

**Choosing a SiglusEngine profile.** Profile numbers reflect the order used by `test` and may change between releases. The reference column shows which definitions each profile reuses. Profiles `1` and `2` correspond to known official releases. Other profiles describe observed script and bytecode features. Their exact version relationships remain uncertain.

- Early profile `18` accepts positional arguments only. `CD_COMMAND` omits the named argument count and IDs, and `CD_ASSIGN` omits the argument list ID. The disassembler reports the omitted counts and IDs as zero.
- For 100-slot SiglusEngine builds, compare string order, read flags, and command signatures. Profiles `6`, `7`, `15`, and `18` store strings in source order. Profiles `3`, `4`, and `14` shuffle them by default. Relative to `14`, profile `4` adds a read flag for `global.koe` and requires two digits for Z-labels. Profile `3` uses the logical operator precedence of `2`. Embedded sources that use `exkoe` for both return forms cannot distinguish them.

**Choosing a FlixEngine profile.** Scripts and bytecode suggest the sequence `16 → 9 → 10 → 5 → 8`, with `13` as a variant of `8`. For selection commands without block markers, check `z_label_cnt` in the DAT header. Use `16` for 100 slots or `9` for 1000. With only the start marker, use `10`. With both markers, use `5` if the source calls `check_item_in_hand`. For `check_item_in_hand_v2`, check the return type in the bytecode. Use `8` for `void` or `13` for `int`. The four query codes alone cannot distinguish these three profiles. Without these clues, a script can match several profiles.

Profiles `16`, `9`, `10`, `5`, and `8` share the observed UI, touch, animation, map, JSON, network, store, and resource interfaces outside those billing differences. Profile `13` changes the meaning of some codes. For example, mobile member `11` of `json` changes from `table_add_value` to `list_add_int_value`. The `mobile_*` form names and numeric IDs are internal placeholders. Shared definitions do not establish when an interface first shipped. Mobile definitions take precedence over desktop names and codes. For example, `system` code `0x11` queries the Android app version code, `get_calendar` and `get_unix_time` move to mobile codes, and `message_box` returns `int` and accepts `title_str`, `ok_str`, `cancel_str`, and `is_cancel`.

For both the launcher and the main archive, use `--const-profile 5 test --decompile` for *Rewrite Ignis Memoria* on Android and `--const-profile 13 test --decompile` for *偽りのアリス*. The embedded sources in both games refer to missing build definitions.

> **Automatic profile selection.** For archives with embedded sources, run `siglus-ssu test Scene.pck`. The utility tries profiles matching the Z-label capacity in the first readable scene DAT header before the remaining profiles. It tries each group in ascending profile order, starting with `3` for 100 slots or `0` for 1000. If the capacity is unknown, it tries all profiles in ascending order. It stops at the first payload match. To check for a byte-for-byte match, specify a profile and use `test --serial`.

---

## 5. Modes Reference

### 5.1 Compile Mode (`-c` / `--compile`)

Compiles immediate `.inc` headers, `.ss` scene scripts (including dot-prefixed filenames), and optional `Gameexe.ini` and key files in `<input_dir>`, and links them into `.pck` (and `Gameexe.dat`).

#### Syntax

```bash
siglus-ssu -c [options] <input_dir> <output_pck|output_dir>
siglus-ssu -c --gei [--debug] [--charset ENC] [--allow-invalid] [--no-angou] <input_dir|Gameexe.ini> <output_dir>
siglus-ssu -c --check [--charset ENC] [--allow-invalid] [--serial] [--max-workers N] <input_dir>
siglus-ssu -c --test-shuffle [seed0] [--set-shuffle SEED] [--csv <seed_csv>] [--charset ENC] [--allow-invalid] [compatible options...] <input_dir> <output_pck|output_dir> <test_dir>
```

#### Parameters and Options

| Parameter / Option | Description |
| :--- | :--- |
| `<input_dir>` | Outside `--gei` / `--dat-repack`, must contain at least one `.ss` file with a scene name; may optionally contain `.inc`, `Gameexe.ini`, `暗号.dat` (`.siglus-ssu-keys/暗号.dat` checked first), and `key.txt`. |
| `<output_pck\|output_dir>` | If an existing directory or ending with `/` or `\`, writes `Scene.pck` inside it; otherwise writes the exact output file path. Output must not be empty or overwrite any input file. |
| `--check` | Validates selected `.ss` / `.inc` sources, global `#command` linking (each declared global command must have **exactly 1 definition** across the directory), and `Gameexe.ini` if present; builds scene bytecode in memory without writing files or caches. Accepts `<input_dir>` only; incompatible with `--tmp`, `--debug`, `--dat-repack`, `--gei`, `--test-shuffle`, `--csv`, `--no-os`, `--no-lzss`. |
| `--debug` | Keeps a `tmp_YYYYMMDD_HHMMSS_*` directory with `_source_hashes.json` and, for encrypted `Gameexe.dat`, `EXE_ANGOU.h`. Scene builds retain `inc/*.txt`, `ca/*.txt`, `bs/*.dat` and, when scene compression is enabled, `bs/*.lzss`. With `--gei`, only the selected INI is hashed. A missing INI in this mode leaves no debug directory. Incompatible with `--tmp`. |
| `--charset ENC` | Force a specific input text encoding (ASCII Python codec name); aliases like `shift-jis` map to Windows CP932. When omitted, detects UTF-8 (with BOM and CJK heuristics), CP932, or UTF-16/UTF-32 with BOM per file; BOM, newline, and DOS EOF normalization follow [Section 7.1](#71-source-files-encoding-and-preprocessing). |
| `--allow-invalid` | Replace invalid bytes with `U+FFFD` using the selected or BOM-detected encoding. In auto mode without `--charset` or a UTF-16/32 BOM, falls back to UTF-8 replacement decoding **only after both strict UTF-8 and CP932 fail**. |
| `--no-os` | Omit the embedded original-source (OS) section without altering scene encryption or compression. |
| `--dat-repack` | Repack the scene `.dat` files in `<input_dir>` directly. The tool skips `.ss` compilation but still embeds any `.ss` files in the directory when the OS section is enabled. It skips auxiliary `Gameexe.dat` and `暗号.dat` files and cancels publication if any scene `.dat` is invalid. Local `.inc` files supply package-level command and property metadata. Missing `.inc` files trigger a warning. Only `--no-os`, `--no-lzss`, `--charset`, `--allow-invalid` and global options are allowed. A valid `key.txt` takes precedence over `暗号.dat`. |
| `--no-angou` | Store plain scene `.dat` files without scene LZSS, outer XOR or the OS section. The scene string XOR setting stays in effect. Nonempty `Gameexe.dat` payloads still use LZSS and the built-in configuration XOR key, with no `exe_el` layer. Incompatible with `--tmp`. |
| `--no-lzss` | Official "easy link" mode: disables scene LZSS compression and omits OS source chunks while retaining outer encryption. Incompatible with `--tmp`. |
| `--serial` | Compile `.ss` scenes sequentially while packaging/linking may still use multiple workers. Takes precedence over `--max-workers`. |
| `--max-workers N` | Cap parallel **scene compilation** to a positive integer `N` workers (packaging/linking independently uses the default `max(1, min(CPU // 2, 16))`). When omitted, both compilation and packaging use defaults and the Rust backend shares worker pools during prepacking; the Python backend is capped at `61` on Windows. |
| `--set-shuffle SEED` | Enable scene string shuffling and set the initial MSVCRand seed (`0`–`0xFFFFFFFF`, decimal or hex). Implies `--serial`. Incompatible with `--tmp`. |
| `--tmp <tmp_dir>` | Reuse a directory for incremental builds. The compiler locks it with `_compile.lockdir` (see [Section 2](#path-case-policy-write-safety-and-lock-directories)). Never share it between concurrent builds. Changes to the tool version, serial/parallel mode, encoding, `--allow-invalid`, `--string-xor-multiplier`, constant table, or `.inc` files force a rebuild of all scenes. The compiler removes `_source_hashes.json` when checking the cache and rewrites it after linking, before publishing the output. If the build stops between those steps, the next build recompiles all scenes. Serial builds recompile from the first modified scene onward to preserve the shuffle chain. Unchanged compressed and encrypted OS source chunks can still be reused. Incompatible with `--check`, `--debug`, `--dat-repack`, `--no-angou`, `--no-lzss`, `--set-shuffle`, `--test-shuffle`, `--csv`, `--gei`, and global `--const-profile`. |
| `--test-shuffle [seed0]` | Search up to `2^31` candidate seeds from `seed0` (default `0`, or `--set-shuffle` value if `seed0` is omitted) capped at `0xFFFFFFFF` (32-bit seeds differing only in the top bit yield identical shuffles) to find a continuous seed chain matching string order across all reference `.dat` files in `<test_dir>` (matched by fixed path case policy per [Section 2](#path-case-policy-write-safety-and-lock-directories)). Takes three positional paths `<input_dir> <output_pck\|output_dir> <test_dir>`; publishes neither PCK nor CSV if no chain matches. Incompatible with `--check`, `--tmp`, `--gei`, `--dat-repack`. |
| `--csv <seed_csv>` | With `--test-shuffle`, write per-object seed results alongside the linked `.pck` (`object,initial_seed,initial_seed_hex,final_seed,final_seed_hex,matched`; whitespace in path is preserved; directory target writes `test_shuffle_seeds.csv`). Incompatible with `--tmp`. |
| `--gei` | Compile only `Gameexe.ini` to `<output_dir>/Gameexe.dat`. Warns and skips if given a directory lacking `Gameexe.ini`. In regular builds `Gameexe.ini` is also optional (missing skips; empty warns and still compiles). Incompatible with `--check`, `--tmp`, `--test-shuffle`, `--dat-repack`, `--no-os`, `--no-lzss`, `--serial`, `--max-workers`, `--set-shuffle`. |

#### Statistics and Notes

- **Compiling Stats**: Prints stage timings (compilation and compression stages may overlap), `inc_files`, `scene_files` (total), and `compiled_scene_files` (actually rebuilt), plus preprocessing, statement, expression, string, macro-usage, read-flag, and binary-size stats for full builds, and an `暗号.dat` summary when used.
- Profiles `6`, `7`, `15`, and `18` store scene strings in source order by default. Other profiles shuffle them with a default seed of `1`. Using `--serial` alone preserves the profile setting. Both `--set-shuffle` and `--test-shuffle` explicitly enable shuffling. The `--string-xor-multiplier` option controls string XOR independently.
- **To reproduce a `--test-shuffle` result**, pass the matching `seed` printed on success to `--set-shuffle`. With `--csv`, the first data row also records this value as `initial_seed`.
- **Scene-name casing**: Runtime `.pck` scene-name tables follow the official compiler in folding ASCII letters only, preserving non-ASCII characters (such as fullwidth `ＥＤ`); embedded OS filenames preserve original spelling.

#### Examples

```bash
# Recompile an output_... directory extracted with -x
siglus-ssu -c translation_work/output_20260101_120000_000000000 translated.pck

# Incremental compile with explicit charset
siglus-ssu -c --charset utf-8 --tmp build_cache src_dir Scene.pck

# Check syntax, types, and global command linking
siglus-ssu -c --check src_dir

# Repack edited .dat files or compile Gameexe.ini only
siglus-ssu -c --dat-repack dat_dir repacked.pck
siglus-ssu -c --gei src_dir out_dir/

# Search a continuous shuffle seed chain and export CSV
siglus-ssu -c --test-shuffle 12345 --csv seeds.csv src_dir out_dir/ original_dats/
```

---

### 5.2 Extract, Disassemble, and Decompile Mode (`-x` / `--extract`)

Extracts `.pck` archives, generates `.dat.txt` disassembly listings, decompiles complete Siglus `.pck` archives into `.ss` and `__decompiled.inc`, or restores `Gameexe.ini` from `Gameexe.dat`.

#### Syntax

```bash
siglus-ssu -x [--disam] [--decompile] <input_pck> [output_dir] [--angou VALUE]
siglus-ssu -x --disam <input_dir> [output_dir] [--angou VALUE]
siglus-ssu -x --gei <Gameexe.dat|input_dir> [output_dir] [--angou VALUE]
```

#### Parameters and Behavior

| Parameter / Option | Description |
| :--- | :--- |
| `<input_pck>` | Scene `.pck` or FlixEngine resource `.pck` (Flix resource containers do not support `--disam` / `--decompile`). Decrypting Siglus scene `.dat` entries requires a valid key when encrypted. |
| `<input_dir>` | With `--disam`, scans immediate `.dat` files (skipping non-scene `.dat`); with `--gei`, locates `Gameexe.dat` using fixed case mapping (see [Section 2](#path-case-policy-write-safety-and-lock-directories)). |
| `[output_dir]` | Base output directory; defaults to the input file's directory (or the input directory itself). |
| `--disam` | Also writes `<scene>.dat.txt` (UTF-8 CRLF) containing header, section offsets, `pack_context`, un-XORed `str_list`, `namae_list`, `read_flag_list`, labels, `uncovered_bytes`, and full bytecode disassembly. Incompatible with `--gei`. |
| `--decompile` | Accepts complete scene `.pck` files, including those from FlixEngine. Standalone `.dat` files, directories and FlixEngine resource archives are unsupported. Reconstructs `<scene>.ss` and shared `__decompiled.inc` under `<extract_dir>/decompiled/` from bytecode and package metadata. Both files use UTF-8 with a BOM and CRLF line endings so the compiler can identify their encoding. Embedded source text is unnecessary, though the OS section may supply a key. Decompilation fails if disassembly is incomplete or a scene string contains `U+0000` (NUL), `U+000D` (CR), or `U+001A` (DOS end of file). Speaker names appear in `【】` with quotes when needed (e.g. `【"Alice"】`). Combine with `--disam` to also emit `.dat.txt`. |
| `--gei` | Restores `Gameexe.dat` as `Gameexe.ini` using UTF-8 with a BOM and CRLF line endings. Existing files are preserved by choosing the next available name (`Gameexe_1.ini`, `Gameexe_2.ini`, etc.). |
| `--angou VALUE` | Specify [decryption key source](#3-encryption-keys-and---angou); explicit key files participate in case collision checks against other selected inputs. |

- **Recompiling decompiled scripts**  `--decompile` preserves full-width spaces in global and scene-local property names. To retain unused strings, the generated source may include a string expression in brackets after a command's return type or string arguments after a property name, as in `a("memo")[1]`. These strings are never evaluated at runtime. Removing them changes the string pool and produces a difference in `--payload` comparisons.
- When local command IDs differ from definition order or calls require different parameters from the implementation, `--decompile` writes scene-local `#command` declarations in ID order. It infers parameter types from calls and uses the implementation's parameters for commands with no calls.
- **Timestamped directory and collisions**: Extracting a `.pck` always creates a new `output_YYYYMMDD_HHMMSS_nnnnnnnnn` subdirectory under `output_dir` and prints its path. Files with the same name get a numeric suffix, and filenames unrepresentable on the target filesystem are reported. You can edit the extracted OS sources and pass that folder directly to `-c`.
- **When decryption fails**: If no valid key decrypts the scenes, extraction still saves any embedded original sources and writes encrypted scenes as `<scene>.enc`—returning `0` normally, or `1` after saving available files if `--disam` or `--decompile` was requested.

#### Examples

```bash
# Extract Scene.pck and embedded sources
siglus-ssu -x Scene.pck translation_work/ --angou SiglusEngine.exe

# Disassemble all .dat scenes in a directory
siglus-ssu -x --disam scene_dir/

# Restore Gameexe.ini
siglus-ssu -x --gei Gameexe.dat output_dir/ --angou SiglusEngine.exe

# Decompile under profile 0, rebuild, and verify semantic payload parity
siglus-ssu --const-profile 0 -x --decompile Scene.pck translation_work/
siglus-ssu --const-profile 0 -c translation_work/output_.../decompiled rebuilt.pck
siglus-ssu --const-profile 0 -a --payload Scene.pck rebuilt.pck
```

---

### 5.3 Analyze and Compare Mode (`-a` / `--analyze`)

Inspects or compares `.pck`, `.dat`, `.gan`, `.sav`, `.cgm`, `.tcr`, key sources, and `Gameexe.dat`, counts dialogue units, and exports unread-flag reports.

#### Syntax

```bash
siglus-ssu -a [--disam] <input_file> [input_file_2] [--angou VALUE]
siglus-ssu -a --payload <input_1.pck> <input_2.pck> [--angou VALUE]
siglus-ssu -a --payload [--disam] <input_1.dat> <input_2.dat> [--angou VALUE]
siglus-ssu -a [--readall|--apply] <input_file.sav>
siglus-ssu -a --read-flags <read.sav> [Scene.pck] [--report-json FILE] [--angou VALUE]
siglus-ssu -a --word <input_pck> [output_csv] [--angou VALUE]
siglus-ssu -a --angou <path|angou=text|key=bytes>
siglus-ssu -a --gei <Gameexe.dat> [Gameexe.dat_2] [--angou VALUE]
```

#### General Rules

- Two-file `-a` returns `2` if either input is a FlixEngine resource `.pck`, including when `--payload` is set. Use `-a` with one file to inspect the archive.
- For other inputs, `-a` compares files of the same type structurally and analyzes files of different types separately.
- Scene `.pck` comparisons list changes to the global property and command tables, including name indexes and names, even without `--payload`. For embedded sources, the comparison uses the decoded file contents. `SIZE1` and `SIZE2` show the bytes each section occupies in its archive, including both `START` and `LAST`.
- Any per-file failure returns a nonzero exit code. Both analysis and comparison return `1` for truncated `.tcr` files or nonzero curve offsets pointing into the file header. Both operations strip trailing NUL bytes from G00 asset names in `.gan` files. Structural comparison of `.gan`, `.cgm`, or `.tcr` fails if either input cannot be parsed completely.
- `--readall`, `--apply`, `--read-flags`, and `--word` are standalone sub-operations and cannot be combined with each other or with comparison modifiers.
- For scene `.pck` files, `-a` adds an `ID` column when it finds `// #SCENE_SCRIPT_ID = NNNN` on the first line of an embedded `.ss` file. It reads UTF-8, CP932, and BOM-marked UTF-16/UTF-32. Each compiled scene uses the ID of the source named by appending `.ss` to the full scene name. For example, the scene `main.ss` takes its ID from `main.ss.ss`. Comparisons take ID differences into account.
- Inspecting `config.sav` or `global.sav` exports a single-line escaped text dump `<stem>.txt` in the same directory if not already present (existing files are preserved).
- If a string in `M` or `global_namae` extends past the end of its array, `--readall` and `--apply` report an error and leave `global.sav` unchanged. When comparing these arrays, `None` means the entry is missing and `""` means it contains an empty string.
- When inspecting a local save, `-a` returns `1` if it cannot decompress or parse a nonempty payload. When comparing two local saves, `-a` compares header fields and lists each changed flag by zero-based index with its old and new values. Each changed flag counts once in `diff_fields`.

#### Mode-Specific Options

| Option | Description |
| :--- | :--- |
| `--disam` | Write `<scene>.dat.txt` next to each analyzed `.dat`; valid only for 1 or 2 scene `.dat` inputs. |
| `--payload` | Compare the normalized runtime payloads of two scene `.pck` files or two `.dat` files. This can be CPU-intensive. The tool processes `.pck` scenes in parallel. |
| `--word` | Count dialogue units for every `.dat` and embedded `.ss` inside a `.pck` using fixed Unicode ranges and write UTF-8-BOM CRLF CSV (default `<pck_stem>.word.csv`; columns: `type,path,status,dialogue_lines,dialogue_count,error`). Must not overwrite the input PCK or key file. |
| `--readall` | Unlock all read flags in `read.sav` in-place, or unlock engine-managed `cg_table`, `bgm_table`, and `chrkoe[*].look_flag` in `global.sav` (does not unlock Steam achievements or unrelated general global flag arrays). Creates a non-overwriting `.bak` backup first. |
| `--apply` | Read same-directory `<stem>.txt` (e.g., `global.txt` for `global.sav`, supporting UTF-8 with or without BOM or CP932) and apply edits back to `global.sav` with a non-overwriting `.bak` backup. Supports `G[n]`, `Z[n]`, `cg_table[n]`, `bgm_table[n]`, and `chrkoe[n].look_flag` (`true`/`false` or integer); ignores other fields; aborts before writing if conflicting values appear for the same entry. |
| `--read-flags` | Export unread flags from `read.sav` to UTF-8 JSON (default `<save_stem>.flags.json`) without modifying the save. Optionally pass `Scene.pck` to validate scene names and flag counts and map each flag to its original 1-based `.ss` source line; `--angou` is accepted only when a PCK is provided. |
| `--report-json FILE` | Custom JSON report path for `--read-flags` (`--report-json=FILE` also accepted); creates missing parent directories and refuses to overwrite the save, PCK, or key file. |
| `--angou VALUE` | Key source for `.pck`, `.dat`, `Gameexe.dat`, `--word`, or `--read-flags` with PCK, or run `-a --angou VALUE` alone to print the 16-byte key in `key.txt` format. |
| `--gei` | Inspect one `Gameexe.dat` or compare two. Comparison normalizes line endings (CRLF/LF/CR) outside quotes and preserves non-ASCII characters in keys and values. It groups `#BGM.N` definitions by numeric ID and compares all definitions for each ID in order, preserving the original key spelling. Compatible only with `--angou`. |

#### `--payload` Comparison Results

Payload comparison checks normalized bytecode and operands, labels, properties, the **entire string pool (including unused strings)**, read flags, package command/property routing, and identifier names, while ignoring physical string storage order, trailing zero z-label slots, and debug-only `namae_list` differences. Invalid jump targets/labels, negative argument counts, and bytecode after `CD_EOF` are flagged `INCOMPLETE`.

| `.pck` Column `PAYLOAD` | `.dat` Output | Meaning |
| :--- | :--- | :--- |
| `same` | `identical` | Normalized semantic payload matches identically. |
| `text_only` | `text_only` | Bytecode structure matches; only string contents differ (note: changing asset or scene names can still alter runtime behavior). |
| `real_diff` | `real_diff` | Structural or bytecode differences exist beyond strings. |
| `-` | `unavailable` | Scene is missing or undecodable on one side. |
| `INCOMPLETE` | `INCOMPLETE` | Disassembly or structural validation failed (even if raw bytes match). |

> Whole-package semantic equivalence requires no added/removed scenes and no `text_only`, `real_diff`, unavailable, or `INCOMPLETE` entries. Header and embedded-source diffs are reported separately; scenes verified identical are omitted from the `.pck` scene diff table, whose summary counts only listed rows. **Note**: ordinary differences do not fail the command, so exit code `0` alone does not guarantee equivalence; `INCOMPLETE` or corrupted declared embedded sources return `1`.

#### `--read-flags` JSON Report Format

The report contains `savePath`, `pckPath` (`null` when omitted), `summary`, and `scenes`. Each `unreadFlags` item has `index` and `line` (1-based original `.ss` source line when matched, not decompiled position; `null` otherwise). Scenes never recorded in `read.sav` are all-unread in-game and do not appear in the report; all saved entries are preserved, including repeated names. Each entry reports its own unread flags.

| `status` Value | Meaning and Exit Behavior |
| :--- | :--- |
| `notChecked` | No PCK supplied; indices and counts unchecked. |
| `matched` | Scene name and flag count match the PCK. |
| `ignored` | Saved scene does not exist in the PCK (ignored by the engine; non-fatal). |
| `countMismatch` | Flag count differs from the PCK (engine ignores saved flags; writes report and returns `1`). |
| `sceneUnavailable` | Corresponding PCK scene or flag table could not be decoded (writes report and returns `1`). |

#### `-a --word` Counting Rules and Statuses

Dialogue units are counted from fixed built-in Unicode code-point ranges rather than natural-language tokenization:

- **Per-character units**: Han characters, Hiragana, Katakana, Bopomofo, and iteration marks (such as `々`) count `1` each; a halfwidth Katakana base character followed by a halfwidth voiced/semi-voiced mark counts as `1`.
- **Word/number runs**: **Hangul**, other non-East-Asian letters, and decimal digits count `1` per contiguous run. In-word apostrophes, hyphens, and underscores join the same word run; `.`, `,`, `/`, `:`, and their fullwidth equivalents between decimal digits join a single number run.
- **Ignored characters**: Punctuation, whitespace, combining marks, emoji, keycap sequences (`[0-9#*]` + optional `U+FE0F` + `U+20E3`), etc. are excluded.
- **`print` expressions** support string concatenation (`+`) and repetition (`*`). The repeat count can use integer literals, unary signs, addition, subtraction, and multiplication. Each expression can expand to at most 1,048,576 Unicode code points. The counter skips oversized expressions and keeps other known dialogue. An integer `print(...)` counts as `1` unit regardless of its value.
- **User-defined dialogue commands** count once per statically identifiable call site. Both fixed text and text derived from arguments count toward the calling scene. Nested forwarding counts the output only once. If a command contains a loop, or runtime values decide which text it outputs, each text output in it counts once, across all branches and loop bodies except branches ruled out by constant arguments of the call. A command started by name through a string, such as `set_button_call("name")`, counts once in the scene that defines it unless a counted command or call already outputs any of its text. Any string equal to the command name (ASCII case-insensitive) is treated as such a start; for a scene-local command, only strings in the same scene are. Commands proven to have no callers or to output only empty strings count as `0`. A command that has an `intref` or `strref` parameter, or contains a `gosub` target, is not counted per call: its text counts once in the scene that defines it.
- **Incomplete counts** carry the status `partial`. The counter skips unresolved content and recognizable runtime name placeholders such as `％Ａ０`, retaining the surrounding fixed text. Failed or unavailable rows have blank numeric fields (`N/A` in the terminal). If any row is partial, failed, or unavailable, the command writes the available results and returns `1`.
- **Embedded sources** stop at DOS EOF. A missing OS section gives `ss_status=not_embedded` and a return code of `0` if all `.dat` counts succeed. A declared but unreadable or corrupt OS section gives `ss_status=unavailable` and a return code of `1`.

#### Examples

```bash
siglus-ssu -a Scene.pck
siglus-ssu -a --payload original.pck rebuilt.pck --angou SiglusEngine.exe
siglus-ssu -a --word Scene.pck counts.csv --angou 暗号.dat
siglus-ssu -a --read-flags savedata/read.sav Scene.pck --report-json unread.json
siglus-ssu -a --readall savedata/read.sav
siglus-ssu -a savedata/global.sav
siglus-ssu -a --apply savedata/global.sav
siglus-ssu -a --angou "angou=literal_angou_string"
siglus-ssu -a --gei Gameexe_jp.dat Gameexe_zh.dat --angou SiglusEngine.exe
```

---

### 5.4 Language Server Mode (`-lsp`)

Stdio JSON-RPC 2.0 language server for SiglusSceneScript, providing compiler-backed analysis and editing support for `.ss` and `.inc` files. Launch with the same global `--const-profile` used for compilation.

#### Syntax

```bash
siglus-ssu [--const-profile N] -lsp [--serial] [--read-sav <read.sav>]
```

#### Options and Cache Directory

- `--serial`: Analyze workspace scenes one at a time instead of in parallel. Index cache checks may still read files with several threads.
- `--read-sav <read.sav>`: Expose read status in hover tooltips and enable `siglus/readFlags`, `siglus/setReadFlag`, and `siglus/setReadFlags` requests (starts cleanly even if the save file does not exist yet).
- **Index cache directory**: Set `SIGLUS_SSU_LSP_CACHE_DIR` to override the directory. Incompatible caches rebuild automatically. When saving a new index, the server deletes only SQLite indexes whose metadata identifies them as its own and that have been unused for more than 30 days. Default fallback order:
  - Windows: `%LOCALAPPDATA%\siglus_ssu\lsp-index` → `%APPDATA%\siglus_ssu\lsp-index`;
  - Other platforms (or when Windows env vars are empty): `$XDG_CACHE_HOME/siglus_ssu/lsp-index` → `~/.cache/siglus_ssu/lsp-index`.

#### Supported LSP Capabilities

- The initialization response reports the resolved `--const-profile` number in `capabilities.experimental.siglusConstProfile`, or `null` when the server uses its default.
- Completion and hover use the active profile’s built-in command signatures. They show the positional parameter list with the lowest ID and skip the named parameter list. When aliases share a command code, hover shows the signature for the name used in the source.
- **Position encoding negotiation**: `utf-8`, `utf-16`, `utf-32`.
- **Document and workspace sync**: Full text sync (`didOpen`/`didChange`/`didSave`/`didClose`, including unsaved buffers and sibling `.inc` files) and `workspace/didChangeWatchedFiles`. When the client supports dynamic registration, the server asks it to watch `.ss` and `.inc` files. External changes leave open editor buffers intact.
- **Push and pull diagnostics**: `textDocument/publishDiagnostics` and `textDocument/diagnostic`, checking linking across sibling `.ss` and `.inc` files and refreshing or reusing cached workspace diagnostics on open/save/close and unsaved edits.
- **Completion (`.`, `#`, `@`) and Document Symbols**. Completion preserves leading zeros in Z labels. Command parameters become visible at the start of the body and local `property` names at their declaration. Finishing any command, including a nested one, clears the call scope. For macro-generated declarations and braces, completion uses the call site.
- **Hover, Go to Definition, and Find References**. Navigation covers scene-local `#property` and `#command` declarations inside `#inc_start` / `#inc_end`. When a name in a macro body resolves to different symbols across expansions, Go to Definition and Find References combine the results and remove duplicate locations.
- **`prepareRename` and `rename`**. Rename supports these scene-local declarations and requires all sibling `.ss` and `.inc` files, including unsaved buffers, to compile and link successfully. The server rejects ambiguous bindings and edits that would change literals or syntax after macro expansion or alter other symbol bindings. The first DOS EOF (`U+001A`) ends source analysis. Text after it cannot select a symbol for renaming, and a new name cannot contain `U+001A`.
- **Full Semantic Tokens**. Supported token types are `keyword`, `function`, `variable`, `parameter`, `macro`, `type`, `string`, `dialogue`, `element`, and `speakerName`. The modifiers are `declaration` and `unused`. Checks with `#ifdef` and `#elseifdef` count as references to visible macros, global properties and global commands. A checked macro counts as used. The server requests a semantic token refresh when a change can affect highlighting in another open document and the client supports refresh requests.
- **Progress and cancellation**: `workDoneProgress` and `$/cancelRequest`.

#### Experimental Read-Flag Protocol (`experimental.siglusReadFlags` v1)

- **Range mapping**: Flag indices start at `0` per scene; ranges point precisely to the text, call, or macro call site generating each flag, and multiple flags may share one source range.
- **`siglus/readFlags`**: Takes `textDocument.uri`; optionally accepts `mappingId` and `saveRevision` for incremental updates (returns only a Base64-encoded `states` byte array—1 byte per flag—when mapping is unchanged and save changed, omits ranges and `states` when neither changed, or forces disk re-read with `verifySave: true`). `status` values: `notConfigured`, `unsupportedDocument`, `documentUnavailable`, `saveUnavailable`, `analysisError`, `missingScene`, `countMismatch`, `matched`. If multiple entries match the scene name after ASCII case folding, the server returns `saveUnavailable` for that scene and refuses to change its flags.
- **`siglus/setReadFlag` and `siglus/setReadFlags`** accept an open document’s `{ uri, version }`, `mappingId`, boolean `read`, and `index` or a nonempty `indices` array. The server checks the source mapping, deduplicates indices and checks `read.sav` again before the atomic write. It returns `readCount`, `unreadCount`, `previousRevision` and `saveRevision` on success, `sourceChanged` for stale source or mapping, and `writeFailed` on write errors.
- When `experimental.siglusReadFlags.checkSaveRevision` is true, either write request can include the `saveRevision` string from `siglus/readFlags`. If the source mapping and flag count still match but the reloaded save has a different revision, the server returns `saveChanged`. Omitting `saveRevision` skips this comparison. In either case, if the final check before replacement detects a change since the reload, the server returns `writeFailed`. Neither conflict overwrites the save.

#### Client Configuration Example

```json
{
  "command": "siglus-ssu",
  "args": ["--const-profile", "0", "-lsp", "--read-sav", "savedata/read.sav"]
}
```

---

### 5.5 Database Mode (`-d` / `--db`)

Extracts, inspects/compares, and compiles SiglusEngine `.dbs` data tables.

#### Syntax

```bash
siglus-ssu -d --x <input_dir|input_file.dbs> <output_dir>
siglus-ssu -d --a <input_file.dbs> [input_file_2.dbs]
siglus-ssu -d --c [--type N] [--set-shuffle SEED] <input_csv|input_dir> <output_dbs|output_dir>
siglus-ssu -d --c [--type N] [--set-shuffle SEED] --test-shuffle [skip0] <expected.dbs> <input_csv> <output_dbs|output_dir>
```

#### Parameters and Behavior

| Parameter / Option | Description |
| :--- | :--- |
| `--x` | Recursively export `.dbs` tables to CSV while preserving subdirectories; skips existing `.csv` files. |
| `--a` | Inspect one `.dbs` or compare two files. A comparison counts each row call number and each pair of column call number and data type, including duplicates. If the headers match in order, it compares up to `2,000,000` cells using decoded string values, prints the first `20` differences and reports when it reaches a limit. |
| `--c` | Compile CSV to `.dbs` (directories recurse and preserve hierarchy). Existing directories are treated as directories even if their name ends in `.dbs`; for single-CSV builds, pass a path ending in `.dbs` to name the exact output file. Batch builds reject `name.csv` vs. `name.dbs.csv` output collisions (including after case folding) upfront. |
| `--type N` | Set output string encoding type (`0`–`2147483647`): `0` = CP932; non-zero (`1` default for normal create) = UTF-16LE. With `--test-shuffle` and omitted `--type`, defaults to the reference `.dbs` type. |
| `--set-shuffle SEED` | Set MSVCRand seed (decimal or hex, default `1`) for trailing padding bytes. |
| `--test-shuffle [skip0]` | Single-file builds only. Tries up to `16,777,216` MSVCRand skips starting at `skip0` (default `0`) to match `<expected.dbs>` trailing padding bytes. Also supports older files ending in an empty LZSS control group. **Writes output only on a byte-identical match** and protects the reference file. |

Analysis, comparison and export reject out-of-range string offsets, misaligned UTF-16LE offsets and strings without a NUL terminator in the string pool. Export leaves no partial CSV for a rejected table.

#### CSV Format Specification

Exports use **UTF-8 with BOM + CRLF** for Excel. Compilation accepts UTF-8 with or without a BOM. Keep both header rows and the IDs in the first column.

- The `#DATANO` header lists the column call numbers.
- The `#DATATYPE` header specifies the column types (`S` for strings, `V` for signed 32-bit integers). The compiler reads the decimal prefix of a `V` cell as described below and uses `0` if the prefix is missing. Values outside `-2147483648` to `2147483647` stop compilation with the record’s starting line and column number.
- The compiler reads a leading signed decimal integer after optional whitespace as the call number. It skips rows or columns without a numeric prefix, so these can contain comments. Data rows start after `#DATATYPE`.
- Data rows begin with the row call number, followed by values in header order. All row and column call numbers must fit in **signed 32-bit integers**. When compiling a table, its offsets and total size before padding must also fit in signed 32 bits.
- Standard CSV quoting applies: double quotes escape as `""`, backslashes remain literal, and literal newlines/tabs go inside quoted cells. Malformed CSV, extra columns, unencodable characters, or strings containing `U+0000` fail compilation with record start line and column coordinates.

#### Examples

```bash
siglus-ssu -d --x dbs_dir/ csv_out/
siglus-ssu -d --c gamedb.dbs.csv translated.dbs
siglus-ssu -d --a original.dbs translated.dbs
siglus-ssu -d --c --test-shuffle 0 original.dbs original.dbs.csv exact.dbs
```

---

### 5.6 Voice Collection Mode (`-k` / `--koe`)

Performs static control-flow/data-flow analysis over compiled scenes to match `z%04d.ovk` entries, organize `.ogg` clips by speaker, and emit `koe_master.csv`, or extracts a single global KOE ID directly.

#### Syntax

```bash
siglus-ssu -k [--stats-only] <scene_input> <voice_dir> <output_dir> [--angou VALUE]
siglus-ssu -k [--stats-only] --single KOE_NO <voice_dir> <output_dir>
```

#### Parameters and Rules

| Parameter / Option | Description |
| :--- | :--- |
| `<scene_input>` | `Scene.pck`, single `.dat`, or a `.dat` directory scanned recursively (omitted with `--single`). |
| `<voice_dir>` | A single `z%04d.ovk` file or a directory scanned **without recursion** for matching files. The `z` prefix is case-insensitive and scene numbers are padded to at least four digits. An entry number outside `0`–`99999` stops indexing. For duplicate numbers in one archive, the first row wins. |
| `<output_dir>` | Output directory. |
| `--stats-only` | Measure durations from the input OVK archives without reading or writing `.ogg` files in the output directory. Print the summary and write `koe_master.csv`, or print only the summary with `--single`. |
| `--single KOE_NO` / `--single=KOE_NO` | Extract one non-negative integer voice ID directly as `<output_dir>/KOE(%09d).ogg` without speaker subdirectories or CSV; returns `1` if missing; incompatible with `--angou`. |
| `--angou VALUE` | Key source for encrypted scene inputs (incompatible with `--single`). |

#### Output Layout and `koe_master.csv`

```text
<output_dir>/
  koe_master.csv
  <SpeakerName or %EMPTY>/KOE(000000001).ogg
  unreferenced/KOE(000000002).ogg
```

- **Speaker directory assignment**: A `koe_no` is assigned to a speaker folder only when script evidence identifies a single consistent speaker name (unsafe path characters are percent-escaped while CSV retains verbatim text and writes unpaired surrogates as `\udXXX`; case-only differences follow the target filesystem). Unknown or conflicting names go to `%EMPTY/`; unreferenced entries go to `unreferenced/`. `Scene unresolved` in the summary counts voice calls for which at least one possible voice number could not be determined, so `unreferenced/` can contain voices that the script does play. Summary total duration sums only referenced entries (`Duration failed` is counted when probing fails without blocking CSV output); scene-scan or OVK-index errors abort CSV writing; CSV output cannot overwrite key files. Unpaired surrogates in the text produce a warning and usually mean that `--const-profile` or `--string-xor-multiplier` is wrong.
- **CSV columns** (sorted by global `koe_no`):
  - `koe_no`: `scene_no * 100000 + entry_no`
  - `character`: Resolved speaker name (blank if none)
  - `text`: Dialogue string from compiled script (preserving script quotes; blank if no static local text)
  - `duration_sec`: Audio duration in seconds (blank if unavailable)
  - `callsite`: Semicolon-separated `filename:line` or `Scene.pck!scene.dat:line`
- **Static tracking**: Tracks message windows, sub-messages, `next_msg()`, `multi_msg()`, `msgbk.go_next_msg()`, `msgbk.insert_msg()`, `pp()`, `clear()`, auto-backlog entries, stage/window switches, and user-defined speaker/dialogue wrapper commands (including string operations and scalar helper returns), while folding formatting-only branches and visiting unreachable message blocks. Runtime-sourced lines (such as `.dbs`) retain resolved `koe_no` and `callsite`; distinct `(character, text)` pairs for the same `koe_no` produce separate deduplicated rows.

#### Examples

```bash
siglus-ssu -k Scene.pck voice/ voice_out/ --angou SiglusEngine.exe
siglus-ssu -k --stats-only scene_dir/ voice/ voice_out/
siglus-ssu -k --single 123456789 voice/ voice_out/
```

---

### 5.7 Text Mapping Mode (`-m` / `--textmap`)

Exports compiled scene `.dat` string tables to `.dat.csv` and applies edited replacements back in place. **Never modifies `.ss` sources**.

#### Syntax

```bash
siglus-ssu -m <path_to_dat|path_to_dir> [--angou VALUE]
siglus-ssu -m --apply <path_to_dat|path_to_dir> [--angou VALUE]
```

#### Workflow and Rules

- **Directory recursion and key lookup**: Directory inputs recurse through all `.dat` files (skipping config/key files); if top-level keys fail on a nested `.dat`, key discovery retries from that file's directory. Batch runs continue past per-file errors and return `1` if any file failed.
- **Export (without `--apply`)**: Writes `<scene>.dat.csv` (UTF-8-BOM) next to each `.dat` (**preserves existing `.dat.csv` files without overwriting**).
  - If disassembly is incomplete or the read flags disagree with the scene metadata, the tool retries with the `.inc` files in the same directory as the `.dat`. If the scene still cannot be decoded consistently, the tool skips its CSV and returns `1` after processing the remaining files.
  - Columns: `index` (0-based string index, parsed using the project's fixed Unicode decimal ranges), `kind` (`1`=dialogue, `2`=speaker name, `3`=other text), `original`, `replacement` (initially copied from `original`). Empty strings are omitted.
  - Escaping: `\\`, `\n`, `\r`, `\t`, plus `\uD800`–`\uDFFF` for lone UTF-16 surrogates so spreadsheet tools can edit safely. On import, an escaped high surrogate immediately followed by an escaped low surrogate represents one Unicode character.
- **Apply (`--apply`)**: Atomically updates the `.dat` while preserving its LZSS compression and encryption (simple XOR / `exe_el`; back up files beforehand). CSV requires `index`, `original`, and `replacement` columns; out-of-range/duplicate indices or mismatches against current `.dat` `original` text (unless already equal to `replacement`) leave the `.dat` untouched and return `1`.

#### Examples

```bash
siglus-ssu -m extracted/chapter1.dat
siglus-ssu -m --apply extracted/chapter1.dat
```

---

### 5.8 Image Mode (`-g` / `--g00`)

Inspects, extracts, merges, creates, and updates `.g00` image files. Requires `pillow` (see [Section 1](#optional-dependencies-and-external-tools)) for everything except `-g --a` inspection and Type 3 JPEG extraction without `--trim`.

Type 0 requires positive dimensions and exactly four decoded bytes per pixel. If the LZSS32 header declares a different size, inspection, extraction, merging and reference updates fail. A failed update leaves the reference file intact.

When extracting Type 0 and Type 2 without `--trim`, the encoder writes the stored pixels as uncompressed RGBA data in the PNG and compresses long gaps between Type 2 tiles. This preserves all color and alpha values. The combined PNG size can be close to the G00 payload size before LZSS compression. Headers, overlapping tiles and cuts that share data can affect the size. If Rust encoding is unavailable or fails, Python uses the same method.

#### Supported Types

| Type | Description | Extracted Output | Create / Update Support |
| :--- | :--- | :--- | :--- |
| Type 0 | 32-bit opaque BGRA (forces alpha=255 and warns if transparent pixels are supplied) | `.png` | Supports create and update (PNG default) |
| Type 1 | Paletted indexed image (up to 256 colors) | `.png` | Supports `--refer` update only (pixels must exist in base palette); create unsupported |
| Type 2 | Multi-cut tiled BGRA with alpha and center offsets | `.png` for 1 cut, `_cutNNN.png` for multiple; emits `.type2.json` when `--trim` is off | Supports `--type 2` create and multi-cut `--refer` update |
| Type 3 | XOR-obfuscated JPEG | `.jpeg` | Supports create and update (JPG/JPEG default) |

#### Syntax

```bash
siglus-ssu -g --a <input_g00>
siglus-ssu -g --x [--trim] <input_g00|input_dir> <output_dir>
siglus-ssu -g --m [--trim] <input_g00[:cutNNN]> <input_g00[:cutNNN]> [...] [--o <output_dir>]
siglus-ssu -g --c [--type N] [--refer <ref_g00|ref_dir>] <input_png|input_jpeg|input_layout|input_dir> [output_g00|output_dir]
```

#### Parameters and Rules

- **`--x`** extracts a single file or the `.g00` files directly in a directory. Existing PNG, JPEG and JSON files are preserved. When creating a missing `.type2.json` layout for Type 2, the tool decodes any reused PNGs and checks their dimensions against the cut canvases. A damaged or incorrectly sized PNG prevents layout creation. `--trim` crops transparent or top-left background borders, including on Type 3 JPEGs, and suppresses layout output. Without `--trim`, Type 3 extraction checks the main JPEG markers and writes the original JPEG bytes.
  - Each `[*]` line shows which input a worker has picked up. Workers can decode files in parallel while writing one output at a time. The `Done` summary appears after all pending writes finish.
  - Extraction stages each file in the output directory and lets the OS schedule disk writes. A power loss can leave recent outputs missing or incomplete. Delete any damaged files before extracting again.
- **`--m`** aligns two or more `.g00` layers by `center` and alpha-composites them into `<layer1>+<layer2>+....png`. Only Type 2 layers accept `:cutNNN`, as in `sprite.g00:cut002`. `--o` (`-o`, `--output`, `--output-dir`) defaults to the current directory. `--trim` crops transparent or background borders from the result.
- **`--c` (Create and Reference Update)**:
  - `--type N` (`--t N`): Selects output type (`0`, `2`, `3`) on create, or verifies the reference type on `--refer` update.
  - **Creating files without `--refer`** defaults to Type 0 for PNG and Type 3 for JPEG. `--type 2` accepts a PNG, a JPEG or a `.json`/`.jsonc` layout. For a single image, the tool looks for a `.g00.json`, `.g00.jsonc`, `.type2.json`, `.type2.jsonc`, `.json` or `.jsonc` sidecar and builds one cut if none exists. Directory input is non-recursive. With `--type 2`, the tool processes layouts if present and images otherwise. Direct image inputs with a `_cut###` suffix are rejected. Output defaults to the input directory.
  - **Replacing existing files**: If the output argument names an existing file, the G00 data is written to that file whatever its extension is. The tool prints a warning before it replaces an existing file and then continues. `--m` also warns before replacing an existing PNG. Updating a reference in place prints no warning.
  - **Updating with `--refer <ref_g00|ref_dir>`** requires a reference directory for directory input. A single image accepts a reference file or directory. Directory lookup uses the [fixed case mapping](#path-case-policy-write-safety-and-lock-directories). Use `<basename>_cut###.png` to target a specific cut. Existing output directories are treated as directories even if their names end in `.g00`. Outputs must preserve input images and other targets' references. Omitting the output path updates the reference **in place**. For Type 3, the tool checks the main JPEG markers in the reference before comparing the JPEG bytes. A failed check leaves the reference intact. In-place updates skip rewriting when the pixels match for Types 0–2 or the JPEG bytes match for Type 3.

#### Type 2 Layout JSON / JSONC Specification

Untrimmed Type 2 extraction preserves original RGB values underneath alpha=0 pixels in `.png` for lossless round-trip editing. Layouts accept JSON or **JSONC** with `//` and `/* ... */` comments. **Trailing commas are rejected.** Integer fields accept JSON integers or strings parsed using the project's fixed decimal digit table. Floating-point numbers and booleans are rejected.

```json
{
  "type": 2,
  "canvas": { "width": 2048, "height": 2048 },
  "default_center": { "x": 1023, "y": 0 },
  "cuts": [
    {
      "index": 0,
      "source": "face/base.png",
      "canvas_rect": { "x": 0, "y": 0, "w": 2048, "h": 2048 }
    },
    null
  ]
}
```

- `type`: Optional; if present must be `2`.
- `canvas`: Required; accepts `{"width": w, "height": h}` or `[w, h]`.
- `defaults` (optional) and top-level `default_source` / `default_center`: `center` accepts `{"x": x, "y": y}` or `[x, y]` (default `(0, 0)`).
- In `cuts[]`, `null` marks an empty slot. Zero-based `index` values can expand the cut table by up to 65,536 slots beyond the length of `cuts[]`. Use explicit `null` entries for larger gaps. Each object can specify `index`, `source` (relative to the layout, with `/` or `\`), `center` (defaults to `default_center`), `source_rect` (aliases `crop` and `rect`, defaults to the whole image) and `canvas_rect` (alias `target_rect`, defaults to `source_rect`). If `source` is omitted, the tool uses the configured default source (`default_source` or `defaults.source`) or the image that selected the sidecar. Both rectangles must have the same size. Use `{"x","y","w","h"}`, `{"x0","y0","x1","y1"}` with inclusive endpoints, or `[x,y,w,h]`.

#### Examples

```bash
siglus-ssu -g --x sprite.g00 work/
siglus-ssu -g --m sprite.g00:cut005 overlay.g00 --o out/
siglus-ssu -g --c new_bg.png game_bg.g00
siglus-ssu -g --c new_bg.png game_bg.g00 --refer original_bg.g00
siglus-ssu -g --c --type 2 work/sprite.type2.json rebuilt/sprite.g00
```

---

### 5.9 Audio Mode (`-s` / `--sound`)

Handles `.nwa` (PCM/ADPCM → `.wav`), `.owp` (XOR Ogg → `.ogg`), `.ovk` (indexed `.ogg` archive), and `.ogg`, and includes an interactive terminal BGM loop player.

#### Syntax

```bash
siglus-ssu -s --x <input_dir|input_file> <output_dir> [--trim <Gameexe.dat|Gameexe.ini> [--angou VALUE]]
siglus-ssu -s --a <input_file.(nwa|ovk|owp)> [input_file_2.ovk]
siglus-ssu -s --c <input_ogg|input_dir> <output_dir>
siglus-ssu -s --play <input_file.(nwa|owp)|input_dir> [Gameexe.dat|Gameexe.ini] [--angou VALUE]
```

#### Parameters and Format Notes

- **`--x`**: Extracts `.nwa` (`pack_mod` -1 and 0..5, 16-bit mono/stereo PCM), `.owp`, and `.ovk`. Extensions follow fixed case mapping (see [Section 2](#path-case-policy-write-safety-and-lock-directories)); directory input **recurses** and preserves subdirectories; overwrites existing targets by default unless colliding with inputs or other outputs (failed decode/trim or truncated NWA preserves old target); OVK extraction validates the full archive before publishing and rolls back on failure.
- NWA extraction, trimming, and playback require a positive sample rate and whole PCM frames. If validation fails, the tool leaves any existing WAV file intact.
- **`--trim <Gameexe.dat|Gameexe.ini>`**: Trims matched `.nwa` / `.owp` files to their `repeat`–`end` loop span (requires `ffmpeg` for `.owp`, not `.nwa`; ignores `.ovk`; fails and preserves prior target if the loop range has no samples).
- **`--angou VALUE`**: Key source for an encrypted `Gameexe.dat`. Valid only with `--play` or with `--x --trim`.
- **`--a`**: Inspects one `.nwa`/`.ovk`/`.owp` or compares two `.ovk` archives. Entries are paired by entry number and occurrence (`OCC`, starting at 1 for each number). The comparison checks size, sample count, and SHA-256 of the decoded payload. It also compares global `KOE_NO` values when both filenames identify a scene. For a known scene, an entry number outside `0`–`99999` triggers a warning. The comparison continues with `-` in place of that entry’s `KOE_NO`.
- **`--c`**: Directory input **recurses** and preserves subdirectories. Both `.ovk`/`.owp` extract and build require valid Ogg streams:
  - **OVK extract naming**: Strictly ascending multi-entry archives emit `<basename>_<entry_no>.ogg`; single-entry, duplicate, or out-of-order archives emit `<basename>.ovk.<position>.<entry_no>.ogg` (`position` 1-based, e.g. `z0502.ovk.102.593.ogg`).
  - **OVK packing rules**: `<basename>.ovk.<position>.<entry_no>.ogg` builds a single-entry `.ovk` even from a single file (`position` unique per archive, preserving order and duplicate IDs); in directories, >=2 `<basename>_<N>.ogg` files group into `<basename>.ovk` (same `z`/`Z` scene number merges into lowercase `zNNNN.ovk`, requiring entry IDs `0`–`99999` and skipping the archive on overflow); remaining `.ogg` files encode individually as `.owp` (fixed XOR `0x39`).
  - **Chained Ogg**: OVK building and `--play` looping require matching sample rates across links (`--play` also requires matching codec, channels, and FLAC bit depth).

#### `#BGM.*` Parsing and Interactive `--play` Player

`--trim` and `--play` read `#BGM.N` loop definitions. Outside quotes, CRLF, LF and CR separate lines. Quoted strings preserve Unicode, whitespace and lone CRs, and support `\"` and `\\` escapes. Spaces and tabs are allowed around the dot in `#BGM.0` and after integer signs. The last definition for each ID wins. The filename field matches the audio filename without its extension using the [fixed case mapping](#path-case-policy-write-safety-and-lock-directories).

- `--play` is for official audio files and accepts only `.nwa` and `.owp`.
- **Directory playback** scans only the immediate children of the input directory. Each registration with a matching file gets its own playlist entry in ascending numeric ID order, with its own start, end and repeat points. The list shows the playlist position, `#BGM.N`, registration name and filename. When a filename stem exists in both formats, the player prefers NWA. Unregistered files are skipped with a diagnostic.
- **Single-file playback and `--trim`** select one registration for the specified file. Among registrations for that file, the lowest ID whose registration name matches the filename stem ignoring ASCII case wins. If none match by name, the lowest ID for the file wins.

Playback starts at `start` and jumps back to `repeat` at `end` (`-1` or a value beyond EOF means EOF). If you omit Gameexe, `--play` searches the parent of the audio directory for `Gameexe.dat` using the fixed case mapping. It then considers filenames in that directory starting with `Gameexe` and containing a dot, preferring `Gameexe.ini`, other `.ini` files and then other `.dat` files. Playback requires an interactive TTY, `ffplay` and `psutil`.

| Command | Description (ASCII only; track/view navigation commands require multi-track playlist; `N` is positive ASCII digits `0`–`9`) |
| :--- | :--- |
| `p` / `pause` / `toggle` | Pause or resume playback |
| `q` / `quit` / `exit` / `stop` / `s` | Stop and exit (`Ctrl+C` / `Ctrl+D` also exit) |
| `h` / `help` / `?` | Show help |
| `b` / `back` / `prev` / `previous` | Previous playlist track |
| `n` / `next` | Next playlist track |
| `play N` / `go N` / `goto N` / `jump N` | Jump to playlist position `N` (1-based, independent of the `#BGM` ID) |
| `l` / `list` / `playlist` | Center playlist view on current track |
| `u` / `d` | Page playlist view up / down |
| `gg` / `G` | Scroll to top / bottom of playlist (only `G` is case-sensitive) |

#### Examples

```bash
siglus-ssu -s --x voice/z0001.ovk ogg_out/
siglus-ssu -s --x bgm/ trimmed/ --trim Gameexe.dat --angou SiglusEngine.exe
siglus-ssu -s --c translated_ogg/ audio_out/
siglus-ssu -s --a old/z0001.ovk new/z0001.ovk
siglus-ssu -s --play bgm/
```

---

### 5.10 Video Mode (`-v` / `--video`)

Extracts all embedded Ogg streams verbatim (including audio tracks); creates `.omv` from the first Theora video stream without re-encoding. Both strictly validate missing, truncated, or CRC-invalid Ogg pages; existing targets prompt `y`/`yes` to confirm overwrite (refusal or locked target preserves the existing file and fails; source Theora changes during packaging also fail). The tool rejects outputs that would overwrite an input or the `--refer` file before prompting. Directory extraction preserves subdirectories and checks all paths for conflicts before writing. Declining an overwrite skips that file and continues the batch.

If the OMV header does not locate an Ogg start page, both analysis and extraction scan for the first valid start page and check its CRC. Extraction also validates the rest of the stream.

#### Syntax

```bash
siglus-ssu -v --x <input_dir|input_file.omv> <output_dir>
siglus-ssu -v --a <input_file.omv>
siglus-ssu -v --c <input_ogv> <output_omv|output_dir> [--refer ref.omv] [--mode N] [--flags SPEC]
```

#### Parameters and Pixel Layouts

| Option | Description |
| :--- | :--- |
| `--refer <ref.omv>` | Copy `mode` and per-frame `flags_hi24` ranges from the reference `.omv`. Explicit `--mode` and `--flags` override the corresponding values. The reference must have a nonempty frame table (TableB) whose entry count matches the header. `-v --a` reports a mismatch as `expected_frames_match: 0`. |
| `--mode N` | Set header pixel-layout mode (`@0x28`) without transcoding (decimal or hex; defaults to `2` without reference). |
| `--flags SPEC` | Set TableB upper 24-bit flags (default `0`; low 8 bits generated automatically), e.g., `0x1A2B3C00` or ranges `0-9:0x1A2B3C00,10-:0x00000000`. |

`-v --c` treats existing directories, separator-terminated paths, and extensionless targets as directories writing `<stem>.omv`; specify an explicit `.omv` suffix to force a file path.

Input `.ogv` must use full-resolution 4:4:4 Theora planes matching the target `mode` (inspect originals first with `-v --a`):

| `mode` | Plane Pixel Layout |
| :---: | :--- |
| `0` | Opaque B, G, R planes. |
| `1` | B, G, R planes stacked with Alpha; visible height `H` requires coded Theora height `H + ceil(H / 3)` (e.g., 1440 coded height for 1080 visible height); header height writes `pic_h * 3 // 4`. |
| `2` | Full-range BT.601 Y, U, V (default). |

Example preparing opaque SDR video (drops audio/alpha; add `in_range` / `in_color_matrix` to `scale` if source color metadata is missing or wrong):

```bash
ffmpeg -i input_video -map 0:v:0 -an -vf "scale=out_range=full:out_color_matrix=bt601,format=yuv444p" -c:v libtheora -q:v 8 -color_range pc output.ogv
siglus-ssu -v --c output.ogv output.omv --mode 2
siglus-ssu -v --c translated.ogv translated.omv --refer original.omv
```

---

### 5.11 Engine Patch Mode (`-p` / `--patch`)

Inspects or patches 32-bit PE32 `SiglusEngine.exe` executables to swap encryption keys, toggle region checks, or apply reversible language configurations. Rejects symlinks for both input and output, writes atomically, creates new output files by default, and treats `-o`/`--output` and `--inplace` as mutually exclusive. If the executable is already in the requested state, the command reports that no changes apply and writes a copy only when `-o` is given.

#### Syntax

```bash
siglus-ssu -p --info <input_exe>
siglus-ssu -p --altkey <input_exe> <input_key> [-o output_exe | --inplace]
siglus-ssu -p --loc (0|1) <input_exe> [-o output_exe | --inplace]
siglus-ssu -p --lang (cjk|cjk-path|config.json|JSON_STRING) <input_exe> [-o output_exe | --inplace] [--allow-partial] [--revert]
```

#### Parameters and Patch Details

| Option | Description and Default Output Filename |
| :--- | :--- |
| `--info` | Print SHA-256, `ALTKEY`, `LANG` font charset slots, active UTF-16LE string refs (`Locale`/`Code`/`Scene`/`Save`/`Gameexe`), reversible overlay info, and `LOC` state without modifying files. |
| `--altkey` | Replace embedded 16-byte `exe_el` from `<input_key>` (`key.txt`, `暗号.dat`, `SiglusEngine*.exe`, or `Scene.pck` file, or `key=bytes`/`angou=text`; **directories rejected**; checks case collisions vs. input EXE and forbids overwriting key file). Default: `<stem>_alt.exe`. |
| `--loc (0\|1)` | `0` disables region check (rewrites prologue `55 8B EC` to `B0 01 C3`); `1` restores it (only executables previously patched by this tool's `--loc 0`). Default: `<stem>_LOC0.exe` / `<stem>_LOC1.exe`. |
| `--lang cjk` | Patches recognized Japanese/CJK font charset slots to `134` (GB2312), `locale="chinese"`, `language_code="zh"` while keeping `Scene.pck`, `Gameexe.dat`, and `savedata` paths. Default: `<stem>_CJK.exe`. |
| `--lang cjk-path` | Like `cjk`, also retargeting paths to `SceneZH.pck`, `GameexeZH.dat`, and `savedata_zh`. Default: `<stem>_CJKPATH.exe`. |
| `--lang config.json` / `JSON_STRING` | Apply an exact 6-field JSON configuration file or inline JSON object (output cannot overwrite config file). Default: `<stem>_<CONFIG>.exe` or `<stem>_JSON.exe`. |
| `--allow-partial` | Write supported language patch targets when some preset targets are undetected in that build (requires all targets when omitted; still fails if none match). Incompatible with `--revert`. |
| `--revert` | Requires matching `--lang` option; verifies trailing patch overlay config and original SHA-256 to restore the byte-identical unpatched executable. Default: `<stem>_ORIGINAL.exe`. |

- **Re-patching**. You can change the `--lang` configuration on an executable with a reversible language patch. Applying `--altkey` or `--loc` before or after `--lang` gives the same result. Changing or reverting the language preserves those changes. If the tool detects a language patch but verification fails, it stops without writing a file. It reports any warnings from reapplying the language patch.
- **6-field JSON schema** (missing/extra keys fail; `pck`, `gameexe`, and `save` cannot contain `/`, `\`, or `:`; common `charset` values: `0`=ANSI, `128`=Shift-JIS, `134`=GB2312):

```json
{
  "pck": "SceneZH.pck",
  "gameexe": "GameexeZH.dat",
  "save": "savedata_zh",
  "charset": 134,
  "locale": "chinese",
  "language_code": "zh"
}
```

#### Examples

```bash
siglus-ssu -p --info SiglusEngine.exe
siglus-ssu -p --altkey SiglusEngine.exe key.txt -o patched.exe
siglus-ssu -p --lang cjk-path SiglusEngine.exe
siglus-ssu -p --lang config.json --revert SiglusEngine_CONFIG.exe
siglus-ssu -p --loc 0 SiglusEngine.exe
```

---

### 5.12 Engine Debug Launch Mode (`-e` / `--exec` / `--execute`)

Launches `SiglusEngine.exe` at a specified scene and `#z` label in a compatible Windows execution environment (does not configure or invoke Wine).

#### Syntax

```bash
siglus-ssu -e <path_to_engine> <scene_name> <label>
```

- `<path_to_engine>`: Path to the engine executable; creates or reuses `work_YYYYMMDD` beside the engine, uses the engine directory as CWD, and returns immediately (leaving `work_YYYYMMDD` intact).
- `<scene_name>`: Non-empty bare scene name (cannot be whitespace-only or contain directory paths; optional `.ss` suffix).
- `<label>`: Non-negative decimal integer (optional case-insensitive `#`, `z`, or `#z` prefix). Launches with `/work_dir="<...>" /start="<scene>" /z_no=<N> /end_start`. The engine requires double quotes around string arguments, with each `\` inside them written as `\\`.

#### Examples

```bash
siglus-ssu -e game/SiglusEngine.exe chapter2 5
siglus-ssu -e game/SiglusEngine.exe chapter2.ss "#z5"
```

---

### 5.13 Round-Trip Test Mode (`test`)

Extracts and rebuilds a single `.pck` or immediate `.pck` files in a directory (non-recursive; continues past single-file failures; removes temp directory afterward) to verify byte-identical (`EXACT`) or normalized semantic payload parity (`PAYLOAD_SAME`).

#### Syntax

```bash
siglus-ssu [--const-profile N] test [--serial] [--report-json FILE] <input_pck|input_dir>
siglus-ssu --const-profile N test --allow-invalid [--serial] [--report-json FILE] <input_pck|input_dir>
siglus-ssu --const-profile N test --decompile [--serial] [--report-json FILE] <input_pck|input_dir>
```

#### Rules and Result Statuses

- **Default mode (embedded sources).** A missing OS section produces `SKIP`. An unreadable or empty declared OS section produces `FAIL`. Without `--const-profile`, the utility follows the [profile selection rules](#4-engine-constant-profiles---const-profile). If all attempts fail, it retries in the same order with `--charset utf8 --allow-invalid`. An explicit profile disables fallback and permits `--allow-invalid` for UTF-8 replacement decoding. An explicit `--string-xor-multiplier` applies to all attempts.
- **`--decompile` round-trip**: Requires an **explicit `--const-profile N`** (disallows `--allow-invalid`); rebuilds decompiled sources with `--charset utf8 --no-lzss` and checks payload equivalence (`PAYLOAD_SAME` on success).
- **`--serial`**: Disable parallel scene compilation during rebuild (compile scenes sequentially).
- **`--report-json FILE`** (or `--report-json=FILE`): Writes `{"decompile": bool, "results": [...]}` JSON (`path`, `status`, `detail`, `elapsed`, `timings`, `profile`, `allow_invalid`, `compile_backend`; last three are `null` on failure/skip). Must not overwrite any input `.pck` or key file.
- **Exit code**: `0` when at least one file is `EXACT` or `PAYLOAD_SAME` and `FAIL == 0`; `1` if any file is `FAIL` or all files are `SKIP` (`text_only` and `INCOMPLETE` count as `FAIL`).

---

## 6. Intentional Differences from Official Tools and Compatibility

While faithfully matching official SiglusEngine behavior, `siglus-ssu` has the following **intentional behavioral differences from official compilers/tools** for correctness, cross-platform determinism, safety, and maintainability:

1. **Binary expression bytecode operand form fix (`s[0] * 3` vs. `s[0] *= 3`)**
   The official reference compiler records distinct left/right operand forms (`str`, `int`) for compound assignments like `s[0] *= 3`, but mistakenly writes the left operand's form twice (`str`, `str`) in `CD_OPERATE_2` for ordinary binary expressions like `s[0] * 3`. Both Python and Rust backends in `siglus-ssu` emit the true left and right operand forms consistently, and `--payload` comparison and decompilation operate on true operand semantics.
2. **Fixed CP932 key derivation (vs. official Windows conversion)**
   When deriving `exe_el` from `暗号.dat` or `angou=<text>` per [Section 3](#3-encryption-keys-and---angou), `siglus-ssu` uses fixed CP932 encoding on all platforms, which may differ on certain character sequences from official Windows code-page conversion. Prefer official `SiglusEngine.exe` or `key.txt` for existing official assets, and place the raw key in `key.txt` (removing higher-priority `暗号.dat`) when cleanly recompiling.
3. **Frozen Unicode data and cross-platform casing**
   Behavior does not depend on host OS locale or runtime Unicode version: multi-file collision checks and auxiliary discovery use the frozen Windows 11 26H2 BMP case-folding table described in [Section 2](#path-case-policy-write-safety-and-lock-directories), text decimal parsing uses frozen UCD 18.0.0 fixed ranges, and compile-time scene names fold ASCII case only (see [Section 5.1](#51-compile-mode--c----compile)).
4. **Multi-encoding auto-detection and encoding-aware DOS EOF**
   Whereas official tools target local CP932 environments, `siglus-ssu` supports UTF-8, CP932, and BOM-prefixed UTF-16/UTF-32 (including strict default decoding) and stops compilation input at the first character-level `U+001A` per [Section 7.1](#71-source-files-encoding-and-preprocessing), avoiding false EOF truncation on `0x1A` bytes inside multibyte encodings.
5. **Expansion and parser safety guards**
   The preprocessor and parser run iteratively to avoid recursion stack overflows, enforcing hard caps on conditional depth, macro recursion depth, and expansion steps plus deep-nesting and expression-height warnings per [Section 7](#7-siglusss-language-specification).
6. **Missing `Gameexe.ini` skip and strict encrypted `Gameexe.dat` validation**
   When `Gameexe.ini` is absent in `-c`, `siglus-ssu` warns and skips emitting an empty `Gameexe.dat`. When decrypting `exe_el`-encrypted `Gameexe.dat`, every stripped non-empty line must be a valid assignment and conflicting candidate keys fail safely (see [Section 3](#3-encryption-keys-and---angou)).

---

## 7. SiglusSS Language Specification

This section defines the **definition-level SiglusSS specification** implemented identically by both `siglus-ssu` compiler backends and the LSP. Built-in forms, element codes, command signatures, `#z` limits, default string XOR multipliers, selection restrictions, and profile syntax flags come from the selected `--const-profile` (`0`–`18`); see [const.py](src/siglus_ssu/const.py) and [Section 4](#4-engine-constant-profiles---const-profile).

### 7.1 Source Files, Encoding, and Preprocessing

- **File layout**: Each `.ss` file defines one scene; all immediate `.inc` headers in the same directory (sorted by **ASCII-lowercased** filename, including dot-prefixed names) form the shared global include context.
- The compiler decodes each file according to the `--charset` and `--allow-invalid` rules in [Section 5.1](#51-compile-mode--c----compile), stopping at the first **DOS EOF (`U+001A`)** character. It strips leading BOMs and converts CRLF and lone CR to LF (`\n`). When source files are embedded, the OS section preserves all original bytes.
- When preprocessing `.ss` and `.inc` files, the comment scanner stops at the first **NUL (`U+0000`)** character in the decoded text. The parser ignores everything that follows. The decoding rules above still apply to bytes between NUL and DOS EOF.
- **Four-stage compilation pipeline**: All global `.inc` headers are processed before any `.ss` scene (declaration collection and registration order are detailed in [Section 7.3](#73-include-declarations-inc-and-inc_startinc_end)). Each `.ss` scene then runs through:
  1. Stripping comments and folding ASCII characters outside quoted literals to lowercase;
  2. Resolving conditional directives (`#ifdef` / `#elseifdef` / `#else` / `#endif`) and extracting scene-local declarations between `#inc_start` and `#inc_end`;
  3. Parsing those scene-local declarations and expanding all text replacements and macro invocations across the remaining scene text;
  4. Lexing (LA), parsing (SA), form and semantic validation (MA), bytecode and string table emission according to the profile and compiler options (BS), and directory-wide verification that every global `#command` has one definition (global link).
- **Comment rules**:
  - `;` and `//` start single-line comments to end of line;
  - `/* ... */` removes a **non-nesting** block comment while preserving line breaks so line numbers remain intact; text before and after a block comment concatenates directly; `/*/` closes an empty block comment;
  - `;`, `//`, `/*`, and `*/` inside quoted literals are treated as literal text; an unclosed block comment is an error.
- **Scene Script ID marker**: If line 1 of a `.ss` file starts with exact prefix `// #SCENE_SCRIPT_ID = ` followed immediately by 4 ASCII digits (e.g., `// #SCENE_SCRIPT_ID = 0012`), the toolchain parses that 4-digit integer as the scene ID and ignores the rest of line 1.

#### Conditional Directives and Scene-Local Declarations

```text
#ifdef name
#elseifdef name
#else
#endif
```

- **Name test**: `#ifdef` and `#elseifdef` check whether `name` is currently registered. Tested names start with an ASCII letter, CP932 double-byte character, `_`, or `@`, optionally followed by ASCII digits as well.
- **Nesting rule**: Maximum depth is **15 levels** (`>= 16` raises `if depth overflow`). **Key semantics: only the innermost active condition state governs inclusion**—a true inner branch inside a false outer branch still includes its body text.
- **Visibility differences**: In `.ss` files, conditional directives are evaluated before scene-local `#inc_start` declarations are parsed, so they see only global `.inc` names; inside `.inc` declaration bodies (`#replace`, `#define`, `#define_s`, `#macro`, `#expand`), conditional directives see all names collected up to that point.
- **`#inc_start` / `#inc_end`**: `#inc_start` switches collection to the scene-local include buffer and `#inc_end` switches back. A repeated `#inc_start` while already active keeps collection active; one `#inc_end` closes the region. `#inc_end` outside a region or an unclosed region at EOF is an error.

### 7.2 Lexical Tokens

Spaces, tabs (`\t`), and newlines separate tokens; statements may span multiple lines or share a line.

In the EBNF below, `{ ... }` means zero or more repetitions, `[ ... ]` marks optional items, and quotes denote literals; `ascii-letter` means ASCII lowercase `a`–`z`, `digit` means `0`–`9`, and `hex-digit` means `0`–`9` and `a`–`f`.

```text
identifier ::= id-start { id-start | digit }
id-start   ::= "_" | "$" | "@" | ascii-letter
label      ::= "#" { "_" | ascii-letter | digit }
decimal    ::= digit { digit }
integer    ::= decimal | "0b" { "0" | "1" } | "0x" { hex-digit }
```

#### Reserved Words (16, ASCII Case-Insensitive)

```text
command  property  goto  gosub  gosubstr  return
if  elseif  else  for  while  continue  break  switch  case  default
```

#### Labels and Z-Labels

- Profiles `3`, `4`, `6`, `7`, `14`–`16`, and `18` have 100 Z-label slots numbered `0`–`99`. Other profiles have 1000 slots numbered `0`–`999`. The lexer recognizes `#z` followed by one to three digits as **`Z_LABEL`** when the number is in range. Only profile `4` requires exactly two digits, so `#z01` is a Z-label there and `#z1` and `#z001` are ordinary labels. All other spellings matching `label` are ordinary **`LABEL`** tokens.
- Z-label **definitions** occupy numeric slots. In profiles that accept multiple widths, defining both `#z1` and `#z01` causes a conflict. Label **references** resolve by full ASCII-lowercased spelling.
- Every scene **must define z-label slot `0` (e.g., `#z00`)**; all definitions in a scene must be unique, and all references must resolve within that scene.
- Label names cannot start with `ifdef`, `elseifdef`, `else`, `endif`, `inc_start`, or `inc_end` (ASCII case-insensitive). Preprocessing runs before tokenization and matches directives such as `#else` by prefix wherever they appear outside quotes and comments in a `.ss` file, so `#else_route` is read as `#else` followed by `_route`. `#route_else` works normally.

#### Integer, Character, and String Literals

- **Integers and characters**: Integer literals wrap modulo 32-bit two's complement; leading `+`/`-` are unary operators rather than part of literals; bare `0b` and `0x` evaluate to `0`. Single-quoted character literals must yield exactly 1 character after escape processing and evaluate to its code point as `int`.
- **Double-quoted strings**: Have form `str`. Inside `.ss` scene bodies, single-quoted and double-quoted literals **cannot span physical lines**. Escapes follow this table (any other `\x` escape fails):

| Escape | Single-Quoted Char Literal | Double-Quoted String Literal |
| :---: | :--- | :--- |
| `\\` | Backslash (`\`) | Backslash (`\`) |
| `\n` | Literal `n` | Newline LF (`\n`) |
| `\'` | Apostrophe (`'`) | Error (invalid escape) |
| `\"` | Error (invalid escape) | Double quote (`"`) |

- **Bare Japanese / CP932 strings**: Contiguous runs of characters that encode as 2 bytes in Windows CP932 (excluding `【` and `】`) form bare string tokens directly; `【` (`U+3010`) and `】` (`U+3011`) are standalone delimiter tokens. Text containing non-CP932-double-byte characters, or requiring whitespace or ASCII punctuation within one string token, must be double-quoted.

### 7.3 Include Declarations (`.inc` and `#inc_start`..`#inc_end`)

Global `.inc` files and scene-local `#inc_start`..`#inc_end` regions share the same declaration syntax.

Only profile `18` lowercases ASCII letters inside double-quoted strings when stripping comments from global `.inc` files. For example, `#define music_file "TrackＡ01"` expands to `"trackＡ01"`, preserving the fullwidth `Ａ`. This rule is inferred from differences between embedded sources and scene string tables. It applies only to global headers during preprocessing. Single-quoted content, literals in `.ss` files (including scene-local declarations), and the original sources stored in the OS section keep their original case.

```text
inc-file    ::= { declaration }
declaration ::= ("#replace" | "#define" | "#define_s") name text
              | "#macro" macro-name ["(" parameter {"," parameter} ")"] text
              | "#property" name [":" form-name ["[" decimal "]"]]
              | "#command" name ["(" inc-arg {"," inc-arg} ")"] [":" form-name]
              | "#expand" text

parameter   ::= parameter-name ["(" default-text ")"]
inc-arg     ::= form-name ["(" default-literal ")"]
```

Name terminators by directive:

| Directive | Name Ends At |
| :--- | :--- |
| `#replace`, `#define` | Space, `\t`, `\n` |
| `#define_s` | `\t`, `\n` (allowing spaces inside the name) |
| `#macro` | Space, `\t`, `\n`, `(` (name must begin with `@`) |
| `#property` | Space, `\t`, `\n`, `:` |
| `#command` | Space, `\t`, `\n`, `(`, `:` |

All include names visible within global `.inc` files or within a single scene share one namespace and forbid duplicates; any include name referenced directly as a scene identifier must also conform to scene `identifier` syntax.

#### Text Replacement and Macro Expansion Rules

- **Body text capture**: During include comment stripping, single quotes receive string-level protection (supporting `\\`, `\"`, `\n` escapes without single-character length enforcement). When subsequently capturing the body of `#replace`, `#define`, `#define_s`, `#macro`, or `#expand`, leading whitespace (` `, `\t`, `\n`) is skipped and text is collected up to the next unescaped `#` or EOF without parsing quotes (so `##` is required for a literal `#` even inside quotes), turning newlines into spaces and trimming trailing spaces/tabs; conditional directives inside the body evaluate eagerly. In a skipped branch, `##` emits no `#`. A `#property` or `#command` declaration ends at the next `#`, with no `##` escape and no conditional directives inside it; a `#` in a `str` default must come from a replacement such as `#define HSH ##`.
- **Matching and precedence**: Replacements match on the **raw character stream before tokenization** (including inside double-quoted strings). `#replace` advances past its inserted replacement (**no rescan**), whereas `#define` and `#define_s` **rescan** from the insertion start. Each trie picks its longest matching key; when both a normal replacement table and a macro parameter match, **the lexicographically larger name wins, with macro parameters winning exact ties**.
- **Macro parameters and invocation**: Omit `()` when declaring a zero-parameter macro; omitted trailing macro parameters use non-empty defaults, whose body cannot contain `\t` or `\n` and ends at the first `)`. Call arguments follow the macro name immediately in parentheses, with bare `@name` or `@name()` both passing 0 arguments; arguments split at depth-0 unquoted `,`, rejecting empty arguments (`@m(a,,b)`) and excess arguments.
- **Expansion order and duplicate parameters**: Arguments and defaults are expanded first, then the macro body is expanded with the bound argument values. If a macro repeats a parameter name, all occurrences bind to the **first** definition's argument/default while trailing slots still participate in argument-count and default-value parsing/validation; after body expansion, scanning resumes after the expanded result.
- **Deferred registration and hard limits**: `#expand` expands its body immediately and re-parses the output as declarations; `#replace`/`#define`/`#define_s`/`#macro` take effect as collected, while `#property` and `#command` bodies are queued until Pass 1 completes and then expanded and registered in Pass 2 (`#property` before `#command` within each include). Macro recursion is capped at **128** levels; text replacement or `#expand` processing fails if more than **10,000** consecutive steps occur without reaching a strictly smaller remaining text length.

#### `#property` and `#command` Signature Rules

- `#property` defaults to form `int` and forbids `void`. Only `intlist` and `strlist` may carry `[decimal]` (unsigned decimal length). **Only Profile `12`** accepts an empty global `#property`, reserving an `int` slot named `U+0000`.
- `#command` defaults to return form `int`; omit parentheses when taking zero arguments. Parameters accept form names and optional defaults only (no parameter names); once one parameter specifies a default, all subsequent parameters must have defaults. `int` defaults allow an optional `+`/`-` before decimal digits; `str` defaults take a double-quoted literal. **Call note**: omitted trailing `int` defaults are filled automatically by the compiler, whereas `str` defaults are not auto-filled and still require explicit call arguments.

### 7.4 Scene Grammar

```text
scene          ::= { statement }
statement      ::= label-target | command-def | property-def | jump | return-stmt
                 | if-stmt | for-stmt | while-stmt | "continue" | "break"
                 | switch-stmt | element-expr [assign-op expr]
                 | "【" string-token "】" | string-token

command-def    ::= "command" identifier [ "(" [property-def {"," property-def}] ")" ] [":" form] block
property-def   ::= "property" identifier [":" form]
form           ::= form-name ["[" expr "]"]
block          ::= "{" { statement } "}"
jump           ::= "goto" label-target | ("gosub" | "gosubstr") [args] label-target
label-target   ::= label | z-label
return-stmt    ::= "return" ["(" expr ")"]

if-stmt        ::= "if" "(" expr ")" block {"elseif" "(" expr ")" block} ["else" block]
for-stmt       ::= "for" "(" {statement} "," expr "," {statement} ")" block
while-stmt     ::= "while" "(" expr ")" block
switch-stmt    ::= "switch" "(" expr ")" "{" {case-clause | default-clause} "}"
case-clause    ::= "case" "(" expr ")" {statement}
default-clause ::= "default" {statement}

expr           ::= unary {binary-op unary}
unary          ::= {"+" | "-" | "~"} primary
primary        ::= "(" expr ")" | "[" expr {"," expr} "]" | jump
                 | integer | character-literal | string-token | label | element-expr
element-expr   ::= element {"." element | "[" expr "]"}
element        ::= identifier [args]
args           ::= "(" [arg {"," arg}] ")"
arg            ::= [identifier "="] expr
```

#### Operator Precedence and List Literals

All binary operators are **left-associative** with precedence increasing downward; unary prefix operators (`+`, `-`, `~`) bind tighter than all binary operators. Profiles `4`, `6`, and `14` group `&&` and `||` at level `1`. **Both operands of `&&` and `||` are always evaluated (no short-circuiting)**. Non-empty list literals `[expr, ...]` have form `list`; parenthesizing a list argument preserves its form and element length metadata (e.g., `wipe(option=([1,2]))`).

| Precedence | Operators |
| :---: | :--- |
| `1` | `\|\|` |
| `2` | `&&` (merged into level `1` in Profiles `4`, `6`, and `14`) |
| `3` | `\|` |
| `4` | `^` |
| `5` | `&` |
| `6` | `==`, `!=` |
| `7` | `>`, `>=`, `<`, `<=` |
| `8` | `<<`, `>>`, `>>>` |
| `9` | `+`, `-` |
| `10` | `*`, `/`, `%` |

Assignment operators (`=` and 11 compound assignments):

```text
=  +=  -=  *=  /=  %=  &=  |=  ^=  <<=  >>=  >>>=
```

### 7.5 Form System, Name Resolution, and Semantic Rules

- **Scope chain**: Unqualified identifiers resolve from inner to outer in **`call` (parameters and call-local `property`) → `scene` (scene-local includes and scene `command`s) → `global` (global `.inc` declarations and built-in members)**; `.` resolves members on the preceding form; `[expr]` resolves the `array` member using an `int` or `intref` index.
- **Implicit bare string identifiers and label literals**: An unresolvable single argumentless identifier containing neither `@` nor `$` in an expression folds to an ASCII-lowercased string literal (`str`). A standalone ordinary label in an expression has form `label` (pushed at bytecode level as an `int` label ID).
- **Reference promotion and statement constraint**: Chains ending in `int`, `str`, `intlist`, or `strlist` properties acquire reference forms `intref`, `strref`, `intlistref`, `strlistref` (auto-dereferenced via `CD_PROPERTY` when a value is needed). Standalone non-assignment element statements must end in a command.

#### Operator Type Checking and Assignment Semantics

| Left Operand | Right Operand | Allowed Operators and Result Form |
| :--- | :--- | :--- |
| (Unary prefix) `int` or `intref` | — | `+`, `-`, `~` → `int` |
| `int` / `intref` | `int` / `intref` | All 19 binary operators above → `int` |
| `str` / `strref` | `str` / `strref` | `+` → `str`; `==`, `!=`, `>`, `>=`, `<`, `<=` → `int` |
| `str` / `strref` | `int` / `intref` | `*` → `str` |

- **Assignment rules**: The LHS must be assignable (not a plain value or `void`). Plain `=` into `intref` or `strref` accepts the matching value or reference form; other assignable forms require an exact form match between both sides. Compound assignments evaluate the corresponding binary operator and store the result back into the LHS (e.g., `s[0] *= 3` repeats `s[0]` three times in place). (See [Section 6](#6-intentional-differences-from-official-tools-and-compatibility) for `s[0] * 3` bytecode differences vs. the official compiler.)

#### Declaration and Command Call Semantics

- Local `property` declarations and `command` return types default to `int`. Local `property` declarations accept `void`. The `#property` directive rejects it. Command parameters can explicitly use `intref`, `strref`, `intlistref`, or `strlistref`.
- Only profiles `4`, `6`, `11`, `14`, `15`, and `18` allow call-local `property` outside a `command`. When the compiler finishes parsing a `command` body, it exits the command context and clears the `call` scope. This also applies to nested command definitions.
- Bracketed `[expr]` sizes in properties/parameters must have form `int`; omitting size on `intlist` / `strlist` pushes `0`. Command return types ignore bracketed dimensions and use the form name only.
- Command definitions fall into 3 cases: a global `.inc` `#command` must have **exactly 1 definition** in the directory (even if uncalled) with identical return form, arity, and parameter forms; a scene-local `#inc_start`..`#inc_end` `#command` requires a definition within **that scene**, where calls are checked against the declared signature and the compiler does not compare the definition's signature with the declaration; a bare `command` definition with no prior header declaration registers itself directly under `scene` scope.
- An identifier can take an argument list. If the identifier resolves to a property, the compiler checks the syntax of the list but skips semantic checks and evaluation of its arguments. For example, `a(foo())[1]` reads `a[1]` without calling `foo()`.
- Calls match overload signatures across positional and named arguments (positional arguments are ordered before all named arguments while preserving order within each group): plain value parameters (`int` / `str`) and `__args` accept scalar references (`intref` / `strref`, auto-dereferenced); explicit reference parameters and `__argsref` require lvalue references (`__argsref` records scalar argument forms as reference forms in semantic metadata, whereas bytecode emission rejects literals, operator expressions, jumps, and lists wherever a reference is needed); profile `15` preserves `intref` for `wipe(key_skip=...)` and `mask_wipe(key_skip=...)`.
- Callers observe the command's declared return form; `return(expr)` checks expression validity without enforcing a match against the declared command return form.

#### Control Flow, Selection Command Restrictions, and Dialogue Markers

- Conditions in `if`, `elseif`, `for`, and `while` must be `int` or `intref`. Commas `,` separate the three `for` clauses.
- `break` and `continue` target the innermost enclosing `for` or `while` in the source. The compiler reports an error if there is no enclosing loop. `break` jumps past the loop. `continue` jumps to the condition in a `while` loop and to the start of the update clause in a `for` loop.
- The initialization and update clauses of `for` also accept `break` and `continue`. If the update clause contains only `continue`, entering it causes an endless jump back to itself, so the loop condition is never checked again.
- When a `command` is defined inside a loop, `break` and `continue` in its body still target the loop at the definition site unless a loop inside the command encloses them. A jump out of the command bypasses its return instruction.
- `switch` allows at most one `default` arm in any position. A `switch` with `case` arms requires an integer or string condition and `case` values of the same type. The condition is evaluated once at runtime. The first matching `case` in source order runs, or the optional `default` runs if none match. Control then leaves the `switch` (**no fallthrough**).
- Jump expressions have forms `goto` → `void`, `gosub` → `int`, `gosubstr` → `str`. Pass individual scalar integer/string arguments to `gosub` / `gosubstr` when output must remain compatible with disassembly and decompilation.
- In all profiles except `4`, `6`, `14`, `15`, and `18`, the active profile's selection commands (`sel`, `sel_cancel`, `selmsg`, `selmsg_cancel`, `sel_image`) are **forbidden** inside loop/branch conditions, `case` values, command arguments, standalone `gosub`/`gosubstr` statement arguments, and array indices `[expr]`.
- Standalone `string-token` statements emit `CD_TEXT` and allocate a zero-based read flag with the current line number. `【 string-token 】` emits `CD_NAME`. Both statements insert a message block first, except in profile `18`. The debug table `namae_list` uses the string storage order to check for duplicate names. Shuffling can cause repeated or missing names in this table without affecting the speaker shown by `CD_NAME`. The [active profile](#4-engine-constant-profiles---const-profile) also controls automatic message blocks and read flags for built-in commands.
- Syntax nesting depth exceeding `64` or expression-tree height exceeding `128` produces a warning from the compiler and LSP and continues compilation.

### 7.6 Complete Example

`names.inc` declares a global text replacement (`#define`) and a command with an integer default:

```text
#define title "ABC"
#command repeat_name(int(3)) : void
```

`main.ss` calls and defines the command from `#z00`:

```text
#z00
repeat_name()

command repeat_name(property count : int) : void {
    s[0] = title
    s[0] *= count
    set_namae(s[0])
}
```

---

## 8. Common Workflows

### 1. Full Script Localization (Embedded or Decompiled Sources)

```bash
# 1) Extract Scene.pck into work/output_YYYYMMDD_HHMMSS_nnnnnnnnn
#    (If OS sources are absent, add --decompile with the matching --const-profile; sources appear under decompiled/)
siglus-ssu -x Scene.pck work --angou SiglusEngine.exe

# 2) Restore Gameexe.ini if embedded sources were absent
siglus-ssu -x --gei Gameexe.dat work/output_20260101_120000_000000000 --angou SiglusEngine.exe

# 3) Run full check and global command link verification after editing .ss / .inc / Gameexe.ini
siglus-ssu -c --check work/output_20260101_120000_000000000

# 4) Build SceneZH.pck and Gameexe.dat (rename Gameexe.dat -> GameexeZH.dat when using cjk-path)
siglus-ssu -c work/output_20260101_120000_000000000 out/SceneZH.pck

# 5) Apply reversible CJK charset and path-redirect patch to SiglusEngine.exe
siglus-ssu -p --lang cjk-path SiglusEngine.exe
```

### 2. Lightweight Textmap Replacement (Without Recompiling `.ss`)

```bash
# 1) Extract plain .dat scenes (plus sibling .inc and key files)
siglus-ssu -x Scene.pck work --angou SiglusEngine.exe

# 2) Recursively export .dat.csv for all scenes
siglus-ssu -m work/output_20260101_120000_000000000

# 3) Fill replacement column in .dat.csv and atomically apply back to .dat
siglus-ssu -m --apply work/output_20260101_120000_000000000

# 4) Repack into Scene.pck with --dat-repack (keep sibling .inc and key files)
siglus-ssu -c --dat-repack work/output_20260101_120000_000000000 out/Scene.pck
```

---

## 9. License

- The [source code license](LICENSE) lets you choose between the Unlicense and the BSD Zero Clause License (`0BSD`).
- The fixed character tables derived from the Unicode Character Database 18.0.0 are covered by the [Unicode License (`Unicode-3.0`)](LICENSE-UNICODE).
