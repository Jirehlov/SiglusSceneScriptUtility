from __future__ import annotations
from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from itertools import chain, groupby, islice
from contextlib import closing, contextmanager, redirect_stdout, suppress
from functools import cache, lru_cache, partial
import gc
import io
import json
import os
import re
import struct
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence
from . import ascii_lower, package_version, split_end_of_options

SEVERITY_ERROR = 1
SEVERITY_WARNING = 2
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
LSP_SERVER_NOT_INITIALIZED = -32002
LSP_REQUEST_CANCELLED = -32800
COMPLETION_KIND_FUNCTION = 3
COMPLETION_KIND_TEXT = 1
COMPLETION_KIND_VARIABLE = 6
COMPLETION_KIND_KEYWORD = 14
COMPLETION_KIND_REFERENCE = 18
COMPLETION_KIND_CONSTANT = 21
COMPLETION_KIND_TYPE_PARAMETER = 25
SYMBOL_KIND_FUNCTION = 12
SYMBOL_KIND_VARIABLE = 13
SYMBOL_KIND_CONSTANT = 14
SYMBOL_KIND_STRING = 15
SYMBOL_KIND_KEY = 20
KEYWORD_DOCS: dict[str, str] = {
    "command": "Defines a user command. Syntax: `command name([property ...]) [: form] { ... }`. The default return type is `int`.",
    "property": "Declares a parameter or local property in the `call` scope. The default type is `int`. Append `[exp]` to `intlist` or `strlist` to specify its size.",
    "goto": "Jump statement with no return value. The target must be `#label` or `#zN`.",
    "gosub": "Subroutine call that returns an integer; when used as a statement, the return value is discarded.",
    "gosubstr": "Subroutine call that returns a string; when used as a statement, the return value is discarded.",
    "return": "Returns from the command body. May be written as `return` or `return(exp)`.",
    "if": "Conditional branch. The condition expression must be `int` or `intref`.",
    "elseif": "Follow-up branch of `if`. The condition expression must be `int` or `intref`.",
    "else": "Fallback branch of `if`.",
    "for": "`for(init, cond, loop) { ... }`. The `init` and `loop` clauses are each sequences of zero or more sentences.",
    "while": "`while(cond) { ... }`. The condition expression must be `int` or `intref`.",
    "continue": "Jumps to the current loop's continue target; using it outside a loop is an error.",
    "break": "Jumps to the current loop's break target; using it outside a loop is an error.",
    "switch": "`switch(cond) { case(value) ... default ... }`. Supports `int` and `str` conditions.",
    "case": "Branch arm of `switch`. Its value type must match the `switch` condition type.",
    "default": "Default branch of `switch`. At most one per `switch`.",
}
DIRECTIVE_DOCS: dict[str, str] = {
    "#replace": "Text replacement declaration. After replacement, scanning advances past the replacement result; the replacement output is not rescanned at the same position.",
    "#define": "Definition declaration. After replacement, the scan position stays unchanged, so inserted text immediately participates in expansion again.",
    "#define_s": "Like `#define`, but the name may continue until a tab or newline, so it can contain spaces.",
    "#macro": "Macro declaration. The name must start with `@` and may include parameters and default values. Arguments are substituted textually.",
    "#property": "Declares a user property inside `.inc` or `#inc_start ... #inc_end`.",
    "#command": "Declares a user command prototype inside `.inc` or `#inc_start ... #inc_end`. Parameter forms and default values are supported.",
    "#expand": "Immediately expands a piece of text inside `.inc`, then inserts the result back into the current `.inc` source for continued parsing.",
    "#ifdef": "Conditional compilation based on the current set of defined names.",
    "#elseifdef": "Follow-up branch of conditional compilation.",
    "#else": "Fallback branch of conditional compilation.",
    "#endif": "Ends a conditional-compilation block.",
    "#inc_start": "Starts an inline `inc` block inside a scene. The block contents are parsed with the `IncAnalyzer` rules for the `scene` scope.",
    "#inc_end": "Ends an inline `inc` block.",
}


def _keyword_doc(name: str) -> str:
    doc = KEYWORD_DOCS[name]
    if name != "property":
        return doc
    from . import const as C

    if C.ALLOW_PROPERTY_OUT_OF_COMMAND:
        return doc + " This profile also allows declarations outside a `command`."
    return doc + " This profile requires the declaration to be part of a `command`."


@cache
def _form_docs() -> dict[str, str]:
    from . import const as C

    return {
        C.FM_VOID: "A `void` command returns no value. Local `property` declarations accept `void`. The `#property` directive rejects it.",
        C.FM_INT: "32-bit integer value. Integer arithmetic, conditions, and most bitwise operations use this type.",
        C.FM_STR: "String value. Supports `+` concatenation, comparison, and `str * int` repetition.",
        C.FM_INTLIST: "List of integers. Elements can be accessed by array indexing.",
        C.FM_STRLIST: "List of strings. Elements can be accessed by array indexing.",
        C.FM_SCENE: "Root scene namespace.",
        C.FM_GLOBAL: "Root global namespace.",
        C.FM_MWND: "Message-window-related namespace.",
        C.FM_LABEL: "Internal form of a label value.",
        C.FM_LIST: "Internal form of an expression list `[a, b, c]`.",
        C.FM_CALL: "Current call-frame namespace.",
        C.FM_INTREF: "Reference to an integer. Can be used as a command parameter type.",
        C.FM_STRREF: "Reference to a string. Can be used as a command parameter type.",
        C.FM_INTLISTREF: "Reference to an integer list. Can be used as a command parameter type.",
        C.FM_STRLISTREF: "Reference to a string list. Can be used as a command parameter type.",
    }


@dataclass(slots=True)
class SourceDiagnostic:
    path: str
    line: int
    message: str
    severity: int = SEVERITY_ERROR
    code: str | None = None


@dataclass(slots=True)
class DefinitionRecord:
    name: str
    path: str
    line: int
    kind: str
    symbol_id: str = ""
    detail: str = ""
    scope: str = ""
    signature: str = ""
    start_char: int = -1
    end_char: int = -1
    visibility: tuple[tuple[int, int], tuple[int, int] | None] | None = None


@dataclass(slots=True)
class ProjectContext:
    iad: dict[str, Any] | None
    definitions: dict[str, list[DefinitionRecord]]
    build_error: SourceDiagnostic | None = None
    inc_iad2_by_path: dict[str, dict[str, Any]] = field(default_factory=dict)
    source_files: dict[int, tuple[str, str]] = field(default_factory=dict)
    link_command_names: dict[str, str] = field(default_factory=dict)
    _completion_keys: list[tuple[str, int]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _source_texts: dict[str, str] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _inc_documents: dict[str, tuple[dict[str, Any], list[DefinitionRecord]]] | None = (
        field(default=None, init=False, repr=False, compare=False)
    )

    def inc_document(self, path: str) -> tuple[dict[str, Any], list[DefinitionRecord]]:
        if self._inc_documents is None:
            by_path: dict[str, tuple[dict[str, Any], list[DefinitionRecord]]] = {}
            for inc_path, data in self.inc_iad2_by_path.items():
                by_path.setdefault(_path_identity(inc_path), (data, []))
            for records in self.definitions.values():
                for record in records:
                    _, definitions = by_path.setdefault(
                        _path_identity(record.path), ({}, [])
                    )
                    definitions.append(record)
            self._inc_documents = by_path
        return self._inc_documents.get(_path_identity(path), ({}, []))

    def completion_definitions(self, prefix: str) -> Iterable[DefinitionRecord]:
        if prefix and self._completion_keys is None:
            self._completion_keys = _completion_key_index(self.definitions)
        return _matching_definitions(self.definitions, prefix, self._completion_keys)

    def definitions_for_symbol(self, symbol_id: str) -> list[DefinitionRecord]:
        kind, _, name = symbol_id.partition(":")
        if kind == "macro":
            _, _, name = name.partition(":")
        elif kind not in ("cmd", "gprop"):
            return []
        return [
            record
            for record in self.definitions.get(name, ())
            if _definition_symbol_id(record) == symbol_id
        ]


@dataclass(slots=True)
class ProjectCacheEntry:
    signature: tuple[Any, ...]
    project: ProjectContext


@dataclass(slots=True)
class AnalysisResult:
    path: str
    text: str
    project: ProjectContext
    diagnostics: list[SourceDiagnostic] = field(default_factory=list)
    lad: dict[str, Any] | None = None
    mad: dict[str, Any] | None = None
    local_definitions: dict[str, list[DefinitionRecord]] = field(default_factory=dict)
    label_definitions: dict[str, DefinitionRecord] = field(default_factory=dict)
    z_label_definitions: dict[str, DefinitionRecord] = field(default_factory=dict)
    document_symbols: list[DefinitionRecord] = field(default_factory=list)
    occurrences: list[SymbolOccurrence] | None = None
    native_link: LinkScanResult | None = None
    native_tokens: Any = field(default=None, repr=False, compare=False)
    string_semantics: list[StringSemanticRange] | None = None
    replace_uses: list[dict[str, Any]] = field(default_factory=list)
    directive_tokens: list[dict[str, Any]] = field(default_factory=list)
    unmapped_bindings: list[str] = field(default_factory=list)
    read_flag_ranges: list[list[tuple[int, int, int]]] | None = None
    _partial_completion_definitions: (
        tuple[
            dict[str, list[DefinitionRecord]],
            dict[str, DefinitionRecord],
            dict[str, DefinitionRecord],
        ]
        | None
    ) = field(default=None, init=False, repr=False, compare=False)
    _occurrences_by_line: dict[int, list[SymbolOccurrence]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _source_tokens_by_line: dict[int, list[SourceToken]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _replacement_tokens_by_line: dict[int, list[SourceToken]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    read_flag_mapping_id: str | None = field(default=None, repr=False, compare=False)
    _read_flags_by_line: dict[int, list[tuple[int, int, int]]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _definition_indexes: (
        tuple[dict[str, list[DefinitionRecord]], dict[str, list[DefinitionRecord]]]
        | None
    ) = field(default=None, init=False, repr=False, compare=False)
    semantic_tokens: tuple[str, frozenset[str], list[int]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _replacement_ranges: dict[int, list[tuple[int, int]]] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    def in_replacement_body(
        self, bodies: list[dict[str, Any]], line: int, column: int
    ) -> bool:
        if self._replacement_ranges is None:
            ranges: dict[int, list[tuple[int, int]]] = {}
            for macro in bodies:
                source = macro["source"]
                source_id = source["declaration"][1]
                for points in chain((source["map"],), source["defaults"]):
                    for point in points:
                        if point is None or point[3] != source_id:
                            continue
                        spans = ranges.setdefault(point[0] - 1, [])
                        start = point[1]
                        if spans and spans[-1][1] == start:
                            spans[-1] = spans[-1][0], start + 1
                        else:
                            spans.append((start, start + 1))
            self._replacement_ranges = ranges
        return any(
            left <= column <= right
            for left, right in self._replacement_ranges.get(line, ())
        )

    def document_definitions_for_symbol(
        self, symbol_id: str
    ) -> tuple[list[DefinitionRecord], list[DefinitionRecord]]:
        if self._definition_indexes is None:
            local = _index_definition_symbols(
                chain.from_iterable(self.local_definitions.values())
            )
            labels = _index_definition_symbols(
                chain(
                    self.label_definitions.values(), self.z_label_definitions.values()
                )
            )
            self._definition_indexes = local, labels
        local, labels = self._definition_indexes
        return local.get(symbol_id, []), labels.get(symbol_id, [])

    def read_flags_on_line(self, line: int) -> Iterable[tuple[int, int, int]]:
        if self._read_flags_by_line is None:
            by_line: dict[int, list[tuple[int, int, int]]] = {}
            for index, ranges in enumerate(self.read_flag_ranges or ()):
                for flag_line, left, right in ranges:
                    by_line.setdefault(flag_line, []).append((index, left, right))
            self._read_flags_by_line = by_line
        return self._read_flags_by_line.get(line, ())


@dataclass(slots=True)
class SymbolOccurrence:
    symbol_id: str
    path: str
    line: int
    start_char: int
    end_char: int
    kind: str
    semantic_type: str
    name: str
    definition: bool = False
    renamable: bool = False


@dataclass(slots=True)
class StringSemanticRange:
    line: int
    start_char: int
    end_char: int
    semantic_type: str


@dataclass(slots=True)
class SourceToken:
    text: str
    line: int
    start_char: int
    end_char: int
    kind: str
    source_id: int = 0


SEMANTIC_TOKEN_TYPES = [
    "keyword",
    "function",
    "variable",
    "parameter",
    "macro",
    "type",
    "string",
    "dialogue",
    "element",
    "speakerName",
]
SEMANTIC_TOKEN_MODIFIERS = ["declaration", "unused"]
SEMANTIC_TOKEN_TYPE_INDEX = {
    name: index for index, name in enumerate(SEMANTIC_TOKEN_TYPES)
}
SEMANTIC_TOKEN_MODIFIER_BITS = {"declaration": 1 << 0, "unused": 1 << 1}
POSITION_ENCODING_UTF8 = "utf-8"
POSITION_ENCODING_UTF16 = "utf-16"
POSITION_ENCODING_UTF32 = "utf-32"
SUPPORTED_POSITION_ENCODINGS = {
    POSITION_ENCODING_UTF8,
    POSITION_ENCODING_UTF16,
    POSITION_ENCODING_UTF32,
}


class LSPMessageError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class LSPRequestCancelled(Exception):
    pass


def _content_type_charset(content_type: str) -> str:
    from .const import UNICODE_WHITESPACE

    for part in str(content_type or "").split(";")[1:]:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        if ascii_lower(key.strip(UNICODE_WHITESPACE)) == "charset":
            return ascii_lower(value.strip(UNICODE_WHITESPACE).strip('"').strip("'"))
    return ""


def _normalize_source_text(text: str) -> str:
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n")


def _analysis_source_text(text: str) -> str:
    text = text.partition("\x1a")[0]
    if text.startswith("\ufeff"):
        source = text.lstrip("\ufeff")
        return " " * (len(text) - len(source)) + source
    return text


def _path_identity(path: str) -> str:
    from .path_policy import windows_filename_key

    return windows_filename_key(os.path.abspath(path))


def _index_paths_by_identity[T](values: dict[str, T]) -> dict[str, T]:
    indexed = {}
    for path, value in values.items():
        indexed.setdefault(_path_identity(path), value)
    return indexed


def _overlay_text_for_path(
    path: str, overlays: dict[str, str], by_identity: dict[str, str]
) -> str | None:
    direct = overlays.get(path)
    if direct is not None:
        return direct
    return by_identity.get(_path_identity(path)) if by_identity else None


def _silent_stdout_call(func: Any, *args: Any, **kwargs: Any) -> Any:
    with redirect_stdout(io.StringIO()):
        return func(*args, **kwargs)


def _protocol_stdout_buffer() -> tuple[Any, bool]:
    out: Any = None
    try:
        out = sys.stdout.buffer
        sys.stdout.flush()
        fd = os.dup(out.fileno())
        try:
            os.set_inheritable(fd, False)
            return os.fdopen(fd, "wb", buffering=0), True
        except (OSError, ValueError):
            try:
                os.close(fd)
            except OSError:
                pass
            raise
    except (AttributeError, OSError, ValueError):
        if out is not None:
            return out, False
        raise


def _silence_process_stdout() -> None:
    try:
        sys.stdout.flush()
        stdout_fd = sys.stdout.buffer.fileno()
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
    except (AttributeError, OSError, ValueError):
        return
    try:
        os.dup2(devnull_fd, stdout_fd)
    finally:
        try:
            os.close(devnull_fd)
        except OSError:
            pass


def _read_text(path: str, overlay_text: str | None = None) -> str:
    if overlay_text is not None:
        return _normalize_source_text(overlay_text)
    try:
        return _read_disk_text(os.path.abspath(path))
    except (OSError, ValueError):
        return ""


def _decode_disk_text(data: bytes) -> str:
    from .common import decode_text_auto

    return decode_text_auto(data, stop_at_dos_eof=True, allow_invalid=True)[0]


def _read_disk_text(path: str) -> str:
    from .common import read_bytes

    return _decode_disk_text(read_bytes(path))


def _file_state(path: str) -> tuple[int, ...] | None:
    from .path_policy import read_file_stat

    try:
        stat = read_file_stat(path)
    except (OSError, ValueError):
        return None
    return stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size


def _sorted_dir_paths(
    root_dir: str, overlays: dict[str, str], suffix: str, entries=None
) -> list[str]:
    from .path_policy import (
        FilenameCaseCollisionError,
        read_directory,
        same_read_path,
        validate_input_paths,
        windows_filename_key,
    )

    out: dict[str, str] = {}
    root = os.path.abspath(root_dir)
    try:
        if entries is None:
            _, entries = read_directory(root)
        validate_input_paths(
            (
                entry.path
                for entry in entries
                if entry.name.lower().endswith(suffix) and entry.is_file()
            ),
            seen=out,
        )
    except FilenameCaseCollisionError:
        raise
    except (OSError, ValueError):
        pass
    overlay_paths = []
    for path in overlays:
        norm = os.path.abspath(path)
        if norm.lower().endswith(suffix) and same_read_path(
            os.path.dirname(norm), root
        ):
            overlay_paths.append(norm)
    for norm in validate_input_paths(overlay_paths, seen=out, allow_same_file=True):
        out[windows_filename_key(norm)] = norm
    return sorted(out.values(), key=lambda p: ascii_lower(os.path.basename(p)))


def _project_input_signature(
    root_dir: str, overlays: dict[str, str], inc_paths: list[str] | None = None
) -> tuple[Any, ...]:
    signature: list[tuple[Any, ...]] = []
    by_identity = _index_paths_by_identity(overlays)
    if inc_paths is None:
        inc_paths = _sorted_dir_paths(root_dir, overlays, ".inc")
    for path in inc_paths:
        overlay_text = _overlay_text_for_path(path, overlays, by_identity)
        if overlay_text is not None:
            signature.append((path, "overlay", _normalize_source_text(overlay_text)))
            continue
        state = _file_state(path)
        if state is None:
            signature.append((path, "missing"))
            continue
        signature.append((path, "file", state))
    return tuple(signature)


def _append_definition(
    defs: dict[str, list[DefinitionRecord]], record: DefinitionRecord
) -> None:
    defs.setdefault(ascii_lower(record.name), []).append(record)


def _format_form(form: Any) -> str:
    from . import const as C

    if isinstance(form, str):
        return form
    try:
        fv = int(form)
    except (TypeError, ValueError):
        return str(form)
    for name, code in C._FORM_CODE.items():
        try:
            if int(code) == fv:
                return str(name)
        except (TypeError, ValueError):
            continue
    return str(form)


def _render_arg_list(arg_list: list[dict[str, Any]] | None) -> str:
    from . import const as C

    if not arg_list:
        return "()"
    parts: list[str] = []
    for i, arg in enumerate(arg_list):
        form = _format_form(arg.get("form", C.FM_INT))
        name = str(arg.get("name", "") or "")
        label = name or f"arg{i}"
        seg = f"{label}: {form}"
        if arg.get("def_exist"):
            if form == C.FM_INT:
                seg += f" = {int(arg.get('def_int', 0) or 0)}"
            elif form == C.FM_STR:
                seg += f' = "{arg.get("def_str", "") or ""!s}"'
        parts.append(seg)
    return "(" + ", ".join(parts) + ")"


def _extract_iad2_definition_records(
    path: str,
    iad2: dict[str, Any],
    source_files: dict[int, tuple[str, str]],
) -> list[DefinitionRecord]:
    out: list[DefinitionRecord] = []
    decls = iad2.get("decls") if isinstance(iad2, dict) else None
    if not isinstance(decls, list):
        return out
    for decl in decls:
        if not isinstance(decl, dict):
            continue
        name = str(decl.get("name", "") or "")
        kind = str(decl.get("kind", "") or "")
        try:
            start_char = int(decl.get("start_char", -1))
        except (TypeError, ValueError):
            start_char = -1
        try:
            end_char = int(decl.get("end_char", -1))
        except (TypeError, ValueError):
            end_char = -1
        source_id = int(decl.get("source_id", -1))
        source = source_files.get(source_id)
        if source_id != 0 and source is None:
            continue
        if name:
            raw_line = int(decl.get("line", 1) or 1)
            out.append(
                DefinitionRecord(
                    name=name,
                    path=path if source_id == 0 else source[0],
                    line=max(1, raw_line),
                    kind=kind,
                    start_char=start_char,
                    end_char=end_char,
                )
            )
    return out


def _enrich_project_definitions(
    defs: dict[str, list[DefinitionRecord]],
    iad: dict[str, Any],
) -> None:
    from . import const as C

    prop_map = {str(x.get("name", "") or ""): x for x in iad.get("property_list", [])}
    cmd_map = iad["commands"]
    for records in defs.values():
        for record in records:
            if record.kind == "property":
                info = prop_map.get(record.name)
                if info:
                    form = _format_form(info.get("form", C.FM_INT))
                    size = int(info.get("size", 0) or 0)
                    record.detail = f"#property {record.name}: {form}"
                    if size:
                        record.detail += f"[{size}]"
                    record.scope = C.FM_GLOBAL
            elif record.kind == "command":
                info = cmd_map.get(record.name)
                if info:
                    form = _format_form(info.get("form", C.FM_INT))
                    arg_list = (
                        (info.get("arg_list") or {}).get("arg_list")
                        if isinstance(info.get("arg_list"), dict)
                        else []
                    )
                    record.signature = (
                        f"{record.name}{_render_arg_list(arg_list)} -> {form}"
                    )
                    record.detail = f"#command {record.signature}"
                    record.scope = C.FM_GLOBAL


def _build_project_context(
    root_dir: str, overlays: dict[str, str], inc_paths: list[str] | None = None
) -> ProjectContext:
    from . import const as C
    from .common import build_empty_ia_data

    from .CA import new_replace_tree
    from .IA import IncAnalyzer

    root = os.path.abspath(root_dir or ".")
    iad = build_empty_ia_data(new_replace_tree())
    defs: dict[str, list[DefinitionRecord]] = {}
    if inc_paths is None:
        inc_paths = _sorted_dir_paths(root, overlays, ".inc")
    passes: list[tuple[str, dict[str, Any]]] = []
    inc_iad2_by_path: dict[str, dict[str, Any]] = {}
    source_files = {}
    by_identity = _index_paths_by_identity(overlays)
    for source_id, inc_path in enumerate(inc_paths, 1):
        text = _read_text(
            inc_path, _overlay_text_for_path(inc_path, overlays, by_identity)
        )
        source_files[source_id] = (inc_path, text)
        iad2 = {"pt": [], "pl": [], "ct": [], "cl": []}
        ia = IncAnalyzer(
            _analysis_source_text(text), C.FM_GLOBAL, iad, iad2, sidecar=True
        )
        ia.source_id = source_id
        if not ia.step1():
            return ProjectContext(
                iad=None,
                definitions=defs,
                build_error=SourceDiagnostic(
                    path=inc_path,
                    line=max(1, int(ia.el or 1)),
                    message=f"inc: {ia.es or 'UNK_ERROR'}",
                    code="INC_STEP1",
                ),
            )
        for record in _extract_iad2_definition_records(inc_path, iad2, source_files):
            _append_definition(defs, record)
        iad2["decls"].clear()
        passes.append((inc_path, iad2))
    for source_id, (inc_path, iad2) in enumerate(passes, 1):
        ia = IncAnalyzer("", C.FM_GLOBAL, iad, iad2, sidecar=True)
        ia.source_id = source_id
        if not ia.step2():
            return ProjectContext(
                iad=None,
                definitions=defs,
                build_error=SourceDiagnostic(
                    path=inc_path,
                    line=max(1, int(ia.el or 1)),
                    message=f"inc: {ia.es or 'UNK_ERROR'}",
                    code="INC_STEP2",
                ),
            )
        for record in _extract_iad2_definition_records(inc_path, iad2, source_files):
            _append_definition(defs, record)
        inc_iad2_by_path[os.path.abspath(inc_path)] = {
            key: iad2[key]
            for key in (
                "replace_uses",
                "directive_tokens",
                "condition_names",
                "replacement_bodies",
            )
            if key in iad2
        }
    _enrich_project_definitions(defs, iad)
    link_command_names = {}
    if iad["inc_command_cnt"] > 0:
        link_command_names = {
            "cmd:" + ascii_lower(name): name for name in iad["commands"] if name
        }
    return ProjectContext(
        iad=iad,
        definitions=defs,
        build_error=None,
        inc_iad2_by_path=inc_iad2_by_path,
        source_files=source_files,
        link_command_names=link_command_names,
    )


_UTF16_SURROGATE_OR_ASTRAL = re.compile(r"[\ud800-\udfff\U00010000-\U0010ffff]")


def _columns_are_codepoints(text: str, position_encoding: str, end: int) -> bool:
    return (
        position_encoding == POSITION_ENCODING_UTF32
        or text.isascii()
        or (
            position_encoding == POSITION_ENCODING_UTF16
            and _UTF16_SURROGATE_OR_ASTRAL.search(text, 0, end) is None
        )
    )


def _encoding_units(text: str, position_encoding: str) -> int:
    if position_encoding == POSITION_ENCODING_UTF8:
        return len(text.encode("utf-8", "surrogatepass"))
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _char_to_lsp_character(
    line_text: str, character: int, position_encoding: str
) -> int:
    idx = max(0, min(len(line_text), int(character or 0)))
    if _columns_are_codepoints(line_text, position_encoding, idx):
        return idx
    return _encoding_units(line_text[:idx], position_encoding)


def _line_lsp_positions(
    line_text: str, columns: Iterable[int], position_encoding: str
) -> dict[int, int]:
    length = len(line_text)
    if _columns_are_codepoints(line_text, position_encoding, length):
        return {column: max(0, min(length, column)) for column in columns}
    positions = {}
    previous = units = 0
    for column in sorted(set(columns)):
        point = max(0, min(length, column))
        units += _encoding_units(line_text[previous:point], position_encoding)
        positions[column] = units
        previous = point
    return positions


def _lsp_character_to_char(
    line_text: str, character: int, position_encoding: str
) -> int:
    target = max(0, int(character or 0))
    end = min(target, len(line_text))
    if _columns_are_codepoints(line_text, position_encoding, end):
        return end
    current = 0
    for index, ch in enumerate(line_text):
        next_current = current + _encoding_units(ch, position_encoding)
        if next_current > target:
            return index
        if next_current == target:
            return index + 1
        current = next_current
    return len(line_text)


def _lsp_position_unit(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if not isinstance(value, int):
        return None
    if value < 0:
        return None
    return value


def _lsp_position_from_params(params: dict[str, Any]) -> tuple[int, int] | None:
    raw = (params or {}).get("position")
    if not isinstance(raw, dict):
        return None
    if "line" not in raw or "character" not in raw:
        return None
    line = _lsp_position_unit(raw.get("line"))
    character = _lsp_position_unit(raw.get("character"))
    if line is None or character is None:
        return None
    return line, character


def _dict_member(value: dict[str, Any], key: str) -> dict[str, Any]:
    raw = value.get(key) if isinstance(value, dict) else None
    if isinstance(raw, dict):
        return raw
    return {}


def _valid_document_uri(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    if "\x00" in value or "%00" in value:
        return None
    return value


def _text_document_uri_from_params(params: dict[str, Any]) -> str | None:
    raw = (params or {}).get("textDocument")
    if not isinstance(raw, dict):
        return None
    return _valid_document_uri(raw.get("uri"))


@lru_cache(maxsize=16)
def _split_lines_cached(text: str) -> tuple[str, ...]:
    return tuple(text.split("\n"))


def _line_text_at(text: str, line: int) -> str:
    lines = _split_lines_cached(text)
    if line < 0 or line >= len(lines):
        return ""
    return lines[line]


def _source_token_matches_text(source_text: str, token: SourceToken) -> bool:
    line_text = _line_text_at(source_text, token.line)
    if token.start_char < 0 or token.end_char > len(line_text):
        return False
    if token.end_char <= token.start_char:
        return False
    return ascii_lower(line_text[token.start_char : token.end_char]) == ascii_lower(
        token.text
    )


def _source_token_from_replace_use(item: dict[str, Any]) -> SourceToken | None:
    try:
        line = int(item.get("line", 1) or 1) - 1
        start_char = int(item.get("start_char", 0) or 0)
        end_char = int(item.get("end_char", start_char) or start_char)
    except (TypeError, ValueError):
        return None
    name = str(item.get("name", "") or "")
    if line < 0 or not name or end_char <= start_char:
        return None
    return SourceToken(
        text=name,
        line=line,
        start_char=start_char,
        end_char=end_char,
        kind="ident",
        source_id=int(item.get("source_id", 0)),
    )


def _line_range(
    text: str, line_no: int, position_encoding: str = POSITION_ENCODING_UTF16
) -> dict[str, Any]:
    lines = _split_lines_cached(text)
    idx = max(0, min(len(lines) - 1, line_no - 1))
    width = _char_to_lsp_character(lines[idx], len(lines[idx]), position_encoding)
    return {
        "start": {"line": idx, "character": 0},
        "end": {"line": idx, "character": width},
    }


def diagnostic_to_lsp(
    text: str,
    diagnostic: SourceDiagnostic,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> dict[str, Any]:
    item = {
        "range": _line_range(text, diagnostic.line, position_encoding),
        "severity": diagnostic.severity,
        "source": "ss-lsp",
        "message": diagnostic.message,
    }
    if diagnostic.code:
        item["code"] = diagnostic.code
    return item


def _atom_opt_int(atom: dict[str, Any]) -> int:
    try:
        return int(atom.get("opt", -1))
    except (AttributeError, TypeError, ValueError):
        return -1


def _scene_name_from_label_atom(lad: dict[str, Any], atom: dict[str, Any]) -> str:
    from . import const as C

    labels = lad.get("label_list", []) if isinstance(lad, dict) else []
    if atom.get("type") == C.LA_T["Z_LABEL"]:
        idx = int(atom.get("subopt", -1))
    else:
        idx = _atom_opt_int(atom)
    if 0 <= idx < len(labels):
        return "#" + str(labels[idx].get("name", "") or "")
    return "#"


def _unknown_name(lad: dict[str, Any], atom: dict[str, Any]) -> str:
    unknown = lad.get("unknown_list", []) if isinstance(lad, dict) else []
    idx = _atom_opt_int(atom)
    if 0 <= idx < len(unknown):
        return str(unknown[idx])
    return ""


def _source_token_from_atom(
    lad: dict[str, Any] | None, atom: dict[str, Any], name: str
) -> SourceToken | None:
    if not isinstance(lad, dict) or not isinstance(atom, dict):
        return None
    spans = lad.get("atom_span_list")
    if not isinstance(spans, list):
        return None
    try:
        atom_id = int(atom.get("id", -1))
    except (TypeError, ValueError):
        atom_id = -1
    if atom_id < 0 or atom_id >= len(spans):
        return None
    span = spans[atom_id]
    if not isinstance(span, dict):
        return None
    try:
        line = int(span.get("line", 1) or 1) - 1
        start_char = int(span.get("start_char", 0) or 0)
        end_char = int(span.get("end_char", start_char) or start_char)
    except (TypeError, ValueError):
        return None
    if line < 0 or end_char <= start_char:
        return None
    return SourceToken(
        text=name,
        line=line,
        start_char=start_char,
        end_char=end_char,
        kind="ident",
        source_id=int(span.get("source_id", 0)),
    )


def _source_file(result: AnalysisResult, source_id: int) -> tuple[str, str] | None:
    if source_id == 0:
        return result.path, result.text
    return result.project.source_files.get(source_id)


def _binding_symbol_id(path: str, kind: str, identity: str) -> str:
    prefixes = {
        "command": "cmd:",
        "local_command": "cmdlocal:",
        "property": "gprop:",
        "local_property": "lproplocal:",
        "call_property": "cproplocal:",
        "element": "element:",
    }
    prefix = prefixes[kind]
    if kind in ("local_command", "local_property", "call_property"):
        prefix += _path_identity(path) + ":"
    return prefix + ascii_lower(identity)


@lru_cache(maxsize=4)
def _unexpanded_tokens(text: str, inc: bool, _profile: int) -> dict[str, Any] | None:
    from .LA import source_tokens

    return _silent_stdout_call(source_tokens, _analysis_source_text(text), inc)


def _compiler_source_tokens_by_line(
    result: AnalysisResult,
) -> dict[int, list[SourceToken]]:
    from . import const as C

    if result._source_tokens_by_line is not None:
        return result._source_tokens_by_line
    out: dict[int, list[SourceToken]] = {}
    for item in result.directive_tokens:
        token = _source_token_from_replace_use(item)
        source = _source_file(result, token.source_id) if token is not None else None
        if (
            source is not None
            and _path_identity(source[0]) == _path_identity(result.path)
            and _source_token_matches_text(result.text, token)
        ):
            token.kind = "directive"
            out.setdefault(token.line, []).append(token)
    lad = result.lad or _unexpanded_tokens(
        result.text, result.path.lower().endswith(".inc"), C.CONST_PROFILE
    )
    spans = lad.get("atom_span_list") if isinstance(lad, dict) else None
    atoms = lad.get("atom_list") if isinstance(lad, dict) else None
    if not isinstance(spans, list) or not isinstance(atoms, list):
        result._source_tokens_by_line = out
        return out
    from .LA import KEYWORDS

    keyword_types = {C.LA_T[name] for name in KEYWORDS.values()}
    label_types = {C.LA_T[name] for name in ("LABEL", "Z_LABEL") if name in C.LA_T}
    for index, span in enumerate(spans):
        if not isinstance(span, dict) or int(span.get("source_id", 0)) != 0:
            continue
        atom = (
            atoms[index]
            if index < len(atoms) and isinstance(atoms[index], dict)
            else {}
        )
        try:
            atom_type = int(atom.get("type", C.LA_T["NONE"]) or C.LA_T["NONE"])
            line = int(span.get("line", 1) or 1) - 1
            start_char = int(span.get("start_char", 0) or 0)
            end_char = int(span.get("end_char", start_char) or start_char)
        except (TypeError, ValueError):
            continue
        text = str(span.get("text", "") or "")
        if line < 0 or not text or end_char <= start_char:
            continue
        token = SourceToken(
            text=text,
            line=line,
            start_char=start_char,
            end_char=end_char,
            kind="",
        )
        if not _source_token_matches_text(result.text, token):
            continue
        key = ascii_lower(text)
        if atom_type in label_types:
            kind = "label"
        elif atom_type in keyword_types:
            kind = "keyword"
        elif key in C._FORM_CODE:
            kind = "type"
        elif atom_type == C.LA_T.get("UNKNOWN"):
            kind = "ident"
        else:
            continue
        token.kind = kind
        out.setdefault(token.line, []).append(token)
    result._source_tokens_by_line = out
    return out


def _compiler_token_at_position(
    result: AnalysisResult,
    line: int,
    character: int,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> SourceToken | None:
    character = _lsp_character_to_char(
        _line_text_at(result.text, line), character, position_encoding
    )
    if result.native_tokens is not None:
        item = result.native_tokens.source_token_at(line, character)
        if item is None:
            return None
        word, start, end, kind = item
        return SourceToken(word, line, start, end, kind)
    if result._replacement_tokens_by_line is None:
        by_line: dict[int, list[SourceToken]] = {}
        for item in result.replace_uses:
            token = _source_token_from_replace_use(item)
            if (
                token is not None
                and token.source_id == 0
                and _source_token_matches_text(result.text, token)
            ):
                by_line.setdefault(token.line, []).append(token)
        result._replacement_tokens_by_line = by_line
    for token in result._replacement_tokens_by_line.get(line, ()):
        if token.start_char <= character <= token.end_char:
            return None
    boundary = None
    for token in _compiler_source_tokens_by_line(result).get(line, ()):
        if token.start_char <= character < token.end_char:
            return token
        if character == token.end_char:
            boundary = token
    return boundary


def _set_call_visibility(
    symbols: list[DefinitionRecord],
    events: list[tuple[int, int | None, tuple[int, int]]],
) -> None:
    end = None
    for _, index, position in sorted(events, key=lambda event: event[0], reverse=True):
        if index is None:
            end = position
        else:
            symbols[index].visibility = position, end


type _LinkMode = Literal["index", "rename"]
type _ScanMode = _LinkMode | Literal["document"]


def _collect_scene_symbols(
    result: AnalysisResult,
    sad: dict[str, Any] | None,
    inc_iad2: dict[str, Any],
    mode: _ScanMode,
    origins: Sequence[tuple[int, int, int]],
) -> tuple[
    dict[str, list[DefinitionRecord]],
    dict[str, DefinitionRecord],
    dict[str, DefinitionRecord],
    list[DefinitionRecord],
]:
    from . import const as C
    from .SA import statement_blocks

    lad = result.lad
    bindings = (result.mad or {}).get("bindings") or {}
    local_defs: dict[str, list[DefinitionRecord]] = {}
    label_defs: dict[str, DefinitionRecord] = {}
    z_label_defs: dict[str, DefinitionRecord] = {}
    doc_symbols: list[DefinitionRecord] = []

    events = []

    def scope_event(atom, index=None):
        atom_id = atom["id"]
        span = lad["atom_span_list"][atom_id]
        origin = span.get("origin", 0)
        if origin:
            line, start, end = origins[origin - 1]
        elif span["source_id"] == 0:
            line, start, end = span["line"], span["start_char"], span["end_char"]
        else:
            return
        events.append((atom_id, index, (line - 1, start if index is None else end)))

    def add_local(record: DefinitionRecord) -> None:
        if mode == "document":
            _append_definition(local_defs, record)
        doc_symbols.append(record)

    def record_for_atom(name, atom, kind, detail, *, scope="", signature=""):
        record = DefinitionRecord(
            name=name,
            path=result.path,
            line=max(1, int(atom.get("line", 1) or 1)),
            kind=kind,
            detail=detail,
            scope=scope,
            signature=signature,
        )
        token = _source_token_from_atom(lad, atom, name)
        source = _source_file(result, token.source_id) if token is not None else None
        if source is not None and _source_token_matches_text(source[1], token):
            record.path = source[0]
            record.line = token.line + 1
            record.start_char = token.start_char
            record.end_char = token.end_char
        binding = bindings.get(atom.get("id"))
        if binding is not None:
            record.symbol_id = _binding_symbol_id(result.path, binding[0], binding[1])
        elif record.kind in ("label", "z_label"):
            record.symbol_id = _label_symbol_id(result.path, record.name)
        return record

    root = (sad or {}).get("root") or {}
    pending = [(sentence, "") for sentence in reversed(root.get("sentense_list") or [])]

    while pending:
        sentence, current_command = pending.pop()
        if not isinstance(sentence, dict):
            continue
        nt = int(sentence.get("node_type", 0) or 0)
        if nt in (C.NT_S_LABEL, C.NT_S_Z_LABEL):
            is_z = nt == C.NT_S_Z_LABEL
            kind = "z_label" if is_z else "label"
            node = sentence.get(kind) or {}
            atom = (
                (node.get(kind) or node).get("atom") if isinstance(node, dict) else {}
            )
            if not isinstance(atom, dict):
                atom = node.get("atom") or {}
            name = _scene_name_from_label_atom(lad, atom)
            rec = record_for_atom(
                name,
                atom,
                kind,
                "z label" if is_z else "normal label",
            )
            (z_label_defs if is_z else label_defs)[ascii_lower(name)] = rec
            doc_symbols.append(rec)
            continue
        if nt == C.NT_S_DEF_CMD:
            node = sentence.get("def_cmd") or {}
            name_atom = (node.get("name") or {}).get("atom") or {}
            name = _unknown_name(lad, name_atom)
            for block in statement_blocks(sentence, nt):
                pending.extend((child, name) for child in reversed(block))
            if mode != "document":
                binding = bindings.get(name_atom.get("id"))
                if mode == "rename" or not binding or binding[0] != "command":
                    continue
            prop_list = node.get("prop_list") or []
            args = []
            for item in prop_list:
                nm = _unknown_name(lad, ((item.get("name") or {}).get("atom") or {}))
                args.append(
                    {
                        "name": nm,
                        "form": item.get("form_code", C.FM_INT),
                        "def_exist": False,
                    }
                )
            form = _format_form(node.get("form_code", C.FM_INT))
            signature = f"{name}{_render_arg_list(args)} -> {form}"
            add_local(
                record_for_atom(
                    name,
                    name_atom,
                    "command",
                    f"command {signature}",
                    signature=signature,
                    scope=C.FM_SCENE,
                )
            )
            if mode != "document":
                continue
            block = node["block"]
            scope_event(block["close_b"]["atom"])
            for item in prop_list:
                pname_atom = (item.get("name") or {}).get("atom") or {}
                pname = _unknown_name(lad, pname_atom)
                scope_event(block["open_b"]["atom"], len(doc_symbols))
                add_local(
                    record_for_atom(
                        pname,
                        pname_atom,
                        "property",
                        f"property {pname}: {_format_form(item.get('form_code', C.FM_INT))}",
                        scope=f"command {name}",
                    )
                )
            continue
        if nt == C.NT_S_DEF_PROP:
            if mode != "document":
                continue
            node = sentence.get("def_prop") or {}
            name_atom = (node.get("name") or {}).get("atom") or {}
            name = _unknown_name(lad, name_atom)
            scope = f"command {current_command}" if current_command else C.FM_SCENE
            scope_event(node["Property"]["atom"], len(doc_symbols))
            add_local(
                record_for_atom(
                    name,
                    name_atom,
                    "property",
                    f"property {name}: {_format_form(node.get('form_code', C.FM_INT))}",
                    scope=scope,
                )
            )
            continue

        for block in reversed(tuple(statement_blocks(sentence, nt))):
            pending.extend((child, current_command) for child in reversed(block))

    for record in _extract_iad2_definition_records(
        result.path, inc_iad2, result.project.source_files
    ):
        record.scope = "scene-local"
        record.symbol_id = _definition_symbol_id(replace(record, path=result.path))
        add_local(record)

    if events:
        _set_call_visibility(doc_symbols, events)
    return local_defs, label_defs, z_label_defs, doc_symbols


def _format_unknown_element_message(last: dict[str, Any]) -> str:
    from .const import UNICODE_WHITESPACE

    qname = str(last.get("qname") or "").strip(UNICODE_WHITESPACE)
    if qname:
        return f"{last.get('type', 'TNMSERR_MA_ELEMENT_UNKNOWN')} ({qname})"
    return str(last.get("type") or "TNMSERR_MA_ELEMENT_UNKNOWN")


def _analyze_ss_document(
    abs_path: str,
    text: str,
    project: ProjectContext,
    *,
    mode: _ScanMode,
    read_flags: bool,
) -> AnalysisResult:
    from .BS import BS, copy_ia_data
    from .CA import CharacterAnalizer
    from .LA import la_analize
    from .MA import MA
    from .SA import SA

    result = AnalysisResult(path=abs_path, text=text, project=project)
    iad = copy_ia_data(project.iad)
    pcad: dict[str, Any] = {}

    def finish(sad=None, *, complete=False):
        if not complete and mode != "document":
            return result
        local_defs, labels, z_labels, symbols = _collect_scene_symbols(
            result, sad, pcad.get("inc_iad2", {}), mode, ca.expansion_origins or ()
        )
        if complete:
            result.local_definitions = local_defs
            result.label_definitions = labels
            result.z_label_definitions = z_labels
            result.document_symbols = symbols
        else:
            result._partial_completion_definitions = local_defs, labels, z_labels
        return result

    ca = CharacterAnalizer(sidecar=True, track_origins=mode == "document")
    compiled = ca.analize_file(_analysis_source_text(text), iad, pcad)
    if mode == "document":
        result.directive_tokens = pcad.get("directive_tokens", [])
    if not compiled:
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=max(1, int(ca.get_error_line() or 1)),
                message=ca.get_error_str() or "UNK_ERROR",
                code="CA",
            )
        )
        return finish()
    result.replace_uses = [
        item for item in pcad.get("replace_uses", []) if isinstance(item, dict)
    ]
    if read_flags:
        pcad["read_flag_origins"] = ca.expansion_origins
    lad, err = la_analize(pcad)
    if err:
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=max(1, int(err.get("line", 1) or 1)),
                message=err.get("str") or "UNK_ERROR",
                code="LA",
            )
        )
        return finish()
    result.lad = lad
    sa = SA(iad, lad)
    ok, sad = sa.analize()
    for message, atom in sa.warnings.items():
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=max(1, int(atom.get("line", 1) or 1)),
                message=message,
                severity=SEVERITY_WARNING,
                code="SA",
            )
        )
    if not ok:
        atom = sa.last.get("atom") or {}
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=max(1, int(atom.get("line", 1) or 1)),
                message=str(sa.last.get("type") or "UNK_ERROR"),
                code="SA",
            )
        )
        return finish(sad)
    ma = MA(iad, lad, sad)
    ok, mad = ma.analize()
    if not ok:
        atom = ma.last.get("atom") or {}
        message = _format_unknown_element_message(ma.last)
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=max(1, int(atom.get("line", 1) or 1)),
                message=message,
                code="MA",
            )
        )
        return finish(sad)
    result.mad = mad
    if mode != "index":
        bs = BS()
        read_flag_atoms = [] if read_flags else None
        if not bs.compile(iad, lad, mad, read_flag_atoms=read_flag_atoms):
            result.diagnostics.append(
                SourceDiagnostic(
                    path=abs_path,
                    line=max(1, bs.error_line),
                    message=bs.error_code,
                    code="BS",
                )
            )
            return finish(sad)
        if read_flag_atoms is not None:
            spans = lad["read_flag_span_list"]
            result.read_flag_ranges = [
                spans[atom] if 0 <= atom < len(spans) else []
                for atom in read_flag_atoms
            ]
    return finish(sad, complete=True)


def analyze_document(
    path: str,
    text: str,
    project: ProjectContext,
    *,
    mode: _ScanMode = "document",
    read_flags: bool = False,
) -> AnalysisResult:
    abs_path = os.path.abspath(path)
    text = _normalize_source_text(text)
    lower_path = abs_path.lower()
    kind = (
        "ss"
        if lower_path.endswith(".ss")
        else ("inc" if lower_path.endswith(".inc") else "other")
    )
    result = AnalysisResult(path=abs_path, text=text, project=project)
    if kind == "other":
        return result
    if project.build_error is not None:
        if _path_identity(project.build_error.path) == _path_identity(abs_path):
            result.diagnostics.append(project.build_error)
            return result
        result.diagnostics.append(
            SourceDiagnostic(
                path=abs_path,
                line=1,
                message=(
                    f"Failed to parse dependent inc: {os.path.basename(project.build_error.path)}"
                    f":{project.build_error.line}: {project.build_error.message}"
                ),
                code="INC_DEPENDENCY",
            )
        )
        return result
    if kind == "inc":
        data, definitions = project.inc_document(abs_path)
        result.replace_uses = data.get("replace_uses", [])
        if mode == "document":
            result.directive_tokens = data.get("directive_tokens", [])
        result.document_symbols = definitions
        return result
    return _analyze_ss_document(
        abs_path, text, project, mode=mode, read_flags=mode == "document" and read_flags
    )


_SCAN_WORKER_PROJECT: ProjectContext | None = None


def _scan_worker_count() -> int:
    try:
        cpu_count = os.process_cpu_count()
    except AttributeError:
        cpu_count = os.cpu_count()
    worker_count = max(1, int(cpu_count or 2) // 2)
    if sys.platform == "win32":
        worker_count = min(worker_count, 61)
    return worker_count


def _init_scan_worker(project: ProjectContext) -> None:
    from .CA import build_replace_tree

    global _SCAN_WORKER_PROJECT
    gc.enable()
    if project.iad is not None:
        project.iad["replace_tree"] = build_replace_tree(
            project.iad["macro_defs"].values()
        )
    _SCAN_WORKER_PROJECT = project


def _scan_worker_project() -> ProjectContext:
    project = _SCAN_WORKER_PROJECT
    if project is None:
        raise RuntimeError("scan worker project is not initialized")
    return project


type LinkScanResult = tuple[bool, list[DefinitionRecord], OccurrenceTable, list[str]]


def _link_scan_result(result: AnalysisResult) -> LinkScanResult:
    return (
        any(item.severity == SEVERITY_ERROR for item in result.diagnostics),
        [rec for rec in result.document_symbols if rec.symbol_id.startswith("cmd:")],
        _pack_occurrences(occurrences_for_result(result)),
        list(result.unmapped_bindings),
    )


def _build_native_lsp_project(project: ProjectContext) -> Any:
    from . import const as C
    from .native_ops import (
        _native_compile_constants_config,
        is_native_available,
        native_accel,
    )

    if not is_native_available() or project.build_error is not None:
        return None
    try:
        return native_accel.lsp_build_project(
            {
                "constants": _native_compile_constants_config(),
                "mwnd": C.FM_MWND,
                "inc_docs": [
                    {"path": path, "text": _analysis_source_text(text)}
                    for path, text in project.source_files.values()
                ],
            }
        )
    except Exception:
        return None


def _native_definition_record(
    item: dict[str, Any], fallback_path: str
) -> DefinitionRecord:
    return DefinitionRecord(
        name=str(item.get("name", "") or ""),
        path=str(item.get("path", "") or fallback_path),
        line=max(1, _native_int_field(item, "line", 1)),
        kind=str(item.get("kind", "") or ""),
        symbol_id=str(item.get("symbol_id", "") or ""),
        detail=str(item.get("detail", "") or ""),
        scope=str(item.get("scope", "") or ""),
        signature=str(item.get("signature", "") or ""),
        start_char=_native_int_field(item, "start_char", -1),
        end_char=_native_int_field(item, "end_char", -1),
    )


def _native_scan_document_result(
    native_project: Any, path: str, text: str, mode: _ScanMode, read_flags: bool = False
) -> dict[str, Any] | None:
    if native_project is None or not path.lower().endswith(".ss") or "\r" in text:
        return None
    from .native_ops import native_accel
    from .path_policy import windows_filename_key

    try:
        path = os.path.abspath(path)
        result = native_accel.lsp_scan_document(
            native_project,
            path,
            windows_filename_key(path),
            _analysis_source_text(text),
            mode,
            read_flags,
        )
    except Exception:
        return None
    return result if isinstance(result, dict) else None


def _native_link_data(
    result: dict[str, Any] | None, path: str
) -> LinkScanResult | None:
    if result is None:
        return None
    commands_raw = result.get("commands")
    occurrences_raw = result.get("occurrences")
    unmapped_raw = result.get("unmapped_bindings")
    if (
        not isinstance(commands_raw, list)
        or not isinstance(occurrences_raw, tuple)
        or not isinstance(unmapped_raw, list)
        or not all(isinstance(item, str) for item in unmapped_raw)
    ):
        return None
    try:
        symbols, positions = occurrences_raw
        if (
            not isinstance(symbols, list)
            or not isinstance(positions, bytes)
            or len(positions) % _OCCURRENCE_POSITION.size
        ):
            return None
        return (
            result.get("error") is not None,
            [
                _native_definition_record(item, path)
                for item in commands_raw
                if isinstance(item, dict)
            ],
            OccurrenceTable(symbols, positions),
            unmapped_raw,
        )
    except Exception:
        return None


def _native_int_field(item: dict[str, Any], name: str, default: int) -> int:
    raw = item.get(name, default)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _native_scene_analysis_result(
    native_project: Any,
    path: str,
    text: str,
    project: ProjectContext,
    read_flags: bool,
) -> AnalysisResult | None:
    result = _native_scan_document_result(
        native_project, path, text, "document", read_flags
    )
    if result is None:
        return None
    link = _native_link_data(result, path)
    if link is None:
        return None
    symbols_raw = result.get("document_symbols")
    read_flag_ranges = result.get("read_flag_ranges")
    if not isinstance(symbols_raw, list) or (
        read_flags and not link[0] and not isinstance(read_flag_ranges, list)
    ):
        return None
    try:
        analysis = AnalysisResult(
            path=path,
            text=text,
            project=project,
            native_link=link,
            native_tokens=result["native_tokens"],
            document_symbols=[
                _native_definition_record(item, path)
                for item in symbols_raw
                if isinstance(item, dict)
            ],
            read_flag_ranges=read_flag_ranges,
        )
        _set_call_visibility(analysis.document_symbols, result["call_events"])
        for record in analysis.document_symbols:
            if record.kind == "label":
                analysis.label_definitions[ascii_lower(record.name)] = record
            elif record.kind == "z_label":
                analysis.z_label_definitions[ascii_lower(record.name)] = record
            else:
                _append_definition(analysis.local_definitions, record)
        if link[0]:
            code, line, message, qname = result["error"]
            if code == "MA":
                message = _format_unknown_element_message(
                    {"type": message, "qname": qname}
                )
            analysis.diagnostics.append(
                SourceDiagnostic(path, line, message, code=code)
            )
            analysis._partial_completion_definitions = (
                analysis.local_definitions,
                analysis.label_definitions,
                analysis.z_label_definitions,
            )
            analysis.local_definitions = {}
            analysis.label_definitions = {}
            analysis.z_label_definitions = {}
            analysis.document_symbols = []
        return analysis
    except Exception:
        return None


def _link_scan_worker(job: tuple[str, str], *, mode: _LinkMode) -> LinkScanResult:
    path, text = job
    return _link_scan_result(
        _silent_stdout_call(
            analyze_document, path, text, project=_scan_worker_project(), mode=mode
        )
    )


def _range(
    line: int,
    start_char: int,
    end_char: int,
    line_text: str | None = None,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> dict[str, Any]:
    if line_text is not None:
        start_char = _char_to_lsp_character(line_text, start_char, position_encoding)
        end_char = _char_to_lsp_character(line_text, end_char, position_encoding)
    return {
        "start": {"line": max(0, line), "character": max(0, start_char)},
        "end": {"line": max(0, line), "character": max(start_char, end_char)},
    }


def _definition_range(
    text: str,
    record: DefinitionRecord,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> dict[str, Any]:
    try:
        line = int(record.line or 1) - 1
        start_char = int(record.start_char)
        end_char = int(record.end_char)
    except (TypeError, ValueError):
        return _line_range(text, record.line, position_encoding)
    if (
        line >= 0
        and line < len(_split_lines_cached(text))
        and start_char >= 0
        and end_char > start_char
    ):
        return _range(
            line,
            start_char,
            end_char,
            _line_text_at(text, line),
            position_encoding,
        )
    return _line_range(text, record.line, position_encoding)


def _macro_symbol_id(kind: str, name: str) -> str:
    return "macro:" + ascii_lower(kind) + ":" + ascii_lower(name)


def _local_macro_symbol_id(kind: str, path: str, name: str) -> str:
    return (
        "macrolocal:"
        + ascii_lower(kind)
        + ":"
        + _path_identity(path)
        + ":"
        + ascii_lower(name)
    )


def _label_symbol_id(path: str, name: str) -> str:
    return "label:" + _path_identity(path) + ":" + ascii_lower(name)


def _definition_symbol_id(record: DefinitionRecord) -> str:
    if record.symbol_id:
        return record.symbol_id
    if record.kind in ("command", "property"):
        from . import const as C

        local = record.scope in ("scene-local", C.FM_SCENE)
        kind = ("local_" if local else "") + record.kind
        return _binding_symbol_id(record.path, kind, record.name)
    if record.kind in ("label", "z_label"):
        return _label_symbol_id(record.path, record.name)
    if record.kind in ("macro", "define", "replace"):
        if ascii_lower(record.scope) == "scene-local" and str(record.path):
            return _local_macro_symbol_id(record.kind, record.path, record.name)
        return _macro_symbol_id(record.kind, record.name)
    return ""


def _definition_renamable(record: DefinitionRecord) -> bool:
    return (
        bool(record.name)
        and (
            record.kind in ("command", "property")
            or (
                record.scope != "scene-local"
                and record.kind in ("macro", "define", "replace")
            )
        )
        and not _definition_symbol_id(record).startswith("element:")
    )


def _collect_occurrences(result: AnalysisResult) -> list[SymbolOccurrence]:
    from . import const as C

    out = []
    seen = set()

    def append(token, symbol_id, kind, semantic_type, declaration, renamable):
        source = _source_file(result, token.source_id) if token is not None else None
        if source is None or not _source_token_matches_text(source[1], token):
            result.unmapped_bindings.append(symbol_id)
            return
        marker = (
            source[0],
            token.line,
            token.start_char,
            token.end_char,
            symbol_id,
            declaration,
        )
        if marker in seen:
            return
        seen.add(marker)
        out.append(
            SymbolOccurrence(
                symbol_id,
                source[0],
                token.line,
                token.start_char,
                token.end_char,
                kind,
                semantic_type,
                token.text,
                declaration,
                renamable,
            )
        )

    lad = result.lad or {}
    bindings = (result.mad or {}).get("bindings") or {}
    for atom in lad.get("atom_list", []):
        binding = bindings.get(atom["id"])
        if binding is not None:
            kind, identity, declaration, parameter = binding
            name = _unknown_name(lad, atom)
            token = _source_token_from_atom(lad, atom, name)
            semantic_type = (
                "element"
                if kind == "element"
                else "parameter"
                if parameter
                else "function"
                if kind in ("command", "local_command")
                else "variable"
            )
            append(
                token,
                _binding_symbol_id(result.path, kind, identity),
                "command" if kind in ("command", "local_command") else "property",
                semantic_type,
                declaration,
                kind != "element",
            )
        elif atom["type"] in (C.LA_T["LABEL"], C.LA_T["Z_LABEL"]):
            name = _scene_name_from_label_atom(lad, atom)
            record = result.label_definitions.get(
                ascii_lower(name)
            ) or result.z_label_definitions.get(ascii_lower(name))
            token = _source_token_from_atom(lad, atom, name)
            declaration = (
                record is not None
                and token is not None
                and (record.line - 1, record.start_char)
                == (token.line, token.start_char)
            )
            append(
                token,
                _label_symbol_id(result.path, name),
                "label",
                "variable",
                declaration,
                False,
            )
    for item in result.replace_uses:
        name = item["name"]
        if item["declaration"] is None:
            command = name in result.project.iad["commands"]
            kind = "command" if command else "property"
            append(
                _source_token_from_replace_use(item),
                _binding_symbol_id(result.path, kind, name),
                kind,
                "function" if command else "variable",
                False,
                True,
            )
            continue
        kind, source_id = item["declaration"]
        identity = (
            _local_macro_symbol_id(kind, result.path, name)
            if source_id == 0
            else _macro_symbol_id(kind, name)
        )
        append(
            _source_token_from_replace_use(item),
            identity,
            "macro",
            "macro",
            False,
            source_id != 0,
        )
    for record in result.document_symbols:
        macro = record.kind in ("macro", "define", "replace")
        if record.scope != "scene-local" and not result.path.lower().endswith(".inc"):
            continue
        if record.start_char < 0 or record.end_char <= record.start_char:
            continue
        out.append(
            SymbolOccurrence(
                _definition_symbol_id(record),
                record.path,
                record.line - 1,
                record.start_char,
                record.end_char,
                "macro" if macro else record.kind,
                "macro"
                if macro
                else "function"
                if record.kind == "command"
                else "variable",
                record.name,
                True,
                _definition_renamable(record),
            )
        )
    return sorted(
        out,
        key=lambda item: (
            item.path,
            item.line,
            item.start_char,
            item.end_char,
            item.symbol_id,
        ),
    )


def occurrences_for_result(result: AnalysisResult) -> list[SymbolOccurrence]:
    if result.occurrences is not None:
        return result.occurrences
    if result.path.lower().endswith((".ss", ".inc")):
        result.occurrences = _collect_occurrences(result)
    else:
        result.occurrences = []
    return result.occurrences


def _occurrence_position(item: SymbolOccurrence) -> tuple[str, int, int, int]:
    from .path_policy import windows_filename_key

    return (
        windows_filename_key(item.path),
        item.line,
        item.start_char,
        item.end_char,
    )


def _index_include_occurrences(
    tables: Iterable[OccurrenceTable],
) -> dict[str, list[SymbolOccurrence]]:
    out: dict[str, list[SymbolOccurrence]] = {}
    identity = cache(_path_identity)
    seen = set()
    for table in tables:
        groups = {
            i
            for i, group in enumerate(table.symbols)
            if group[1].lower().endswith(".inc")
        }
        for item in table.occurrences(groups):
            path = identity(item.path)
            marker = (
                path,
                item.line,
                item.start_char,
                item.end_char,
                item.symbol_id,
                item.definition,
            )
            if marker in seen:
                continue
            seen.add(marker)
            out.setdefault(path, []).append(item)
    return out


def _collect_ss_string_semantics(result: AnalysisResult) -> list[StringSemanticRange]:
    from . import const as C

    from . import textmap as tm

    text = result.text
    lad = result.lad
    mad = result.mad
    if not isinstance(lad, dict) or not isinstance(mad, dict):
        return []
    atom_list = lad.get("atom_list") or []
    spans = lad.get("atom_span_list")
    if not isinstance(spans, list):
        return []
    atom_type_map = {
        tm._int_value(atom.get("id")): tm._int_value(atom.get("type"))
        for atom in atom_list
        if isinstance(atom, dict)
    }
    root = mad.get("root")
    if not isinstance(root, dict):
        return []
    kind_map = tm._collect_compiled_string_kinds(
        root, atom_type_map, lad.get("unknown_list") or []
    )
    str_list = lad.get("str_list") or []
    line_count = len(_split_lines_cached(text))
    out: list[StringSemanticRange] = []
    seen: set[tuple[int, int, int, str]] = set()

    def add_range(
        line: int,
        start_char: int,
        end_char: int,
        semantic_type: str,
    ) -> None:
        if line < 0 or line >= line_count:
            return
        start = max(0, start_char)
        end = max(start, end_char)
        key = (line, start, end, semantic_type)
        if key in seen or end <= start:
            return
        seen.add(key)
        out.append(
            StringSemanticRange(
                line=line,
                start_char=start,
                end_char=end,
                semantic_type=semantic_type,
            )
        )

    for atom in atom_list:
        if not isinstance(atom, dict):
            continue
        if atom.get("type") != C.LA_T["VAL_STR"]:
            continue
        aid = tm._int_value(atom.get("id"))
        opt = tm._int_value(atom.get("opt"))
        if aid < 0 or aid >= len(spans) or opt < 0 or opt >= len(str_list):
            continue
        span = spans[aid]
        if not isinstance(span, dict) or int(span.get("source_id", 0)) != 0:
            continue
        try:
            line = int(span.get("line", 1) or 1) - 1
            start_char = int(span.get("start_char", 0) or 0)
            end_char = int(span.get("end_char", start_char) or start_char)
        except (TypeError, ValueError):
            continue
        if line < 0 or line >= line_count or end_char <= start_char:
            continue
        token = SourceToken(
            text=str(span.get("text", "") or ""),
            line=line,
            start_char=start_char,
            end_char=end_char,
            kind="string",
        )
        if not _source_token_matches_text(text, token):
            continue
        kind = int(kind_map.get(aid, tm.TEXTMAP_KIND_OTHER) or tm.TEXTMAP_KIND_OTHER)
        semantic_type = (
            "dialogue"
            if kind == tm.TEXTMAP_KIND_DIALOGUE
            else ("speakerName" if kind == tm.TEXTMAP_KIND_NAME else "string")
        )
        add_range(line, start_char, end_char, semantic_type)
    out.sort(
        key=lambda item: (item.line, item.start_char, item.end_char, item.semantic_type)
    )
    return out


def occurrences_at_position(
    result: AnalysisResult,
    line: int,
    character: int,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> tuple[SymbolOccurrence, ...]:
    character = _lsp_character_to_char(
        _line_text_at(result.text, line), character, position_encoding
    )
    if result.native_link is not None:
        items = result.native_link[2].occurrences(
            source_line=(os.path.abspath(result.path), line)
        )
    else:
        if result._occurrences_by_line is None:
            by_line: dict[int, list[SymbolOccurrence]] = {}
            path = result.path
            path_key = _path_identity(path)
            for occurrence in occurrences_for_result(result):
                if (
                    occurrence.path == path
                    or _path_identity(occurrence.path) == path_key
                ):
                    by_line.setdefault(occurrence.line, []).append(occurrence)
            result._occurrences_by_line = by_line
        items = result._occurrences_by_line.get(line, ())
    return _occurrences_at_column(items, character)


def _occurrences_at_column(
    items: Iterable[SymbolOccurrence], character: int
) -> tuple[SymbolOccurrence, ...]:
    selected = None
    matches = {}
    for item in items:
        if (
            not item.start_char <= character <= item.end_char
            or item.start_char == item.end_char
        ):
            continue
        span = item.start_char, item.end_char
        if selected is None or selected[1] == character < item.end_char:
            selected = span
            matches.clear()
        if span == selected:
            matches.setdefault(item.symbol_id, item)
    return tuple(matches.values())


def semantic_tokens_for_result(
    result: AnalysisResult,
    unused_macro_symbol_ids: set[str],
    position_encoding: str,
) -> list[int]:
    candidates: list[tuple[int, int, int, int, int, int]] = []
    identity = _path_identity(result.path)

    def modifiers_for(symbol_id: str, kind: str, declaration: bool) -> int:
        if not declaration:
            return 0
        modifiers = SEMANTIC_TOKEN_MODIFIER_BITS["declaration"]
        if kind == "macro" and symbol_id in unused_macro_symbol_ids:
            modifiers |= SEMANTIC_TOKEN_MODIFIER_BITS["unused"]
        return modifiers

    if result.native_tokens is not None and result.native_link is not None:
        table = result.native_link[2]
        styles = [
            (
                SEMANTIC_TOKEN_TYPE_INDEX[semantic],
                modifiers_for(symbol, kind, declaration),
            )
            if path == result.path or _path_identity(path) == identity
            else None
            for symbol, path, kind, semantic, _, declaration, _ in table.symbols
        ]
        return result.native_tokens.semantic_tokens(
            result.text,
            position_encoding,
            SEMANTIC_TOKEN_TYPE_INDEX,
            styles,
            table.positions,
        )
    if result.string_semantics is None:
        result.string_semantics = (
            _collect_ss_string_semantics(result)
            if result.path.lower().endswith(".ss")
            else []
        )

    def add_token(
        line: int,
        start_char: int,
        end_char: int,
        token_type: str,
        modifiers: int,
        priority: int,
    ) -> None:
        token_type_id = SEMANTIC_TOKEN_TYPE_INDEX.get(token_type)
        if token_type_id is None or end_char <= start_char:
            return
        candidates.append(
            (priority, line, start_char, end_char, token_type_id, modifiers)
        )

    for occurrence in occurrences_for_result(result):
        if (
            occurrence.path != result.path
            and _path_identity(occurrence.path) != identity
        ):
            continue
        modifiers = modifiers_for(
            occurrence.symbol_id, occurrence.kind, occurrence.definition
        )
        add_token(
            occurrence.line,
            occurrence.start_char,
            occurrence.end_char,
            occurrence.semantic_type,
            modifiers,
            50,
        )
    for item in result.string_semantics:
        add_token(
            item.line,
            item.start_char,
            item.end_char,
            item.semantic_type,
            0,
            100,
        )
    for token in chain.from_iterable(_compiler_source_tokens_by_line(result).values()):
        if token.kind == "keyword":
            add_token(token.line, token.start_char, token.end_char, "keyword", 0, 10)
        elif token.kind == "type":
            add_token(token.line, token.start_char, token.end_char, "type", 0, 10)
    selected: dict[tuple[int, int, int], tuple[int, int]] = {}
    starts: dict[int, list[int]] = {}
    for _, line, start_char, _, _, _ in candidates:
        starts.setdefault(line, []).append(start_char)
    starts = {line: sorted(set(values)) for line, values in starts.items()}
    occupied: dict[int, list[int | None]] = {
        line: [None] * (len(values) + 1) for line, values in starts.items()
    }
    for (
        _priority,
        line,
        start_char,
        end_char,
        token_type_id,
        modifiers,
    ) in sorted(candidates, key=lambda item: (-item[0], item[1], item[2])):
        coordinates = starts[line]
        ranges = occupied[line]
        index = bisect_left(coordinates, end_char)
        while index > 0:
            if ranges[index] is not None and ranges[index] > start_char:
                break
            index -= index & -index
        if index:
            continue
        index = bisect_left(coordinates, start_char) + 1
        while index < len(ranges):
            if ranges[index] is None or ranges[index] < end_char:
                ranges[index] = end_char
            index += index & -index
        selected[(line, start_char, end_char)] = (token_type_id, modifiers)
    data: list[int] = []
    prev_line = 0
    prev_start = 0
    lines = _split_lines_cached(result.text)
    for line, group in groupby(sorted(selected), key=lambda item: item[0]):
        tokens = list(group)
        line_text = lines[line] if 0 <= line < len(lines) else ""
        positions = _line_lsp_positions(
            line_text,
            (point for _, start, end in tokens for point in (start, end)),
            position_encoding,
        )
        for _, start_char, end_char in tokens:
            token_type_id, modifiers = selected[(line, start_char, end_char)]
            start_char = positions[start_char]
            end_char = positions[end_char]
            if end_char <= start_char:
                continue
            delta_line = line - prev_line
            delta_start = start_char if delta_line else start_char - prev_start
            data.extend(
                [
                    delta_line,
                    delta_start,
                    end_char - start_char,
                    token_type_id,
                    modifiers,
                ]
            )
            prev_line = line
            prev_start = start_char
    return data


def _scene_references(
    result: AnalysisResult, symbols: tuple[str, ...]
) -> list[SymbolOccurrence]:
    wanted = set(symbols)
    if result.native_link is not None:
        table = result.native_link[2]
        groups = {i for i, group in enumerate(table.symbols) if group[0] in wanted}
        items = table.occurrences(groups)
    else:
        items = (
            item for item in occurrences_for_result(result) if item.symbol_id in wanted
        )
    return sorted(items, key=_occurrence_position)


def _occurrence_ranges(
    occurrences: Iterable[SymbolOccurrence],
    position_encoding: str,
    text_for_path: Any,
) -> list[tuple[str, dict[str, Any]]]:
    unique: list[SymbolOccurrence] = []
    seen: set[tuple[str, int, int, int]] = set()
    files: dict[str, dict[int, set[int]]] = {}
    absolute_paths: dict[str, str] = {}
    for occurrence in occurrences:
        path = occurrence.path
        absolute = absolute_paths.get(path)
        if absolute is None:
            absolute = absolute_paths[path] = os.path.abspath(path)
        key = (absolute, occurrence.line, occurrence.start_char, occurrence.end_char)
        if key in seen:
            continue
        seen.add(key)
        unique.append(occurrence)
        files.setdefault(path, {}).setdefault(occurrence.line, set()).update(
            (occurrence.start_char, occurrence.end_char)
        )
    positions = {}
    for path, columns in files.items():
        text = text_for_path(path)
        lines = text.split("\n", max(0, min(max(columns), len(text)) + 1))
        for line, points in columns.items():
            line_text = lines[line] if 0 <= line < len(lines) else ""
            positions[path, line] = _line_lsp_positions(
                line_text, points, position_encoding
            )
    out = []
    for occurrence in unique:
        line_positions = positions[occurrence.path, occurrence.line]
        out.append(
            (
                occurrence.path,
                _range(
                    occurrence.line,
                    line_positions[occurrence.start_char],
                    line_positions[occurrence.end_char],
                ),
            )
        )
    return out


def _rewrite_rename_line(
    line: str, edits: list[SymbolOccurrence], new_name: str
) -> str:
    parts = []
    previous_end = 0
    for item in edits:
        if item.start_char < previous_end:
            for edit in reversed(edits):
                line = line[: edit.start_char] + new_name + line[edit.end_char :]
            return line
        parts.extend((line[previous_end : item.start_char], new_name))
        previous_end = item.end_char
    parts.append(line[previous_end:])
    return "".join(parts)


def _file_document_path(path: str) -> str:
    directory, name = os.path.split(os.path.abspath(path))
    return os.path.join(os.path.realpath(directory), name)


def path_to_uri(path: str) -> str:
    return Path(_file_document_path(path)).as_uri()


def _document_location(uri: str) -> tuple[str, str]:
    from urllib.parse import unquote, urlsplit

    parsed = urlsplit(uri)
    if parsed.scheme != "file":
        return uri, "uri:" + uri
    path = unquote(parsed.path)
    host = str(parsed.netloc or "")
    if host and ascii_lower(host) != "localhost":
        path = f"//{host}{path}"
    if os.name == "nt" and re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    path = _file_document_path(path)
    return path, "file:" + _path_identity(path)


def _symbol_kind(record: DefinitionRecord) -> int:
    if record.kind == "command":
        return SYMBOL_KIND_FUNCTION
    if record.kind == "property":
        return SYMBOL_KIND_VARIABLE
    if record.kind in ("label", "z_label"):
        return SYMBOL_KIND_KEY
    if record.kind in ("macro", "define", "replace"):
        return SYMBOL_KIND_CONSTANT
    return SYMBOL_KIND_STRING


def document_symbols_to_lsp(
    result: AnalysisResult,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int, int, str, str]] = set()
    for rec in result.document_symbols:
        if _path_identity(rec.path) != _path_identity(result.path):
            continue
        key = (rec.name, rec.line, rec.start_char, rec.end_char, rec.kind, rec.scope)
        if key in seen:
            continue
        seen.add(key)
        rng = _line_range(result.text, rec.line, position_encoding)
        selection_range = _definition_range(result.text, rec, position_encoding)
        out.append(
            {
                "name": rec.name,
                "detail": rec.detail,
                "kind": _symbol_kind(rec),
                "range": rng,
                "selectionRange": selection_range,
            }
        )
    return out


@lru_cache(maxsize=1)
def _builtin_records(_profile: int) -> dict[str, list[DefinitionRecord]]:
    from . import const as C
    from .common import system_element_definitions

    out: dict[str, list[DefinitionRecord]] = {}
    for parent, info in system_element_definitions():
        name = info["name"]
        form = _format_form(info["form"])
        kind = "command" if info["type"] == C.ET_COMMAND else "property"
        signature = ""
        if kind == "command":
            arg_map = info["arg_map"]
            primary = min(key for key in arg_map if key >= 0)
            args = arg_map[primary]["arg_list"]
            signature = f"{name}{_render_arg_list(args)} -> {form}"
        rec = DefinitionRecord(
            name=name,
            path="",
            line=1,
            kind=kind,
            detail=signature or f"{name}: {form}",
            scope=parent,
            symbol_id=f"element:{parent}:{info['code']}",
            signature=signature,
        )
        _append_definition(out, rec)
    return out


def _index_definition_symbols(
    records: Iterable[DefinitionRecord],
) -> dict[str, list[DefinitionRecord]]:
    symbols: dict[str, list[DefinitionRecord]] = {}
    for record in records:
        symbols.setdefault(_definition_symbol_id(record), []).append(record)
    return symbols


def _completion_key_index(
    definitions: dict[str, list[DefinitionRecord]],
) -> list[tuple[str, int]]:
    return sorted((key, index) for index, key in enumerate(definitions))


def _matching_definitions(
    definitions: dict[str, list[DefinitionRecord]],
    prefix: str,
    keys: list[tuple[str, int]] | None = None,
) -> Iterable[DefinitionRecord]:
    if not prefix or keys is None:
        for key, records in definitions.items():
            if key.startswith(prefix):
                yield from records
        return
    matches = []
    for index in range(bisect_left(keys, (prefix, 0)), len(keys)):
        key, order = keys[index]
        if not key.startswith(prefix):
            break
        matches.append((order, key))
    for _, key in sorted(matches):
        yield from definitions[key]


@lru_cache(maxsize=1)
def _completion_tables(
    profile: int,
) -> tuple[list[str], list[tuple[str, int]], list[str]]:
    from . import const as C

    from .LA import KEYWORDS

    return (
        sorted(KEYWORDS),
        _completion_key_index(_builtin_records(profile)),
        sorted(C._FORM_CODE),
    )


DIRECTIVES = sorted(DIRECTIVE_DOCS)


def _token_range_kind_at_position(
    result: AnalysisResult,
    line: int,
    character: int,
    position_encoding: str,
) -> tuple[str, dict[str, Any] | None, str, tuple[SymbolOccurrence, ...]]:
    occurrences = occurrences_at_position(result, line, character, position_encoding)
    if occurrences:
        occurrence = occurrences[0]
        return (
            occurrence.name,
            _range(
                occurrence.line,
                occurrence.start_char,
                occurrence.end_char,
                _line_text_at(result.text, occurrence.line),
                position_encoding,
            ),
            "label" if occurrence.kind == "label" else "ident",
            occurrences,
        )
    source_token = _compiler_token_at_position(
        result, line, character, position_encoding
    )
    if source_token is None:
        return "", None, "", ()
    return (
        source_token.text,
        _range(
            source_token.line,
            source_token.start_char,
            source_token.end_char,
            _line_text_at(result.text, source_token.line),
            position_encoding,
        ),
        source_token.kind,
        (),
    )


def completion_items(
    result: AnalysisResult,
    line: int,
    character: int,
    position_encoding: str = POSITION_ENCODING_UTF16,
) -> list[dict[str, Any]]:
    from . import const as C

    token, rng, token_kind, _ = _token_range_kind_at_position(
        result, line, character, position_encoding
    )
    prefix = ascii_lower(token)
    local_defs, labels, z_labels = result._partial_completion_definitions or (
        result.local_definitions,
        result.label_definitions,
        result.z_label_definitions,
    )
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(label: str, kind: int, detail: str = "") -> None:
        key = (label, detail)
        if key in seen:
            return
        seen.add(key)
        item = {"label": label, "kind": kind}
        if detail:
            item["detail"] = detail
        if rng is not None:
            item["textEdit"] = {"range": rng, "newText": label}
        items.append(item)

    want_labels = token_kind == "label"
    if want_labels:
        for definitions in (labels, z_labels):
            for rec in sorted(
                (rec for key, rec in definitions.items() if key.startswith(prefix)),
                key=lambda rec: (rec.line, rec.name),
            ):
                add(rec.name, COMPLETION_KIND_REFERENCE, rec.detail)
        for label in DIRECTIVES:
            if label.startswith(prefix):
                add(label, COMPLETION_KIND_KEYWORD, DIRECTIVE_DOCS.get(label, ""))
        return items
    keywords, builtin_keys, form_names = _completion_tables(C.CONST_PROFILE)
    for name in keywords:
        if not prefix or name.startswith(prefix):
            add(name, COMPLETION_KIND_KEYWORD, _keyword_doc(name))
    for name in DIRECTIVES:
        if not prefix or name.startswith(prefix):
            add(name, COMPLETION_KIND_KEYWORD, DIRECTIVE_DOCS.get(name, ""))
    form_docs = _form_docs()
    for name in form_names:
        if not prefix or ascii_lower(name).startswith(prefix):
            add(name, COMPLETION_KIND_TYPE_PARAMETER, form_docs.get(name, ""))
    cursor = (
        line,
        _lsp_character_to_char(
            _line_text_at(result.text, line), character, position_encoding
        ),
    )
    for rec in chain(
        result.project.completion_definitions(prefix),
        _matching_definitions(local_defs, prefix),
        _matching_definitions(_builtin_records(C.CONST_PROFILE), prefix, builtin_keys),
    ):
        if rec.visibility is not None:
            start, end = rec.visibility
            if cursor < start or (end is not None and cursor > end):
                continue
        kind = (
            COMPLETION_KIND_FUNCTION
            if rec.kind == "command"
            else COMPLETION_KIND_VARIABLE
        )
        if rec.kind in ("macro", "define", "replace"):
            kind = COMPLETION_KIND_CONSTANT
        add(rec.name, kind, rec.detail or rec.signature or rec.scope)
    for definitions in (labels, z_labels):
        for key, rec in definitions.items():
            if key.startswith(prefix):
                add(rec.name, COMPLETION_KIND_REFERENCE, rec.detail)
    items.sort(key=lambda item: (ascii_lower(item["label"]), item["kind"]))
    return items


def hover_for_position(
    result: AnalysisResult,
    line: int,
    character: int,
    position_encoding: str,
    get_link_entry: Callable[[], DirectoryLinkDiagnosticsEntry],
) -> dict[str, Any] | None:
    token, rng, token_kind, occurrences = _token_range_kind_at_position(
        result, line, character, position_encoding
    )
    if not token or rng is None:
        return None
    key = ascii_lower(token)
    if not occurrences and token_kind == "keyword" and key in KEYWORD_DOCS:
        return {
            "range": rng,
            "contents": {
                "kind": "markdown",
                "value": f"**Keyword** `{token}`\n\n{_keyword_doc(key)}",
            },
        }
    if not occurrences and token_kind == "directive" and key in DIRECTIVE_DOCS:
        return {
            "range": rng,
            "contents": {
                "kind": "markdown",
                "value": f"**Preprocessor directive** `{token}`\n\n{DIRECTIVE_DOCS[key]}",
            },
        }
    form_docs = _form_docs()
    if not occurrences and token_kind == "type" and key in form_docs:
        return {
            "range": rng,
            "contents": {
                "kind": "markdown",
                "value": f"**Type/form** `{token}`\n\n{form_docs[key]}",
            },
        }
    candidates = list(
        islice(_cursor_definitions(result, occurrences, get_link_entry, hover=True), 8)
    )
    if candidates:
        lines: list[str] = []
        for rec in candidates:
            scope = f" ({rec.scope})" if rec.scope else ""
            where = ""
            if rec.path:
                where = f" @ `{os.path.basename(rec.path)}`:{rec.line}"
            detail = rec.signature or rec.detail or rec.kind
            lines.append(f"- **{rec.kind}** `{rec.name}`{scope}: {detail}{where}")
        return {
            "range": rng,
            "contents": {
                "kind": "markdown",
                "value": "\n".join([f"**Identifier** `{token}`", "", *lines]),
            },
        }
    return None


def _definition_records(
    result: AnalysisResult, symbol: str
) -> Iterable[DefinitionRecord]:
    local, labels = result.document_definitions_for_symbol(symbol)
    return chain(local, result.project.definitions_for_symbol(symbol), labels)


def _cursor_definitions(
    result: AnalysisResult,
    occurrences: tuple[SymbolOccurrence, ...],
    get_link_entry: Callable[[], DirectoryLinkDiagnosticsEntry],
    *,
    hover: bool = False,
) -> Iterable[DefinitionRecord]:
    from . import const as C

    for occurrence in occurrences:
        symbol = occurrence.symbol_id
        if not hover and symbol.startswith("cmd:"):
            commands = list(get_link_entry().command_records(symbol))
            if commands:
                yield from commands
                continue
        if symbol.startswith(_SCENE_LOCAL_PREFIXES) and result.path.lower().endswith(
            ".inc"
        ):
            for item in get_link_entry().occurrences_for(symbol):
                if item.definition:
                    yield DefinitionRecord(
                        item.name,
                        item.path,
                        item.line + 1,
                        item.kind,
                        symbol,
                        scope="scene-local",
                        start_char=item.start_char,
                        end_char=item.end_char,
                    )
            continue
        if symbol.startswith("element:"):
            if hover:
                builtins = _builtin_records(C.CONST_PROFILE)
                for record in builtins.get(ascii_lower(occurrence.name), ()):
                    if record.symbol_id == symbol:
                        yield record
            continue
        yield from _definition_records(result, symbol)


def _definition_locations(
    records: Iterable[DefinitionRecord],
    current_path: str,
    current_text: str,
    position_encoding: str,
    text_for_path: Callable[[str], str],
    uri_for_path: Callable[[str], str],
) -> list[dict[str, Any]]:
    locations = []
    seen = set()
    current_identity = _path_identity(current_path)
    for record in records:
        path = os.path.abspath(record.path or current_path)
        marker = (
            path,
            int(record.line or 1),
            int(record.start_char),
            int(record.end_char),
        )
        if marker in seen:
            continue
        seen.add(marker)
        text = (
            current_text
            if _path_identity(path) == current_identity
            else text_for_path(path)
        )
        locations.append(
            {
                "uri": uri_for_path(path),
                "range": _definition_range(text, record, position_encoding),
            }
        )
    return locations


def definition_locations_for_occurrences(
    result: AnalysisResult,
    occurrences: tuple[SymbolOccurrence, ...],
    get_link_entry: Callable[[], DirectoryLinkDiagnosticsEntry],
    position_encoding: str,
    text_for_path: Any,
    uri_for_path: Any,
) -> list[dict[str, Any]]:
    project = result.project
    if project._source_texts is None:
        project._source_texts = dict(project.source_files.values())

    def definition_text(path):
        text = project._source_texts.get(path)
        return text_for_path(path) if text is None else text

    return _definition_locations(
        _cursor_definitions(result, occurrences, get_link_entry),
        result.path,
        result.text,
        position_encoding,
        definition_text,
        uri_for_path,
    )


TEXT_DOCUMENT_SYNC_FULL = 1
LSP_INDEX_CACHE_VERSION = 48
_LSP_INDEX_CACHE_SECONDS = 30 * 24 * 60 * 60
_LSP_INDEX_CACHE_NAME = re.compile(r"[0-9a-f]{64}\.sqlite3")
_SCENE_LOCAL_PREFIXES = (
    "label:",
    "cmdlocal:",
    "lproplocal:",
    "cproplocal:",
    "macrolocal:",
)
DEFAULT_COMPLETION_KIND_VALUE_SET = set(range(1, COMPLETION_KIND_TYPE_PARAMETER + 1))


@dataclass(slots=True)
class DocumentState:
    uri: str
    path: str
    text: str
    disk_text: str = ""
    version: int | None = None
    file_state: tuple[int, ...] | None = None
    base_analysis: AnalysisResult | None = None
    base_analysis_signature: tuple[Any, ...] | None = None
    native_analysis: AnalysisResult | None = None
    native_analysis_signature: tuple[Any, ...] | None = None
    symbol_analysis: AnalysisResult | None = None
    analysis: AnalysisResult | None = None
    analysis_signature: tuple[Any, ...] | None = None
    open_uris: dict[str, tuple[str, int | None]] = field(default_factory=dict)

    @property
    def opened(self) -> bool:
        return bool(self.open_uris)

    @property
    def overlay_active(self) -> bool:
        return self.opened and (
            self.file_state is None
            or _analysis_source_text(self.text) != self.disk_text
        )


@dataclass(slots=True)
class DirectoryLinkDiagnosticsEntry:
    project_signature: tuple[Any, ...]
    file_signatures: dict[str, tuple[Any, ...]]
    file_digests: dict[str, str]
    file_commands: dict[str, list[DefinitionRecord]]
    file_has_diagnostics: dict[str, bool]
    file_occurrences: dict[str, OccurrenceTable]
    file_unmapped_bindings: dict[str, list[str]]
    occurrences: dict[str, list[SymbolOccurrence]]
    diagnostics: dict[str, list[SourceDiagnostic]]
    missing_commands: list[str] = field(default_factory=list)
    revision: int = 0
    cached_diagnostics: dict[str, list[SourceDiagnostic]] = field(default_factory=dict)
    deferred_inputs: dict[str, dict[str, str]] | None = None
    cached_source_texts: dict[str, str] = field(default_factory=dict)
    cached_definitions: dict[str, dict[str, list[DefinitionRecord]]] = field(
        default_factory=dict
    )
    occurrence_cache_path: str | None = None
    cached_occurrence_digests: dict[str, str] = field(default_factory=dict)
    occurrence_sources: dict[str, dict[str, list[int]]] = field(default_factory=dict)
    include_occurrences: dict[str, list[SymbolOccurrence]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    command_sources: dict[str, dict[str, list[tuple[int, DefinitionRecord]]]] = field(
        default_factory=dict
    )
    file_order: dict[str, int] = field(default_factory=dict, init=False)
    _paths_by_identity: dict[str, str] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    reference_ranges: OrderedDict[
        tuple[tuple[str, ...], str, bool], list[tuple[str, dict[str, Any]]]
    ] = field(default_factory=OrderedDict, init=False, repr=False, compare=False)

    def diagnostics_for_path(self, path: str) -> list[SourceDiagnostic]:
        if not self.diagnostics and not self.missing_commands:
            return []
        path = os.path.abspath(path)
        if path not in self.file_signatures:
            if self._paths_by_identity is None:
                self._paths_by_identity = {}
                for source in self.file_signatures:
                    self._paths_by_identity.setdefault(_path_identity(source), source)
            path = self._paths_by_identity.get(_path_identity(path))
            if path is None:
                return []
        items = self.diagnostics.get(path, [])
        if not self.missing_commands or not path.lower().endswith(".ss"):
            return items
        result = items.copy()
        result.extend(
            SourceDiagnostic(path, 1, message, code="LINK")
            for message in self.missing_commands
        )
        return result

    def ensure_occurrences(self, directory: str, document: str | None = None) -> bool:
        inputs = self.deferred_inputs
        if inputs is None or document in self.file_occurrences:
            return True
        cached = _read_lsp_index_cache(
            self.occurrence_cache_path,
            _lsp_index_cache_key(directory, inputs),
            document=document,
        )
        if cached is None:
            return False
        data, tables = cached
        payload = data.get("link")
        if not isinstance(payload, dict) or payload.get("inputs") != inputs:
            return False
        paths = (document,) if document is not None else self.file_digests
        record_paths = {}
        try:
            pending = {
                path: _load_cached_occurrences(
                    tables[os.path.basename(path)],
                    self.file_digests[path],
                    directory,
                    record_paths,
                )
                for path in paths
                if path not in self.file_occurrences
            }
        except (KeyError, TypeError, ValueError):
            return False
        self.file_occurrences.update(pending)
        self.update_indexes({}, self.file_commands, pending)
        if len(self.file_occurrences) == len(self.file_digests):
            self.deferred_inputs = None
        return True

    def update_indexes(
        self,
        previous_occurrences: dict[str, OccurrenceTable],
        previous_commands: dict[str, list[DefinitionRecord]],
        changed_paths: Iterable[str],
    ) -> None:
        self.file_order = {path: index for index, path in enumerate(self.file_commands)}
        changed_symbols = set()
        for path in changed_paths:
            old_commands = previous_commands.get(path, ())
            new_commands = self.file_commands.get(path, ())
            if old_commands != new_commands:
                self.update_command_sources(path, old_commands, new_commands)
            old_occurrences = previous_occurrences.get(path)
            new_occurrences = self.file_occurrences.get(path)
            if old_occurrences == new_occurrences:
                continue
            if old_occurrences is not None:
                old_symbols = {group[0] for group in old_occurrences.symbols}
                for symbol in old_symbols:
                    del self.occurrence_sources[symbol][path]
                changed_symbols.update(old_symbols)
            if new_occurrences is not None:
                for index, group in enumerate(new_occurrences.symbols):
                    symbol = group[0]
                    self.occurrence_sources.setdefault(symbol, {}).setdefault(
                        path, []
                    ).append(index)
                    changed_symbols.add(symbol)
        if not changed_symbols:
            return
        for symbol in changed_symbols:
            if not self.occurrence_sources[symbol]:
                del self.occurrence_sources[symbol]
            self.occurrences.pop(symbol, None)
        self.include_occurrences = None

    def occurrences_for(self, *symbols: str) -> list[SymbolOccurrence]:
        if len(symbols) == 1 and symbols[0] in self.occurrences:
            return self.occurrences[symbols[0]]
        groups = {}
        found = {}
        for symbol in symbols:
            if symbol in self.occurrences or symbol in found:
                continue
            sources = self.occurrence_sources.get(symbol)
            if sources:
                found[symbol] = []
                for path, indices in sources.items():
                    groups.setdefault(path, []).extend(indices)
        seen = set()
        for path in sorted(groups, key=self.file_order.__getitem__):
            for item in self.file_occurrences[path].occurrences(set(groups[path])):
                marker = (
                    item.symbol_id,
                    item.path,
                    item.line,
                    item.start_char,
                    item.end_char,
                    item.definition,
                )
                if marker not in seen:
                    seen.add(marker)
                    found[item.symbol_id].append(item)
        for items in found.values():
            items.sort(key=_occurrence_position)
        self.occurrences.update(found)
        if len(symbols) == 1:
            return self.occurrences.get(symbols[0], [])
        return sorted(
            chain.from_iterable(self.occurrences.get(key, ()) for key in symbols),
            key=_occurrence_position,
        )

    def command_records(self, symbol: str) -> Iterable[DefinitionRecord]:
        sources = self.command_sources.get(symbol, {})
        for path in sorted(sources, key=self.file_order.__getitem__):
            for _, record in sources[path]:
                yield record

    def update_command_sources(self, path, old_commands, new_commands):
        for symbol in {_definition_symbol_id(rec) for rec in old_commands}:
            sources = self.command_sources.get(symbol)
            if sources is not None:
                del sources[path]
                if not sources:
                    del self.command_sources[symbol]
        for index, record in enumerate(new_commands):
            symbol = _definition_symbol_id(record)
            if symbol.startswith("cmd:"):
                self.command_sources.setdefault(symbol, {}).setdefault(path, []).append(
                    (index, record)
                )


def _definition_record_to_cache(record: DefinitionRecord) -> dict[str, Any]:
    return {
        "name": record.name,
        "file": _cache_file_name_from_path(record.path),
        "line": record.line,
        "kind": record.kind,
        "symbol_id": _definition_symbol_id(record),
        "detail": record.detail,
        "scope": record.scope,
        "signature": record.signature,
        "start_char": record.start_char,
        "end_char": record.end_char,
    }


def _cache_str(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    if not isinstance(value, str):
        raise ValueError(key)
    return value


def _cache_optional_str(item: dict[str, Any]) -> str | None:
    value = item.get("code")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("code")
    return value


def _cache_int(item: dict[str, Any], key: str) -> int:
    value = item.get(key)
    if type(value) is not int:
        raise ValueError(key)
    return value


def _cache_file_name(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("file")
    if "/" in value or "\\" in value or value in {".", ".."}:
        raise ValueError("file")
    return value


def _cache_file_name_from_path(path: str) -> str:
    return _cache_file_name(os.path.basename(path))


def _cache_names(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("invalid cache entries")
    return {_cache_file_name(name): item for name, item in value.items()}


def _cache_dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError("list")
    if not all(isinstance(item, dict) for item in value):
        raise ValueError("list")
    return value


def _cache_record_path(name: str, directory: str, paths: dict[str, str]) -> str:
    path = paths.get(name)
    if path is None:
        path = os.path.join(directory, _cache_file_name(name))
        paths[name] = path
    return path


def _definition_record_from_cache(
    item: dict[str, Any], directory: str, paths: dict[str, str]
) -> DefinitionRecord:
    return DefinitionRecord(
        _cache_str(item, "name"),
        _cache_record_path(item.get("file"), directory, paths),
        _cache_int(item, "line"),
        _cache_str(item, "kind"),
        _cache_str(item, "symbol_id"),
        _cache_str(item, "detail"),
        _cache_str(item, "scope"),
        _cache_str(item, "signature"),
        _cache_int(item, "start_char"),
        _cache_int(item, "end_char"),
    )


def _source_diagnostic_to_cache(diagnostic: SourceDiagnostic) -> dict[str, Any]:
    return {
        "line": diagnostic.line,
        "message": diagnostic.message,
        "severity": diagnostic.severity,
        "code": diagnostic.code,
    }


def _source_diagnostic_from_cache(item: dict[str, Any], path: str) -> SourceDiagnostic:
    code = _cache_optional_str(item)
    return SourceDiagnostic(
        path=path,
        line=_cache_int(item, "line"),
        message=_cache_str(item, "message"),
        severity=_cache_int(item, "severity"),
        code=code,
    )


_OCCURRENCE_POSITION = struct.Struct("<Iiii")


def _positions_for_group(positions: bytes | memoryview, group: int):
    indices = (
        memoryview(positions).cast("I")[:: _OCCURRENCE_POSITION.size // 4].tolist()
    )
    index = 0
    while True:
        try:
            index = indices.index(group, index)
        except ValueError:
            break
        yield _OCCURRENCE_POSITION.unpack_from(
            positions, index * _OCCURRENCE_POSITION.size
        )
        index += 1


@dataclass(slots=True)
class OccurrenceTable:
    symbols: list[tuple[str, str, str, str, str, bool, bool]]
    positions: bytes | memoryview | list[tuple[int, int, int, int]]

    def position_rows(self) -> Iterable[tuple[int, int, int, int]]:
        if isinstance(self.positions, list):
            return self.positions
        return _OCCURRENCE_POSITION.iter_unpack(self.positions)

    def occurrences(
        self,
        groups: set[int] | None = None,
        *,
        source_line: tuple[str, int] | None = None,
    ) -> Iterable[SymbolOccurrence]:
        if groups is not None and not groups:
            return
        positions = self.positions
        if isinstance(positions, (bytes, memoryview)):
            if source_line is not None:
                stride = _OCCURRENCE_POSITION.size
                indices = range(len(positions) // stride)

                def location(index):
                    symbol, row, _, _ = _OCCURRENCE_POSITION.unpack_from(
                        positions, index * stride
                    )
                    return self.symbols[symbol][1], row

                left = bisect_left(indices, source_line, key=location)
                right = bisect_right(indices, source_line, lo=left, key=location)
                positions = _OCCURRENCE_POSITION.iter_unpack(
                    memoryview(positions)[left * stride : right * stride]
                )
            elif groups is not None and len(groups) == 1 and sys.byteorder == "little":
                positions = _positions_for_group(positions, next(iter(groups)))
            else:
                positions = self.position_rows()
        elif source_line is not None:
            positions = (
                row
                for row in positions
                if (self.symbols[row[0]][1], row[1]) == source_line
            )
        for index, line, start, end in positions:
            if groups is not None and index not in groups:
                continue
            symbol, path, kind, semantic, name, definition, renamable = self.symbols[
                index
            ]
            yield SymbolOccurrence(
                symbol,
                path,
                line,
                start,
                end,
                kind,
                semantic,
                name,
                definition,
                renamable,
            )


def _pack_occurrences(items: list[SymbolOccurrence]) -> OccurrenceTable:
    symbols = {}
    positions = bytearray(len(items) * _OCCURRENCE_POSITION.size)
    wide = None
    for i, item in enumerate(items):
        fields = (
            item.symbol_id,
            item.path,
            item.kind,
            item.semantic_type,
            item.name,
            item.definition,
            item.renamable,
        )
        group = symbols.setdefault(fields, len(symbols))
        if wide is None:
            offset = i * _OCCURRENCE_POSITION.size
            try:
                _OCCURRENCE_POSITION.pack_into(
                    positions, offset, group, item.line, item.start_char, item.end_char
                )
                continue
            except struct.error:
                wide = list(
                    _OCCURRENCE_POSITION.iter_unpack(memoryview(positions)[:offset])
                )
        wide.append((group, item.line, item.start_char, item.end_char))
    return OccurrenceTable(list(symbols), bytes(positions) if wide is None else wide)


def _load_cached_occurrences(
    raw: bytes, digest: str, directory: str, paths: dict[str, str]
) -> OccurrenceTable:
    header_end = 4 + int.from_bytes(raw[:4], "little")
    if header_end > len(raw):
        raise ValueError("occurrence header")
    table = json.loads(raw[4:header_end])
    if not isinstance(table, dict) or table.get("digest") != digest:
        raise ValueError("occurrence digest")
    groups = table.get("symbols")
    positions = table["positions"]
    if positions is None:
        positions = memoryview(raw)[header_end:]
    elif header_end != len(raw):
        raise ValueError("occurrence positions")
    if not isinstance(groups, list):
        raise ValueError("occurrence symbols")
    symbols = []
    for group in groups:
        if not isinstance(group, list) or len(group) != 7:
            raise ValueError("occurrence symbol")
        symbol, file, kind, semantic, name, definition, renamable = group
        if not (
            type(symbol)
            is type(file)
            is type(kind)
            is type(semantic)
            is type(name)
            is str
            and type(definition) is type(renamable) is bool
        ):
            raise ValueError("occurrence symbol")
        path = _cache_record_path(file, directory, paths)
        symbols.append((symbol, path, kind, semantic, name, definition, renamable))
    if isinstance(positions, memoryview):
        if len(positions) % _OCCURRENCE_POSITION.size:
            raise ValueError("occurrence positions")
        indices = (
            positions.cast("I")[:: _OCCURRENCE_POSITION.size // 4]
            if sys.byteorder == "little"
            else (
                index for index, _, _, _ in _OCCURRENCE_POSITION.iter_unpack(positions)
            )
        )
        if max(indices, default=-1) >= len(symbols):
            raise ValueError("occurrence symbol index")
    elif not isinstance(positions, list) or not all(
        isinstance(row, list)
        and len(row) == 4
        and all(type(value) is int for value in row)
        and 0 <= row[0] < len(symbols)
        for row in positions
    ):
        raise ValueError("occurrence positions")
    return OccurrenceTable(symbols, positions)


@contextmanager
def _defer_index_gc():
    enabled = gc.isenabled()
    if enabled:
        gc.disable()
    try:
        yield
    finally:
        if enabled:
            gc.enable()


def _lsp_index_cache_root() -> str:
    override = os.environ.get("SIGLUS_SSU_LSP_CACHE_DIR")
    if override:
        return os.path.abspath(override)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return os.path.join(base, "siglus_ssu", "lsp-index")
    base = os.environ.get("XDG_CACHE_HOME")
    if base:
        return os.path.join(base, "siglus_ssu", "lsp-index")
    return os.path.join(os.path.expanduser("~"), ".cache", "siglus_ssu", "lsp-index")


def _lsp_index_directory_signature(directory: str) -> str:
    from .common import content_digest

    key_src = os.path.abspath(directory or ".")
    return content_digest(key_src.encode("utf-8", "surrogatepass"))


def _lsp_index_cache_key(
    directory: str,
    inputs: dict[str, dict[str, str]],
) -> dict[str, Any]:
    return {
        "version": LSP_INDEX_CACHE_VERSION,
        "package": str(package_version() or ""),
        "const": _lsp_index_const_signature(),
        "directory": _lsp_index_directory_signature(directory),
        "inc": sorted(inputs.get("inc", {})),
        "ss": sorted(inputs.get("ss", {})),
    }


def _lsp_index_cache_path(cache_key: dict[str, Any]) -> str:
    from .common import content_digest

    key_src = json.dumps(
        cache_key,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    key = content_digest(key_src.encode("utf-8", "surrogatepass"))
    return os.path.join(_lsp_index_cache_root(), key + ".sqlite3")


@contextmanager
def _open_lsp_index(path):
    from sqlite3 import connect

    location = Path(path).absolute().as_uri().removeprefix("file://")
    if not location.startswith("/"):
        location = "//" + location
    uri = f"file://{location}?mode=ro"
    with closing(connect(uri, uri=True, timeout=0.1)) as db, db:
        db.execute("BEGIN")
        row = db.execute("SELECT data FROM metadata WHERE id = 1").fetchone()
        data = json.loads(row[0]) if row else None
        if not isinstance(data, dict) or not isinstance(data.get("cache"), dict):
            raise ValueError("Invalid index metadata")
        yield db, data


def _remove_unused_lsp_indexes() -> None:
    from sqlite3 import Error

    limit = time.time() - _LSP_INDEX_CACHE_SECONDS
    with suppress(OSError), os.scandir(_lsp_index_cache_root()) as entries:
        for item in entries:
            if _LSP_INDEX_CACHE_NAME.fullmatch(item.name) is None:
                continue
            with suppress(Error, OSError, TypeError, ValueError, RecursionError):
                if not item.is_file(follow_symlinks=False):
                    continue
                before = os.stat(item.path, follow_symlinks=False)
                if before.st_mtime >= limit or any(
                    os.path.exists(item.path + ext)
                    for ext in ("-journal", "-wal", "-shm")
                ):
                    continue
                with _open_lsp_index(item.path) as (_, data):
                    key = data["cache"]
                    if (
                        not {"directory", "const", "inc", "ss", "version", "package"}
                        <= key.keys()
                    ):
                        continue
                    if _lsp_index_cache_path(key) != item.path:
                        continue
                current = os.stat(item.path, follow_symlinks=False)
                if os.path.samestat(before, current) and current.st_mtime < limit:
                    os.unlink(item.path)


def _lsp_index_const_signature() -> dict[str, Any]:
    from . import const as C

    return {
        "profile": C.CONST_PROFILE,
        "sha512": C.CONST_SHA512,
    }


def _source_digest(text: str) -> str:
    from .common import content_digest

    return content_digest(text.encode("utf-8", "surrogatepass"))


def _project_inc_digests(project: ProjectContext) -> dict[str, str]:
    return {
        os.path.basename(path): _source_digest(text)
        for path, text in project.source_files.values()
    }


def _lsp_index_cache_inputs(
    inc_paths: list[str], scene_paths: list[str]
) -> (
    tuple[dict[str, dict[str, str]], dict[str, tuple[Any, ...]], dict[str, str]] | None
):
    inputs: dict[str, dict[str, str]] = {"inc": {}, "ss": {}}
    signatures: dict[str, tuple[Any, ...]] = {}
    texts: dict[str, str] = {}

    def observe(path, state=None, data=None):
        if state is None:
            state = _file_state(path)
        if state is None:
            raise FileNotFoundError(path)
        text = _read_disk_text(path) if data is None else _decode_disk_text(data)
        if state != _file_state(path):
            raise ValueError(path)
        return _source_digest(text), state, text

    paths = inc_paths + scene_paths
    try:
        raw = None
        if len(paths) >= 32:
            from .native_ops import is_native_available, read_sources_native

            if is_native_available():
                states = [_file_state(path) for path in paths]
                if any(state is None for state in states):
                    return None
                raw = read_sources_native(paths)
        if raw is not None:
            observed = (
                observe(path, state, data)
                for path, state, data in zip(paths, states, raw, strict=True)
            )
        elif len(paths) >= 32:
            from concurrent.futures import ThreadPoolExecutor
            from itertools import batched

            def observe_batch(batch):
                return [observe(path) for path in batch]

            with ThreadPoolExecutor(
                max_workers=min(8, os.cpu_count() or 1)
            ) as executor:
                observed = list(
                    chain.from_iterable(executor.map(observe_batch, batched(paths, 16)))
                )
        else:
            observed = map(observe, paths)
        for path, (digest, state, text) in zip(paths, observed, strict=True):
            group = "inc" if path.lower().endswith(".inc") else "ss"
            inputs[group][os.path.basename(path)] = digest
            signatures[path] = ("file", state)
            texts[path] = text
    except (OSError, ValueError):
        return None
    return inputs, signatures, texts


def _read_lsp_index_cache(path, cache_key, *, document=None):
    try:
        from sqlite3 import Error
    except ImportError:
        return None

    try:
        with _open_lsp_index(path) as (db, data):
            if data["cache"] != cache_key:
                return None
            if document is not None:
                payload = data.get("link")
                reports = (
                    payload.get("document_diagnostics")
                    if isinstance(payload, dict)
                    else None
                )
                if (
                    not isinstance(reports, dict)
                    or os.path.basename(document) not in reports
                ):
                    return None
                return data, dict(
                    db.execute(
                        "SELECT name, data FROM occurrences WHERE name = ?",
                        (os.path.basename(document),),
                    )
                )
            return data, dict(db.execute("SELECT name, data FROM occurrences"))
    except (Error, TypeError, ValueError):
        return None


def _normalize_lsp_cache_inputs(value: Any) -> dict[str, dict[str, str]] | None:
    if not isinstance(value, dict):
        return None
    out: dict[str, dict[str, str]] = {"inc": {}, "ss": {}}
    for group in ("inc", "ss"):
        if group not in value:
            return None
        raw = value.get(group)
        if not isinstance(raw, dict):
            return None
        for name, digest in raw.items():
            try:
                cache_name = _cache_file_name(name)
            except ValueError:
                return None
            if not isinstance(digest, str):
                return None
            if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                return None
            out[group][cache_name] = digest
    return out


def _cache_file_unchanged_in_inputs(
    old_inputs: dict[str, dict[str, str]],
    current_inputs: dict[str, dict[str, str]],
    name: str,
) -> bool:
    lower = name.lower()
    if lower.endswith(".inc"):
        group = "inc"
    elif lower.endswith(".ss"):
        group = "ss"
    else:
        return False
    old_digest = old_inputs.get(group, {}).get(name)
    current_digest = current_inputs.get(group, {}).get(name)
    return bool(old_digest) and old_digest == current_digest


@dataclass(slots=True)
class ReadSaveSnapshot:
    state: tuple[int, ...] | None
    blob: bytes
    revision: str
    info: dict[str, Any]


@dataclass(slots=True)
class ScanProgressState:
    title: str
    total: int
    token: Any
    current: int = 0


class SSLanguageServer:
    _sync_notifications = {
        "workspace/didChangeWatchedFiles": "handle_watched_files",
        "textDocument/didOpen": "handle_did_open",
        "textDocument/didChange": "handle_did_change",
        "textDocument/didSave": "handle_did_save",
        "textDocument/didClose": "handle_did_close",
    }
    _request_handlers = {
        "textDocument/diagnostic": "handle_document_diagnostic",
        "textDocument/completion": "handle_completion",
        "textDocument/hover": "handle_hover",
        "textDocument/definition": "handle_definition",
        "textDocument/references": "handle_references",
        "textDocument/prepareRename": "handle_prepare_rename",
        "textDocument/rename": "handle_rename",
        "textDocument/semanticTokens/full": "handle_semantic_tokens_full",
        "textDocument/documentSymbol": "handle_document_symbol",
        "siglus/readFlags": "handle_read_flags",
        "siglus/setReadFlag": "handle_set_read_flags",
        "siglus/setReadFlags": "handle_set_read_flags",
    }

    def __init__(
        self,
        *,
        serial: bool = False,
        read_sav: str = "",
        const_profile: int | None = None,
    ) -> None:
        self._stdin = sys.stdin.buffer
        self._stdout, detached_stdout = _protocol_stdout_buffer()
        if detached_stdout:
            _silence_process_stdout()
        self._stdin_fd = self._stdin.fileno()
        try:
            os.set_blocking(self._stdin_fd, True)
        except OSError:
            self._stdin_can_poll = False
        else:
            self._stdin_can_poll = True
        self._input_buffer = bytearray()
        self.deferred_messages: deque[dict[str, Any]] = deque()
        self.documents: dict[str, DocumentState] = {}
        self.open_document_locations: dict[str, tuple[str, str]] = {}
        self.project_cache: dict[str, ProjectCacheEntry] = {}
        self.directory_path_cache: dict[
            tuple[str, str], tuple[tuple[int, ...], list[str]]
        ] = {}
        self.native_lsp_project_cache: dict[str, tuple[tuple[Any, ...], Any]] = {}
        self.link_diagnostics_cache: dict[str, DirectoryLinkDiagnosticsEntry] = {}
        self.initialize_seen = False
        self.shutdown_requested = False
        self.serial = bool(serial)
        self.const_profile = const_profile
        self.profile_loaded = False
        self.scan_executor = None
        self.read_sav = os.path.abspath(read_sav) if read_sav else ""
        self.read_sav_cache: ReadSaveSnapshot | None = None
        self.client_capabilities: dict[str, Any] = {}
        self.position_encoding = POSITION_ENCODING_UTF16
        self.completion_kind_value_set = set(DEFAULT_COMPLETION_KIND_VALUE_SET)
        self.pull_diagnostics_enabled = False
        self.refresh_id = 0
        self.pending_request_ids: set[Any] = set()
        self.pending_request_progress_tokens: dict[Any, Any] = {}
        self.active_request_ids: set[Any] = set()
        self.cancelled_request_ids: set[Any] = set()
        self.cancelled_progress_tokens: set[Any] = set()
        self.current_request_id: Any = None
        self.current_work_done_token: Any = None
        self.current_work_done_started = False
        self.current_work_done_finished = False
        self.current_work_done_percentage = 0
        self.draining_control_messages = False

    def log_stderr(self, message: str) -> None:
        try:
            sys.stderr.write(message.rstrip("\n") + "\n")
            sys.stderr.flush()
        except OSError:
            pass

    def read_input_chunk(self, block: bool) -> bool:
        if not block:
            if not self._stdin_can_poll:
                return False
            try:
                os.set_blocking(self._stdin_fd, False)
            except OSError:
                self._stdin_can_poll = False
                return False
        try:
            chunk = os.read(self._stdin_fd, 65536)
        except BlockingIOError:
            return False
        finally:
            if not block:
                os.set_blocking(self._stdin_fd, True)
        if not chunk:
            return False
        self._input_buffer.extend(chunk)
        return True

    def pop_buffered_message(self) -> dict[str, Any] | None:
        header_end = self._input_buffer.find(b"\r\n\r\n")
        if header_end < 0:
            return None
        header_size = header_end + 4
        header_blob = bytes(self._input_buffer[:header_end])
        headers: dict[str, str] = {}
        for line in header_blob.split(b"\r\n"):
            try:
                text = line.decode("ascii", "strict").strip()
            except UnicodeDecodeError:
                del self._input_buffer[:header_size]
                raise LSPMessageError(
                    JSONRPC_INVALID_REQUEST, "Header is not ASCII encoded."
                ) from None
            if not text or ":" not in text:
                del self._input_buffer[:header_size]
                raise LSPMessageError(JSONRPC_INVALID_REQUEST, "Malformed header line.")
            key, value = text.split(":", 1)
            headers[key.strip().lower()] = value.strip()
        if "content-length" not in headers:
            del self._input_buffer[:header_size]
            raise LSPMessageError(
                JSONRPC_INVALID_REQUEST, "Missing Content-Length header."
            )
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError:
            del self._input_buffer[:header_size]
            raise LSPMessageError(
                JSONRPC_INVALID_REQUEST, "Invalid Content-Length header."
            ) from None
        if length <= 0:
            del self._input_buffer[:header_size]
            raise LSPMessageError(
                JSONRPC_INVALID_REQUEST, "Content-Length must be positive."
            )
        message_size = header_size + length
        if len(self._input_buffer) < message_size:
            return None
        charset = _content_type_charset(headers.get("content-type", ""))
        if charset and charset not in {"utf-8", "utf8"}:
            del self._input_buffer[:message_size]
            raise LSPMessageError(
                JSONRPC_INVALID_REQUEST, "Unsupported Content-Type charset."
            )
        payload = bytes(self._input_buffer[header_size:message_size])
        del self._input_buffer[:message_size]
        try:
            data = json.loads(payload.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise LSPMessageError(
                JSONRPC_PARSE_ERROR, "Message content is not UTF-8 encoded."
            ) from exc
        except json.JSONDecodeError as exc:
            raise LSPMessageError(JSONRPC_PARSE_ERROR, "Invalid JSON payload.") from exc
        if not isinstance(data, dict):
            raise LSPMessageError(
                JSONRPC_INVALID_REQUEST, "JSON-RPC batch messages are not supported."
            )
        if data.get("jsonrpc") != "2.0":
            raise LSPMessageError(JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC version.")
        return data

    def read_message(self) -> dict[str, Any] | None:
        if self.deferred_messages:
            return self.deferred_messages.popleft()
        while True:
            message = self.pop_buffered_message()
            if message is not None:
                return message
            if not self.read_input_chunk(True):
                return None

    def write_message(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8", "backslashreplace"
        )
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        for part in (header, raw):
            pending = memoryview(part)
            while pending:
                written = self._stdout.write(pending)
                if not written:
                    raise BrokenPipeError("LSP output stream stopped accepting data")
                pending = pending[written:]
        self._stdout.flush()

    def request_id_key(self, msg_id: Any) -> Any | None:
        if isinstance(msg_id, bool):
            return None
        if isinstance(msg_id, (int, str)):
            return msg_id
        return None

    def message_request_key(self, message: dict[str, Any]) -> Any | None:
        if "id" not in message:
            return None
        if not isinstance(message.get("method"), str):
            return None
        return self.request_id_key(message.get("id"))

    def track_pending_request(self, message: dict[str, Any]) -> None:
        key = self.message_request_key(message)
        if key is not None:
            self.pending_request_ids.add(key)
            token = self.progress_token_from_params(message.get("params"))
            if token is not None:
                self.pending_request_progress_tokens[key] = token

    def finish_message_request(self, message: dict[str, Any]) -> None:
        key = self.message_request_key(message)
        if key is not None:
            self.pending_request_ids.discard(key)
            self.pending_request_progress_tokens.pop(key, None)
            if key not in self.active_request_ids:
                self.cancelled_request_ids.discard(key)

    def drain_control_messages(self) -> None:
        if self.draining_control_messages:
            return
        self.draining_control_messages = True
        try:
            while self.read_input_chunk(False):
                pass
            while True:
                try:
                    message = self.pop_buffered_message()
                except LSPMessageError as exc:
                    self.respond_error(None, exc.code, exc.message)
                    continue
                if message is None:
                    break
                if message.get("method") == "$/cancelRequest" and "id" not in message:
                    params = message.get("params")
                    self.handle_cancel_request(
                        params if isinstance(params, dict) else {}
                    )
                    continue
                if (
                    message.get("method") == "window/workDoneProgress/cancel"
                    and "id" not in message
                ):
                    params = message.get("params")
                    self.handle_progress_cancel(
                        params if isinstance(params, dict) else {}
                    )
                    continue
                self.track_pending_request(message)
                self.deferred_messages.append(message)
        finally:
            self.draining_control_messages = False

    def invalid_request_id(self, msg_id: Any) -> bool:
        if isinstance(msg_id, bool):
            return True
        return not isinstance(msg_id, (int, str))

    def coerce_params_object(
        self, msg_id: Any, has_id: bool, params: Any
    ) -> dict[str, Any] | None:
        if params is None:
            return {}
        if isinstance(params, dict):
            return params
        if has_id:
            self.respond_error(
                msg_id, JSONRPC_INVALID_PARAMS, "Request params must be an object."
            )
        return None

    def position_from_params(
        self, msg_id: Any, params: dict[str, Any]
    ) -> tuple[int, int] | None:
        position = _lsp_position_from_params(params)
        if position is None:
            self.respond_error(
                msg_id,
                JSONRPC_INVALID_PARAMS,
                "Request position must contain non-negative line and character.",
            )
        return position

    def text_document_uri_from_params(
        self, msg_id: Any, params: dict[str, Any], *, progress: str = ""
    ) -> str | None:
        uri = _text_document_uri_from_params(params)
        if uri is None:
            self.respond_error(
                msg_id,
                JSONRPC_INVALID_PARAMS,
                "Request textDocument.uri must be a non-empty string.",
            )
        elif progress:
            self.begin_work_done_progress(progress, "Opening current file...", 0)
        return uri

    def progress_token_from_params(self, params: Any) -> Any | None:
        token = params.get("workDoneToken") if isinstance(params, dict) else None
        if isinstance(token, bool):
            return None
        if isinstance(token, (int, str)):
            return token
        return None

    def handle_cancel_request(self, params: dict[str, Any]) -> None:
        request_id = params.get("id") if isinstance(params, dict) else None
        key = self.request_id_key(request_id)
        if key is not None and (
            key in self.active_request_ids or key in self.pending_request_ids
        ):
            self.cancelled_request_ids.add(key)

    def handle_progress_cancel(self, params: dict[str, Any]) -> None:
        token = params.get("token") if isinstance(params, dict) else None
        if isinstance(token, bool):
            return
        if not isinstance(token, (int, str)):
            return
        if (
            token == self.current_work_done_token
            or token in self.pending_request_progress_tokens.values()
        ):
            self.cancelled_progress_tokens.add(token)

    def current_request_cancelled(self) -> bool:
        key = self.request_id_key(self.current_request_id)
        if key is not None and key in self.cancelled_request_ids:
            return True
        token = self.current_work_done_token
        return token is not None and token in self.cancelled_progress_tokens

    def raise_if_request_cancelled(self) -> None:
        if self.current_request_id is not None and not self.draining_control_messages:
            self.drain_control_messages()
        if self.current_request_cancelled():
            raise LSPRequestCancelled()

    def send_progress(self, token: Any, value: dict[str, Any]) -> None:
        if token == self.current_work_done_token:
            kind = value.get("kind")
            if kind == "begin":
                self.current_work_done_started = True
                self.current_work_done_finished = False
                self.current_work_done_percentage = value["percentage"]
            elif kind == "end":
                self.current_work_done_finished = True
        self.write_message(
            {
                "jsonrpc": "2.0",
                "method": "$/progress",
                "params": {"token": token, "value": value},
            }
        )

    def begin_work_done_progress(
        self, title: str, message: str, percentage: int
    ) -> bool:
        self.raise_if_request_cancelled()
        token = self.current_work_done_token
        if token is None or self.current_work_done_finished:
            return False
        percentage = min(100, max(0, int(percentage)))
        if self.current_work_done_started:
            self.report_work_done_progress(message, percentage)
            return True
        self.send_progress(
            token,
            {
                "kind": "begin",
                "title": title,
                "cancellable": True,
                "percentage": percentage,
                "message": message,
            },
        )
        return True

    def report_work_done_progress(self, message: str, percentage: int) -> None:
        self.raise_if_request_cancelled()
        token = self.current_work_done_token
        if (
            token is None
            or not self.current_work_done_started
            or self.current_work_done_finished
        ):
            return
        percentage = min(100, max(self.current_work_done_percentage, percentage))
        self.current_work_done_percentage = percentage
        self.send_progress(
            token, {"kind": "report", "message": message, "percentage": percentage}
        )

    def begin_scan_progress(self, total: int) -> ScanProgressState | None:
        token = self.current_work_done_token
        if token is None or total <= 0:
            return None
        state = ScanProgressState(
            title="SiglusSS: Scanning project symbols",
            total=total,
            token=token,
        )
        if not self.begin_work_done_progress(
            state.title,
            f"0/{state.total}",
            0,
        ):
            return None
        return state

    def finish_work_done_progress(self) -> None:
        token = self.current_work_done_token
        if token is None:
            return
        if not self.current_work_done_started:
            return
        if not self.current_work_done_finished:
            self.send_progress(token, {"kind": "end"})

    def report_scan_progress(self, state: ScanProgressState | None) -> None:
        self.raise_if_request_cancelled()
        if state is None:
            return
        previous = state.current * 100 // state.total
        state.current = min(state.total, state.current + 1)
        percentage = state.current * 100 // state.total
        if percentage == previous:
            return
        self.send_progress(
            state.token,
            {
                "kind": "report",
                "message": f"{state.current}/{state.total}",
                "percentage": min(100, max(0, percentage)),
            },
        )

    def end_scan_progress(self, state: ScanProgressState | None) -> None:
        if state is None:
            return
        self.send_progress(
            state.token,
            {
                "kind": "end",
                "message": f"{state.total}/{state.total}",
            },
        )

    def respond(
        self, msg_id: Any, result: Any = None, error: dict[str, Any] | None = None
    ) -> None:
        if (
            msg_id == self.current_request_id
            and self.current_work_done_token is not None
            and self.current_work_done_started
            and not self.current_work_done_finished
        ):
            self.send_progress(self.current_work_done_token, {"kind": "end"})
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
        if error is not None:
            payload["error"] = error
        else:
            payload["result"] = result
        self.write_message(payload)

    def respond_error(self, msg_id: Any, code: int, message: str) -> None:
        self.respond(msg_id, error={"code": code, "message": message})

    def document_for_uri(self, uri: str) -> DocumentState | None:
        path, key = self.open_document_locations.get(uri) or _document_location(uri)
        return self._checked_document(key, path, uri)

    def document_for_path(self, path: str) -> DocumentState | None:
        path = os.path.abspath(path)
        doc = self.documents.get("file:" + _path_identity(path))
        if doc is not None and doc.path == path:
            return doc
        path = _file_document_path(path)
        return self._checked_document("file:" + _path_identity(path), path)

    def _checked_document(
        self, key: str, path: str, uri: str | None = None
    ) -> DocumentState | None:
        from .path_policy import FilenameCaseCollisionError, validate_input_paths

        doc = self.documents.get(key)
        if doc is not None and doc.path != path:
            if not doc.opened:
                return None
            try:
                validate_input_paths([doc.path, path], allow_same_file=True)
            except FilenameCaseCollisionError:
                if uri not in doc.open_uris or (
                    _file_state(doc.path) is not None and _file_state(path) is not None
                ):
                    raise
        if doc is not None and uri is not None and uri in doc.open_uris:
            text, version = doc.open_uris[uri]
            if doc.text != text:
                self.clear_document_cache(doc)
            doc.uri = uri
            doc.path = path
            doc.text = text
            doc.version = version
        return doc

    def text_for_path(self, path: str) -> str:
        from .path_policy import windows_filename_key

        doc = self.document_for_path(path)
        if doc is None:
            return _read_text(path)
        if not doc.opened:
            doc = self.get_or_load_document(
                doc.uri, location=(doc.path, "file:" + windows_filename_key(doc.path))
            )
        return doc.text if doc is not None else ""

    def uri_for_path(self, path: str, *, canonical=False) -> str:
        from .path_policy import windows_filename_key

        doc = (
            self._checked_document("file:" + windows_filename_key(path), path)
            if canonical
            else self.document_for_path(path)
        )
        if doc is not None and doc.uri:
            return doc.uri
        return Path(path).as_uri() if canonical else path_to_uri(path)

    def get_or_load_document(
        self,
        uri: str,
        *,
        location: tuple[str, str] | None = None,
        disk_snapshot: tuple[tuple[int, ...], bytes] | None = None,
    ) -> DocumentState | None:
        path, key = (
            location or self.open_document_locations.get(uri) or _document_location(uri)
        )
        doc = self._checked_document(key, path, uri)
        if doc is not None and doc.opened:
            return doc
        state = _file_state(path)
        if state is None:
            return None
        if doc is not None and doc.file_state == state:
            doc.text = doc.disk_text
            return doc
        if disk_snapshot is not None and disk_snapshot[0] == state:
            try:
                text = _decode_disk_text(disk_snapshot[1])
            except ValueError:
                text = ""
        else:
            text = _read_text(path)
        if doc is not None:
            self.clear_document_cache(doc)
            doc.text = text
            doc.disk_text = text
            doc.file_state = state
            return doc
        doc = DocumentState(
            uri=uri,
            path=path,
            text=text,
            disk_text=text,
            file_state=state,
        )
        self.documents[key] = doc
        return doc

    def opened_documents(self) -> Iterable[DocumentState]:
        keys = dict.fromkeys(key for _, key in self.open_document_locations.values())
        return (self.documents[key] for key in keys)

    def overlays_for_dir(
        self, directory: str, suffix: str | None = None
    ) -> dict[str, str]:
        from .path_policy import same_read_path

        out: dict[str, str] = {}
        directory = os.path.abspath(directory)
        for doc in self.opened_documents():
            path = os.path.abspath(doc.path)
            if suffix is not None and not path.lower().endswith(suffix):
                continue
            if same_read_path(os.path.dirname(path), directory) and (
                doc.overlay_active or doc.file_state != _file_state(path)
            ):
                out[path] = doc.text
        return out

    def clear_document_cache(self, doc: DocumentState) -> None:
        doc.base_analysis = None
        doc.base_analysis_signature = None
        doc.native_analysis = None
        doc.native_analysis_signature = None
        doc.symbol_analysis = None
        doc.analysis = None
        doc.analysis_signature = None

    def document_source_signature(self, doc: DocumentState) -> tuple[Any, ...]:
        if doc.overlay_active:
            return ("overlay", doc.text)
        if doc.file_state is None:
            return ("missing",)
        return ("file", doc.file_state)

    def path_source_signature(
        self, path: str, *, canonical: bool = False
    ) -> tuple[Any, ...]:
        from .path_policy import windows_filename_key

        doc = (
            self._checked_document("file:" + windows_filename_key(path), path)
            if canonical
            else self.document_for_path(path)
        )
        if doc is not None and doc.opened:
            return self.document_source_signature(doc)
        state = _file_state(path)
        if state is None:
            return ("missing",)
        return ("file", state)

    def load_persistent_link_diagnostics(
        self,
        directory: str,
        project_signature: tuple[Any, ...],
        paths: list[str],
        *,
        document: str | None = None,
    ) -> DirectoryLinkDiagnosticsEntry | None:
        self.begin_work_done_progress(
            "SiglusSS: Loading workspace index",
            "Checking workspace index cache...",
            5,
        )
        if not os.path.isdir(_lsp_index_cache_root()):
            return None
        if any(item[1] != "file" for item in project_signature):
            return None
        disk_scene_paths = self.cached_directory_paths(directory, ".ss")
        if disk_scene_paths is None:
            disk_scene_paths = _sorted_dir_paths(directory, {}, ".ss")
        lookup_inputs = {
            "inc": dict.fromkeys(
                (os.path.basename(path) for path, *_ in project_signature), ""
            ),
            "ss": dict.fromkeys(
                (os.path.basename(path) for path in disk_scene_paths), ""
            ),
        }
        self.report_work_done_progress("Reading cached workspace symbols...", 10)
        cache_key = _lsp_index_cache_key(directory, lookup_inputs)
        cache_path = _lsp_index_cache_path(cache_key)
        cached = _read_lsp_index_cache(cache_path, cache_key, document=document)
        if cached is None:
            return None
        with suppress(OSError):
            os.utime(cache_path)
        data, tables = cached
        snapshot = _lsp_index_cache_inputs(
            [path for path, *_ in project_signature], disk_scene_paths
        )
        if snapshot is None:
            return None
        inputs, disk_signatures, disk_texts = snapshot
        if any(
            disk_signatures.get(path) != (source, state)
            for path, source, state in project_signature
        ):
            return None
        if inputs["inc"].keys() != lookup_inputs["inc"].keys():
            return None
        payload = data.get("link")
        if not isinstance(payload, dict):
            return None
        payload_inputs = _normalize_lsp_cache_inputs(payload.get("inputs"))
        if payload_inputs is None:
            return None
        if payload_inputs["inc"] != inputs["inc"] or (
            document is not None and payload_inputs != inputs
        ):
            return None
        ordered_paths = [os.path.abspath(path) for path in paths]
        current_path_by_name: dict[str, str] = {}
        for path in ordered_paths:
            name = _cache_file_name_from_path(path)
            if name in current_path_by_name:
                return None
            current_path_by_name[name] = path
        try:
            raw_commands_by_name = {
                name: _cache_dict_list(items)
                for name, items in _cache_names(payload.get("file_commands")).items()
            }
            raw_has_diagnostics_by_name = _cache_names(
                payload.get("file_has_diagnostics")
            )
            raw_unmapped_by_name = _cache_names(payload.get("file_unmapped_bindings"))
            raw_diagnostics = payload.get("diagnostics")
            missing_commands = payload.get("missing_commands")
            if (
                not isinstance(raw_diagnostics, dict)
                or not isinstance(missing_commands, list)
                or not all(isinstance(message, str) for message in missing_commands)
                or not all(
                    isinstance(value, bool)
                    for value in raw_has_diagnostics_by_name.values()
                )
                or not all(
                    isinstance(items, list)
                    and all(isinstance(item, str) for item in items)
                    for items in raw_unmapped_by_name.values()
                )
            ):
                return None
            raw_paths = payload.get("paths")
            if not isinstance(raw_paths, list):
                return None
            cached_names = [_cache_file_name(name) for name in raw_paths]
            if len(set(cached_names)) != len(cached_names):
                return None
            file_commands: dict[str, list[DefinitionRecord]] = {}
            file_has_diagnostics: dict[str, bool] = {}
            file_occurrences: dict[str, OccurrenceTable] = {}
            file_unmapped_bindings: dict[str, list[str]] = {}
            diagnostics: dict[str, list[SourceDiagnostic]] = {}
            file_signatures: dict[str, tuple[Any, ...]] = {}
            file_digests: dict[str, str] = {}
            record_paths_by_directory: dict[str, dict[str, str]] = {}
            for name in cached_names:
                path = current_path_by_name.get(name)
                if path is None:
                    continue
                signature = disk_signatures.get(path)
                if signature is None or signature != self.path_source_signature(
                    path, canonical=True
                ):
                    continue
                if not _cache_file_unchanged_in_inputs(payload_inputs, inputs, name):
                    continue
                if (
                    name not in raw_commands_by_name
                    or name not in raw_has_diagnostics_by_name
                    or name not in raw_unmapped_by_name
                ):
                    continue
                source_directory = os.path.dirname(path)
                record_paths = record_paths_by_directory.setdefault(
                    source_directory, {}
                )
                group = os.path.splitext(name)[1].lower()[1:]
                digest = inputs[group][name]
                if document is None or path == document:
                    try:
                        file_occurrences[path] = _load_cached_occurrences(
                            tables[name], digest, source_directory, record_paths
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                file_commands[path] = [
                    _definition_record_from_cache(item, source_directory, record_paths)
                    for item in raw_commands_by_name[name]
                ]
                file_has_diagnostics[path] = raw_has_diagnostics_by_name[name]
                file_unmapped_bindings[path] = raw_unmapped_by_name[name]
                file_signatures[path] = signature
                file_digests[path] = digest
            for name, items in raw_diagnostics.items():
                name = _cache_file_name(name)
                path = current_path_by_name.get(name)
                if path is None:
                    continue
                items = _cache_dict_list(items)
                diagnostics_for_path = [
                    _source_diagnostic_from_cache(item, path) for item in items
                ]
                diagnostics[path] = diagnostics_for_path
            revision = payload.get("revision")
            if isinstance(revision, bool) or not isinstance(revision, int):
                return None
            cached_diagnostics = {}
            reports = (
                payload.get("document_diagnostics", {}) if document is not None else {}
            )
            if not isinstance(reports, dict):
                return None
            for name, items in reports.items():
                path = current_path_by_name.get(name)
                if path in file_signatures:
                    cached_diagnostics[path] = [
                        _source_diagnostic_from_cache(item, path)
                        for item in _cache_dict_list(items)
                    ]
            if document is not None and (
                document not in cached_diagnostics or len(file_signatures) != len(paths)
            ):
                return None
            definitions = {}
            raw_definitions = (
                payload.get("document_definitions", {}) if document is not None else {}
            )
            if not isinstance(raw_definitions, dict):
                return None
            for name, values in raw_definitions.items():
                path = current_path_by_name.get(name)
                if path not in cached_diagnostics:
                    continue
                if not isinstance(values, dict):
                    return None
                definitions[path] = {
                    symbol: [
                        _definition_record_from_cache(
                            record, directory, current_path_by_name
                        )
                        for record in _cache_dict_list(records)
                    ]
                    for symbol, records in values.items()
                }
            entry = DirectoryLinkDiagnosticsEntry(
                project_signature=project_signature,
                file_signatures=file_signatures,
                file_digests=file_digests,
                file_commands=file_commands,
                file_has_diagnostics=file_has_diagnostics,
                file_occurrences=file_occurrences,
                file_unmapped_bindings=file_unmapped_bindings,
                occurrences={},
                diagnostics=diagnostics,
                missing_commands=missing_commands,
                revision=revision,
                cached_diagnostics=cached_diagnostics,
                deferred_inputs=inputs if document is not None else None,
                cached_source_texts=disk_texts if document is not None else {},
                cached_definitions=definitions,
                occurrence_cache_path=cache_path,
                cached_occurrence_digests=file_digests.copy(),
            )
            entry.update_indexes({}, {}, file_commands)
            self.report_work_done_progress("Loaded cached workspace symbols.", 95)
            return entry
        except (TypeError, ValueError):
            return None

    def save_persistent_link_diagnostics(
        self,
        directory: str,
        paths: list[str],
        entry: DirectoryLinkDiagnosticsEntry,
        project: ProjectContext,
    ) -> None:
        inputs: dict[str, dict[str, str]] = {"inc": {}, "ss": {}}
        for path in paths:
            if entry.file_signatures.get(path, (None,))[0] != "file":
                return
            group = os.path.splitext(path)[1].lower()[1:]
            inputs[group][os.path.basename(path)] = entry.file_digests[path]
        if inputs["inc"] != _project_inc_digests(project):
            return
        cache_key = _lsp_index_cache_key(directory, inputs)
        cache_path = _lsp_index_cache_path(cache_key)
        cache_name = cache(_cache_file_name_from_path)
        name_by_path = {path: cache_name(path) for path in paths}
        document_diagnostics = {}
        document_definitions = {}
        for doc in self.opened_documents():
            if doc.path not in name_by_path or not doc.path.lower().endswith(".ss"):
                continue
            state = self.document_source_signature(doc)
            if state != entry.file_signatures[doc.path]:
                continue
            signature = entry.project_signature, state
            if doc.native_analysis_signature == (doc.path, *signature):
                analysis = doc.native_analysis
            else:
                analysis = None
            if analysis is None and doc.base_analysis_signature == signature:
                analysis = doc.base_analysis
            if analysis is not None and not any(
                item.severity == SEVERITY_ERROR for item in analysis.diagnostics
            ):
                name = name_by_path[doc.path]
                document_diagnostics[name] = [
                    _source_diagnostic_to_cache(item) for item in analysis.diagnostics
                ]
                if not analysis.diagnostics:
                    identity = _path_identity(doc.path)
                    definitions = {}
                    symbols = entry.file_occurrences[doc.path].symbols
                    for symbol in dict.fromkeys(
                        group[0]
                        for group in symbols
                        if group[1] == doc.path or _path_identity(group[1]) == identity
                    ):
                        records = (
                            list(entry.command_records(symbol))
                            if symbol.startswith("cmd:")
                            else []
                        )
                        if not records:
                            records = list(_definition_records(analysis, symbol))
                        if records:
                            definitions[symbol] = [
                                _definition_record_to_cache(record)
                                for record in records
                            ]
                    document_definitions[name] = definitions
        payload = {
            "inputs": inputs,
            "document_diagnostics": document_diagnostics,
            "document_definitions": document_definitions,
            "paths": [name_by_path[path] for path in paths],
            "revision": entry.revision,
            "file_commands": {
                name_by_path[path]: [
                    _definition_record_to_cache(record)
                    for record in entry.file_commands.get(path, [])
                ]
                for path in paths
            },
            "file_has_diagnostics": {
                name_by_path[path]: bool(entry.file_has_diagnostics.get(path, False))
                for path in paths
            },
            "file_unmapped_bindings": {
                name_by_path[path]: entry.file_unmapped_bindings.get(path, [])
                for path in paths
            },
            "missing_commands": entry.missing_commands,
            "diagnostics": {
                _cache_file_name_from_path(path): [
                    _source_diagnostic_to_cache(diagnostic)
                    for diagnostic in diagnostics
                ]
                for path, diagnostics in entry.diagnostics.items()
            },
        }
        try:
            from sqlite3 import Error, connect
        except ImportError:
            return

        try:
            os.makedirs(os.path.dirname(cache_path), exist_ok=True)
            with closing(connect(cache_path, timeout=0.1)) as db, db:
                db.execute("PRAGMA cache_size = -32768")
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY, data TEXT)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS occurrences "
                    "(name TEXT PRIMARY KEY, digest TEXT, data BLOB) WITHOUT ROWID"
                )
                disk_digests = dict(db.execute("SELECT name, digest FROM occurrences"))
                reuse = entry.occurrence_cache_path == cache_path and all(
                    disk_digests.get(name) == digest
                    for name, digest in inputs["inc"].items()
                )
                cached = entry.cached_occurrence_digests if reuse else {}
                for path in paths:
                    name = name_by_path[path]
                    digest = entry.file_digests[path]
                    if cached.get(path) == digest == disk_digests.get(name):
                        continue
                    occurrences = entry.file_occurrences[path]
                    positions = occurrences.positions
                    binary_positions = isinstance(positions, (bytes, memoryview))
                    header = json.dumps(
                        {
                            "symbols": [
                                (symbol, cache_name(source), *rest)
                                for symbol, source, *rest in occurrences.symbols
                            ],
                            "positions": None if binary_positions else positions,
                            "digest": digest,
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    raw = len(header).to_bytes(4, "little") + header
                    if binary_positions:
                        raw += positions
                    db.execute(
                        "INSERT OR REPLACE INTO occurrences VALUES (?, ?, ?)",
                        (name, digest, raw),
                    )
                db.executemany(
                    "DELETE FROM occurrences WHERE name = ?",
                    [(name,) for name in disk_digests.keys() - name_by_path.values()],
                )
                db.execute(
                    "INSERT OR REPLACE INTO metadata VALUES (1, ?)",
                    (
                        json.dumps(
                            {"cache": cache_key, "link": payload},
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ),
                    ),
                )
        except (Error, OSError, ValueError):
            return
        entry.occurrence_cache_path = cache_path
        entry.cached_occurrence_digests = entry.file_digests.copy()
        _remove_unused_lsp_indexes()

    def project_for_directory(self, directory: str) -> ProjectCacheEntry:
        directory = os.path.abspath(directory or ".")
        overlays = self.overlays_for_dir(directory, ".inc")
        inc_paths = (
            self.cached_directory_paths(directory, ".inc") if not overlays else None
        )
        signature = _project_input_signature(directory, overlays, inc_paths)
        if inc_paths is not None and any(
            state == "missing" for _, state, *_ in signature
        ):
            self.directory_path_cache.pop((directory, ".inc"), None)
            signature = _project_input_signature(directory, overlays)
        entry = self.project_cache.get(directory)
        if entry is not None and entry.signature == signature:
            self.report_work_done_progress("Using cached .inc context.", 15)
            return entry
        self.begin_work_done_progress(
            "SiglusSS: Preparing project",
            "Loading .inc context...",
            5,
        )
        project = _silent_stdout_call(
            _build_project_context, directory, overlays, [item[0] for item in signature]
        )
        if entry is not None:
            link = self.link_diagnostics_cache.get(directory)
            if link is not None and link.project_signature == entry.signature:
                self.reuse_link_index(link, entry.project, project, signature)
        entry = ProjectCacheEntry(signature=signature, project=project)
        self.project_cache[directory] = entry
        self.report_work_done_progress("Loaded .inc context.", 20)
        return entry

    def cached_directory_paths(self, directory: str, suffix: str) -> list[str] | None:
        from .path_policy import read_directory

        key = directory, suffix
        try:
            stat = os.stat(directory)
            state = stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns
            cached = self.directory_path_cache.get(key)
            if cached is not None and cached[0] == state:
                return cached[1]
            _, entries = read_directory(directory)
        except OSError:
            self.directory_path_cache.pop(key, None)
            return None
        paths = _sorted_dir_paths(directory, {}, suffix, entries)
        if all(
            entry.is_file(follow_symlinks=False)
            for entry in entries
            if entry.name.lower().endswith(suffix)
        ):
            self.directory_path_cache[key] = state, paths
        else:
            self.directory_path_cache.pop(key, None)
        return paths

    def reuse_link_index(self, link, previous, project, signature):
        def without_blank_lines(text):
            last = len(text.rstrip(" \t\n"))
            end = text.find("\n", last)
            return text if end < 0 else text[:end]

        if previous.iad is None or project.iad is None:
            return
        if previous.source_files.keys() != project.source_files.keys() or any(
            previous_path != path
            or without_blank_lines(previous_text) != without_blank_lines(text)
            for (previous_path, previous_text), (path, text) in zip(
                previous.source_files.values(),
                project.source_files.values(),
                strict=True,
            )
        ):
            return
        if (
            previous.definitions != project.definitions
            or any(
                previous.inc_iad2_by_path[path].get(field)
                != project.inc_iad2_by_path[path].get(field)
                for path in project.inc_iad2_by_path
                for field in ("replace_uses", "directive_tokens")
            )
            or previous.iad["macro_defs"] != project.iad["macro_defs"]
            or previous.iad["property_list"] != project.iad["property_list"]
            or previous.iad["commands"] != project.iad["commands"]
        ):
            return
        sources = dict(project.source_files.values())
        for path, *state in signature:
            if path in link.file_signatures:
                link.file_signatures[path] = tuple(state)
                link.file_digests[path] = _source_digest(sources[path])
        link.project_signature = signature

    def native_lsp_project_for_directory(
        self, directory: str, project_entry: ProjectCacheEntry
    ) -> Any:
        directory = os.path.abspath(directory or ".")
        cached = self.native_lsp_project_cache.get(directory)
        if cached is not None and cached[0] == project_entry.signature:
            self.report_work_done_progress("Using cached Rust scanner context.", 25)
            return cached[1]
        self.report_work_done_progress("Preparing Rust scanner context...", 25)
        native_project = _build_native_lsp_project(project_entry.project)
        self.native_lsp_project_cache[directory] = (
            project_entry.signature,
            native_project,
        )
        self.report_work_done_progress("Rust scanner context ready.", 30)
        return native_project

    def scene_paths(self, directory: str) -> list[str]:
        directory = os.path.abspath(directory or ".")
        overlays = self.overlays_for_dir(directory)
        if not any(path.lower().endswith(".ss") for path in overlays):
            paths = self.cached_directory_paths(directory, ".ss")
            if paths is not None:
                return paths
        return _sorted_dir_paths(directory, overlays, ".ss")

    def analyze_base(
        self, doc: DocumentState, *, project_entry: ProjectCacheEntry | None = None
    ) -> AnalysisResult:
        if project_entry is None:
            project_entry = self.project_for_directory(os.path.dirname(doc.path) or ".")
        signature = (project_entry.signature, self.document_source_signature(doc))
        if doc.base_analysis is not None and doc.base_analysis_signature == signature:
            self.report_work_done_progress("Using cached current-file analysis.", 55)
            return doc.base_analysis
        native = self.native_scene_analysis(doc, project_entry=project_entry)
        if native is not None:
            doc.base_analysis = native
            doc.base_analysis_signature = signature
            return native
        self.report_work_done_progress("Analyzing current file...", 50)
        doc.base_analysis = _silent_stdout_call(
            analyze_document,
            doc.path,
            doc.text,
            project_entry.project,
            read_flags=bool(self.read_sav),
        )
        doc.base_analysis_signature = signature
        doc.symbol_analysis = None
        doc.analysis = None
        doc.analysis_signature = None
        self.report_work_done_progress("Current-file analysis ready.", 70)
        return doc.base_analysis

    def analyze_symbols(
        self,
        doc: DocumentState,
        position: tuple[int, int] | None = None,
    ) -> tuple[AnalysisResult, Callable[[], DirectoryLinkDiagnosticsEntry]]:
        directory = os.path.dirname(doc.path) or "."
        project_entry = self.project_for_directory(directory)
        result = self.analyze_base(doc, project_entry=project_entry)
        get_link_entry = cache(
            partial(
                self.link_diagnostics_for_directory,
                directory,
                project_entry=project_entry,
            )
        )
        if not doc.path.lower().endswith(".inc") or any(
            item.severity == SEVERITY_ERROR for item in result.diagnostics
        ):
            return result, get_link_entry
        data, _ = result.project.inc_document(doc.path)
        bodies = data.get("replacement_bodies")
        if not bodies:
            return result, get_link_entry
        if position is not None:
            line, character = position
            line_text = _line_text_at(doc.text, line)
            if occurrences_at_position(result, line, character, self.position_encoding):
                return result, get_link_entry
            column = _lsp_character_to_char(
                line_text, character, self.position_encoding
            )
            if not result.in_replacement_body(bodies, line, column):
                return result, get_link_entry
        entry = get_link_entry()
        if entry.include_occurrences is None:
            entry.include_occurrences = _index_include_occurrences(
                entry.file_occurrences[path] for path in entry.file_order
            )
        occurrences = entry.include_occurrences.setdefault(_path_identity(doc.path), [])
        if (
            doc.symbol_analysis is None
            or doc.symbol_analysis.occurrences is not occurrences
        ):
            doc.symbol_analysis = replace(result, occurrences=occurrences)
        return doc.symbol_analysis, get_link_entry

    def scan_one_document(
        self,
        native_project: Any,
        project_entry: ProjectCacheEntry,
        doc: DocumentState,
        mode: _LinkMode,
    ) -> LinkScanResult:
        return _native_link_data(
            _native_scan_document_result(native_project, doc.path, doc.text, mode),
            doc.path,
        ) or _link_scan_result(
            _silent_stdout_call(
                analyze_document,
                doc.path,
                doc.text,
                project=project_entry.project,
                mode=mode,
            )
        )

    def scan_source_snapshots(
        self, paths: list[str]
    ) -> dict[str, tuple[tuple[int, ...], bytes]]:
        from .native_ops import read_sources_native
        from .path_policy import windows_filename_key

        states = {}
        for path in paths:
            doc = self.documents.get("file:" + windows_filename_key(path))
            if doc is not None and doc.opened:
                continue
            state = _file_state(path)
            if state is not None and (doc is None or doc.file_state != state):
                states[path] = state
        if len(states) < 32:
            return {}
        payloads = read_sources_native(list(states))
        if payloads is None:
            return {}
        return {
            path: (state, data)
            for (path, state), data in zip(states.items(), payloads, strict=True)
        }

    def scan_documents(
        self,
        project_entry: ProjectCacheEntry,
        native_project: Any,
        docs: list[tuple[str, DocumentState]],
        progress: ScanProgressState | None,
        *,
        mode: _LinkMode = "index",
    ) -> dict[str, LinkScanResult]:
        if not docs:
            return {}
        worker_count = 1 if self.serial else min(len(docs), _scan_worker_count())
        if worker_count > 1:
            from .parallel import parallel_completed_map

            if native_project is not None:
                scan_order = sorted(
                    (item for item in docs if item[1].path.lower().endswith(".ss")),
                    key=lambda item: len(item[1].text),
                    reverse=True,
                )
                if self.scan_executor is None:
                    from concurrent.futures import ThreadPoolExecutor

                    self.scan_executor = ThreadPoolExecutor(
                        max_workers=min(16, _scan_worker_count() * 2)
                    )
                native_results = parallel_completed_map(
                    lambda job: _native_link_data(
                        _native_scan_document_result(native_project, *job, mode),
                        job[0],
                    ),
                    ((doc.path, doc.text) for _, doc in scan_order),
                    max_workers=min(16, worker_count * 2),
                    on_result=lambda _job, result: (
                        self.report_scan_progress(progress)
                        if result is not None
                        else None
                    ),
                    on_poll=self.raise_if_request_cancelled,
                    thread_executor=self.scan_executor,
                )
                out = {
                    path: result
                    for (path, _), result in zip(
                        scan_order, native_results, strict=True
                    )
                }
                for path, doc in docs:
                    if out.get(path) is None:
                        self.raise_if_request_cancelled()
                        out[path] = self.scan_one_document(
                            None, project_entry, doc, mode
                        )
                        self.report_scan_progress(progress)
                return out

            from concurrent.futures.process import BrokenProcessPool

            project = project_entry.project
            if project.iad is not None:
                iad = project.iad.copy()
                del iad["replace_tree"]
                project = replace(project, iad=iad)
            try:
                results = parallel_completed_map(
                    partial(_link_scan_worker, mode=mode),
                    ((doc.path, doc.text) for _, doc in docs),
                    max_workers=worker_count,
                    initializer=_init_scan_worker,
                    initargs=(project,),
                    on_result=lambda _job, _result: self.report_scan_progress(progress),
                    on_poll=self.raise_if_request_cancelled,
                )
            except (OSError, BrokenProcessPool):
                pass
            else:
                return {
                    path: result
                    for (path, _doc), result in zip(docs, results, strict=True)
                }
        out = {}
        for path, doc in docs:
            self.raise_if_request_cancelled()
            out[path] = self.scan_one_document(native_project, project_entry, doc, mode)
            self.report_scan_progress(progress)
        return out

    @_defer_index_gc()
    def link_diagnostics_for_directory(
        self, directory: str, *, project_entry: ProjectCacheEntry | None = None
    ) -> DirectoryLinkDiagnosticsEntry:
        from .path_policy import windows_filename_key

        directory = os.path.abspath(directory or ".")
        if project_entry is None:
            project_entry = self.project_for_directory(directory)
        inc_paths = [item[0] for item in project_entry.signature]
        scene_paths = self.scene_paths(directory)
        paths = inc_paths + scene_paths
        entry = self.link_diagnostics_cache.get(directory)
        if (
            entry is None
            or entry.project_signature != project_entry.signature
            or not entry.ensure_occurrences(directory)
        ):
            entry = self.load_persistent_link_diagnostics(
                directory, project_entry.signature, paths
            )
            if entry is not None:
                self.link_diagnostics_cache[directory] = entry
        rebuild_all = entry is None
        if rebuild_all:
            entry = DirectoryLinkDiagnosticsEntry(
                project_signature=project_entry.signature,
                file_signatures={},
                file_digests={},
                file_commands={},
                file_has_diagnostics={},
                file_occurrences={},
                file_unmapped_bindings={},
                occurrences={},
                diagnostics={},
            )
        assert entry is not None
        removed_paths = entry.file_has_diagnostics.keys() - set(paths)
        inc_changed = rebuild_all or any(
            entry.file_signatures.get(path) != tuple(state)
            for path, *state in project_entry.signature
        )
        if inc_changed:
            dirty_paths = list(paths)
        else:
            dirty_paths = [
                path
                for path in scene_paths
                if entry.file_signatures.get(path)
                != self.path_source_signature(path, canonical=True)
            ]
        if not rebuild_all and not removed_paths and not dirty_paths:
            return entry
        previous_occurrences = {} if rebuild_all else entry.file_occurrences
        previous_commands = {} if rebuild_all else entry.file_commands
        if not rebuild_all:
            entry = replace(
                entry,
                file_signatures=entry.file_signatures.copy(),
                file_digests=entry.file_digests.copy(),
                file_commands=entry.file_commands.copy(),
                file_has_diagnostics=entry.file_has_diagnostics.copy(),
                file_occurrences=entry.file_occurrences.copy(),
                file_unmapped_bindings=entry.file_unmapped_bindings.copy(),
                cached_source_texts={},
                cached_diagnostics={},
                cached_definitions={},
            )
        for path in removed_paths:
            entry.file_signatures.pop(path, None)
            entry.file_digests.pop(path, None)
            entry.file_commands.pop(path, None)
            entry.file_has_diagnostics.pop(path, None)
            entry.file_occurrences.pop(path, None)
            entry.file_unmapped_bindings.pop(path, None)
        native_project = self.native_lsp_project_for_directory(directory, project_entry)
        progress = self.begin_scan_progress(len(dirty_paths))
        try:
            snapshots = (
                self.scan_source_snapshots(dirty_paths)
                if native_project is not None
                and len(dirty_paths) >= 32
                and not self.serial
                else {}
            )
            scan_docs: list[tuple[str, DocumentState]] = []
            for path in dirty_paths:
                doc = self.get_or_load_document(
                    Path(path).as_uri(),
                    location=(path, "file:" + windows_filename_key(path)),
                    disk_snapshot=snapshots.pop(path, None),
                )
                if doc is None:
                    entry.file_signatures.pop(path, None)
                    entry.file_digests.pop(path, None)
                    entry.file_commands.pop(path, None)
                    entry.file_has_diagnostics[path] = True
                    entry.file_occurrences.pop(path, None)
                    entry.file_unmapped_bindings.pop(path, None)
                    self.report_scan_progress(progress)
                    continue
                scan_docs.append((path, doc))
            scan_results = {}
            pending = []
            for path, doc in scan_docs:
                entry.file_signatures[path] = self.document_source_signature(doc)
                entry.file_digests[path] = _source_digest(
                    _analysis_source_text(doc.text)
                )
                if (
                    doc.native_analysis is not None
                    and doc.native_analysis.native_link is not None
                    and doc.native_analysis_signature
                    == (doc.path, project_entry.signature, entry.file_signatures[path])
                ):
                    scan_results[path] = doc.native_analysis.native_link
                    self.report_scan_progress(progress)
                else:
                    pending.append((path, doc))
            scan_results.update(
                self.scan_documents(
                    project_entry,
                    native_project,
                    pending,
                    progress,
                )
            )
            for path, _ in scan_docs:
                self.raise_if_request_cancelled()
                (
                    result_has_diagnostics,
                    result_commands,
                    result_occurrences,
                    result_unmapped_bindings,
                ) = scan_results[path]
                entry.file_has_diagnostics[path] = result_has_diagnostics
                entry.file_commands[path] = result_commands
                entry.file_occurrences[path] = result_occurrences
                entry.file_unmapped_bindings[path] = result_unmapped_bindings
        finally:
            self.end_scan_progress(progress)
        entry.update_indexes(
            previous_occurrences, previous_commands, chain(removed_paths, dirty_paths)
        )
        diagnostics: dict[str, list[SourceDiagnostic]] = {}
        missing_commands = []
        command_names = project_entry.project.link_command_names
        if command_names and not any(entry.file_has_diagnostics.values()):
            from .linker import command_link_errors

            symbols = list(command_names)
            defined_ids = []
            duplicates = []
            for command_id, symbol in enumerate(symbols):
                sources = entry.command_sources.get(symbol)
                if not sources:
                    continue
                defined_ids.append(command_id)
                if len(sources) > 1 or len(next(iter(sources.values()))) > 1:
                    path = min(sources, key=entry.file_order.__getitem__)
                    duplicates.append(
                        (entry.file_order[path], sources[path][0][0], command_id)
                    )
            duplicate_ids = (command_id for _, _, command_id in sorted(duplicates))
            for command_id, message in command_link_errors(
                list(command_names.values()), chain(defined_ids, duplicate_ids)
            ):
                sources = entry.command_sources.get(symbols[command_id])
                if not sources:
                    if scene_paths:
                        missing_commands.append(message)
                    continue
                for path in sorted(sources, key=entry.file_order.__getitem__):
                    identity = _path_identity(path)
                    items = diagnostics.setdefault(path, [])
                    for _, record in sources[path]:
                        line = (
                            record.line
                            if _path_identity(record.path) == identity
                            else 1
                        )
                        items.append(SourceDiagnostic(path, line, message, code="LINK"))
        entry.revision += 1
        entry.diagnostics = diagnostics
        entry.missing_commands = missing_commands
        self.link_diagnostics_cache[directory] = entry
        self.save_persistent_link_diagnostics(
            directory, paths, entry, project_entry.project
        )
        return entry

    def analyze(
        self,
        doc: DocumentState,
        *,
        project_entry: ProjectCacheEntry | None = None,
        get_link_entry: Callable[[], DirectoryLinkDiagnosticsEntry] | None = None,
    ) -> AnalysisResult:
        directory = os.path.abspath(os.path.dirname(doc.path) or ".")
        if project_entry is None:
            project_entry = self.project_for_directory(directory)
        base = self.native_scene_analysis(doc, project_entry=project_entry)
        if base is None:
            base = self.analyze_base(doc, project_entry=project_entry)
        if (
            not doc.path.lower().endswith(".ss")
            or not base.project.link_command_names
            or any(item.severity == SEVERITY_ERROR for item in base.diagnostics)
        ):
            return base
        if get_link_entry is not None:
            link_entry = get_link_entry()
        else:
            link_entry = self.link_diagnostics_for_directory(
                directory, project_entry=project_entry
            )
        signature = (link_entry.project_signature, link_entry.revision)
        if doc.analysis is not None and doc.analysis_signature == signature:
            return doc.analysis
        extras = link_entry.diagnostics_for_path(doc.path)
        result = (
            replace(base, diagnostics=[*base.diagnostics, *extras]) if extras else base
        )
        doc.analysis = result
        doc.analysis_signature = signature
        return result

    def lsp_diagnostics_for_result(
        self, result: AnalysisResult
    ) -> list[dict[str, Any]]:
        return [
            diagnostic_to_lsp(result.text, d, self.position_encoding)
            for d in result.diagnostics
        ]

    def restored_link_entry(
        self, doc: DocumentState, position: tuple[int, int] | None = None
    ) -> tuple[DirectoryLinkDiagnosticsEntry | None, str | None]:
        if not doc.path.lower().endswith(".ss") or doc.overlay_active:
            return None, None
        directory = os.path.dirname(doc.path) or "."
        if directory in self.project_cache or self.overlays_for_dir(directory):
            return None, None
        entry = self.link_diagnostics_cache.get(directory)
        if position is not None and (
            entry is None or doc.path not in entry.cached_definitions
        ):
            return None, None
        with _defer_index_gc():
            inc_paths = self.cached_directory_paths(directory, ".inc")
            signature = _project_input_signature(directory, {}, inc_paths)
            if entry is None:
                paths = [item[0] for item in signature] + self.scene_paths(directory)
                entry = self.load_persistent_link_diagnostics(
                    directory, signature, paths, document=doc.path
                )
                if entry is not None:
                    self.link_diagnostics_cache[directory] = entry
                return entry, None
            if entry.project_signature != signature or any(
                entry.file_signatures.get(path) != tuple(state)
                for path, *state in signature
            ):
                return None, None
            symbol = None
            if position is not None:
                state = self.document_source_signature(doc)
                if entry.file_signatures.get(doc.path) != state:
                    return None, None
                if not entry.ensure_occurrences(directory, doc.path):
                    return None, None
                line, character = position
                column = _lsp_character_to_char(
                    _line_text_at(doc.text, line), character, self.position_encoding
                )
                items = entry.file_occurrences[doc.path].occurrences(
                    source_line=(doc.path, line)
                )
                matches = _occurrences_at_column(items, column)
                if len(matches) > 1:
                    return None, None
                symbol = matches[0].symbol_id if matches else None
                if symbol is None or symbol.startswith(_SCENE_LOCAL_PREFIXES):
                    return entry, symbol
            scenes = self.scene_paths(directory)
            if len(entry.file_signatures) != len(signature) + len(scenes) or any(
                entry.file_signatures.get(path)
                != self.path_source_signature(path, canonical=True)
                for path in scenes
            ):
                return None, None
        return entry, symbol

    def restore_document_diagnostics(
        self, doc: DocumentState
    ) -> list[dict[str, Any]] | None:
        entry, _ = self.restored_link_entry(doc)
        if entry is None:
            return None
        current = entry.cached_diagnostics.get(doc.path)
        if current is None:
            return None
        return [
            diagnostic_to_lsp(doc.text, item, self.position_encoding)
            for item in chain(current, entry.diagnostics_for_path(doc.path))
        ]

    def document_diagnostic_report(self, doc: DocumentState) -> dict[str, Any]:
        items = self.restore_document_diagnostics(doc)
        if items is None:
            items = self.lsp_diagnostics_for_result(self.analyze(doc))
        return {"kind": "full", "items": items}

    def publish_diagnostics(
        self,
        doc: DocumentState,
        *,
        project_entry: ProjectCacheEntry | None = None,
        get_link_entry: Callable[[], DirectoryLinkDiagnosticsEntry] | None = None,
    ) -> None:
        if self.pull_diagnostics_enabled or not doc.opened:
            return
        items = (
            self.restore_document_diagnostics(doc) if project_entry is None else None
        )
        if items is None:
            result = self.analyze(
                doc,
                project_entry=project_entry,
                get_link_entry=get_link_entry,
            )
            items = self.lsp_diagnostics_for_result(result)
        self.write_message(
            {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": doc.uri,
                    "diagnostics": items,
                },
            }
        )

    def refresh_document(
        self, doc: DocumentState, previous: tuple[Any, ...] | None
    ) -> None:
        if previous == self.document_source_signature(doc):
            if any(
                result is not None and result.text != doc.text
                for result in (doc.base_analysis, doc.native_analysis)
            ):
                self.clear_document_cache(doc)
            self.publish_diagnostics(doc)
            return
        self.clear_document_cache(doc)
        suffix = ascii_lower(os.path.splitext(doc.path)[1])
        if suffix in (".inc", ".ss"):
            if self.refresh_directory(
                os.path.dirname(doc.path), clear_base=suffix == ".inc", changed=doc
            ):
                self.request_refresh("semanticTokens")
        else:
            self.publish_diagnostics(doc)

    def request_refresh(self, feature: str) -> None:
        workspace = _dict_member(self.client_capabilities, "workspace")
        if _dict_member(workspace, feature).get("refreshSupport") is True:
            self.refresh_id += 1
            method = "diagnostic" if feature == "diagnostics" else feature
            self.write_message(
                {
                    "jsonrpc": "2.0",
                    "id": f"siglus-{feature}-{self.refresh_id}",
                    "method": f"workspace/{method}/refresh",
                }
            )

    def refresh_directory(
        self,
        directory: str,
        *,
        clear_base: bool,
        changed: DocumentState | None = None,
    ) -> bool:
        from .path_policy import same_read_path, windows_filename_key

        directory = os.path.abspath(directory or ".")
        docs = [
            doc
            for doc in self.opened_documents()
            if same_read_path(os.path.dirname(doc.path), directory)
        ]
        docs.sort(
            key=lambda d: (
                d is not changed,
                windows_filename_key(os.path.basename(d.path)),
                d.uri,
            )
        )
        refresh_tokens = False
        for doc in docs:
            if doc is changed:
                continue
            if clear_base or ascii_lower(doc.path).endswith(".inc"):
                refresh_tokens = True
            if clear_base:
                self.clear_document_cache(doc)
            else:
                doc.analysis = None
                doc.analysis_signature = None
        if self.pull_diagnostics_enabled or not docs:
            return refresh_tokens
        if len(docs) == 1:
            self.publish_diagnostics(docs[0])
            return refresh_tokens
        project_entry = self.project_for_directory(directory)
        get_link_entry = cache(
            partial(
                self.link_diagnostics_for_directory,
                directory,
                project_entry=project_entry,
            )
        )
        for doc in docs:
            self.publish_diagnostics(
                doc,
                project_entry=project_entry,
                get_link_entry=get_link_entry,
            )
        return refresh_tokens

    def native_scene_analysis(
        self, doc: DocumentState, *, project_entry: ProjectCacheEntry | None = None
    ) -> AnalysisResult | None:
        from .native_ops import is_native_available

        if not is_native_available() or not doc.path.lower().endswith(".ss"):
            return None
        directory = os.path.abspath(os.path.dirname(doc.path) or ".")
        if project_entry is None:
            project_entry = self.project_for_directory(directory)
        signature = (
            doc.path,
            project_entry.signature,
            self.document_source_signature(doc),
        )
        if doc.native_analysis_signature == signature:
            return doc.native_analysis
        native_project = self.native_lsp_project_for_directory(directory, project_entry)
        self.report_work_done_progress("Loading current-file symbols with Rust...", 50)
        result = _native_scene_analysis_result(
            native_project,
            doc.path,
            doc.text,
            project_entry.project,
            bool(self.read_sav),
        )
        doc.native_analysis_signature = signature
        doc.native_analysis = result
        if result is None:
            self.report_work_done_progress("Falling back to Python symbols...", 55)
            return None
        self.report_work_done_progress("Current-file symbols ready.", 90)
        return result

    def pick_position_encoding(self, capabilities: dict[str, Any]) -> str:
        raw = _dict_member(capabilities, "general").get("positionEncodings") or []
        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, str):
                    continue
                encoding = item
                if encoding in SUPPORTED_POSITION_ENCODINGS:
                    return encoding
        return POSITION_ENCODING_UTF16

    def update_completion_kind_value_set(self, capabilities: dict[str, Any]) -> None:
        text_document = _dict_member(capabilities, "textDocument")
        completion = _dict_member(text_document, "completion")
        completion_item_kind = _dict_member(completion, "completionItemKind")
        raw = completion_item_kind.get("valueSet")
        if not isinstance(raw, list) or not raw:
            self.completion_kind_value_set = set(DEFAULT_COMPLETION_KIND_VALUE_SET)
            return
        values: set[int] = set()
        for item in raw:
            if isinstance(item, bool):
                continue
            if not isinstance(item, int):
                continue
            if 1 <= item <= COMPLETION_KIND_TYPE_PARAMETER:
                values.add(item)
        self.completion_kind_value_set = values or set(
            DEFAULT_COMPLETION_KIND_VALUE_SET
        )

    def completion_kind(
        self, preferred: int, fallback: int = COMPLETION_KIND_TEXT
    ) -> int:
        if preferred in self.completion_kind_value_set:
            return preferred
        if fallback in self.completion_kind_value_set:
            return fallback
        if COMPLETION_KIND_TEXT in self.completion_kind_value_set:
            return COMPLETION_KIND_TEXT
        return min(self.completion_kind_value_set or {COMPLETION_KIND_TEXT})

    def normalize_completion_items(
        self, items: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        for item in items:
            try:
                kind = int(
                    item.get("kind", COMPLETION_KIND_TEXT) or COMPLETION_KIND_TEXT
                )
            except (TypeError, ValueError):
                kind = COMPLETION_KIND_TEXT
            if kind == COMPLETION_KIND_CONSTANT:
                item["kind"] = self.completion_kind(kind, COMPLETION_KIND_VARIABLE)
            elif kind == COMPLETION_KIND_TYPE_PARAMETER:
                item["kind"] = self.completion_kind(kind, COMPLETION_KIND_KEYWORD)
            else:
                item["kind"] = self.completion_kind(kind)
        return items

    def client_supports_work_done_progress(self) -> bool:
        return (
            _dict_member(self.client_capabilities, "window").get("workDoneProgress")
            is True
        )

    def client_supports_prepare_rename(self) -> bool:
        text_document = _dict_member(self.client_capabilities, "textDocument")
        return _dict_member(text_document, "rename").get("prepareSupport") is True

    def client_supports_pull_diagnostics(self) -> bool:
        raw = _dict_member(self.client_capabilities, "textDocument").get("diagnostic")
        return isinstance(raw, dict)

    def handle_initialize(self, msg_id: Any, params: dict[str, Any]) -> None:
        capabilities = (params or {}).get("capabilities") or {}
        if not isinstance(capabilities, dict):
            capabilities = {}
        self.client_capabilities = capabilities
        self.position_encoding = self.pick_position_encoding(capabilities)
        self.update_completion_kind_value_set(capabilities)
        self.pull_diagnostics_enabled = self.client_supports_pull_diagnostics()
        work_done_progress = self.client_supports_work_done_progress()
        definition_provider: bool | dict[str, bool] = True
        document_symbol_provider: bool | dict[str, bool] = True
        references_provider: bool | dict[str, bool] = True
        rename_provider: bool | dict[str, bool] = True
        semantic_tokens_provider: dict[str, Any] = {
            "legend": {
                "tokenTypes": SEMANTIC_TOKEN_TYPES,
                "tokenModifiers": SEMANTIC_TOKEN_MODIFIERS,
            },
            "full": True,
        }
        if work_done_progress:
            definition_provider = {"workDoneProgress": True}
            document_symbol_provider = {"workDoneProgress": True}
            references_provider = {"workDoneProgress": True}
            semantic_tokens_provider["workDoneProgress"] = True
        if self.client_supports_prepare_rename():
            rename_provider = {"prepareProvider": True}
            if work_done_progress:
                rename_provider["workDoneProgress"] = True
        result = {
            "capabilities": {
                "positionEncoding": self.position_encoding,
                "textDocumentSync": {
                    "openClose": True,
                    "change": TEXT_DOCUMENT_SYNC_FULL,
                    "save": {"includeText": True},
                },
                "completionProvider": {
                    "resolveProvider": False,
                    "triggerCharacters": [".", "#", "@"],
                },
                "hoverProvider": True,
                "definitionProvider": definition_provider,
                "referencesProvider": references_provider,
                "renameProvider": rename_provider,
                "semanticTokensProvider": semantic_tokens_provider,
                "documentSymbolProvider": document_symbol_provider,
                "experimental": {
                    "siglusConstProfile": self.const_profile,
                    "siglusReadFlags": {
                        "version": 1,
                        "setReadFlag": True,
                        "setReadFlags": True,
                        "checkSaveRevision": True,
                    },
                },
            },
            "serverInfo": {
                "name": "siglus-ssu",
                "version": package_version() or "unknown",
            },
        }
        if self.pull_diagnostics_enabled:
            result["capabilities"]["diagnosticProvider"] = {
                "interFileDependencies": True,
                "workspaceDiagnostics": False,
            }
            if work_done_progress:
                result["capabilities"]["diagnosticProvider"]["workDoneProgress"] = True
        self.respond(msg_id, result=result)

    def handle_watched_files(self, params: dict[str, Any]) -> None:
        changes = params.get("changes")
        if not isinstance(changes, list):
            return
        directories: dict[str, bool] = {}
        for change in changes:
            if not isinstance(change, dict):
                continue
            kind = change.get("type")
            if type(kind) is not int or kind not in (1, 2, 3):
                continue
            uri = _valid_document_uri(change.get("uri"))
            if not uri or ascii_lower(uri[:5]) != "file:":
                continue
            try:
                path, key = _document_location(uri)
            except (OSError, ValueError):
                continue
            suffix = ascii_lower(os.path.splitext(path)[1])
            if suffix not in (".ss", ".inc"):
                continue
            directory = os.path.dirname(path)
            self.directory_path_cache.pop((directory, suffix), None)
            doc = self.documents.get(key)
            if doc is None or not doc.opened:
                self.documents.pop(key, None)
                link = self.link_diagnostics_cache.get(directory)
                if link is not None and path in link.file_signatures:
                    link.file_signatures[path] = ("changed",)
                if suffix == ".inc":
                    self.project_cache.pop(directory, None)
                    self.native_lsp_project_cache.pop(directory, None)
            directories[directory] = suffix == ".inc" or directories.get(
                directory, False
            )
        refresh_tokens = False
        for directory, clear_base in directories.items():
            if self.refresh_directory(directory, clear_base=clear_base):
                refresh_tokens = True
        if refresh_tokens:
            self.request_refresh("semanticTokens")
        if directories and self.pull_diagnostics_enabled:
            self.request_refresh("diagnostics")

    def handle_did_open(self, params: dict[str, Any]) -> None:
        item = (params or {}).get("textDocument")
        if not isinstance(item, dict):
            return
        uri = _valid_document_uri(item.get("uri"))
        if uri is None:
            return
        raw_text = item.get("text")
        if not isinstance(raw_text, str):
            return
        text = _normalize_source_text(raw_text)
        location = self.open_document_locations.get(uri) or _document_location(uri)
        path, key = location
        doc = self.get_or_load_document(uri, location=location)
        old_signature: tuple[Any, ...] | None = None
        if doc is None:
            doc = DocumentState(uri, path, text)
        else:
            old_signature = self.document_source_signature(doc)
            doc.uri = uri
            doc.path = path
            doc.text = doc.disk_text if text == doc.disk_text else text
        version = item.get("version")
        doc.version = (
            version
            if isinstance(version, int) and not isinstance(version, bool)
            else None
        )
        doc.open_uris[uri] = (doc.text, doc.version)
        self.documents[key] = doc
        self.open_document_locations[uri] = location
        self.refresh_document(doc, old_signature)

    def handle_did_change(self, params: dict[str, Any]) -> None:
        uri = _text_document_uri_from_params(params)
        if uri is None:
            return
        doc = self.document_for_uri(uri)
        if doc is None or uri not in doc.open_uris:
            return
        changes = (params or {}).get("contentChanges") or []
        if not isinstance(changes, list) or not changes:
            return
        last_change = changes[-1]
        if not isinstance(last_change, dict):
            return
        raw_text = last_change.get("text")
        if not isinstance(raw_text, str):
            return
        version = _dict_member(params, "textDocument").get("version")
        doc.version = (
            version
            if isinstance(version, int) and not isinstance(version, bool)
            else None
        )
        old_signature = self.document_source_signature(doc)
        text = _normalize_source_text(raw_text)
        doc.text = doc.disk_text if text == doc.disk_text else text
        doc.open_uris[uri] = (doc.text, doc.version)
        self.refresh_document(doc, old_signature)

    def handle_did_save(self, params: dict[str, Any]) -> None:
        uri = _text_document_uri_from_params(params)
        if uri is None:
            return
        doc = self.document_for_uri(uri)
        if doc is None or uri not in doc.open_uris:
            return
        old_signature = self.document_source_signature(doc)
        if "text" in params:
            raw_text = params.get("text")
            if not isinstance(raw_text, str):
                return
            doc.text = _normalize_source_text(raw_text)
        doc.disk_text = _read_text(doc.path)
        doc.file_state = _file_state(doc.path)
        doc.open_uris[uri] = (doc.text, doc.version)
        self.refresh_document(doc, old_signature)

    def handle_did_close(self, params: dict[str, Any]) -> None:
        uri = _text_document_uri_from_params(params)
        if uri is None:
            return
        location = self.open_document_locations.get(uri)
        if location is None:
            return
        _, key = location
        doc = self.documents.get(key)
        if doc is None or uri not in doc.open_uris:
            return
        if not self.pull_diagnostics_enabled:
            self.write_message(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": uri, "diagnostics": []},
                }
            )
        old_signature = self.document_source_signature(doc)
        had_overlay = doc.overlay_active
        del self.open_document_locations[uri]
        del doc.open_uris[uri]
        if doc.opened:
            doc.uri, (doc.text, doc.version) = next(reversed(doc.open_uris.items()))
            doc.path, _ = self.open_document_locations[doc.uri]
        else:
            doc.version = None
            if key.startswith("file:"):
                doc.uri = Path(doc.path).as_uri()
            state = _file_state(doc.path)
            if had_overlay or doc.file_state != state:
                doc.file_state = state
                doc.disk_text = _read_text(doc.path) if state is not None else ""
            doc.text = doc.disk_text
        self.refresh_document(doc, old_signature)

    def load_document_request(
        self,
        msg_id: Any,
        params: dict[str, Any],
        missing: Any = None,
        *,
        progress: str = "",
        at_position: Literal["symbol", "completion"] | None = None,
    ) -> tuple[DocumentState, tuple[int, int] | None] | None:
        uri = self.text_document_uri_from_params(msg_id, params, progress=progress)
        if uri is None:
            return None
        position = self.position_from_params(msg_id, params) if at_position else None
        if at_position and position is None:
            return None
        doc = self.get_or_load_document(uri)
        if doc is None or (
            at_position == "symbol"
            and doc.path.lower().endswith(".inc")
            and not _line_text_at(doc.text, position[0]).strip(" \t")
        ):
            self.respond(msg_id, result=missing)
            return None
        return doc, position

    def handle_document_diagnostic(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id,
            params,
            {"kind": "full", "items": []},
            progress="SiglusSS: Loading diagnostics",
        )
        if request is None:
            return
        doc, _ = request
        self.report_work_done_progress("Preparing diagnostics...", 10)
        self.respond(msg_id, result=self.document_diagnostic_report(doc))

    def handle_completion(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id,
            params,
            {"isIncomplete": False, "items": []},
            at_position="completion",
        )
        if request is None:
            return
        doc, position = request
        line, character = position
        result = self.analyze_base(doc)
        items = completion_items(
            result,
            line,
            character,
            self.position_encoding,
        )
        items = self.normalize_completion_items(items)
        self.respond(msg_id, result={"isIncomplete": False, "items": items})

    def handle_hover(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(msg_id, params, at_position="symbol")
        if request is None:
            return
        doc, position = request
        line, character = position
        result, get_link_entry = self.analyze_symbols(doc, (line, character))
        hover = hover_for_position(
            result,
            line,
            character,
            self.position_encoding,
            get_link_entry,
        )
        flag_indices = []
        anchor = None
        if self.read_sav and result.read_flag_ranges is not None:
            line_text = _line_text_at(doc.text, line)
            offset = _lsp_character_to_char(
                line_text, character, self.position_encoding
            )
            anchor_start = 0
            anchor_end = len(line_text)
            for index, left, right in result.read_flags_on_line(line):
                if not 0 <= left < right <= len(line_text):
                    continue
                for boundary in (left, right):
                    if boundary <= offset:
                        anchor_start = max(anchor_start, boundary)
                    else:
                        anchor_end = min(anchor_end, boundary)
                if left <= offset < right and (
                    not flag_indices or flag_indices[-1] != index
                ):
                    flag_indices.append(index)
            if flag_indices:
                anchor = _range(
                    line, anchor_start, anchor_end, line_text, self.position_encoding
                )
        if flag_indices:
            report = self.read_flag_report(doc, result, flag_indices)
            if report["status"] == "matched":
                detail = "\n\n".join(
                    f"**Read flag {flag['index']}**: {'read' if flag['read'] else 'unread'}"
                    for flag in report["items"]
                )
            else:
                detail = f"**Read flags**: unavailable ({report['status']})"
            if hover is None:
                hover = {
                    "contents": {"kind": "markdown", "value": detail},
                    "range": anchor,
                }
            else:
                hover["contents"]["value"] += "\n\n" + detail
                hover["range"] = anchor
        self.respond(msg_id, result=hover)

    def read_save_snapshot(self, verify: bool) -> ReadSaveSnapshot:
        from .common import content_digest, read_bytes

        state = _file_state(self.read_sav)
        cached = self.read_sav_cache
        if (
            not verify
            and state is not None
            and cached is not None
            and cached.state == state
        ):
            return cached
        blob = read_bytes(self.read_sav)
        if state != _file_state(self.read_sav):
            state = None
        if cached is not None and blob == cached.blob:
            cached.state = state
            return cached
        from . import sav

        snapshot = ReadSaveSnapshot(
            state, blob, content_digest(blob), sav.parse_read_sav(blob)
        )
        self.read_sav_cache = snapshot
        return snapshot

    def read_flag_report(
        self,
        doc: DocumentState,
        analysis: AnalysisResult | None = None,
        flag_indices: list[int] | None = None,
        *,
        known_mapping: str | None = None,
        known_save: str | None = None,
        verify_save: bool = False,
    ) -> dict[str, Any]:

        scene = ascii_lower(os.path.splitext(os.path.basename(doc.path))[0])
        report = {
            "uri": doc.uri,
            "version": doc.version,
            "scene": scene,
            "savePath": self.read_sav or None,
            "status": "notConfigured",
            "flagCount": None,
            "savedFlagCount": None,
            "readCount": None,
            "unreadCount": None,
            "items": [],
        }
        if not self.read_sav:
            return report
        if not doc.path.lower().endswith(".ss"):
            report["status"] = "unsupportedDocument"
            return report
        try:
            snapshot = self.read_save_snapshot(verify_save)
            info = snapshot.info
        except (OSError, ValueError, RuntimeError) as exc:
            self.read_sav_cache = None
            report["status"] = "saveUnavailable"
            report["message"] = str(exc)
            return report
        if analysis is None:
            analysis = self.native_scene_analysis(doc) or self.analyze_base(doc)
        flag_ranges = analysis.read_flag_ranges
        if flag_ranges is None:
            report["status"] = "analysisError"
            return report
        report["flagCount"] = len(flag_ranges)
        if scene not in info["by_scene"]:
            report["status"] = "missingScene"
            return report
        row = info["by_scene"][scene]
        if row is None:
            report["status"] = "saveUnavailable"
            report["message"] = f"read.sav: ambiguous scene name: {scene}"
            return report
        flags = row.flags
        report["savedFlagCount"] = len(flags)
        if len(flags) != len(flag_ranges):
            report["status"] = "countMismatch"
            return report
        report["status"] = "matched"
        read_count = row.read_count
        report["readCount"] = read_count
        report["unreadCount"] = len(flags) - read_count
        if analysis.read_flag_mapping_id is None:
            from uuid import uuid4

            analysis.read_flag_mapping_id = uuid4().hex
        report["mappingId"] = analysis.read_flag_mapping_id
        report["saveRevision"] = snapshot.revision
        if flag_indices is not None:
            report["items"] = [
                {"index": i, "read": bool(flags[i])} for i in flag_indices
            ]
            return report
        if known_mapping == analysis.read_flag_mapping_id:
            if known_save != snapshot.revision:
                from base64 import b64encode

                report["states"] = b64encode(flags).decode("ascii")
            return report
        source_lines = _split_lines_cached(doc.text)
        columns_by_line: dict[int, list[int]] = {}
        selected = []
        for index in range(len(flags)):
            if index % 256 == 0:
                self.raise_if_request_cancelled()
            ranges = []
            for flag_range in flag_ranges[index]:
                line, left, right = flag_range
                if 0 <= line < len(source_lines) and 0 <= left < right <= len(
                    source_lines[line]
                ):
                    ranges.append(flag_range)
                    columns_by_line.setdefault(line, []).extend((left, right))
            selected.append((index, ranges))
        positions = {}
        for number, (line, columns) in enumerate(columns_by_line.items()):
            if number % 256 == 0:
                self.raise_if_request_cancelled()
            positions[line] = _line_lsp_positions(
                source_lines[line], columns, self.position_encoding
            )
        for index, ranges in selected:
            if index % 256 == 0:
                self.raise_if_request_cancelled()
            report["items"].append(
                {
                    "index": index,
                    "read": bool(flags[index]),
                    "ranges": [
                        _range(line, positions[line][left], positions[line][right])
                        for line, left, right in ranges
                    ],
                }
            )
        return report

    def handle_read_flags(self, msg_id: Any, params: dict[str, Any]) -> None:
        uri = self.text_document_uri_from_params(msg_id, params)
        if uri is None:
            return
        doc = self.get_or_load_document(uri)
        if doc is None:
            self.respond(
                msg_id,
                result={"uri": uri, "status": "documentUnavailable", "items": []},
            )
            return
        self.respond(
            msg_id,
            result=self.read_flag_report(
                doc,
                known_mapping=params.get("mappingId"),
                known_save=params.get("saveRevision"),
                verify_save=params.get("verifySave") is True
                or not params.get("mappingId"),
            ),
        )

    def handle_set_read_flags(
        self, msg_id: Any, params: dict[str, Any], *, batch: bool = False
    ) -> None:
        from .common import content_digest, open_atomic_output

        uri = self.text_document_uri_from_params(msg_id, params)
        if uri is None:
            return
        version = params["textDocument"].get("version")
        indices = params.get("indices") if batch else [params.get("index")]
        read = params.get("read")
        mapping = params.get("mappingId")
        revision = params.get("saveRevision")
        if (
            not isinstance(indices, list)
            or not indices
            or any(type(index) is not int or index < 0 for index in indices)
            or type(read) is not bool
            or type(version) is not int
            or not isinstance(mapping, str)
            or ("saveRevision" in params and not isinstance(revision, str))
        ):
            index_field = "a nonempty indices array" if batch else "an index"
            self.respond_error(
                msg_id,
                JSONRPC_INVALID_PARAMS,
                f"Expected a document version, mappingId, {index_field}, read state and optional string saveRevision.",
            )
            return
        doc = self.document_for_uri(uri)
        if doc is None or uri not in doc.open_uris or doc.version != version:
            self.respond(msg_id, result={"status": "sourceChanged"})
            return
        report = self.read_flag_report(doc, flag_indices=[], verify_save=True)
        if report["status"] == "matched":
            if mapping != report["mappingId"] or max(indices) >= report["flagCount"]:
                report["status"] = "sourceChanged"
            elif revision is not None and revision != report["saveRevision"]:
                report["status"] = "saveChanged"
            else:
                snapshot = self.read_sav_cache
                assert snapshot is not None
                scene = report["scene"]
                try:
                    from . import sav

                    updated, read_delta = sav.set_read_flags(
                        snapshot.blob, snapshot.info, scene, set(indices), read
                    )
                    report["previousRevision"] = snapshot.revision
                    if updated is not snapshot.blob:
                        self.raise_if_request_cancelled()
                        with open_atomic_output(
                            self.read_sav, expected=snapshot.blob
                        ) as stream:
                            stream.write(updated)
                        self.read_sav_cache = None
                        report["saveRevision"] = content_digest(updated)
                        report["readCount"] += read_delta
                        report["unreadCount"] -= read_delta
                    if not batch:
                        report["items"] = [{"index": indices[0], "read": read}]
                except (OSError, ValueError, RuntimeError) as exc:
                    self.read_sav_cache = None
                    report.update(status="writeFailed", message=str(exc))
        self.respond(msg_id, result=report)

    def handle_definition(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id,
            params,
            [],
            progress="SiglusSS: Finding definition",
            at_position="symbol",
        )
        if request is None:
            return
        doc, position = request
        line, character = position
        self.report_work_done_progress("Analyzing symbol at cursor...", 20)
        entry, symbol = self.restored_link_entry(doc, position)
        if entry is not None:
            records = entry.cached_definitions[doc.path].get(symbol)
            if records is not None:

                def text_for_path(path):
                    text = entry.cached_source_texts.get(path)
                    return self.text_for_path(path) if text is None else text

                defs = _definition_locations(
                    records,
                    doc.path,
                    doc.text,
                    self.position_encoding,
                    text_for_path,
                    self.uri_for_path,
                )
                self.report_work_done_progress("Definition ready.", 95)
                self.respond(msg_id, result=defs)
                return
        result, get_link_entry = self.analyze_symbols(doc, (line, character))
        occurrences = occurrences_at_position(
            result, line, character, self.position_encoding
        )
        if not occurrences:
            self.respond(msg_id, result=[])
            return
        self.report_work_done_progress("Resolving definition location...", 85)
        defs = definition_locations_for_occurrences(
            result,
            occurrences,
            get_link_entry,
            self.position_encoding,
            self.text_for_path,
            self.uri_for_path,
        )
        self.report_work_done_progress("Definition ready.", 95)
        self.respond(msg_id, result=defs)

    def handle_references(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id,
            params,
            [],
            progress="SiglusSS: Finding references",
            at_position="symbol",
        )
        if request is None:
            return
        context = params.get("context")
        if context is None:
            context = {}
        if not isinstance(context, dict):
            self.respond_error(
                msg_id, JSONRPC_INVALID_PARAMS, "Request context must be an object."
            )
            return
        include_declaration = context.get("includeDeclaration", False)
        if not isinstance(include_declaration, bool):
            self.respond_error(
                msg_id,
                JSONRPC_INVALID_PARAMS,
                "Request context.includeDeclaration must be a boolean.",
            )
            return
        doc, position = request
        line, character = position
        self.report_work_done_progress("Analyzing symbol at cursor...", 20)
        directory = os.path.dirname(doc.path) or "."
        entry, symbol = self.restored_link_entry(doc, position)
        if entry is not None:
            if symbol is None:
                self.respond(msg_id, result=[])
                return
            if not symbol.startswith(_SCENE_LOCAL_PREFIXES):
                with _defer_index_gc():
                    if not entry.ensure_occurrences(directory):
                        entry = None
        if entry is None:
            text_for_path = self.text_for_path
            result, get_link_entry = self.analyze_symbols(doc, (line, character))
            occurrences = occurrences_at_position(
                result, line, character, self.position_encoding
            )
            if not occurrences:
                self.respond(msg_id, result=[])
                return
            symbols = tuple(item.symbol_id for item in occurrences)
            if not (
                doc.path.lower().endswith(".ss")
                and all(key.startswith(_SCENE_LOCAL_PREFIXES) for key in symbols)
            ):
                self.report_work_done_progress("Loading workspace references...", 75)
                entry = get_link_entry()
        else:
            symbols = (symbol,)

            def text_for_path(path):
                text = entry.cached_source_texts.get(path)
                return self.text_for_path(path) if text is None else text

        key = symbols, self.position_encoding, include_declaration
        if entry is not None and key in entry.reference_ranges:
            ranges = entry.reference_ranges[key]
            entry.reference_ranges.move_to_end(key)
        else:
            if entry is None:
                refs = _scene_references(result, symbols)
            else:
                refs = entry.occurrences_for(*symbols)
            if not include_declaration:
                refs = [item for item in refs if not item.definition]
            ranges = _occurrence_ranges(refs, self.position_encoding, text_for_path)
            if entry is not None:
                entry.reference_ranges[key] = ranges
                if len(entry.reference_ranges) > 16:
                    entry.reference_ranges.popitem(last=False)
        uris = {
            path: self.uri_for_path(path, canonical=True)
            for path in dict.fromkeys(path for path, _ in ranges)
        }
        self.report_work_done_progress("References ready.", 95)
        self.respond(
            msg_id, result=[{"uri": uris[path], "range": span} for path, span in ranges]
        )

    def handle_prepare_rename(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(msg_id, params, at_position="symbol")
        if request is None:
            return
        doc, position = request
        line, character = position
        result, _ = self.analyze_symbols(doc, (line, character))
        occurrences = occurrences_at_position(
            result, line, character, self.position_encoding
        )
        if len(occurrences) != 1 or not occurrences[0].renamable:
            self.respond(msg_id, result=None)
            return
        occurrence = occurrences[0]
        self.respond(
            msg_id,
            result={
                "range": _range(
                    occurrence.line,
                    occurrence.start_char,
                    occurrence.end_char,
                    _line_text_at(result.text, occurrence.line),
                    self.position_encoding,
                ),
                "placeholder": occurrence.name,
            },
        )

    def handle_rename(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id, params, progress="SiglusSS: Preparing rename", at_position="symbol"
        )
        if request is None:
            return
        raw_new_name = params.get("newName")
        if not isinstance(raw_new_name, str):
            self.respond_error(
                msg_id, JSONRPC_INVALID_PARAMS, "Request newName must be a string."
            )
            return
        doc, position = request
        line, character = position
        self.report_work_done_progress("Analyzing symbol at cursor...", 20)
        result, get_link_entry = self.analyze_symbols(doc, (line, character))
        occurrences = occurrences_at_position(
            result, line, character, self.position_encoding
        )
        new_name = raw_new_name
        if len(occurrences) != 1 or not occurrences[0].renamable:
            self.respond_error(
                msg_id, JSONRPC_INVALID_PARAMS, "The selected symbol cannot be renamed."
            )
            return
        occurrence = occurrences[0]
        self.report_work_done_progress("Loading rename locations...", 75)
        directory = os.path.abspath(os.path.dirname(doc.path))
        entry = get_link_entry()
        matches = entry.occurrences_for(occurrence.symbol_id)
        error = self.validate_rename(directory, entry, occurrence, new_name, matches)
        if error:
            self.respond_error(msg_id, JSONRPC_INVALID_PARAMS, error)
            return
        self.report_work_done_progress("Building workspace edit...", 85)
        changes: dict[str, list[dict[str, Any]]] = {}
        uri_for_path = cache(self.uri_for_path)
        for path, span in _occurrence_ranges(
            matches, self.position_encoding, self.text_for_path
        ):
            changes.setdefault(uri_for_path(path), []).append(
                {"range": span, "newText": new_name}
            )
        workspace_edit: dict[str, Any] = {"changes": changes}
        workspace = _dict_member(self.client_capabilities, "workspace")
        if _dict_member(workspace, "workspaceEdit").get("documentChanges") is True:
            document_changes = []
            for changed_uri, edits in changes.items():
                changed_doc = self.document_for_uri(changed_uri)
                version = (
                    changed_doc.version
                    if changed_doc is not None and changed_doc.opened
                    else None
                )
                if changed_doc is not None and changed_doc.opened and version is None:
                    self.respond_error(
                        msg_id,
                        JSONRPC_INVALID_PARAMS,
                        "Rename requires a version for each open document.",
                    )
                    return
                document_changes.append(
                    {
                        "textDocument": {"uri": changed_uri, "version": version},
                        "edits": edits,
                    }
                )
            workspace_edit = {"documentChanges": document_changes}
        self.report_work_done_progress("Rename edit ready.", 95)
        paths = _sorted_dir_paths(
            directory, self.overlays_for_dir(directory), ".inc"
        ) + self.scene_paths(directory)
        if set(paths) != set(entry.file_signatures):
            error = "Workspace files changed while checking rename."
        else:
            for path in paths:
                changed_doc = self.document_for_path(path)
                signature = (
                    self.document_source_signature(changed_doc)
                    if changed_doc is not None and changed_doc.overlay_active
                    else ("file", _file_state(path))
                )
                if signature != entry.file_signatures[path]:
                    error = "Workspace files changed while checking rename."
                    break
        self.raise_if_request_cancelled()
        if any(
            isinstance(message.get("method"), str)
            and message["method"] in self._sync_notifications
            for message in self.deferred_messages
        ):
            error = "Workspace changes are pending; retry rename after synchronization."
        if error:
            self.respond_error(msg_id, JSONRPC_INVALID_PARAMS, error)
            return
        self.respond(msg_id, result=workspace_edit)

    def validate_rename(
        self,
        directory: str,
        entry: DirectoryLinkDiagnosticsEntry,
        occurrence: SymbolOccurrence,
        new_name: str,
        matches: list[SymbolOccurrence],
    ) -> str | None:
        from .BS import copy_ia_data
        from .CA import CharacterAnalizer
        from .LA import la_analize
        from .path_policy import windows_filename_key

        def bindings(tables):
            for table in tables:
                for index, (group, line, start, end) in enumerate(
                    table.position_rows()
                ):
                    if index % 256 == 0:
                        self.raise_if_request_cancelled()
                    symbol, path, _, _, _, definition, _ = table.symbols[group]
                    yield (
                        (windows_filename_key(path), line, start, end),
                        symbol,
                        definition,
                    )

        project = self.project_for_directory(directory).project
        scenes = self.scene_paths(directory)
        paths = (
            _sorted_dir_paths(directory, self.overlays_for_dir(directory), ".inc")
            + scenes
        )
        if (
            project.build_error
            or any(entry.file_has_diagnostics.values())
            or entry.diagnostics
            or entry.missing_commands
            or any(path not in entry.file_signatures for path in paths)
        ):
            return "Rename requires a workspace that compiles completely."
        if (
            not new_name
            or any(char in new_name for char in "\r\n\0\x1a")
            or not matches
            or not any(item.definition for item in matches)
        ):
            return (
                "The replacement name is invalid or its declaration cannot be located."
            )
        positions = {_occurrence_position(item) for item in matches}
        originals = {path: self.text_for_path(path) for path in paths}
        signatures = {path: self.path_source_signature(path) for path in paths}
        if any(signatures[path] != entry.file_signatures[path] for path in paths):
            return "Workspace files changed while preparing rename."
        paths_by_identity: dict[str, str] = {}
        for index, path in enumerate(paths):
            if index % 256 == 0:
                self.raise_if_request_cancelled()
            paths_by_identity.setdefault(_path_identity(path), path)
        edits: dict[str, list[SymbolOccurrence]] = {}
        for index, item in enumerate(matches):
            if index % 256 == 0:
                self.raise_if_request_cancelled()
            path = paths_by_identity.get(_path_identity(item.path))
            if path is None or not _source_token_matches_text(
                originals[path],
                SourceToken(
                    item.name, item.line, item.start_char, item.end_char, "ident"
                ),
            ):
                return "A rename location no longer matches the source."
            edits.setdefault(path, []).append(item)
        texts = originals.copy()
        for path, items in edits.items():
            unique = {_occurrence_position(item): item for item in items}
            edits[path] = sorted(unique.values(), key=_occurrence_position)
            lines = list(_split_lines_cached(texts[path]))
            for line_no, group in groupby(edits[path], key=lambda item: item.line):
                lines[line_no] = _rewrite_rename_line(
                    lines[line_no], list(group), new_name
                )
            texts[path] = "\n".join(lines)
        inc_changed = any(path.lower().endswith(".inc") for path in edits)
        project_after = (
            _silent_stdout_call(
                _build_project_context,
                directory,
                {
                    path: text
                    for path, text in texts.items()
                    if path.lower().endswith(".inc")
                },
            )
            if inc_changed
            else project
        )
        if project_after.build_error:
            return "The replacement name is rejected by the compiler."

        def declarations_match(previous, current, scene=None):
            for kind, old_items, new_items in (
                ("property", previous["property_list"], current["property_list"]),
                (
                    "command",
                    previous["commands"].values(),
                    current["commands"].values(),
                ),
            ):
                if len(old_items) != len(new_items):
                    return False
                if scene is not None:
                    kind = "local_" + kind
                for old, new in zip(old_items, new_items, strict=True):
                    symbol = _binding_symbol_id(
                        scene or occurrence.path, kind, old["name"]
                    )
                    if symbol == occurrence.symbol_id:
                        old = {**old, "name": ascii_lower(new_name)}
                    if old != new:
                        return False
            return True

        if inc_changed and not declarations_match(project.iad, project_after.iad):
            return "The replacement name changes compiled declarations."
        macros_changed = (
            inc_changed and project.iad["macro_defs"] != project_after.iad["macro_defs"]
        )
        guards = list(project.inc_iad2_by_path.items())
        for path in scenes:
            self.raise_if_request_cancelled()
            expand = macros_changed or path in edits
            data = {}
            previous = copy_ia_data(project.iad)
            if not _silent_stdout_call(
                CharacterAnalizer(sidecar=True).analize_file,
                _analysis_source_text(originals[path]),
                previous,
                data,
                expand=expand,
            ):
                return "A source file could not be analyzed before rename."
            guards.append((path, data["inc_iad2"]))
            if not expand:
                continue
            current = copy_ia_data(project_after.iad)
            renamed = {}
            if not _silent_stdout_call(
                CharacterAnalizer().analize_file,
                _analysis_source_text(texts[path]),
                current,
                renamed,
            ):
                return "The replacement name causes a compiler error."
            if not declarations_match(previous, current, path):
                return "The replacement name changes compiled declarations."
            if data["scn_text"] != renamed["scn_text"]:
                original_tokens, error = la_analize({"scn_text": data["scn_text"]})
                if error:
                    return "A source file could not be analyzed before rename."
                renamed_tokens, error = la_analize(renamed)
                if error:
                    return "The replacement name causes a compiler error."
                if (
                    original_tokens["atom_list"] != renamed_tokens["atom_list"]
                    or original_tokens["str_list"] != renamed_tokens["str_list"]
                ):
                    return "The replacement name changes literals or syntax after macro expansion."
        unresolved_positions = set()
        names = {ascii_lower(occurrence.name), ascii_lower(new_name)}
        for path, data in guards:
            if names.intersection(data.get("condition_names", [])):
                return "This name participates in conditional compilation; rename cannot safely preserve its branches."
            for rep in data.get("replacement_bodies", []):
                self.raise_if_request_cancelled()
                uses = CharacterAnalizer(sidecar=True).replacement_body_uses(
                    rep, names, occurrence.kind == "macro"
                )
                if uses is None:
                    return "A replacement body cannot be analyzed safely for rename."
                for use in uses:
                    token = _source_token_from_replace_use(use)
                    if token is None or token.source_id < 0:
                        return (
                            "A replacement body has an unmapped reference to this name."
                        )
                    position = (
                        _path_identity(
                            path
                            if token.source_id == 0
                            else project.source_files.get(token.source_id, ("", ""))[0]
                        ),
                        token.line,
                        token.start_char,
                        token.end_char,
                    )
                    unresolved_positions.add(position)
        for position, symbol, _ in bindings(entry.file_occurrences.values()):
            if position in positions and symbol != occurrence.symbol_id:
                return "This source text binds to different symbols in different macro expansions."
            unresolved_positions.discard(position)
        if unresolved_positions:
            return "An unused replacement body or default value has an unresolved reference to this name."
        project_entry = ProjectCacheEntry(entry.project_signature, project_after)
        native_project = _build_native_lsp_project(project_after)
        scan_paths = paths if inc_changed else scenes
        docs = [
            (path, DocumentState(path_to_uri(path), path, texts[path]))
            for path in scan_paths
        ]
        self.report_work_done_progress(
            "Checking renamed source with the compiler...", 80
        )
        results = self.scan_documents(
            project_entry, native_project, docs, None, mode="rename"
        )
        if any(result[0] for result in results.values()):
            return "Rename requires the entire workspace to compile with the new name."
        self.raise_if_request_cancelled()
        edit_offsets: dict[
            str, tuple[list[SymbolOccurrence], list[tuple[int, int]], list[int]]
        ] = {}
        name_width = len(new_name)
        for path, items in edits.items():
            points = []
            offsets = [0]
            for index, item in enumerate(items):
                if index % 256 == 0:
                    self.raise_if_request_cancelled()
                if (
                    index
                    and items[index - 1].line == item.line
                    and items[index - 1].end_char > item.start_char
                ):
                    return "Rename locations overlap."
                points.append((item.line, item.end_char))
                offsets.append(
                    offsets[-1] + name_width - item.end_char + item.start_char
                )
            edit_offsets[_path_identity(path)] = items, points, offsets

        def translated_position(position):
            key, line, start, end = position
            data = edit_offsets.get(key)
            if data is None:
                return position
            items, points, offsets = data
            index = bisect_right(points, (line, start))
            delta = offsets[index] - offsets[bisect_left(points, (line, 0))]
            if (
                index < len(items)
                and items[index].line == line
                and items[index].start_char < end
            ):
                edit = items[index]
                if edit.start_char != start or edit.end_char != end:
                    return None
                end = start + name_width
            return key, line, start + delta, end + delta

        selected = set()
        for index, item in enumerate(matches):
            if index % 256 == 0:
                self.raise_if_request_cancelled()
            if item.definition:
                selected.add(translated_position(_occurrence_position(item)))
        new_ids = set()
        matched = {}
        after = (
            results[path][2] if path in results else table
            for path, table in entry.file_occurrences.items()
        )
        for position, symbol, definition in bindings(after):
            if definition and position in selected:
                new_ids.add(symbol)
            matched[position, symbol, definition] = False
        if len(new_ids) != 1:
            return "The replacement name does not preserve the symbol declaration."
        new_id = next(iter(new_ids))
        if new_id != occurrence.symbol_id and new_id in entry.occurrence_sources:
            return "The replacement name collides with an existing symbol."
        binding_error = "The replacement name changes symbol binding or leaves unresolved references."
        for position, symbol, definition in bindings(entry.file_occurrences.values()):
            if symbol == occurrence.symbol_id:
                symbol = new_id
            binding = translated_position(position), symbol, definition
            if binding not in matched:
                return binding_error
            matched[binding] = True
        if not all(matched.values()):
            return binding_error
        for path, result in results.items():
            self.raise_if_request_cancelled()
            if [
                new_id if symbol_id == occurrence.symbol_id else symbol_id
                for symbol_id in entry.file_unmapped_bindings[path]
            ] != result[3]:
                return binding_error
        return None

    def handle_semantic_tokens_full(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id,
            params,
            {"data": []},
            progress="SiglusSS: Loading semantic highlighting",
        )
        if request is None:
            return
        doc, _ = request
        self.report_work_done_progress("Analyzing current file for highlighting...", 10)
        result, get_link_entry = self.analyze_symbols(doc)
        self.report_work_done_progress("Collecting semantic ranges...", 75)
        if result.native_link is not None:
            symbols = result.native_link[2].symbols
            macros = (
                (symbol, definition)
                for symbol, _, kind, _, _, definition, _ in symbols
                if kind == "macro"
            )
        else:
            macros = (
                (item.symbol_id, item.definition)
                for item in occurrences_for_result(result)
                if item.kind == "macro"
            )
        macro_definitions = set()
        macro_uses = set()
        for symbol, definition in macros:
            (macro_definitions if definition else macro_uses).add(symbol)
        unused_macro_symbol_ids = {
            symbol
            for symbol in macro_definitions - macro_uses
            if symbol.startswith("macrolocal:")
        }
        global_macros = {
            symbol for symbol in macro_definitions if symbol.startswith("macro:")
        }
        if global_macros:
            self.report_work_done_progress("Checking workspace macro usage...", 80)
            entry = get_link_entry()
            for symbol in global_macros:
                sources = entry.occurrence_sources.get(symbol)
                if sources and all(
                    entry.file_occurrences[path].symbols[group][5]
                    for path, groups in sources.items()
                    for group in groups
                ):
                    unused_macro_symbol_ids.add(symbol)
        key = self.position_encoding, frozenset(unused_macro_symbol_ids)
        cached = result.semantic_tokens
        if cached is None or cached[:2] != key:
            tokens = semantic_tokens_for_result(
                result,
                unused_macro_symbol_ids=unused_macro_symbol_ids,
                position_encoding=self.position_encoding,
            )
            cached = result.semantic_tokens = (*key, tokens)
        self.report_work_done_progress("Publishing semantic highlighting...", 95)
        self.respond(msg_id, result={"data": cached[2]})

    def handle_document_symbol(self, msg_id: Any, params: dict[str, Any]) -> None:
        request = self.load_document_request(
            msg_id, params, [], progress="SiglusSS: Loading document symbols"
        )
        if request is None:
            return
        doc, _ = request
        result = self.native_scene_analysis(doc) or self.analyze_base(doc)
        self.report_work_done_progress("Publishing current-file symbols...", 95)
        self.respond(
            msg_id,
            result=document_symbols_to_lsp(result, self.position_encoding),
        )

    def run_request_handler(
        self, msg_id: Any, params: dict[str, Any], handler: Any, **options: Any
    ) -> None:
        key = self.request_id_key(msg_id)
        previous_request_id = self.current_request_id
        previous_work_done_token = self.current_work_done_token
        previous_work_done_started = self.current_work_done_started
        previous_work_done_finished = self.current_work_done_finished
        previous_work_done_percentage = self.current_work_done_percentage
        if key is not None:
            self.pending_request_ids.discard(key)
            self.pending_request_progress_tokens.pop(key, None)
            self.active_request_ids.add(key)
        self.current_request_id = msg_id
        self.current_work_done_token = self.progress_token_from_params(params)
        self.current_work_done_started = False
        self.current_work_done_finished = False
        self.current_work_done_percentage = 0
        try:
            self.raise_if_request_cancelled()
            handler(msg_id, params, **options)
        except LSPRequestCancelled:
            self.respond_error(msg_id, LSP_REQUEST_CANCELLED, "Request cancelled.")
        finally:
            self.finish_work_done_progress()
            token = self.current_work_done_token
            if token is not None:
                self.cancelled_progress_tokens.discard(token)
            if key is not None:
                self.active_request_ids.discard(key)
                self.cancelled_request_ids.discard(key)
            self.current_request_id = previous_request_id
            self.current_work_done_token = previous_work_done_token
            self.current_work_done_started = previous_work_done_started
            self.current_work_done_finished = previous_work_done_finished
            self.current_work_done_percentage = previous_work_done_percentage

    def handle_message(self, message: dict[str, Any]) -> None:
        method = message.get("method")
        has_id = "id" in message
        msg_id = message.get("id")
        raw_params = message.get("params")
        if not isinstance(method, str) or not method:
            if has_id and ("result" in message or "error" in message):
                return
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC request."
                )
            return
        if has_id and self.invalid_request_id(msg_id):
            self.respond_error(
                None, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC request id."
            )
            return
        if method in ("$/cancelRequest", "exit"):
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}"
                )
            elif method == "exit":
                raise SystemExit(0 if self.shutdown_requested else 1)
            else:
                params = raw_params if isinstance(raw_params, dict) else {}
                self.handle_cancel_request(params)
            return
        if not self.initialize_seen:
            if method == "initialize":
                if not has_id:
                    return
                params = self.coerce_params_object(msg_id, has_id, raw_params)
                if params is None:
                    return
                self.initialize_seen = True
                self.handle_initialize(msg_id, params)
                return
            if has_id:
                self.respond_error(
                    msg_id,
                    LSP_SERVER_NOT_INITIALIZED,
                    "Server has not been initialized.",
                )
            return
        if method == "initialize":
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_INVALID_REQUEST, "initialize may only be sent once."
                )
            return
        if self.shutdown_requested:
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_INVALID_REQUEST, "Server has already shut down."
                )
            return
        if method == "shutdown":
            if has_id:
                self.shutdown_requested = True
                self.respond(msg_id, result=None)
            return
        notification = self._sync_notifications.get(method)
        request = self._request_handlers.get(method)
        if notification is not None or method in (
            "initialized",
            "window/workDoneProgress/cancel",
        ):
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}"
                )
                return
            if method == "initialized":
                workspace = _dict_member(self.client_capabilities, "workspace")
                watched = _dict_member(workspace, "didChangeWatchedFiles")
                if watched.get("dynamicRegistration") is True:
                    watchers = [
                        {"globPattern": "**/*.[sS][sS]"},
                        {"globPattern": "**/*.[iI][nN][cC]"},
                    ]
                    registration = {
                        "id": "siglus-sources",
                        "method": "workspace/didChangeWatchedFiles",
                        "registerOptions": {"watchers": watchers},
                    }
                    self.write_message(
                        {
                            "jsonrpc": "2.0",
                            "id": "siglus-watch",
                            "method": "client/registerCapability",
                            "params": {"registrations": [registration]},
                        }
                    )
                return
            if method == "window/workDoneProgress/cancel":
                params = raw_params if isinstance(raw_params, dict) else {}
                self.handle_progress_cancel(params)
                return
        if notification is None and request is None:
            if has_id:
                self.respond_error(
                    msg_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}"
                )
            return
        if not self.profile_loaded:
            from . import const as C

            C.set_profile(self.const_profile)
            self.profile_loaded = True
        params = self.coerce_params_object(msg_id, has_id, raw_params)
        if params is None:
            return
        if notification is not None:
            getattr(self, notification)(params)
        elif has_id:
            options = {"batch": True} if method == "siglus/setReadFlags" else {}
            self.run_request_handler(msg_id, params, getattr(self, request), **options)

    def run(self) -> int:
        while True:
            try:
                message = self.read_message()
            except LSPMessageError as exc:
                self.respond_error(None, exc.code, exc.message)
                continue
            if message is None:
                break
            try:
                try:
                    self.handle_message(message)
                except Exception as exc:
                    from .path_policy import FilenameCaseCollisionError

                    if isinstance(exc, FilenameCaseCollisionError):
                        self.log_stderr(str(exc))
                        if "id" in message:
                            self.respond_error(
                                message["id"], JSONRPC_INVALID_PARAMS, str(exc)
                            )
                        else:
                            self.write_message(
                                {
                                    "jsonrpc": "2.0",
                                    "method": "window/showMessage",
                                    "params": {"type": 1, "message": str(exc)},
                                }
                            )
                    else:
                        import traceback

                        self.log_stderr(traceback.format_exc())
                        msg_id = message.get("id")
                        if msg_id is not None:
                            self.respond_error(
                                msg_id, JSONRPC_INTERNAL_ERROR, f"Internal error: {exc}"
                            )
            finally:
                self.finish_message_request(message)
        return 0


def main(argv: list[str], *, const_profile: int | None = None) -> int:
    argv = list(argv)
    argv, positional_args = split_end_of_options(argv)
    serial = False
    read_sav = ""
    index = 0
    while index < len(argv):
        arg = argv[index]
        index += 1
        if arg == "--serial":
            serial = True
            continue
        if arg == "--read-sav":
            if (
                read_sav
                or index >= len(argv)
                or not argv[index]
                or argv[index].startswith("--")
            ):
                sys.stderr.write("--read-sav requires one read.sav path\n")
                return 2
            read_sav = argv[index]
            index += 1
            continue
        sys.stderr.write(f"Unknown argument: {arg}\n")
        return 2
    if positional_args:
        sys.stderr.write(f"Unknown argument: {positional_args[0]}\n")
        return 2
    server = SSLanguageServer(
        serial=serial, read_sav=read_sav, const_profile=const_profile
    )
    try:
        return server.run()
    finally:
        if server.scan_executor is not None:
            server.scan_executor.shutdown(wait=False, cancel_futures=True)
