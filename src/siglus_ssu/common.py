import codecs
import errno
import time
import os
import sys
import struct
import hashlib
import re
import stat
from collections import namedtuple
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from uuid import uuid4
from functools import lru_cache, partial, wraps
from itertools import repeat
from types import SimpleNamespace
from zlib import crc32
import siglus_ssu as _runtime
from . import _ASCII_LOWER_TRANS, command_name, const as C
from . import ascii_lower as ascii_lower, split_end_of_options as split_end_of_options
from .path_policy import (
    FilenameCaseCollisionError,
    check_output_inputs,
    open_read,
    read_directory,
    resolve_read_path,
    walk_read_directory,
    windows_filename_key,
    validate_input_paths,
)

ANGOU_DAT_NAME = "\u6697\u53f7.dat"
KEY_TXT_NAME = "key.txt"
_SCENE_SCRIPT_ID_PREFIX = "// #SCENE_SCRIPT_ID = "
PCK_KEY_DIR = ".siglus-ssu-keys"
MACRO_STAT_KINDS = ("replace", "define", "define_s", "macro")


OGGS_SIGNATURE = b"OggS"
OGG_HEADER_STRUCT = struct.Struct("<4sBBqIIIB")
_OGG_REVERSED_BITS = bytes(int(f"{value:08b}"[::-1], 2) for value in range(256))
_OggPage = namedtuple(
    "_OggPage", "serial seq header_type granulepos segments body page_bytes"
)


def iter_ogg_pages(file_obj, offset=0, *, max_pages=None):
    file_obj.seek(offset)
    pages = 0
    while max_pages is None or pages < max_pages:
        header = file_obj.read(OGG_HEADER_STRUCT.size)
        if not header:
            return
        if len(header) != OGG_HEADER_STRUCT.size:
            raise EOFError("Ogg page header truncated")
        magic, version, flags, granule, serial, seq, _, count = (
            OGG_HEADER_STRUCT.unpack(header)
        )
        if magic != OGGS_SIGNATURE or version != 0:
            raise ValueError("invalid Ogg page header")
        segments = file_obj.read(count)
        if len(segments) != count:
            raise EOFError("Ogg segment table truncated")
        size = sum(segments)
        body = file_obj.read(size)
        if len(body) != size:
            raise EOFError("Ogg page data truncated")
        yield _OggPage(
            serial,
            seq,
            flags,
            None if granule < 0 else granule,
            segments,
            body,
            header + segments + body,
        )
        pages += 1


def iter_complete_ogg_pages(file_obj, offset=0):
    active = {}
    saw_page = False
    for page in iter_ogg_pages(file_obj, offset):
        previous = active.get(page.serial)
        if bool(page.header_type & 2) != (previous is None):
            raise ValueError("invalid beginning of Ogg stream")
        continued = False
        if previous is not None:
            seq, continued = previous
            if page.seq != (seq + 1) & 0xFFFFFFFF:
                raise ValueError("Ogg stream is missing a page")
        if bool(page.header_type & 1) != continued:
            raise ValueError("invalid Ogg packet continuation")
        if page.segments:
            continued = page.segments[-1] == 255
        reflected = bytearray(page.page_bytes.translate(_OGG_REVERSED_BITS))
        reflected[22:26] = b"\x00" * 4
        checksum = crc32(reflected, 0xFFFFFFFF) ^ 0xFFFFFFFF
        if (
            checksum.to_bytes(4, "big").translate(_OGG_REVERSED_BITS)
            != page.page_bytes[22:26]
        ):
            raise ValueError("Ogg page checksum mismatch")
        if page.header_type & 4:
            if continued:
                raise ValueError("Ogg stream ended inside a packet")
            active.pop(page.serial, None)
        else:
            active[page.serial] = (page.seq, continued)
        saw_page = True
        yield page
    if not saw_page or active:
        raise EOFError("incomplete Ogg stream")


class BinaryFormatError(ValueError):
    def __init__(self, source, field, offset, expected, actual):
        super().__init__(
            f"{source or '<input>'}: invalid {field} at offset {offset:#x}: "
            f"expected {expected}, actual {actual}"
        )


def iterative_method(function):
    @wraps(function)
    def run(instance, *args, **kwargs):
        current = function(instance, *args, **kwargs)
        pending = []
        result = None
        try:
            while True:
                try:
                    call = current.send(result)
                except StopIteration as finished:
                    result = finished.value
                    if not pending:
                        return result
                    current = pending.pop()
                else:
                    method = call[0]
                    body = getattr(method, "__wrapped__", None)
                    if body is None:
                        result = method(*call[1:])
                    else:
                        child = body(method.__self__, *call[1:])
                        pending.append(current)
                        current = child
                        result = None
        finally:
            current.close()
            while pending:
                pending.pop().close()

    return run


def xor_scene_string(raw, index):
    key = (_runtime._SCENE_STRING_XOR_MULTIPLIER * index) & 0xFFFF
    if not key or not raw:
        return bytes(raw)
    mask = key.to_bytes(2, "little") * (len(raw) // 2)
    value = int.from_bytes(raw, "little") ^ int.from_bytes(mask, "little")
    return value.to_bytes(len(raw), "little")


def empty_macro_stat_counts():
    return {kind: {"total": 0, "unused": 0} for kind in MACRO_STAT_KINDS}


def merge_macro_stat_counts(dst, src):
    for kind in MACRO_STAT_KINDS:
        dst[kind]["total"] += src[kind]["total"]
        dst[kind]["unused"] += src[kind]["unused"]


def invert_form_code_map():
    return {int(code): name for name, code in C._FORM_CODE.items()}


def augment_receiver_form_codes(forms):
    return set(forms) | {
        C._FORM_CODE[C.FM_INTREF],
        C._FORM_CODE[C.FM_STRREF],
        C._FORM_CODE[C.FM_INTLISTREF],
        C._FORM_CODE[C.FM_STRLISTREF],
    }


def quote_ss_text(text):
    s = str(text or "")
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    return f'"{s}"'


_ESCAPED_TEXT = re.compile(rf"[\\{C.UNICODE_NONPRINTING_RANGES}]+")


def format_value(value):
    if isinstance(value, str):
        text = _ESCAPED_TEXT.sub(
            lambda match: match[0].encode("unicode_escape").decode("ascii"), value
        )
        if "'" not in text:
            return f"'{text}'"
        if '"' not in text:
            return f'"{text}"'
        return "'" + text.replace("'", "\\'") + "'"
    if isinstance(value, list):
        return f"[{', '.join(map(format_value, value))}]"
    if isinstance(value, tuple):
        items = ", ".join(map(format_value, value))
        return f"({items},)" if len(value) == 1 else f"({items})"
    if isinstance(value, dict):
        items = (f"{format_value(k)}: {format_value(v)}" for k, v in value.items())
        return "{" + ", ".join(items) + "}"
    return repr(value)


def normalize_atom(a):
    a = a if isinstance(a, dict) else {}
    return {
        "id": a.get("id", 0),
        "line": a.get("line", 0),
        "type": a.get("type", C.LA_T["NONE"]),
        "opt": a.get("opt", 0),
        "subopt": a.get("subopt", 0),
    }


def build_empty_ia_data(replace_tree, *, track_macro_usage=False):
    from .MA import FormTable

    return {
        "form_table": FormTable(),
        "replace_tree": replace_tree,
        "name_set": set(),
        "macro_defs": {},
        "used_macros": set() if track_macro_usage else None,
        "property_list": [],
        "commands": {},
        "property_cnt": 0,
        "command_cnt": 0,
        "inc_property_cnt": 0,
        "inc_command_cnt": 0,
    }


def has_option(argv, opt):
    for item in argv or []:
        s = str(item)
        if s == "--":
            break
        if s == opt or s.startswith(opt + "="):
            return True
    return False


def is_option_token(value):
    text = str(value)
    if len(text) <= 1 or not text.startswith("-"):
        return False
    try:
        text = _normalize_number(text)
    except ValueError:
        return True
    try:
        int(text, 0)
        return False
    except ValueError:
        try:
            float(text)
            return False
        except ValueError:
            return True


def first_option_token(argv):
    for value in argv or []:
        if is_option_token(value):
            return str(value)
    return None


def int_or_none(value):
    try:
        return int(value)
    except Exception:
        return None


def _normalize_number(text: str) -> str:
    normalized = text.strip(C.UNICODE_INT_WHITESPACE).translate(
        C.UNICODE_DECIMAL_TO_ASCII
    )
    if not normalized.isascii():
        raise ValueError("invalid number")
    return normalized


def parse_integer(text: str, base: int = 10) -> int:
    return int(_normalize_number(text), base)


def to_i32(value):
    value = int(value) & 0xFFFFFFFF
    return value if value < 0x80000000 else value - 0x100000000


def mark_named_usage(iad, name):
    used_macros = (iad or {}).get("used_macros")
    if used_macros is not None and (
        name in iad["macro_defs"] or name in iad.get("global_macro_defs", ())
    ):
        used_macros.add(name)


def has_declared_name(iad, name):
    return name in iad["name_set"] or name in iad.get("global_name_set", ())


def is_trace_command_base(ev, base_name: str) -> bool:
    if not isinstance(ev, dict):
        return False
    base_name = ascii_lower(base_name)
    if not base_name:
        return False
    name = ascii_lower(ev.get("_call_name"))
    return name in (f"{C.FM_GLOBAL}.{base_name}", f"{C.FM_MWND}.{base_name}")


def next_elseif_ifdef_state(state: int, matched: bool) -> int:
    if state == 3:
        return 3
    if state == 1:
        return 3
    if matched:
        return 1
    return 2


def next_else_ifdef_state(state: int) -> int:
    if state == 3:
        return 3
    if state == 1:
        return 3
    return 1


_COMMENT_DELIMITER = re.compile(r"""[\x00\n'";/]""")
_COMMENT_DELIMITER_WITH_CR = re.compile(r"""[\x00\r\n'";/]""")
_ASCII_UPPER_TRANS = str.maketrans(
    "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)


def scan_text_comments(
    text,
    *,
    case_mode,
    single_quote_mode: str = "none",
    single_escape_chars: str = "",
    double_escape_chars: str = "",
    lowercase_double_quoted: bool = False,
    newline_single_message: str = "",
    newline_double_message: str = "",
    single_empty_message: str = "",
    single_invalid_message: str = "",
    unclosed_single_message: str = "",
    unclosed_double_message: str = "",
    unclosed_block_message: str = "",
    allow_trailing_escape_eof: bool = False,
    normalize_line_endings: bool = False,
    with_map: bool = False,
    map_source_id: int | None = None,
):
    text = str(text or "") + ("\0" * 256)
    out = []
    source_map = [] if with_map else None
    if map_source_id is None:
        map_suffix = ()
    else:
        map_suffix = (map_source_id,)
    state = 0
    line = 1
    column = 0
    i = 0
    translate = {
        "lower": _ASCII_LOWER_TRANS,
        "upper": _ASCII_UPPER_TRANS,
    }.get(case_mode)
    next_delimiter = (
        _COMMENT_DELIMITER_WITH_CR if normalize_line_endings else _COMMENT_DELIMITER
    ).search
    while text[i] != "\0":
        if state == 0:
            end = next_delimiter(text, i).start()
            if end != i:
                chunk = text[i:end]
                out.append(chunk if translate is None else chunk.translate(translate))
                length = end - i
                if source_map is not None:
                    columns = range(column, column + length)
                    indices = range(i, end)
                    coordinates = (repeat(line, length), columns, indices)
                    if map_source_id is not None:
                        coordinates += (repeat(map_source_id, length),)
                    source_map.extend(zip(*coordinates))
                i = end
                column += length
                continue
        ch = text[i]
        if ch == "\r" and normalize_line_endings:
            if text[i + 1] == "\n":
                i += 1
                column += 1
                ch = "\n"
            elif not 1 <= state <= 5:
                ch = "\n"
        source_line = line
        source_column = column
        if ch == "\n":
            if single_quote_mode == "string" and state in (1, 2):
                return {
                    "ok": False,
                    "line": line,
                    "message": newline_single_message,
                }
            if single_quote_mode == "char" and state in (1, 2, 3):
                return {
                    "ok": False,
                    "line": line,
                    "message": newline_single_message,
                }
            if state in (4, 5):
                return {
                    "ok": False,
                    "line": line,
                    "message": newline_double_message,
                }
            if state == 6:
                state = 0
            line += 1
        elif state == 1:
            if single_quote_mode == "string":
                if ch == "'":
                    state = 0
                elif ch == "\\":
                    state = 2
            else:
                if ch == "\\":
                    state = 2
                elif ch == "'":
                    return {
                        "ok": False,
                        "line": line,
                        "message": single_empty_message,
                    }
                else:
                    state = 3
        elif state == 2:
            if ch in single_escape_chars:
                state = 1 if single_quote_mode == "string" else 3
            else:
                return {
                    "ok": False,
                    "line": line,
                    "message": "Invalid escape (\\). Use '\\\\' to write a backslash.",
                }
        elif state == 3:
            if ch == "'":
                state = 0
            else:
                return {"ok": False, "line": line, "message": single_invalid_message}
        elif state == 4:
            if ch == "\\":
                state = 5
            elif ch == '"':
                state = 0
            elif lowercase_double_quoted and "A" <= ch <= "Z":
                ch = ascii_lower(ch)
        elif state == 5:
            if ch in double_escape_chars:
                state = 4
            else:
                return {
                    "ok": False,
                    "line": line,
                    "message": "Invalid escape (\\). Use '\\\\' to write a backslash.",
                }
        elif state == 6:
            i += 1
            column += 1
            continue
        elif state == 7:
            if ch == "*" and text[i + 1] == "/":
                state = 0
                i += 2
                column += 2
                continue
            i += 1
            column += 1
            continue
        else:
            if single_quote_mode != "none" and ch == "'":
                state = 1
            elif ch == '"':
                state = 4
            elif ch == ";":
                state = 6
                i += 1
                column += 1
                continue
            elif ch == "/" and text[i + 1] == "/":
                state = 6
                i += 2
                column += 2
                continue
            elif ch == "/" and text[i + 1] == "*":
                block_line = line
                state = 7
                i += 1
                column += 1
                continue
        if source_map is not None:
            source_map.append((source_line, source_column, i, *map_suffix))
        out.append(ch)
        i += 1
        if ch == "\n":
            column = 0
        else:
            column += 1
    if single_quote_mode == "string":
        if state == 1 or (state == 2 and not allow_trailing_escape_eof):
            return {"ok": False, "line": line, "message": unclosed_single_message}
    if single_quote_mode == "char" and state in (1, 2, 3):
        return {"ok": False, "line": line, "message": unclosed_single_message}
    if state == 4 or (state == 5 and not allow_trailing_escape_eof):
        return {"ok": False, "line": line, "message": unclosed_double_message}
    if state == 7:
        return {"ok": False, "line": block_line, "message": unclosed_block_message}
    result = {"ok": True, "text": "".join(out)}
    if source_map is not None:
        result["source_map"] = source_map
    return result


def split_element_code(code):
    return ((code >> 24) & 0xFF, code & 0xFFFF)


def build_operator_render_tables():
    unary_int_ops = {C.OP_PLUS, C.OP_MINUS, C.OP_TILDE}
    string_cmp_ops = {
        C.OP_EQUAL,
        C.OP_NOT_EQUAL,
        C.OP_GREATER,
        C.OP_GREATER_EQUAL,
        C.OP_LESS,
        C.OP_LESS_EQUAL,
    }
    unary_text = {
        C.OP_PLUS: "+",
        C.OP_MINUS: "-",
        C.OP_TILDE: "~",
    }
    binary_text = {
        C.OP_PLUS: "+",
        C.OP_MINUS: "-",
        C.OP_MULTIPLE: "*",
        C.OP_DIVIDE: "/",
        C.OP_AMARI: "%",
        C.OP_EQUAL: "==",
        C.OP_NOT_EQUAL: "!=",
        C.OP_GREATER: ">",
        C.OP_GREATER_EQUAL: ">=",
        C.OP_LESS: "<",
        C.OP_LESS_EQUAL: "<=",
        C.OP_LOGICAL_AND: "&&",
        C.OP_LOGICAL_OR: "||",
        C.OP_AND: "&",
        C.OP_OR: "|",
        C.OP_HAT: "^",
        C.OP_SL: "<<",
        C.OP_SR: ">>",
        C.OP_SR3: ">>>",
    }
    return unary_int_ops, string_cmp_ops, unary_text, binary_text


def unary_result_form(form, opr, fm_int, unary_int_ops):
    return fm_int if form == fm_int and opr in unary_int_ops else None


def binary_result_form(form_l, form_r, opr, fm_int, fm_str, string_cmp_ops):
    if form_l == int(fm_int) and form_r == int(fm_int):
        return fm_int
    if form_l == int(fm_str) and form_r == int(fm_int):
        if opr == C.OP_MULTIPLE:
            return fm_str
        return None
    if form_l == int(fm_str) and form_r == int(fm_str):
        if opr == C.OP_PLUS:
            return fm_str
        if opr in string_cmp_ops:
            return fm_int
    return None


def latest_stack_start(elm_points):
    return elm_points[-1]["stack_len"] if elm_points else None


def parse_arg_spec(arg_spec):
    if not arg_spec:
        return {}
    arg_map = {}
    for seg in arg_spec.split(";"):
        if not seg.strip():
            continue
        if ":" not in seg:
            continue
        list_id_s, args_str = seg.split(":", 1)
        try:
            list_id = int(list_id_s.strip())
        except (TypeError, ValueError):
            continue
        al = []
        for tok in args_str.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok == C.FM___ARGS:
                al.append({"form": C.FM___ARGS})
                continue
            if tok == C.FM___ARGSREF:
                al.append({"form": C.FM___ARGSREF})
                continue
            parts = tok.split("=")
            if len(parts) == 3:
                try:
                    aid = int(parts[0])
                except (TypeError, ValueError):
                    aid = len(al)
                nm = parts[1]
                fm = parts[2]
            elif len(parts) == 2:
                aid = len(al)
                nm = parts[0]
                fm = parts[1]
            else:
                aid = len(al)
                nm = ""
                fm = parts[0]
            al.append(
                {
                    "id": aid,
                    "name": nm,
                    "form": fm,
                    "def_int": 0,
                    "def_str": "",
                    "def_exist": False,
                }
            )
        arg_map[list_id] = {"arg_list": al}
    return arg_map


def system_element_definitions():
    for tp, parent, form, name, owner, group, code, spec in C.SYSTEM_ELEMENT_DEFS:
        args = parse_arg_spec(spec)
        for arg in (args.get(-1) or {}).get("arg_list", []):
            arg["preserve_int_reference"] = (
                parent,
                name,
                arg.get("name"),
            ) in C.NAMED_INT_REFERENCE_ARGUMENTS
        info = {
            "type": tp,
            "code": C.create_elm_code(owner, group, int(code)),
            "name": name,
            "form": form,
            "size": 0,
            "arg_map": args,
            "origin": "sys",
        }
        yield parent, info


def _build_system_element_index():
    from collections import defaultdict

    fm = C._FORM_CODE

    def _to_code(form):
        form = form.strip()
        return fm.get(form, form) if form else None

    def _pick_name(names):
        uniq = list(dict.fromkeys(name for name in names if name))
        plain = [name for name in uniq if not name.startswith("_")]
        return (plain or uniq or [""])[0]

    def _decorate_entry(info):
        one = dict(info)
        del one["spec"]
        one["q"] = f"{one['parent']}.{one['name']}" if one["parent"] else one["name"]
        return one

    bucket = defaultdict(list)
    for tp, parent, ret, name, owner, group, code, spec in C.SYSTEM_ELEMENT_DEFS:
        parent_code = fm[parent]
        ec = C.create_elm_code(owner, group, code)
        bucket[(parent_code, ec)].append(
            {
                "type": tp,
                "parent": parent,
                "parent_code": parent_code,
                "name": name,
                "ret": _to_code(ret),
                "spec": spec,
                "arg_map": parse_arg_spec(spec),
            }
        )
    out = {}
    for key, items in bucket.items():
        if len(items) == 1:
            out[key] = _decorate_entry(items[0])
            continue
        types = {item["type"] for item in items}
        rets = {item["ret"] for item in items}
        specs = {item["spec"] for item in items}
        if len(types) == 1 and len(rets) == 1 and len(specs) == 1:
            one = dict(items[0])
            one["name"] = _pick_name(item["name"] for item in items)
            out[key] = _decorate_entry(one)
            continue
        variants = [_decorate_entry(item) for item in items]
        one = dict(variants[0])
        one["alts"] = variants
        out[key] = one
    return out


def _build_array_return_form_index():
    fm = C._FORM_CODE
    return {
        fm[parent]: fm[ret]
        for tp, parent, ret, name, _, _, _, _ in C.SYSTEM_ELEMENT_DEFS
        if tp == C.ET_PROPERTY and name == "array"
    }


@lru_cache(maxsize=4)
def scn_expression_tables(_profile):
    elements = _build_system_element_index()
    array_return_forms = _build_array_return_form_index()
    receiver_forms = {int(key[0]) for key in elements}
    receiver_forms.update(array_return_forms)
    unary_int_ops, string_cmp_ops, unary_text, binary_text = (
        build_operator_render_tables()
    )
    return SimpleNamespace(
        form_names=invert_form_code_map(),
        elements=elements,
        array_return_forms=array_return_forms,
        receiver_forms=frozenset(augment_receiver_form_codes(receiver_forms)),
        unary_int_ops=unary_int_ops,
        string_cmp_ops=string_cmp_ops,
        unary_text=unary_text,
        binary_text=binary_text,
    )


def format_integer_literal(value):
    value = int(value)
    return f"0x{value & 0xFFFFFFFF:08x}" if value < 0 else str(value)


def new_call_scope(ranges):
    state = SimpleNamespace(slots={}, decl_forms=[], version=0)
    command_ends = []

    def advance(ofs):
        while command_ends and ofs >= command_ends[-1]:
            command_ends.pop()
            state.slots.clear()
            state.decl_forms.clear()
            state.version += 1
        if ofs in ranges:
            command_ends.append(ranges[ofs])
            state.decl_forms.clear()
            state.version += 1

    def declare(form, name):
        slot = len(state.slots)
        state.slots[slot] = {
            "type": C.ET_PROPERTY,
            "parent": C.FM_CALL,
            "parent_code": C._FORM_CODE[C.FM_CALL],
            "name": name,
            "ret": int(form),
            "q": name or f"$slot_{slot:d}",
        }
        state.decl_forms.append({"form": int(form)})
        state.version += 1

    state.advance = advance
    state.declare = declare
    return state


def _element_member_name(info):
    name = info["name"].strip(C.UNICODE_WHITESPACE)
    if name:
        return name
    return info["q"].strip(C.UNICODE_WHITESPACE).rsplit(".", 1)[-1]


def append_element_member(base, info, *, qualified_root):
    name = _element_member_name(info)
    if base:
        return _expression(base, ".", name) if name else base
    return name if name and not qualified_root else info["q"]


def _scene_properties(definitions, field, offset):
    fm_global = C.resolve_form_code(C.FM_GLOBAL)
    out = {}
    entries = (
        definitions.items()
        if isinstance(definitions, dict)
        else enumerate(definitions or [])
    )
    for idx, info in entries:
        code = offset + info.get(field, idx)
        form = info["form"]
        name = info["name"]
        out[code] = {
            "type": C.ET_PROPERTY,
            "parent": "",
            "parent_code": fm_global,
            "name": name,
            "ret": form,
            "q": name or f"$prop_{code:d}",
        }
    return out


def scene_global_elements(properties, commands):
    entries = (
        commands.items() if isinstance(commands, dict) else enumerate(commands or [])
    )
    names = {info.get("id", index): info["name"] for index, info in entries}
    return _scene_properties(properties, "id", 0), names


def new_scene_element_resolver(
    *,
    call_scope,
    global_property_defs,
    global_property_count,
    scene_property_defs,
    global_command_defs,
    global_command_count,
    scene_command_names,
    global_elements=None,
):
    tables = scn_expression_tables(C.CONST_PROFILE)
    fm_global = C.resolve_form_code(C.FM_GLOBAL)
    fm_call = C.resolve_form_code(C.FM_CALL)

    if global_elements is None:
        global_elements = scene_global_elements(
            global_property_defs, global_command_defs
        )
    global_properties, global_commands = global_elements
    properties = _scene_properties(
        scene_property_defs, "code", int(global_property_count)
    )
    command_names = {}
    local_names = (
        scene_command_names.items()
        if isinstance(scene_command_names, dict)
        else (
            (int(global_command_count) + idx, name)
            for idx, name in enumerate(scene_command_names or [])
        )
    )
    for code, name in local_names:
        if not global_commands.get(code):
            command_names[code] = str(name or "")

    def _element_info(parent_form, code):
        info = tables.elements.get((parent_form, code))
        if info is not None:
            return info
        owner, idx = split_element_code(code)
        if owner == C.ELM_OWNER_CALL_PROP and (
            parent_form == fm_call or C.EARLY_BYTECODE and parent_form == fm_global
        ):
            return call_scope.slots.get(idx)
        if parent_form == fm_global and owner == C.ELM_OWNER_USER_PROP:
            return properties.get(idx, global_properties.get(idx))
        if parent_form == fm_global and owner == C.ELM_OWNER_USER_CMD:
            name = command_names.get(idx, global_commands.get(idx, ""))
            return {
                "type": C.ET_COMMAND,
                "parent": "",
                "parent_code": fm_global,
                "name": name,
                "ret": None,
                "q": name or f"__cmd_{idx:d}",
            }
        return None

    return _element_info


class _Expression:
    __slots__ = ("parts", "size")

    def __init__(self, parts, size):
        self.parts = parts
        self.size = size

    def __str__(self):
        output = []
        pending = list(reversed(self.parts))
        while pending:
            part = pending.pop()
            if isinstance(part, _Expression):
                pending.extend(reversed(part.parts))
            else:
                output.append(part)
        return "".join(output)


def _expression(*parts):
    size = sum(
        part.size if isinstance(part, _Expression) else len(part) for part in parts
    )
    if size <= 128:
        return "".join(map(str, parts))
    return _Expression(parts, size)


def delimited_expression(prefix, values, suffix):
    parts = list(prefix)
    for index, value in enumerate(values):
        if index:
            parts.append(", ")
        parts.append(value)
    parts.append(suffix)
    return _expression(*parts)


def new_expression_item_formatter(*, str_list, string_literal, format_form):
    fm_int = C.resolve_form_code(C.FM_INT)
    fm_str = C.resolve_form_code(C.FM_STR)
    fm_label = C.resolve_form_code(C.FM_LABEL)

    def _format_item(item, expect_form=None):
        expression = item["expr"]
        if expression:
            return expression
        form = item["form"]
        value = item["val"]
        if expect_form == fm_label:
            return f"L{value:d}" if value is not None else "label(?)"
        if form == fm_str:
            if value is not None and 0 <= value < len(str_list):
                return string_literal(str_list[value])
            return f"$str[{value:d}]" if value is not None else '""'
        if form in (fm_int, fm_label):
            return format_integer_literal(value) if value is not None else "0"
        return format_form(form) if form is not None else "<?>"

    return _format_item


def format_arg_layout(layout, format_form):
    fm_list = C._FORM_CODE[C.FM_LIST]
    out = []
    for arg in layout:
        form = arg["form"]
        if form != fm_list:
            out.append(format_form(form))
            continue
        parts = []
        pending = [arg]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                parts.append(item)
            elif item["form"] == fm_list:
                parts.append("list[")
                pending.append("]")
                for index, sub in reversed(list(enumerate(item.get("sub") or []))):
                    pending.append(sub)
                    if index:
                        pending.append(", ")
            else:
                parts.append(format_form(item["form"]))
        out.append("".join(parts))
    return out


def new_expression_state(
    *,
    element_info,
    item_expr,
    append_member_expr=None,
    gosub_expression=None,
    command_expression=None,
    render_expressions=True,
    result_receivers=True,
):
    tables = scn_expression_tables(C.CONST_PROFILE)
    fm_global = C.resolve_form_code(C.FM_GLOBAL)
    fm_void = C.resolve_form_code(C.FM_VOID)
    fm_int = C.resolve_form_code(C.FM_INT)
    fm_str = C.resolve_form_code(C.FM_STR)
    fm_label = C.resolve_form_code(C.FM_LABEL)
    fm_list = C.resolve_form_code(C.FM_LIST)
    list_forms = {C.resolve_form_code(C.FM_INTLIST), C.resolve_form_code(C.FM_STRLIST)}
    scalar_forms = {fm_int, fm_str, fm_label}
    receiver_forms = tables.receiver_forms
    ref_to_val = {
        C.resolve_form_code(C.FM_INTREF): fm_int,
        C.resolve_form_code(C.FM_STRREF): fm_str,
        C.resolve_form_code(C.FM_INTLISTREF): C.resolve_form_code(C.FM_INTLIST),
        C.resolve_form_code(C.FM_STRLISTREF): C.resolve_form_code(C.FM_STRLIST),
    }
    unary_text = tables.unary_text
    binary_text = tables.binary_text
    array_result_form = tables.array_return_forms.get

    def _info_variants(info):
        if info is None:
            return []
        return info.get("alts") or [info]

    stack = []
    elm_points = []
    command_cache = {}
    command_not_cached = object()
    command_cache_version = None

    def _append_member_expr(base, parent_form, info, idx, items):
        if append_member_expr is None:
            return append_element_member(base, info, qualified_root=True)
        return append_member_expr(base, parent_form, info, idx, items)

    def _stack_int_value(it):
        return it["val"] if it["form"] == fm_int else None

    def _receiver_value_form(form):
        return ref_to_val.get(form, form if form in scalar_forms else None)

    def _drop_stack_tail(stack_start):
        del stack[stack_start:]
        while elm_points and elm_points[-1]["stack_len"] >= stack_start:
            elm_points.pop()

    def _pop_stack_top():
        if not stack:
            return
        stack.pop()
        stack_start = len(stack)
        while elm_points and elm_points[-1]["stack_len"] >= stack_start:
            elm_points.pop()

    def _push_stack_value(
        form,
        val=None,
        receiver=None,
        expr=None,
    ):
        if receiver is None:
            receiver = form in receiver_forms
        one = {
            "form": form,
            "val": val,
            "receiver": receiver,
            "expr": expr,
        }
        stack.append(one)
        if receiver:
            elm_points.append({"stack_len": len(stack) - 1})

    def _collapse_value_expr(stack_start, out_form, expr):
        _drop_stack_tail(stack_start)
        if out_form is None:
            _push_stack_value(None, receiver=False, expr=expr)
            return
        out_form = int_or_none(out_form)
        if out_form is None or out_form == fm_void:
            return
        _push_stack_value(out_form, expr=expr)

    def _copy_scalar(form):
        if not stack:
            return
        top = stack[-1]
        have = top["form"]
        if (form == fm_str and have == fm_str) or (
            form in (fm_int, fm_label) and have in (fm_int, fm_label)
        ):
            stack.append(top.copy())

    def _copy_element():
        stack_start = latest_stack_start(elm_points)
        if stack_start is None or stack_start >= len(stack):
            return
        new_start = len(stack)
        stack.extend(it.copy() for it in stack[stack_start:])
        elm_points.append({"stack_len": new_start})

    def _consume_element():
        stack_start = latest_stack_start(elm_points)
        if stack_start is None:
            _pop_stack_top()
            return
        _drop_stack_tail(stack_start)

    def _clip_cursor(cursor):
        while (
            cursor.point_count
            and elm_points[cursor.point_count - 1]["stack_len"] >= cursor.end
        ):
            cursor.point_count -= 1

    def _cursor_scalar(cursor):
        if cursor.end:
            cursor.end -= 1
            _clip_cursor(cursor)
            return stack[cursor.end]
        return None

    def _cursor_element(cursor):
        end = cursor.end
        if cursor.point_count:
            cursor.end = elm_points[cursor.point_count - 1]["stack_len"]
            _clip_cursor(cursor)
        elif end:
            cursor.end -= 1
            _clip_cursor(cursor)
        return end

    def _argument_cursor(arg_forms):
        cursor = SimpleNamespace(end=len(stack), point_count=len(elm_points))
        pending = list(arg_forms)
        while pending:
            item = pending.pop()
            form = item["form"]
            if form == fm_list:
                pending.extend(item.get("sub") or [])
            elif form in scalar_forms:
                _cursor_scalar(cursor)
            else:
                _cursor_element(cursor)
        return cursor

    def _consume_arg_values(arg_forms):
        cursor = _argument_cursor(arg_forms)
        del stack[cursor.end :]
        del elm_points[cursor.point_count :]

    def _format_unary_expr(opr, rhs):
        op_txt = unary_text.get(opr)
        if not op_txt:
            return None
        return _expression("(", op_txt, rhs, ")")

    def _format_binary_expr(opr, lhs, rhs):
        op_txt = binary_text.get(opr)
        if not op_txt:
            return None
        return _expression("(", lhs, " ", op_txt, " ", rhs, ")")

    def _render_element_path(items, resolved, *, command=False):
        if resolved is None:
            return None
        parent_form = fm_global
        idx = 0
        base = ""
        while idx < len(items):
            it = items[idx]
            code = _stack_int_value(it)
            if code is None:
                parent_form = it["form"]
                base = item_expr(it)
                idx += 1
            elif code == C.ELM_ARRAY:
                parent_form = array_result_form(parent_form)
                base = _expression(base, "[", item_expr(items[idx + 1]), "]")
                idx += 2
            else:
                info = resolved["path"][idx]
                base = _append_member_expr(base, parent_form, info, idx, items)
                parent_form = info.get("ret")
                idx += 1
        if command:
            return {"info": resolved["info"], "call_name": base or "<?command>"}
        return {"expr": base or "<?property>"}

    def _cursor_element_expr(cursor):
        end = _cursor_element(cursor)
        items = stack[cursor.end : end]
        rendered = _render_element_path(items, _scan_element_path(items))
        if rendered is not None and rendered["expr"]:
            return rendered["expr"]
        return item_expr(items[-1]) if items else "<?>"

    def _cursor_arg(cursor, form, scalar_value=None):
        if form not in scalar_forms:
            if scalar_value is None:
                return _cursor_element_expr(cursor)
            _cursor_element(cursor)
            return None
        item = _cursor_scalar(cursor)
        if scalar_value is not None:
            return scalar_value(item, form)
        return item_expr(item, form) if item is not None else "<?>"

    def _peek_arg_list(arg_forms, scalar_value=None):
        expressions = scalar_value is None
        if expressions and all(arg["form"] in scalar_forms for arg in arg_forms):
            start = len(stack) - len(arg_forms)
            return [
                item_expr(stack[start + idx], arg["form"])
                if start + idx >= 0
                else "<?>"
                for idx, arg in enumerate(arg_forms)
            ]
        cursor = SimpleNamespace(end=len(stack), point_count=len(elm_points))
        vals = []
        pending = [(iter(reversed(arg_forms)), vals)]
        while pending:
            args, target = pending[-1]
            try:
                arg_info = next(args)
            except StopIteration:
                target.reverse()
                pending.pop()
                if pending and expressions:
                    pending[-1][1][-1] = delimited_expression(("[",), target, "]")
                continue
            if arg_info["form"] == fm_list:
                sub = []
                target.append(sub)
                pending.append((iter(reversed(arg_info.get("sub") or [])), sub))
            else:
                target.append(_cursor_arg(cursor, arg_info["form"], scalar_value))
        return vals

    def _peek_arg_expr(form):
        if form in scalar_forms:
            return item_expr(stack[-1], form) if stack else "<?>"
        return _peek_arg_list([{"form": form}])[0]

    def _peek_branch_expr():
        if not stack:
            return None
        return _peek_arg_expr(fm_int)

    def _scan_element_path(items, *, command_matches=None, expected_ret=None):
        pending = [(0, fm_global, None)]
        path = []
        while pending:
            idx, parent_form, info = pending.pop()
            while idx < len(items):
                if info is None:
                    it = items[idx]
                    code = _stack_int_value(it)
                    if code is None:
                        if not bool(it.get("receiver")):
                            break
                        parent_form = int(it["form"])
                        if command_matches is None and idx == len(items) - 1:
                            return {
                                "ret_form": _receiver_value_form(parent_form),
                                "path": dict(reversed(path)),
                            }
                        idx += 1
                        continue
                    if int(code) == C.ELM_ARRAY:
                        ret_form = array_result_form(parent_form)
                        if ret_form is None or idx + 1 >= len(items):
                            break
                        if items[idx + 1].get("form") != fm_int:
                            break
                        if command_matches is None and idx + 1 == len(items) - 1:
                            return {"ret_form": ret_form, "path": dict(reversed(path))}
                        parent_form = ret_form
                        idx += 2
                        continue
                    candidates = _info_variants(element_info(parent_form, code))
                    if not candidates:
                        break
                    info = candidates[0]
                    if len(candidates) > 1:
                        pending.extend(
                            (idx, None, candidate)
                            for candidate in reversed(candidates[1:])
                        )
                while path and path[-1][0] >= idx:
                    path.pop()
                tp = int(info.get("type", -1))
                ret_form = info.get("ret")
                if tp == C.ET_PROPERTY:
                    path.append((idx, info))
                    if command_matches is None and idx == len(items) - 1:
                        return {"ret_form": ret_form, "path": dict(reversed(path))}
                    if isinstance(ret_form, int):
                        idx += 1
                        parent_form = int(ret_form)
                        info = None
                        continue
                elif (
                    command_matches is not None
                    and tp == C.ET_COMMAND
                    and idx == len(items) - 1
                ):
                    if (
                        expected_ret is None
                        or not isinstance(ret_form, int)
                        or ret_form == int(expected_ret)
                    ) and command_matches(info):
                        path.append((idx, info))
                        return {
                            "element_code": int(items[idx]["val"]),
                            "info": info,
                            "path": dict(reversed(path)),
                        }
                break
        return None

    def _resolve_element_path(
        *, command_matches=None, expected_ret=None, stack_end=None, point_count=None
    ):
        if stack_end is None:
            stack_end = len(stack)
        if point_count is None:
            point_count = len(elm_points)
        for point_index in range(point_count - 1, -1, -1):
            stack_start = elm_points[point_index]["stack_len"]
            if stack_start >= stack_end:
                continue
            res = _scan_element_path(
                stack[stack_start:stack_end],
                command_matches=command_matches,
                expected_ret=expected_ret,
            )
            if res is None:
                continue
            res["stack_start"] = stack_start
            if command_matches is not None:
                res["stack_end"] = stack_end
            return res
        return None

    def _command_signature_matches(info, arg_layout, arg_list_id, named_ids):
        arg_map = info.get("arg_map")
        if not arg_map:
            return True
        named_ids = list(reversed(named_ids))
        positional_count = len(arg_layout) - len(named_ids)
        if positional_count < 0:
            return False
        entry = arg_map.get(arg_list_id)
        if arg_list_id == -1 or entry is None:
            return False

        def _form_matches(spec, actual):
            expected = C._FORM_CODE.get(spec.get("form"))
            actual_form = int(actual.get("form", -1))
            if expected is None or actual_form == int(expected):
                return True
            return (
                expected == C._FORM_CODE.get(C.FM_INT)
                and actual_form == C._FORM_CODE.get(C.FM_INTREF)
                and (info.get("parent"), info.get("name"), spec.get("name"))
                in C.NAMED_INT_REFERENCE_ARGUMENTS
            )

        args = entry["arg_list"]
        fixed = next(
            (
                i
                for i, arg in enumerate(args)
                if arg.get("form") in (C.FM___ARGS, C.FM___ARGSREF)
            ),
            len(args),
        )
        if positional_count < fixed or (
            fixed == len(args) and positional_count != fixed
        ):
            return False
        if any(
            not _form_matches(spec, actual)
            for spec, actual in zip(args[:fixed], arg_layout[:fixed])
        ):
            return False
        named_specs = {
            int(arg.get("id", 0)): arg
            for arg in (arg_map.get(-1) or {}).get("arg_list") or []
        }
        if any(int(idx) not in named_specs for idx in named_ids):
            return False
        if any(
            not _form_matches(named_specs[int(idx)], arg_layout[positional_count + i])
            for i, idx in enumerate(named_ids)
        ):
            return False
        return True

    def _resolve_command_path(
        expected_ret,
        arg_layout,
        arg_list_id,
        named_ids,
        call_scope,
        stack_end,
        point_count,
    ):
        nonlocal command_cache_version
        cache_key = None
        if (
            stack_end <= 16
            and point_count <= 16
            and len(arg_layout) <= 16
            and len(named_ids) <= 16
        ):
            if command_cache_version != call_scope.version:
                command_cache.clear()
                command_cache_version = call_scope.version
            cache_key = (
                expected_ret,
                arg_list_id,
                tuple(arg["form"] for arg in arg_layout),
                tuple(named_ids),
                tuple(
                    (item["form"], _stack_int_value(item), item.get("receiver"))
                    for item in stack[:stack_end]
                ),
                tuple(
                    point["stack_len"]
                    for point in elm_points[:point_count]
                    if point["stack_len"] < stack_end
                ),
            )
            cached = command_cache.get(cache_key, command_not_cached)
            if cached is not command_not_cached:
                return cached
        resolved = _resolve_element_path(
            command_matches=partial(
                _command_signature_matches,
                arg_layout=arg_layout,
                arg_list_id=arg_list_id,
                named_ids=named_ids,
            ),
            expected_ret=expected_ret,
            stack_end=stack_end,
            point_count=point_count,
        )
        if cache_key is not None:
            if len(command_cache) >= 256:
                command_cache.clear()
            command_cache[cache_key] = resolved
        return resolved

    def _clear():
        stack[:] = []
        elm_points[:] = []

    def _assignment_target(form, roots):
        if form not in (fm_int, fm_str):
            return None
        cursor = SimpleNamespace(end=len(stack), point_count=len(elm_points))
        value = _cursor_scalar(cursor)
        if value is None or value["form"] != form or not cursor.point_count:
            return None
        end = _cursor_element(cursor)
        if 2 <= end - cursor.end <= 32 and _stack_int_value(stack[cursor.end]) in roots:
            target = stack[cursor.end : end]
            if all(item["form"] == fm_int for item in target):
                return tuple(_stack_int_value(item) for item in target)
        return None

    def _peek_assign_expr(right_form):
        cursor = SimpleNamespace(end=len(stack), point_count=len(elm_points))
        right = "[]" if right_form == fm_list else _cursor_arg(cursor, right_form)
        left = _cursor_element_expr(cursor)
        return _expression(left, " = ", right)

    def _prepare_command(event, call_scope):
        arg_layout = event["arg_layout"]
        if all(arg["form"] in scalar_forms for arg in arg_layout):
            stack_end = max(0, len(stack) - len(arg_layout))
            point_count = len(elm_points)
        else:
            cursor = _argument_cursor(arg_layout)
            stack_end, point_count = cursor.end, cursor.point_count
        resolved = _resolve_command_path(
            event["ret_form"],
            arg_layout,
            event["arg_list_id"],
            event["named_ids"],
            call_scope,
            stack_end,
            point_count,
        )
        stack_start = latest_stack_start(elm_points)
        info = {}
        if resolved is not None:
            stack_start = resolved["stack_start"]
            info = resolved["info"]
        return {
            "resolved": resolved,
            "stack_start": stack_start,
            "info": info,
            "element_code": resolved["element_code"] if resolved is not None else None,
        }

    def _apply_event(event, call_scope, command=None):
        op = event["op"]
        result = {}
        if op == "CD_PUSH":
            _push_stack_value(event["form"], val=event["value"], receiver=False)
        elif op == "CD_POP":
            form = event["form"]
            if form in scalar_forms:
                if render_expressions:
                    result["_expr"] = _peek_arg_expr(form)
                _pop_stack_top()
        elif op == "CD_COPY":
            _copy_scalar(event["form"])
        elif op == "CD_PROPERTY":
            resolved = _resolve_element_path()
            stack_start = (
                resolved["stack_start"]
                if resolved is not None
                else latest_stack_start(elm_points)
            )
            if stack_start is not None:
                rendered = (
                    _render_element_path(stack[stack_start:], resolved)
                    if render_expressions
                    else None
                )
                expression = rendered["expr"] if rendered is not None else None
                out_form = resolved["ret_form"] if resolved is not None else None
                if out_form is None and stack_start < len(stack):
                    out_form = _receiver_value_form(stack[stack_start].get("form"))
                if expression:
                    result["_expr"] = expression
                _collapse_value_expr(stack_start, out_form, expr=expression)
            else:
                _pop_stack_top()
        elif op == "CD_COPY_ELM":
            _copy_element()
        elif op == "CD_ARG":
            _consume_arg_values(call_scope.decl_forms)
        elif op == "CD_ELM_POINT":
            elm_points.append({"stack_len": len(stack)})
        elif op == "CD_DEC_PROP":
            form = event["form"]
            if stack and form in list_forms:
                result["size"] = _stack_int_value(stack[-1])
                if render_expressions:
                    result["_size_expr"] = _peek_arg_expr(fm_int)
                _pop_stack_top()
            call_scope.declare(form, event["name"])
        elif op in ("CD_GOTO_TRUE", "CD_GOTO_FALSE"):
            if render_expressions:
                condition = _peek_branch_expr()
                if condition:
                    result["_cond"] = condition
            _pop_stack_top()
        elif op in ("CD_GOSUB", "CD_GOSUBSTR", "CD_RETURN"):
            arg_layout = event["arg_layout"]
            args = _peek_arg_list(arg_layout) if render_expressions else []
            result["_arg_exprs"] = args
            expression = None
            if op == "CD_RETURN":
                if args:
                    result["_expr"] = args[0]
            else:
                expression = (
                    gosub_expression(event, args)
                    if render_expressions and gosub_expression is not None
                    else None
                )
                if expression:
                    result["_expr"] = expression
            _consume_arg_values(arg_layout)
            if op == "CD_RETURN":
                _clear()
            else:
                _push_stack_value(
                    fm_int if op == "CD_GOSUB" else fm_str,
                    expr=expression,
                    receiver=None if result_receivers else False,
                )
        elif op == "CD_ASSIGN":
            expression = (
                _peek_assign_expr(event["right_form"]) if render_expressions else None
            )
            if expression:
                result["_expr"] = expression
            stack_start = latest_stack_start(elm_points)
            if stack_start is not None:
                _drop_stack_tail(stack_start)
            else:
                _pop_stack_top()
        elif op == "CD_OPERATE_1":
            form = event["form"]
            opr = event["opr"]
            rhs = _peek_arg_expr(form) if render_expressions else None
            if rhs:
                result["_expr"] = rhs
            _pop_stack_top()
            out_form = unary_result_form(form, opr, fm_int, tables.unary_int_ops)
            if out_form is not None:
                _push_stack_value(
                    out_form,
                    expr=_format_unary_expr(opr, rhs) if rhs else None,
                    receiver=None if result_receivers else False,
                )
        elif op == "CD_OPERATE_2":
            left_form = event["left_form"]
            right_form = event["right_form"]
            if render_expressions:
                lhs, rhs = _peek_arg_list([{"form": left_form}, {"form": right_form}])
            else:
                lhs = rhs = None
            expression = (
                _format_binary_expr(event["opr"], lhs, rhs) if lhs and rhs else None
            )
            if expression:
                result["_expr"] = expression
            _pop_stack_top()
            _pop_stack_top()
            out_form = binary_result_form(
                left_form,
                right_form,
                event["opr"],
                fm_int,
                fm_str,
                tables.string_cmp_ops,
            )
            if out_form is not None:
                _push_stack_value(
                    out_form,
                    expr=expression,
                    receiver=None if result_receivers else False,
                )
        elif op in ("CD_TEXT", "CD_NAME"):
            _pop_stack_top()
        elif op == "CD_COMMAND":
            command = (
                _prepare_command(event, call_scope) if command is None else command
            )
            arg_layout = event["arg_layout"]
            expression = None
            if render_expressions:
                args = _peek_arg_list(arg_layout)
                resolved = command["resolved"]
                rendered = (
                    _render_element_path(
                        stack[command["stack_start"] : resolved["stack_end"]],
                        resolved,
                        command=True,
                    )
                    if resolved is not None
                    else None
                )
                name = rendered["call_name"] if rendered is not None else ""
                info = rendered["info"] if rendered is not None else None
                if command_expression is not None:
                    name, info = command_expression(event, name, info)
                if name:
                    named_ids = event["named_ids"]
                    for idx, (arg_name, arg) in enumerate(
                        iter_named_command_args(info, args, named_ids),
                        len(args) - len(named_ids),
                    ):
                        if arg_name:
                            args[idx] = _expression(arg_name, "=", arg)
                    expression = delimited_expression((name, "("), args, ")")
                    result["_expr"] = expression
            stack_start = command["stack_start"]
            if stack_start is not None:
                _collapse_value_expr(stack_start, event["ret_form"], expr=expression)
            else:
                _consume_arg_values(arg_layout)
                _consume_element()
                ret_form = event["ret_form"]
                if ret_form != fm_void:
                    _push_stack_value(ret_form, expr=expression)
        return result

    return SimpleNamespace(
        stack=stack,
        peek_arg_list=_peek_arg_list,
        assignment_target=_assignment_target,
        prepare_command=_prepare_command,
        apply_event=_apply_event,
    )


def find_siglus_engine_exes(base_dir: str) -> list[str]:
    try:
        _, entries = read_directory(base_dir)
    except (FileNotFoundError, NotADirectoryError):
        return []
    paths = [
        _safe_abspath(entry.path)
        for entry in entries
        if (name := windows_filename_key(entry.name)).startswith("siglusengine")
        and name.endswith(".exe")
        and entry.is_file()
    ]

    def priority(path):
        name = os.path.basename(path)
        key = windows_filename_key(name)
        return len(name), key, name != "SiglusEngine.exe", name

    paths.sort(key=priority)
    selected = {}
    for path in validate_input_paths(paths, warn_only=True):
        selected.setdefault(windows_filename_key(path), path)
    return list(selected.values())


def parse_pe32_layout(b: bytes):
    if (not b) or len(b) < 0x40 or b[:2] != b"MZ":
        raise RuntimeError("Not a PE executable.")
    try:
        pe_off = struct.unpack_from("<I", b, 0x3C)[0]
        if (
            pe_off <= 0
            or pe_off + 24 > len(b)
            or b[pe_off : pe_off + 4] != b"PE\x00\x00"
        ):
            raise RuntimeError("Invalid PE header.")
        coff_off = pe_off + 4
        _machine, sec_cnt, _ts, _sym_ptr, _sym_cnt, opt_sz, _chars = struct.unpack_from(
            "<HHIIIHH", b, coff_off
        )
        opt_off = coff_off + 20
        if opt_off + opt_sz > len(b):
            raise RuntimeError("Invalid or truncated PE32 image.")
        magic = struct.unpack_from("<H", b, opt_off)[0]
        if magic != 0x10B:
            raise RuntimeError("Only 32-bit PE32 images are supported.")
        image_base = struct.unpack_from("<I", b, opt_off + 28)[0]
        data_dir_off = opt_off + 96
        import_rva = 0
        if opt_sz >= 104 and data_dir_off + 16 <= len(b):
            import_rva = struct.unpack_from("<I", b, data_dir_off + 8)[0]
        sec_off = opt_off + opt_sz
        sections = []
        for i in range(int(sec_cnt) & 0xFFFF):
            off = sec_off + i * 40
            if off + 40 > len(b):
                raise RuntimeError("Truncated PE section table.")
            raw_name = b[off : off + 8]
            name = raw_name.rstrip(b"\x00").decode("ascii", "ignore")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", b, off + 8
            )
            characteristics = struct.unpack_from("<I", b, off + 36)[0]
            if raw_offset > len(b):
                raise RuntimeError("Section raw offset out of range.")
            raw_end = min(len(b), raw_offset + raw_size)
            sections.append(
                {
                    "name": name,
                    "virtual_size": int(virtual_size),
                    "virtual_address": int(virtual_address),
                    "raw_size": int(raw_size),
                    "raw_offset": int(raw_offset),
                    "characteristics": int(characteristics),
                    "data": b[raw_offset:raw_end],
                }
            )
    except struct.error as exc:
        raise RuntimeError("Invalid or truncated PE32 image.") from exc
    if not sections:
        raise RuntimeError("Missing PE sections.")
    return {
        "image_base": int(image_base),
        "sections": sections,
        "import_rva": int(import_rva),
    }


def _pe32_info(b: bytes):
    try:
        layout = parse_pe32_layout(b)
    except Exception:
        return None
    secs = [
        (
            int(sec["virtual_address"]) & 0xFFFFFFFF,
            int(sec["raw_offset"]) & 0xFFFFFFFF,
            int(sec["raw_size"]) & 0xFFFFFFFF,
            int(sec["characteristics"]) & 0xFFFFFFFF,
        )
        for sec in layout["sections"]
    ]
    return int(layout["image_base"]) & 0xFFFFFFFF, secs


def pe32_file_off_to_va(layout, file_off: int):
    file_off = int(file_off)
    for sec in layout["sections"]:
        raw_start = sec["raw_offset"]
        raw_end = raw_start + sec["raw_size"]
        if raw_start <= file_off < raw_end:
            return (
                layout["image_base"] + sec["virtual_address"] + (file_off - raw_start)
            )
    return None


def pe32_rva_to_off(layout, rva: int):
    rva = int(rva)
    if rva < 0:
        return None
    raw_starts = [
        sec["raw_offset"] for sec in layout["sections"] if sec["raw_offset"] > 0
    ]
    if raw_starts:
        header_end = min(raw_starts)
        if rva < header_end:
            return rva
    for sec in layout["sections"]:
        va0 = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va0 <= rva < va0 + span:
            return sec["raw_offset"] + (rva - va0)
    return None


def _va2off_pe32(image_base: int, secs, va: int):
    r = int(va) - int(image_base)
    for rva, raw, rsz, _chs in secs:
        if rva <= r < rva + rsz:
            return int(raw) + (r - int(rva))
    return None


def _siglus_engine_exe_el_scan(exe_bytes: bytes):
    info = _pe32_info(exe_bytes)
    if not info:
        return None
    image_base, secs = info
    sig = bytes.fromhex("8A 44 0D")
    tail = bytes.fromhex("8D 52 01 30 42 FF 41")
    EX = 0x20000000
    hit_off = None
    disp = None
    for _rva, raw, rsz, chs in secs:
        if not (int(chs) & EX):
            continue
        raw = int(raw)
        rsz = int(rsz)
        if raw < 0 or rsz <= 0 or raw + rsz > len(exe_bytes):
            continue
        x = exe_bytes[raw : raw + rsz]
        lim = len(x) - 11
        if lim <= 0:
            continue
        i = x.find(sig)
        while 0 <= i < lim:
            if x[i + 4 : i + 11] == tail:
                hit_off = raw + i
                disp = struct.unpack("<b", x[i + 3 : i + 4])[0]
                break
            i = x.find(sig, i + 1)
        if hit_off is not None:
            break
    if hit_off is None or disp is None:
        return None
    disp_i = int(disp)
    want = set(range(disp_i, disp_i + 16))
    got = {}
    blob_start = max(0, int(hit_off) - 0x800)
    blob = exe_bytes[int(blob_start) : int(hit_off)]
    for i in range(len(blob) - 4):
        if blob[i] == 0xC6 and blob[i + 1] == 0x45:
            d = struct.unpack("<b", blob[i + 2 : i + 3])[0]
            if d in want and d not in got:
                got[d] = (int(blob[i + 3]) & 255, int(blob_start) + i + 3)
    for i in range(len(blob) - 3):
        if blob[i] == 0x88 and blob[i + 1] == 0x45:
            d = struct.unpack("<b", blob[i + 2 : i + 3])[0]
            if d not in want or d in got:
                continue
            j = i - 1
            mn = max(-1, i - 0x30)
            while j > mn:
                if blob[j] == 0xA0 and j + 5 <= i:
                    addr = struct.unpack_from("<I", blob, j + 1)[0]
                    p = _va2off_pe32(image_base, secs, addr)
                    if p is not None and 0 <= int(p) < len(exe_bytes):
                        got[d] = (int(exe_bytes[int(p)]) & 255, int(p))
                        break
                if blob[j] == 0xB0 and j + 2 <= i:
                    got[d] = (int(blob[j + 1]) & 255, int(blob_start) + j + 1)
                    break
                j -= 1
    return disp_i, got


def siglus_engine_exe_element(exe_bytes: bytes, with_patch_points: bool = False):
    r = _siglus_engine_exe_el_scan(exe_bytes)
    if not r:
        return None if with_patch_points else b""
    disp, got = r
    out = []
    points = []
    for d in range(int(disp), int(disp) + 16):
        v = got.get(d)
        if not v:
            return None if with_patch_points else b""
        b = int(v[0]) & 255
        out.append(b)
        points.append((int(v[1]), b))
    exe_el = bytes(out)
    if with_patch_points:
        return int(disp), exe_el, points
    return exe_el


def read_siglus_engine_exe_el(path: str) -> bytes:
    try:
        b = read_bytes(path)
    except (OSError, TypeError, ValueError):
        return b""
    return siglus_engine_exe_element(b)


def _safe_abspath(p: str) -> str:
    try:
        return os.path.abspath(str(p or ""))
    except (OSError, TypeError, ValueError):
        return str(p or "")


def is_named_filename(name: str, target_name: str) -> bool:
    return windows_filename_key(name) == windows_filename_key(target_name)


def find_named_paths(base_dir, target_names):
    names = set(target_names)
    wanted = {windows_filename_key(name) for name in names}
    try:
        _, entries = read_directory(base_dir)
    except (FileNotFoundError, NotADirectoryError):
        return {}
    candidates = sorted(
        (
            entry
            for entry in entries
            if windows_filename_key(entry.name) in wanted and entry.is_file()
        ),
        key=lambda entry: (entry.name not in names, entry.name),
    )
    validate_input_paths((entry.path for entry in candidates), warn_only=True)
    selected = {}
    for entry in candidates:
        selected.setdefault(windows_filename_key(entry.name), entry.path)
    return selected


def find_named_path(base_dir, target_name):
    paths = find_named_paths(base_dir, [target_name])
    return paths.get(windows_filename_key(target_name), "")


def find_angou_dat(base_dir: str, *, warn_key_errors=False) -> str:
    separated = os.path.join(base_dir, PCK_KEY_DIR)
    if os.path.isdir(separated):
        try:
            path = find_named_path(separated, ANGOU_DAT_NAME)
        except OSError as exc:
            if not warn_key_errors:
                raise
            sys.stderr.write(f"warning: {exc}\n")
        else:
            if path:
                return path
    return find_named_path(base_dir, ANGOU_DAT_NAME)


def is_auxiliary_dat_name(path) -> bool:
    return windows_filename_key(os.path.basename(path)) in (
        "gameexe.dat",
        windows_filename_key(ANGOU_DAT_NAME),
    )


def norm_charset(cs: str) -> str:
    s = ascii_lower(str(cs or "").strip(C.UNICODE_WHITESPACE))
    if not s or not s.isascii():
        return ""
    if s in (
        "jis",
        "sjis",
        "shift_jis",
        "shift-jis",
        "cp932",
        "ms932",
        "windows-932",
        "windows932",
    ):
        return "cp932"
    if s in ("utf8", "utf-8", "utf_8", "utf8-sig", "utf-8-sig"):
        return "utf-8"
    try:
        name = codecs.lookup(s).name
        "a".encode(name)
    except (LookupError, UnicodeError):
        return ""
    if name in ("cp932", "shift_jis"):
        return "cp932"
    if name == "utf-8-sig":
        return "utf-8"
    return name


_TEXT_DECODE_PENALTIES = re.compile(
    r"([\uff61-\uff9f])|[\x00-\x08\x0b-\x1f\x80-\x9f\ue000-\uf8ff]"
)


def _text_decode_penalty(text):
    matches = _TEXT_DECODE_PENALTIES.findall(text)
    return len(matches) + matches.count("")


def decode_text_auto(
    data: bytes,
    force_charset: str = "",
    *,
    stop_at_dos_eof: bool = False,
    allow_invalid: bool = False,
    normalize_line_endings: bool = True,
):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    b = bytes(data)
    cs = norm_charset(force_charset)
    if force_charset and not cs:
        raise ValueError(f"unsupported charset: {force_charset}")
    errors = "replace" if allow_invalid else "strict"
    wide_bom_charset = ""
    if b.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        wide_bom_charset = "utf-32"
    elif b.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        wide_bom_charset = "utf-16"
    cs = cs or wide_bom_charset
    utf8_bom = b.startswith(codecs.BOM_UTF8)
    had_bom = utf8_bom or bool(wide_bom_charset)
    if stop_at_dos_eof and cs in ("", "cp932", "utf-8"):
        b = b.partition(b"\x1a")[0]

    def _d8():
        e = "utf-8-sig" if utf8_bom else "utf-8"
        return b.decode(e, errors if cs else "strict")

    def _d9():
        return b.decode("cp932", errors if cs else "strict")

    def _fix(t: str) -> str:
        if stop_at_dos_eof:
            t = t.partition("\x1a")[0]
        t = t.lstrip("\ufeff")
        if normalize_line_endings:
            t = t.replace("\r\n", "\n").replace("\r", "\n")
        return t

    if cs:
        if cs == "cp932":
            return _fix(_d9()), "cp932", had_bom
        if cs == "utf-8":
            return _fix(_d8()), "utf-8", had_bom
        try:
            text = b.decode(cs, errors)
        except UnicodeDecodeError:
            if not stop_at_dos_eof:
                raise
            decoder = codecs.getincrementaldecoder(cs)(errors)
            parts = []
            for i in range(len(b)):
                part, eof, _ = decoder.decode(b[i : i + 1]).partition("\x1a")
                if part:
                    parts.append(part)
                if eof:
                    break
            else:
                parts.append(decoder.decode(b"", final=True))
            text = "".join(parts)
        return _fix(text), cs, had_bom
    if b.isascii():
        return _fix(b.decode("ascii")), "utf-8", had_bom
    t8 = t9 = None
    try:
        t8 = _d8()
    except UnicodeDecodeError:
        pass
    else:
        if utf8_bom:
            return _fix(t8), "utf-8", had_bom
    try:
        t9 = _d9()
    except UnicodeDecodeError:
        pass
    if t8 is None and t9 is None:
        return _fix(b.decode("utf-8", errors)), "utf-8", had_bom
    if t8 is None:
        return _fix(t9), "cp932", had_bom
    if t9 is None:
        return _fix(t8), "utf-8", had_bom
    try:
        t8.encode("cp932")
    except UnicodeEncodeError:
        return _fix(t8), "utf-8", had_bom

    if _text_decode_penalty(t8) <= _text_decode_penalty(t9):
        return _fix(t8), "utf-8", had_bom
    return _fix(t9), "cp932", had_bom


def read_compile_source(ctx: dict, path: str) -> str:
    source_texts = ctx.get("source_texts") or {}
    name = os.path.basename(path)
    if name in source_texts:
        return source_texts[name]
    return decode_text_auto(
        read_bytes(path),
        force_charset=ctx.get("charset_force") or "",
        stop_at_dos_eof=True,
    )[0]


def first_line_text(text: str) -> str:
    return re.split("[\r\n]", str(text or ""), maxsplit=1)[0]


def angou_first_line(text: str) -> str:
    s = first_line_text(text)
    if not s:
        return ""
    if len(s.encode("cp932", "ignore")) < 8:
        return ""
    return s


def read_angou_first_line(path: str) -> str:
    try:
        raw = read_bytes(path)
        if looks_like_siglus_dat(raw):
            return ""
        return angou_first_line(decode_angou_first_line(raw))
    except (OSError, UnicodeError):
        return ""


def decode_angou_first_line(
    data: bytes, *, force_charset: str = "", allow_invalid: bool = False
) -> str:
    return first_line_text(
        decode_text_auto(
            data, force_charset=force_charset, allow_invalid=allow_invalid
        )[0]
    )


def read_bytes(path: str) -> bytes:
    with open_read(path) as f:
        return f.read()


def write_bytes(path: str, data: bytes) -> None:
    ensure_parent_dir(path)
    with open(path, "wb") as f:
        f.write(data)


def writable_file_mode(path):
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        raise OSError(f"not a regular file: {path}")
    fd = os.open(path, os.O_WRONLY)
    os.close(fd)
    return stat.S_IMODE(mode)


@contextmanager
def directory_lock(path, *, timeout=0):
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.mkdir(path)
        except FileExistsError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OSError(f"directory lock is already in use: {path}") from exc
            time.sleep(min(remaining, 0.05))
        else:
            break
    try:
        yield
    finally:
        os.rmdir(path)


class StagedOutputs:
    def __init__(self, directory, names):
        directory = os.path.realpath(directory)
        self.directory = directory
        self.names = names
        self.staging_dirs = {}
        self.keep = False
        self.staging = self._stage_in(directory) if names else directory

    def _stage_in(self, directory):
        if directory not in self.staging_dirs:
            staging = os.path.join(directory, f".ssu-stage-{uuid4().hex}")
            os.mkdir(staging, 0o777 if os.name == "nt" else 0o700)
            self.staging_dirs[directory] = staging
        return self.staging_dirs[directory]

    def close(self):
        if not self.keep:
            for staging in self.staging_dirs.values():
                try:
                    os.rmdir(staging)
                except OSError:
                    from shutil import rmtree

                    rmtree(staging, ignore_errors=True)

    def publish(self, inputs, *, final_output=None):
        if not self.names:
            return
        targets = [
            os.path.realpath(os.path.join(self.directory, name)) for name in self.names
        ]
        with ExitStack() as locks:
            locked = set()
            for directory in sorted({os.path.dirname(target) for target in targets}):
                info = os.stat(directory)
                identity = (info.st_dev, info.st_ino) if info.st_ino else directory
                if identity not in locked:
                    locks.enter_context(
                        directory_lock(
                            os.path.join(directory, ".siglus-publish.lockdir")
                        )
                    )
                    locked.add(identity)
            destinations = (
                targets if final_output is None else [*targets, final_output[0]]
            )
            check_output_inputs(destinations, inputs, distinct=True)
            entries = []
            for name, target in zip(self.names, targets, strict=True):
                stage = self._stage_in(os.path.dirname(target))
                source = os.path.join(self.staging, name)
                if stage != self.staging:
                    from shutil import move

                    source = move(source, os.path.join(stage, name))
                mode = writable_file_mode(target)
                backup = None
                if mode is not None:
                    backup = os.path.join(stage, f".previous-{uuid4().hex}")
                    try:
                        os.link(target, backup)
                    except OSError:
                        from shutil import copy2

                        copy2(target, backup)
                    os.chmod(source, mode)
                entries.append((source, target, backup))
            published = []
            try:
                for source, target, backup in entries:
                    os.replace(source, target)
                    published.append((target, backup))
                if final_output is not None:
                    final_output[1]()
            except BaseException:
                restore_errors = []
                for target, backup in reversed(published):
                    try:
                        if backup is None:
                            os.unlink(target)
                        else:
                            os.replace(backup, target)
                    except OSError as exc:
                        restore_errors.append(str(exc))
                if restore_errors:
                    self.keep = True
                    raise OSError(
                        f"rollback failed: {'; '.join(restore_errors)}; "
                        f"recovery files: {', '.join(self.staging_dirs.values())}"
                    )
                raise


def _publish_exclusive_output(staged, target, opener, sync):
    if os.name == "nt":
        os.rename(staged, target)
        return True
    try:
        os.link(staged, target)
        return False
    except OSError as exc:
        if exc.errno not in (
            errno.EPERM,
            errno.ENOSYS,
            errno.ENOTSUP,
            errno.EOPNOTSUPP,
        ):
            raise
    import shutil

    with open_read(staged) as source:
        created = None
        try:
            with open(target, "xb", opener=opener) as output:
                created = os.fstat(output.fileno())
                shutil.copyfileobj(source, output)
                if sync:
                    output.flush()
                    os.fsync(output.fileno())
        except BaseException:
            if created is not None:
                with suppress(FileNotFoundError):
                    if os.path.samestat(created, os.lstat(target)):
                        os.unlink(target)
            raise
    return False


@contextmanager
def open_atomic_output(
    path,
    mode="wb",
    *,
    exclusive=False,
    private_new=False,
    expected=None,
    sync=True,
    **kwargs,
):
    target = os.path.abspath(path) if exclusive else os.path.realpath(path)
    ensure_parent_dir(target)
    staged = os.path.join(os.path.dirname(target), f".ssu-{uuid4().hex}.tmp")
    existing_mode = None if exclusive else writable_file_mode(target)

    def opener(name, flags):
        permissions = 0o600 if private_new or existing_mode is not None else 0o666
        return os.open(name, flags, permissions)

    stream = open(staged, "xb" if "b" in mode else "x", opener=opener, **kwargs)
    try:
        with stream:
            yield stream
            if sync:
                stream.flush()
                os.fsync(stream.fileno())
        if exclusive:
            if _publish_exclusive_output(staged, target, opener, sync):
                staged = None
        else:
            if existing_mode is not None:
                os.chmod(staged, existing_mode)
            lock = (
                directory_lock(
                    os.path.join(os.path.dirname(target), ".siglus-update.lockdir"),
                    timeout=30,
                )
                if expected is not None
                else nullcontext()
            )
            with lock:
                if expected is not None:
                    with open_read(target) as current:
                        if current.read(len(expected) + 1) != expected:
                            raise OSError(f"file changed since it was read: {target}")
                os.replace(staged, target)
                staged = None
    finally:
        if staged is not None:
            with suppress(FileNotFoundError):
                os.unlink(staged)


def write_text(path: str, text: str, enc: str = "utf-8") -> None:
    ensure_parent_dir(path)
    with open(path, "w", encoding=enc, newline="\r\n") as f:
        f.write(text)


def write_unique_bytes(path: str, *chunks: bytes, sync=True) -> str:
    root, ext = os.path.splitext(path)
    index = 0
    while True:
        candidate = f"{root}.{index:d}{ext}" if index else path
        index += 1
        if os.path.lexists(candidate):
            continue
        try:
            with open_atomic_output(candidate, exclusive=True, sync=sync) as output:
                for chunk in chunks:
                    output.write(chunk)
        except FileExistsError:
            if not os.path.lexists(candidate):
                raise
        else:
            return candidate


def write_status(text: str) -> None:
    sys.stdout.write(str(text or "") + "\n")
    if sys.stdout.isatty():
        sys.stdout.flush()


def format_elapsed_seconds(seconds) -> str:
    return f"{float(seconds):.3f}s"


def new_disam_stats() -> dict:
    return {
        "ended_unexpectedly": 0,
        "disassembly_seconds": 0.0,
        "decompile_hints_seconds": 0.0,
        "decompile_seconds": 0.0,
    }


def add_elapsed_seconds(stats, key: str, seconds) -> None:
    stats[key] += max(0.0, seconds)


def write_disam_totals(stats) -> None:
    print(
        f"Total disassembly time: {format_elapsed_seconds(stats.get('disassembly_seconds', 0.0))}"
    )
    if float(stats.get("decompile_hints_seconds", 0.0) or 0.0) > 0.0:
        print(
            f"Total decompile hints time: {format_elapsed_seconds(stats.get('decompile_hints_seconds', 0.0))}"
        )
    if float(stats.get("decompile_seconds", 0.0) or 0.0) > 0.0:
        print(
            f"Total decompile time: {format_elapsed_seconds(stats.get('decompile_seconds', 0.0))}"
        )


def ensure_parent_dir(path: str) -> None:
    parent = os.path.dirname(path) or "."
    if not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)


def parse_i32_header(dat: bytes, fields, size: int) -> dict:
    if (not dat) or len(dat) < int(size or 0):
        return {}
    try:
        vals = struct.unpack_from("<" + "i" * len(fields), dat, 0)
    except Exception:
        return {}
    return {k: int(v) for k, v in zip(fields, vals)}


def read_scn_header(blob):
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < C.SCN_HDR_SIZE:
        return {}
    fields = C.SCN_HDR_FIELDS or []
    if len(fields) * 4 != C.SCN_HDR_SIZE:
        return {}
    return parse_i32_header(blob, fields, C.SCN_HDR_SIZE)


def read_scn_payload_header(blob, *, data_size=None) -> dict:
    header = parse_i32_header(blob, C.SCN_HDR_FIELDS, C.SCN_HDR_SIZE)
    if header.get("header_size") != C.SCN_HDR_SIZE:
        return {}
    if data_size is None:
        data_size = len(blob)
    count = header["str_index_cnt"]
    if (
        header["str_index_list_ofs"] != C.SCN_HDR_SIZE
        or count < 0
        or count != header["str_cnt"]
        or header["str_list_ofs"] != C.SCN_HDR_SIZE + count * I32_PAIR_STRUCT.size
        or header["scn_ofs"] < header["str_list_ofs"]
        or header["scn_size"] < 0
        or header["scn_ofs"] + header["scn_size"] > data_size
    ):
        return {}
    return header


def looks_like_siglus_dat(blob: bytes) -> bool:
    return bool(read_scn_payload_header(blob))


def read_siglus_pck_header(blob: bytes) -> dict:
    header = parse_i32_header(blob, C.PACK_HDR_FIELDS, C.PACK_HDR_SIZE)
    if header.get("header_size") != C.PACK_HDR_SIZE:
        return {}
    for field in (
        "scn_name_index_list_ofs",
        "scn_data_index_list_ofs",
        "scn_data_list_ofs",
    ):
        offset = header.get(field, 0)
        if offset < 0 or offset > len(blob):
            return {}
    return header


def looks_like_siglus_pck(blob: bytes) -> bool:
    return bool(read_siglus_pck_header(blob))


_KEY_PREFIXED_HEX = re.compile(r"0x([0-9a-fA-F]{2})", re.ASCII | re.IGNORECASE)
_KEY_HEX = re.compile(r"[0-9a-fA-F]{2}")
_KEY_DECIMAL = re.compile(rf"[{C.UNICODE_DECIMAL_RANGES}]{{1,3}}")
_KEY_WORD = re.compile(rf"[{C.UNICODE_WORD_RANGES}]+")


def parse_exe_el_key_text(text: str) -> bytes:
    text = str(text or "")
    prefixed = _KEY_PREFIXED_HEX.findall(text)
    if len(prefixed) >= 16:
        return bytes(int(token, 16) for token in prefixed[:16])
    words = _KEY_WORD.findall(text)
    hex_tokens = [token for token in words if _KEY_HEX.fullmatch(token)]
    if len(hex_tokens) >= 16:
        return bytes(int(token, 16) for token in hex_tokens[:16])
    decimal_tokens = [token for token in words if _KEY_DECIMAL.fullmatch(token)]
    if len(decimal_tokens) >= 16:
        return bytes(parse_integer(token) & 255 for token in decimal_tokens[:16])
    return b""


def read_exe_el_key(path: str) -> bytes:
    try:
        return decode_exe_el_key(read_bytes(path))
    except OSError:
        return b""


def decode_exe_el_key(data: bytes) -> bytes:
    if len(data) == 16:
        return bytes(data)
    try:
        text = decode_text_auto(data)[0]
    except UnicodeError:
        text = data.decode("utf-8", "ignore")
    return parse_exe_el_key_text(text)


def angou_to_exe_el(text: str) -> bytes:
    s = angou_first_line(text)
    if not s:
        return b""
    return exe_angou_element(s.encode("cp932", "ignore"))


def format_exe_el(el: bytes) -> str:
    b = bytes(el or b"")
    if len(b) != 16:
        return "<none>"
    return ", ".join(f"0x{x:02X}" for x in b)


def format_exe_el_source(src) -> str:
    if not isinstance(src, dict):
        return f"source=<direct> kind=bytes exe_el={format_exe_el(src or b'')}"
    parts = [
        f"source={src.get('label') or src.get('kind') or '<unknown>'}",
        f"kind={src.get('kind') or '<unknown>'}",
    ]
    if src.get("path"):
        parts.append(f"path={src.get('path')}")
    if src.get("inner"):
        parts.append(f"inner={src.get('inner')}")
    if src.get("angou"):
        parts.append(f"angou={src.get('angou')}")
    parts.append(f"exe_el={format_exe_el(src.get('exe_el') or b'')}")
    return " ".join(parts)


def consume_angou_option(argv):
    args, positional_args = split_end_of_options(argv)
    out = []
    value = ""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--angou":
            if i + 1 >= len(args):
                raise ValueError("--angou requires a value")
            if is_option_token(args[i + 1]):
                raise ValueError("--angou requires a value")
            if i + 2 != len(args):
                raise ValueError("--angou must be the final option")
            value = str(args[i + 1])
            if not value or ascii_lower(value) in ("angou=", "key="):
                raise ValueError("--angou requires a value")
            i += 2
            continue
        if str(a).startswith("--angou="):
            raise ValueError("--angou requires a separate value")
        out.append(a)
        i += 1
    if positional_args is not None:
        out.extend(("--", *positional_args))
    return out, value


def iter_directory_key_paths(directory, *, warn_key_errors=False):
    if not directory:
        return
    try:
        _, entries = read_directory(directory)
    except (FileNotFoundError, NotADirectoryError):
        return
    hits = []
    others = []
    for entry in entries:
        name = windows_filename_key(entry.name)
        if not (name.startswith("scene") and name.endswith(".pck")):
            continue
        try:
            if not entry.is_file():
                continue
        except OSError as exc:
            if not warn_key_errors:
                raise
            sys.stderr.write(f"warning: {exc}\n")
            continue
        path = _safe_abspath(entry.path)
        if name == "scene.pck":
            hits.append(path)
        else:
            others.append(path)
    hits.sort(
        key=lambda p: (
            0 if os.path.basename(p) == "Scene.pck" else 1,
            windows_filename_key(os.path.basename(p)),
            os.path.basename(p),
        )
    )
    others.sort(
        key=lambda p: (
            len(os.path.basename(p)),
            windows_filename_key(os.path.basename(p)),
            os.path.basename(p),
        )
    )
    paths = validate_input_paths(hits + others, warn_only=True)
    selected = {}
    for path in paths:
        selected.setdefault(windows_filename_key(path), path)
    for path in selected.values():
        yield "pck", path
    for kind, finder in (
        ("angou_dat", partial(find_angou_dat, warn_key_errors=warn_key_errors)),
        ("key_txt", partial(find_named_path, target_name=KEY_TXT_NAME)),
        ("siglusengine_exe", find_siglus_engine_exes),
    ):
        try:
            found = finder(directory)
        except OSError as exc:
            if not warn_key_errors:
                raise
            sys.stderr.write(f"warning: {exc}\n")
            continue
        for path in [found] if isinstance(found, str) else found:
            if path:
                yield kind, path


def iter_exe_el_sources(
    explicit_angou: str = "",
    input_path: str = "",
    base_dir: str = "",
    input_blob: bytes = b"",
    input_source_entries=None,
    read_paths=None,
    *,
    selected_inputs=(),
    warn_key_errors=False,
):
    seen = set()

    def record_read(path):
        if read_paths is not None and path:
            read_paths.add(path)

    def add(el, kind, path="", label="", angou=""):
        if not el or len(el) != 16:
            return None
        b = bytes(el)
        if b in seen:
            return None
        seen.add(b)
        return {
            "exe_el": b,
            "kind": str(kind or ""),
            "path": str(path or ""),
            "label": str(label or kind or ""),
            "angou": str(angou or ""),
        }

    def add_angou_text(text, kind, path="", label=""):
        s = angou_first_line(text)
        return add(angou_to_exe_el(s), kind, path=path, label=label, angou=s)

    def add_pck(path, label, blob=b"", source_entries=None):
        record_read(path)
        try:
            data = bytes(blob) if blob else read_bytes(path)
        except Exception:
            return []
        if not data:
            return []
        cf = windows_filename_key(os.path.basename(str(path or "")))
        if (not cf.endswith(".pck")) and (not looks_like_siglus_pck(data)):
            return []
        try:
            from . import pck as _pck

            items = list(_pck.iter_pck_key_items(data, source_entries=source_entries))
        except Exception:
            return []
        out = []
        for name, raw, is_angou in items:
            if not is_angou:
                src = add(decode_exe_el_key(raw), "pck_key_txt", path=path, label=label)
            else:
                try:
                    text = decode_angou_first_line(raw)
                except UnicodeError:
                    continue
                src = add_angou_text(text, "pck_angou", path=path, label=label)
            if src:
                src["inner"] = name
                out.append(src)
        return out

    def add_file(path):
        record_read(path)
        bn = os.path.basename(str(path or ""))
        cf = windows_filename_key(bn)
        out = []
        if cf.endswith(".pck"):
            out.extend(add_pck(path, "explicit_file"))
            return out
        try:
            data = read_bytes(path)
        except Exception:
            data = b""
        if data and looks_like_siglus_pck(data):
            out.extend(add_pck(path, "explicit_file", blob=data))
            return out
        if is_named_filename(bn, ANGOU_DAT_NAME):
            src = add_angou_text(
                read_angou_first_line(path),
                "angou_dat",
                path=path,
                label="explicit_file",
            )
            if src:
                out.append(src)
            return out
        if is_named_filename(bn, KEY_TXT_NAME):
            src = add(
                read_exe_el_key(path), "key_txt", path=path, label="explicit_file"
            )
            if src:
                out.append(src)
            return out
        if cf.startswith("siglusengine") and cf.endswith(".exe"):
            src = add(
                read_siglus_engine_exe_el(path),
                "siglusengine_exe",
                path=path,
                label="explicit_file",
            )
            if src:
                out.append(src)
        return out

    def add_dir(path, label, *, explicit_source=False):
        out = []
        try:
            for kind, source_path in iter_directory_key_paths(
                path, warn_key_errors=warn_key_errors
            ):
                if kind == "pck":
                    out.extend(add_pck(source_path, label))
                    continue
                record_read(source_path)
                if kind == "angou_dat":
                    src = add_angou_text(
                        read_angou_first_line(source_path),
                        kind,
                        path=source_path,
                        label=label,
                    )
                else:
                    key = (
                        read_exe_el_key(source_path)
                        if kind == "key_txt"
                        else read_siglus_engine_exe_el(source_path)
                    )
                    src = add(key, kind, path=source_path, label=label)
                if src:
                    out.append(src)
        except OSError as exc:
            if not warn_key_errors or (explicit_source and not out):
                raise
            sys.stderr.write(f"warning: {exc}\n")
        return out

    def add_dir_with_parent(path):
        out = []
        if not path:
            return out
        try:
            ap = resolve_read_path(path, kind="dir")
        except (FileNotFoundError, NotADirectoryError):
            return out
        except OSError as exc:
            if not warn_key_errors:
                raise
            sys.stderr.write(f"warning: {exc}\n")
            ap = path
        else:
            out.extend(add_dir(ap, "current_dir"))
        parent = os.path.dirname(ap)
        if parent and parent != ap:
            out.extend(add_dir(parent, "parent_dir"))
        return out

    stop_parent_after_explicit_path = False
    if explicit_angou:
        try:
            literal = str(explicit_angou).lstrip(C.UNICODE_WHITESPACE)
            low = ascii_lower(literal)
            if low.startswith("key="):
                src = add(
                    parse_exe_el_key_text(literal.split("=", 1)[1]),
                    "key_literal",
                    label="explicit",
                )
                if not src:
                    raise ValueError("invalid --angou key value")
                yield src
            elif low.startswith("angou="):
                src = add_angou_text(
                    literal.split("=", 1)[1],
                    "angou_literal",
                    label="explicit",
                )
                if not src:
                    raise ValueError("invalid --angou angou value")
                yield src
            else:
                try:
                    p = resolve_read_path(explicit_angou)
                except (FileNotFoundError, NotADirectoryError):
                    raise ValueError(
                        f"not found: {explicit_angou}; use angou=... for literal angou text"
                    )
                if os.path.isdir(p):
                    found = add_dir(p, "explicit_dir", explicit_source=True)
                else:
                    validate_input_paths((*selected_inputs, p), allow_same_file=True)
                    found = add_file(p)
                if not found:
                    raise ValueError(
                        f"could not derive exe_el from --angou: {explicit_angou}"
                    )
                stop_parent_after_explicit_path = True
                yield from found
        except (OSError, ValueError) as exc:
            if not warn_key_errors or isinstance(exc, FilenameCaseCollisionError):
                raise
            sys.stderr.write(f"warning: {exc}\n")
    ip = str(input_path or "")
    if ip:
        try:
            ip = resolve_read_path(ip)
        except (FileNotFoundError, NotADirectoryError):
            pass
        else:
            if os.path.isfile(ip):
                for src in add_pck(
                    ip,
                    "input_pck",
                    blob=input_blob,
                    source_entries=input_source_entries,
                ):
                    yield src
    if base_dir:
        scan_base = os.path.abspath(base_dir)
    elif ip:
        scan_base = (
            os.path.abspath(ip)
            if os.path.isdir(ip)
            else os.path.dirname(os.path.abspath(ip))
        )
    else:
        scan_base = ""
    if scan_base:
        if stop_parent_after_explicit_path:
            for src in add_dir(scan_base, "current_dir"):
                yield src
        else:
            for src in add_dir_with_parent(scan_base):
                yield src


def scene_script_id(text: str) -> int | None:
    prefix = _SCENE_SCRIPT_ID_PREFIX
    if not text.startswith(prefix):
        return None
    digits = text[len(prefix) : len(prefix) + 4]
    if len(digits) != 4 or not digits.isascii() or not digits.isdigit():
        return None
    return int(digits)


def format_scene_name(file_path, ctx):
    name = os.path.basename(str(file_path or ""))
    ssid_map = ctx.get("scn_ssid_map", {})
    key = ascii_lower(name)
    if key not in ssid_map:
        return name
    ssid = ssid_map[key]
    tag = "----" if ssid is None else f"{ssid:04d}"
    return f"{tag} {name}"


def log_stage(stage, file_path, ctx):
    name = format_scene_name(file_path, ctx) if file_path else ""
    print(f"{stage}: {name}")


def record_stage_time(ctx, stage, elapsed):
    timings = ctx.setdefault("stats", {}).setdefault("stage_time", {})
    timings[stage] = timings.get(stage, 0.0) + elapsed


def set_stage_time(ctx, stage, elapsed):
    ctx.setdefault("stats", {}).setdefault("stage_time", {})[stage] = elapsed


def eprint(msg: str, errors: str = "backslashreplace") -> None:
    try:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()
    except Exception:
        try:
            sys.stderr.buffer.write((msg + "\n").encode("utf-8", errors=errors))
            sys.stderr.flush()
        except Exception:
            pass


_U32_LE = struct.Struct("<I")
_I32_LE = struct.Struct("<i")
_I32_PAIR_LE = struct.Struct("<ii")


def _read_struct_le(st: struct.Struct, buf, off, *, strict: bool, default):
    try:
        off_i = int(off)
    except Exception as exc:
        if strict:
            raise ValueError(f"invalid offset: {off!r}") from exc
        return False, default, off
    if off_i < 0:
        if strict:
            raise ValueError(f"negative offset: {off_i}")
        return False, default, off_i
    try:
        return True, st.unpack_from(buf, off_i)[0], off_i
    except Exception as exc:
        if strict:
            try:
                blen = len(buf)
            except Exception:
                blen = "???"
            raise ValueError(
                f"buffer too small for {st.size} bytes at offset {off_i} (len={blen})"
            ) from exc
        return False, default, off_i


def read_u32_le(buf, off, *, strict: bool = False, default=None):
    _ok, v, _ = _read_struct_le(_U32_LE, buf, off, strict=strict, default=default)
    return v


def read_i32_le(buf, off, *, strict: bool = False, default=None):
    _ok, v, _ = _read_struct_le(_I32_LE, buf, off, strict=strict, default=default)
    return v


def read_i32_le_advancing(buf, off):
    ok, v, off_i = _read_struct_le(_I32_LE, buf, off, strict=False, default=None)
    return v, (off_i + 4 if ok else off_i)


def write_i32_le(out: bytearray, v) -> None:
    out.extend(_I32_LE.pack(int(v)))


def write_i32_le_array(out: bytearray, arr) -> None:
    for v in arr or []:
        write_i32_le(out, v)


def pack_i32_pairs(pairs) -> bytes:
    out = bytearray()
    for a, b in pairs or []:
        out.extend(_I32_PAIR_LE.pack(int(a), int(b)))
    return bytes(out)


def read_u32_le_from_file(f):
    b = f.read(4)
    if len(b) != 4:
        raise EOFError("Unexpected EOF while reading u32")
    return read_u32_le(b, 0, strict=True)


def hx(x):
    try:
        v = int(x)
    except Exception:
        return "-"
    if v < 0:
        return "-"
    if v <= 0xFFFFFFFF:
        return f"0x{v:08X}"
    return f"0x{v:X}"


def append_diff(diffs, k, x, y):
    if x != y:
        diffs.append(diff_kv(k, x, y))


def print_limited_diffs(diffs, title: str, identical_message: str):
    if not diffs:
        print(identical_message)
        return 0
    print(title)
    for d in diffs[:5000]:
        print(d)
    if len(diffs) > 5000:
        print(f"... ({len(diffs) - 5000:d} diffs omitted)")
    return 0


def parse_gei_disam_args(argv, *, allow_gei_disam: bool = True):
    args = list(argv or [])
    gei = False
    disam = False
    decompile = False
    if "--gei" in args:
        args = [arg for arg in args if arg != "--gei"]
        gei = True
    if "--disam" in args:
        args = [arg for arg in args if arg != "--disam"]
        disam = True
    if "--decompile" in args:
        args = [arg for arg in args if arg != "--decompile"]
        decompile = True
    if gei and (disam or decompile) and not allow_gei_disam:
        if decompile:
            raise ValueError("--decompile is not supported with --gei")
        raise ValueError("--disam is not supported with --gei")
    return args, gei, disam, decompile


def dn(name, width=None):
    s = str(name or "")
    try:
        w = int(width) if width is not None else int(C.NAME_W)
    except Exception:
        w = int(C.NAME_W)
    if len(s) <= w:
        return s
    if w <= 0:
        return ""
    if w == 1:
        return "."
    if w <= 3:
        return s[: w - 1] + "."
    return s[: w - 3] + "..."


def fmt_ts(ts):

    try:
        lt = time.localtime(float(ts))
    except Exception:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S", lt)


def content_digest(data):
    return hashlib.sha256(data).hexdigest()


def content_digest_file(path):
    with open_read(path, buffering=0) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_sections(
    blob, header_fields, header_size, header_size_validator=None, *, collect=True
):
    n = len(blob)
    vals = struct.unpack_from("<" + "i" * len(header_fields), blob, 0)
    h = {k: int(v) for k, v in zip(header_fields, vals)}
    hs = h.get("header_size", header_size)
    if header_size_validator is not None:
        hs = header_size_validator(hs, n, header_size)
    used = []
    secs = []

    def sec(a, b, sym, name):
        if not collect:
            return
        a = max(0, min(int(a), n))
        b = max(0, min(int(b), n))
        if b > a:
            secs.append((a, b, sym, name))
            used.append((a, b))

    def sec_fixed(ofs, cnt, esz, sym, name):
        if cnt <= 0:
            return
        sec(ofs, ofs + cnt * esz, sym, name)

    return h, hs, used, secs, sec, sec_fixed


def iter_files_by_ext(
    root: str,
    extensions,
    recursive: bool = True,
):
    ext_set = {windows_filename_key(ext) for ext in extensions}
    out = []

    try:
        root = resolve_read_path(root)
    except (FileNotFoundError, NotADirectoryError):
        return []
    if os.path.isfile(root):
        if windows_filename_key(os.path.splitext(root)[1]) in ext_set:
            return [root]
        return []
    if not recursive:
        _, entries = read_directory(root)
        for entry in entries:
            if not entry.is_file():
                continue
            name = entry.name
            if windows_filename_key(os.path.splitext(name)[1]) not in ext_set:
                continue
            path = entry.path
            out.append(path)
        return sorted(validate_input_paths(out))
    for dirpath, _dirs, filenames in walk_read_directory(root):
        for name in filenames:
            if windows_filename_key(os.path.splitext(name)[1]) not in ext_set:
                continue
            path = os.path.join(dirpath, name)
            out.append(path)
    return sorted(validate_input_paths(out))


I32_STRUCT = _I32_LE
I32_PAIR_STRUCT = _I32_PAIR_LE


def read_struct_list(dat, ofs, cnt, st: struct.Struct):
    try:
        ofs = int(ofs)
        cnt = int(cnt)
    except Exception:
        return []
    if ofs < 0 or cnt <= 0:
        return []
    need = cnt * st.size
    if ofs + need > len(dat):
        return []
    if st is I32_STRUCT:
        return [t[0] for t in st.iter_unpack(memoryview(dat)[ofs : ofs + need])]
    return list(st.iter_unpack(memoryview(dat)[ofs : ofs + need]))


def max_pair_end(pairs):
    m = 0
    for a, b in pairs or []:
        if a >= 0 and b > 0:
            end = a + b
            if end > m:
                m = end
    return m


def decode_utf16le_strings(
    dat,
    idx_pairs,
    blob_ofs,
    blob_end,
    *,
    errors: str = "replace",
    strip_null: bool = True,
    on_error: str = "skip",
    allow_empty_blob: bool = False,
    strict_blob_end: bool = False,
):
    out = []
    if not idx_pairs:
        return out
    try:
        blob_ofs = int(blob_ofs)
        blob_end = int(blob_end)
    except Exception:
        return out
    if blob_ofs < 0:
        return out
    if blob_ofs > len(dat):
        return out
    if blob_end < blob_ofs or ((not allow_empty_blob) and blob_end <= blob_ofs):
        return out
    if strict_blob_end and blob_end > len(dat):
        return out
    blob_end = min(blob_end, len(dat))

    def _handle_error():
        if on_error == "append_default":
            out.append("")

    for o, ln in idx_pairs:
        if o < 0 or ln <= 0:
            _handle_error()
            continue
        a = blob_ofs + o * 2
        b = a + ln * 2
        if b > blob_end:
            _handle_error()
            continue
        s = dat[a:b].decode("utf-16le", errors=errors)
        if strip_null and s:
            s = s.replace("\x00", "")
        out.append(s)
    return out


def read_scn_metadata(blob, header, *, allow_empty_name_blob: bool = False):
    h = header
    out = {
        "label_list": read_struct_list(
            blob, h.get("label_list_ofs", 0), h.get("label_cnt", 0), I32_STRUCT
        ),
        "z_label_list": read_struct_list(
            blob, h.get("z_label_list_ofs", 0), h.get("z_label_cnt", 0), I32_STRUCT
        ),
        "cmd_label_list": read_struct_list(
            blob,
            h.get("cmd_label_list_ofs", 0),
            h.get("cmd_label_cnt", 0),
            I32_PAIR_STRUCT,
        ),
        "scn_prop_list": read_struct_list(
            blob,
            h.get("scn_prop_list_ofs", 0),
            h.get("scn_prop_cnt", 0),
            I32_PAIR_STRUCT,
        ),
        "scn_cmd_list": read_struct_list(
            blob, h.get("scn_cmd_list_ofs", 0), h.get("scn_cmd_cnt", 0), I32_STRUCT
        ),
        "namae_list": read_struct_list(
            blob, h.get("namae_list_ofs", 0), h.get("namae_cnt", 0), I32_STRUCT
        ),
        "read_flag_list": read_struct_list(
            blob,
            h.get("read_flag_list_ofs", 0),
            h.get("read_flag_cnt", 0),
            I32_STRUCT,
        ),
    }
    for name in ("scn_prop_name", "scn_cmd_name", "call_prop_name"):
        indices = read_struct_list(
            blob,
            h.get(f"{name}_index_list_ofs", 0),
            h.get(f"{name}_index_cnt", 0),
            I32_PAIR_STRUCT,
        )
        blob_ofs = h.get(f"{name}_list_ofs", 0)
        blob_end = int(blob_ofs or 0) + max_pair_end(indices) * 2
        out[f"{name}_index_list"] = indices
        out[f"{name}_blob_end"] = blob_end
        out[f"{name}_list"] = (
            decode_utf16le_strings(
                blob,
                indices,
                blob_ofs,
                blob_end,
                allow_empty_blob=allow_empty_name_blob,
            )
            if indices
            else []
        )
    return out


def _merge_ranges(ranges):
    if not ranges:
        return []
    rr = [(int(a), int(b)) for a, b in ranges if b > a]
    rr.sort()
    out = []
    a, b = rr[0]
    for x, y in rr[1:]:
        if x <= b:
            b = max(b, y)
        else:
            out.append((a, b))
            a, b = x, y
    out.append((a, b))
    return out


def add_gap_sections(secs, used, total):
    used = _merge_ranges(used or [])
    prev = 0
    for a, b in used:
        if prev < a:
            secs.append((prev, a, "G", "gap/unknown"))
        prev = max(prev, b)
    if prev < total:
        secs.append((prev, total, "G", "gap/unknown"))


def print_sections(secs, total, section_ids=None):
    secs = [s for s in (secs or []) if s[1] > s[0]]
    w = int(C.NAME_W)
    section_ids = section_ids or {}

    def _section_id(name):
        key = str(name)
        exact = ("exact", key)
        if exact in section_ids:
            return section_ids[exact]
        return section_ids.get(("filename", windows_filename_key(key)))

    if section_ids:

        def _sort_key(t):
            sid = _section_id(t[3])
            if sid is None:
                return (0, t[0], -t[1], t[2], t[3])
            return (1, int(sid), windows_filename_key(t[3]), t[0])

        secs.sort(key=_sort_key)
    else:
        secs.sort(key=lambda t: (t[0], -t[1], t[2], t[3]))
    print("==== Structure (ranges) ====")
    if section_ids:
        print(
            "%3s  %-10s  %-10s  %10s  %-4s  %-*s"
            % ("SYM", "START", "LAST", "SIZE", "ID", w, "NAME")
        )
        print(
            f"{'-' * 3:3s}  {'-' * 10:<10s}  {'-' * 10:<10s}  {'-' * 10:10s}  {'-' * 4:<4s}  {'-' * w}"
        )
        for a, b, sym, name in secs:
            sid = _section_id(name)
            sid_text = "%04d" % int(sid) if sid is not None else "-"
            print(
                "%3s  %-10s  %-10s  %10d  %-4s  %-*s"
                % (sym, hx(a), hx(b - 1), b - a, sid_text, w, dn(name, w))
            )
    else:
        print(
            "%3s  %-10s  %-10s  %10s  %-*s"
            % ("SYM", "START", "LAST", "SIZE", w, "NAME")
        )
        print(
            f"{'-' * 3:3s}  {'-' * 10:<10s}  {'-' * 10:<10s}  {'-' * 10:10s}  {'-' * w}"
        )
        for a, b, sym, name in secs:
            print(
                "%3s  %-10s  %-10s  %10d  %-*s"
                % (sym, hx(a), hx(b - 1), b - a, w, dn(name, w))
            )
    used = _merge_ranges([(a, b) for a, b, _, nm in secs if nm != "gap/unknown"])
    cov = sum(b - a for a, b in used)
    un = total - cov
    pct = (un / total * 100.0) if total else 0.0
    print()
    print(f"coverage: {cov:d}/{total:d} bytes  unused: {un:d} ({pct:.2f}%)")


def hint_help(out=None) -> None:
    msg = f"hint: run '{command_name()} --help' for command help"
    if out is None:
        eprint(msg)
        return
    try:
        out.write(msg + "\n")
    except Exception:
        eprint(msg)


def fmt_kv(k: str, v) -> str:
    return f"{k}: {v}"


def exe_angou_element(angou_bytes: bytes) -> bytes:
    r = bytearray(C.EXE_ORG)
    n = len(angou_bytes)
    m = len(r)
    cnt = m if n < m else n
    a = b = 0
    for _ in range(cnt):
        r[b] ^= angou_bytes[a]
        a += 1
        b += 1
        if a == n:
            a = 0
        if b == m:
            b = 0
    return bytes(r)


def diff_kv(k, a, b):
    return f"{k}: {format_value(a)} -> {format_value(b)}"


def build_source_angou_layout(smd5_code, lzsz):
    sa = C.SOURCE_ANGOU
    mask_code = sa["mask_code"]
    mw = (
        read_u32_le(smd5_code, int(sa["mask_w_md5_i"]), default=0)
        % int(sa["mask_w_sur"])
    ) + int(sa["mask_w_add"])
    mh = (
        read_u32_le(smd5_code, int(sa["mask_h_md5_i"]), default=0)
        % int(sa["mask_h_sur"])
    ) + int(sa["mask_h_add"])
    mask = bytearray(mw * mh)
    ind = sa["mask_index"]
    mi = sa["mask_md5_index"]
    mask_len = len(mask_code)
    for i in range(len(mask)):
        mask[i] = mask_code[ind % mask_len] ^ smd5_code[(mi % 16) * 4]
        ind += 1
        mi = (mi + 1) % 16
    mapw = (
        read_u32_le(smd5_code, int(sa["map_w_md5_i"]), default=0) % int(sa["map_w_sur"])
    ) + int(sa["map_w_add"])
    bh = (int(lzsz) + 1) // 2
    dh = (bh + 3) // 4
    maph = (dh + (mapw - 1)) // mapw
    return mw, mh, mask, mapw, maph, mapw * maph * 4, bh


def iter_named_command_args(info, args, named_ids):
    pos_cnt = len(args) - len(named_ids)
    if not named_ids or pos_cnt < 0:
        return
    arg_map = info.get("arg_map") or {}
    named_list = (arg_map.get(-1) or {}).get("arg_list") or []
    name_by_id = {item["id"]: item["name"] for item in named_list if item.get("name")}
    if not name_by_id:
        return
    for value, nid in zip(args[pos_cnt:], reversed(named_ids)):
        yield name_by_id.get(nid), value


def parse_mode_flag(argv, flags):
    option_args, positional_args = split_end_of_options(argv)
    found = [f for f in flags if f in option_args]
    if len(found) != 1:
        eprint("error: choose exactly one of " + ", ".join(flags))
        hint_help()
        return None, argv
    flag = found[0]
    mode = flag[2:]
    args = [a for a in option_args if a not in flags]
    if positional_args is not None:
        args.extend(("--", *positional_args))
    return mode, args


def missing_input_file(path: str) -> bool:
    try:
        resolve_read_path(path, kind="file")
    except (FileNotFoundError, NotADirectoryError):
        eprint(f"input not found: {path}")
        return True
    return False


def parse_main_argv(argv, help_fn, flags=("--x", "--a", "--c")):
    args = list(argv)
    if not args:
        help_fn()
        return None, args, 2
    mode, args = parse_mode_flag(args, flags=flags)
    if mode is None:
        return None, args, 2
    return mode, args, None


def prepare_batch_paths(
    argv, help_fn, error_message: str, *, create_output: bool = True
):
    if len(argv) != 2:
        eprint(error_message)
        help_fn()
        return None, None, None, 2
    inp, out_root = argv
    try:
        inp = resolve_read_path(inp)
    except (FileNotFoundError, NotADirectoryError):
        eprint(f"input not found: {inp}")
        return None, None, None, 1
    src_is_dir = os.path.isdir(inp)
    if not src_is_dir and missing_input_file(inp):
        return None, None, None, 1
    if create_output:
        os.makedirs(out_root, exist_ok=True)
    return inp, out_root, src_is_dir, None


def collect_batch_files(
    inp,
    src_is_dir,
    extensions,
    empty_message: str,
    *,
    sort_key=None,
):
    files = iter_files_by_ext(inp, extensions) if src_is_dir else [inp]
    if sort_key is not None and src_is_dir:
        files = sorted(files, key=sort_key)
    if not files:
        eprint(empty_message)
        return [], 1
    return files, None


def run_batch(items, process_fn, item_name_fn=None):
    total = len(items)
    wrote = failed = 0
    for idx, item in enumerate(items, 1):
        label = item_name_fn(item) if item_name_fn is not None else item
        eprint(f"[{idx}/{total}] processing: {label}")
        try:
            n, out_label = process_fn(item)
            wrote += n
            action = "wrote" if n else "kept"
            eprint(f"[{idx}/{total}] done: {action} {out_label}")
        except Exception as exc:
            failed += 1
            eprint(f"[{idx}/{total}] failed: {label}\t{exc}")
    eprint(f"done total={total} wrote={wrote} failed={failed}")
    return 0 if failed == 0 else 1
