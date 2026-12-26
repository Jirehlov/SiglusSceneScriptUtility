from functools import lru_cache
from itertools import islice
import os
import re
import struct
import math
import zlib

import siglus_ssu as _runtime
from . import const as C


try:
    from . import native_accel
except (ImportError, OSError):
    native_accel = None

_USE_NATIVE = native_accel is not None


def is_native_available() -> bool:
    return _USE_NATIVE and not _runtime._LEGACY_FULL


def read_sources_native(paths):
    if not is_native_available():
        return None
    try:
        return native_accel.read_compile_sources(paths, min(8, os.cpu_count() or 1))
    except OSError:
        return None


def compile_project_native(config, *, check=False):
    try:
        if check:
            return native_accel.compile_project(config, check=True)
        return native_accel.compile_project(config)
    except Exception as exc:
        return {
            "handled": False,
            "fallback_kind": "error",
            "reason": str(exc),
        }


def _native_compile_constants_config():
    from .common import system_element_definitions

    system_elements = []
    selection_command_codes = []
    seen = set()
    for parent, element in system_element_definitions():
        key = parent, element["name"]
        if key in seen:
            continue
        seen.add(key)
        arg_map = []
        for list_id, arg_list in sorted(
            (element.get("arg_map") or {}).items(), key=lambda item: int(item[0])
        ):
            args_snapshot = []
            for index, arg in enumerate(arg_list["arg_list"]):
                args_snapshot.append(
                    {
                        "id": int(arg.get("id", index)),
                        "name": str(arg.get("name", "") or ""),
                        "form": str(arg.get("form", C.FM_INT) or C.FM_INT),
                        "def_int": int(arg.get("def_int", 0) or 0),
                        "def_exist": bool(arg.get("def_exist", False)),
                        "preserve_int_reference": bool(
                            arg.get("preserve_int_reference", False)
                        ),
                    }
                )
            arg_map.append({"id": int(list_id), "args": args_snapshot})
        element_code = int(element.get("code", 0) or 0)
        system_elements.append(
            {
                "parent": str(parent),
                "kind": int(element.get("type", C.ET_PROPERTY) or 0),
                "code": element_code,
                "name": str(element.get("name", "") or ""),
                "form": str(element.get("form", C.FM_INT) or C.FM_INT),
                "arg_map": arg_map,
                "origin": str(element.get("origin", "sys") or "sys"),
            }
        )
        if C.is_global_sel_command(parent, element_code):
            selection_command_codes.append(
                [int(C._FORM_CODE.get(parent, 0) or 0), element_code]
            )
    return {
        "form_code": C._FORM_CODE,
        "form_names": {
            name: str(getattr(C, name))
            for name in (
                "FM___ARGSREF",
                "FM___ARGS",
                "FM_LIST",
                "FM_VOID",
                "FM_INT",
                "FM_INTLIST",
                "FM_INTLISTREF",
                "FM_INTREF",
                "FM_LABEL",
                "FM_CALL",
                "FM_SCENE",
                "FM_GLOBAL",
                "FM_STR",
                "FM_STRLIST",
                "FM_STRLISTREF",
                "FM_STRREF",
            )
        },
        "la_type": C.LA_T,
        "op_code": {
            name: int(getattr(C, name)) for name in dir(C) if name.startswith("OP_")
        },
        "cd_code": {
            name: int(getattr(C, name)) for name in dir(C) if name.startswith("CD_")
        },
        "element_code": {
            "ELM_ARRAY": C.ELM_ARRAY,
            "ELM_GLOBAL_CUR_CALL": C.ELM_GLOBAL_CUR_CALL,
            "ELM_GLOBAL_MSG_BLOCK": C.ELM_GLOBAL_MSG_BLOCK,
            "ELM_OWNER_CALL_PROP": C.ELM_OWNER_CALL_PROP,
            "ELM_OWNER_USER_CMD": C.ELM_OWNER_USER_CMD,
            "ELM_OWNER_USER_PROP": C.ELM_OWNER_USER_PROP,
        },
        "element_type": {
            "ET_COMMAND": C.ET_COMMAND,
            "ET_PROPERTY": C.ET_PROPERTY,
        },
        "system_elements": system_elements,
        "scn_header_fields": list(C.SCN_HDR_FIELDS),
        "scn_header_size": int(C.SCN_HDR_SIZE),
        "pack_header_fields": list(C.PACK_HDR_FIELDS),
        "pack_header_size": int(C.PACK_HDR_SIZE),
        "z_label_count": int(C.TNM_Z_LABEL_CNT),
        "z_label_digits": C.Z_LABEL_DIGITS,
        "logical_and_precedence": C.LOGICAL_AND_PRECEDENCE,
        "unary_precedence": C.SA_PRI_MAX,
        "easy_angou_code": bytes(C.EASY_ANGOU_CODE),
        "gameexe_dat_angou_code": bytes(C.GAMEEXE_DAT_ANGOU_CODE),
        "exe_angou_a_idx": [int(x) for x in C.EXE_ANGOU_A_IDX],
        "exe_angou_b_idx": [int(x) for x in C.EXE_ANGOU_B_IDX],
        "source_angou": C.SOURCE_ANGOU,
        "message_block_command_codes": [
            [int(parent), int(code)] for parent, code in C.MESSAGE_BLOCK_COMMAND_CODES
        ],
        "read_flag_command_codes": [
            [int(parent), int(code)] for parent, code in C.READ_FLAG_COMMAND_CODES
        ],
        "selection_command_codes": selection_command_codes,
        "selection_block": C.SELECTION_BLOCK,
        "allow_property_out_of_command": C.ALLOW_PROPERTY_OUT_OF_COMMAND,
        "allow_empty_global_property": C.ALLOW_EMPTY_GLOBAL_PROPERTY,
        "lowercase_inc_strings": C.LOWERCASE_INC_STRINGS,
        "early_bytecode": C.EARLY_BYTECODE,
        "scene_string_xor_multiplier": _runtime._SCENE_STRING_XOR_MULTIPLIER,
    }


@lru_cache(maxsize=4)
def _disam_native_config_cached(profile, _scene_string_xor_multiplier):
    from .common import scn_expression_tables

    names = (
        *C.SCN_OP_NAMES,
        "ALLOW_EMPTY_GLOBAL_PROPERTY",
        "EARLY_BYTECODE",
        "ELM_ARRAY",
        "ELM_GLOBAL_MSG_BLOCK",
        "ELM_OWNER_CALL_PROP",
        "ELM_OWNER_USER_CMD",
        "ELM_OWNER_USER_PROP",
        "ET_COMMAND",
        "ET_PROPERTY",
        "FM_CALL",
        "FM_GLOBAL",
        "FM_INT",
        "FM_INTLIST",
        "FM_INTLISTREF",
        "FM_INTREF",
        "FM_LABEL",
        "FM_LIST",
        "FM_STR",
        "FM_STRLIST",
        "FM_STRLISTREF",
        "FM_STRREF",
        "FM_VOID",
        "FM___ARGS",
        "FM___ARGSREF",
        "NAMED_INT_REFERENCE_ARGUMENTS",
        "OP_MULTIPLE",
        "OP_PLUS",
        "READ_FLAG_COMMAND_CODES",
        "_FORM_CODE",
    )
    constants = {name: getattr(C, name) for name in names}
    return native_accel.disam_config(
        {
            "constants": constants,
            "tables": scn_expression_tables(profile),
            "compiler": _native_compile_constants_config(),
            "source_character_classes": (
                [ord(ch) for ch in C.UNICODE_WHITESPACE],
                [
                    (ord(first), ord(last or first))
                    for first, last in re.findall(
                        r"(.)(?:-(.))?", C.UNICODE_WORD_RANGES
                    )
                ],
            ),
        }
    )


def _disam_native_config():
    return _disam_native_config_cached(
        C.CONST_PROFILE, _runtime._SCENE_STRING_XOR_MULTIPLIER
    )


def disassemble_scn_bytes_native(
    parameters, annotation_budget, parse_status, meta=None
):
    if not is_native_available():
        return None
    native_parameters = {**parameters, "annotation_budget": annotation_budget}
    if meta is not None:
        native_parameters["decompile_meta"] = {
            key: meta[key]
            for key in (
                "scn_prop_defs",
                "scn_cmd_list",
                "scn_cmd_names",
                "cmd_label_list",
                "read_flag_list",
            )
        }
    result = native_accel.disassemble_scn_bytes(
        _disam_native_config(), native_parameters
    )
    parse_status.update(result["status"])
    return result["result"]


def complete_payload_trace_native(trace, meta, pack_context, str_list):
    if not is_native_available():
        return None
    return native_accel.complete_payload_trace(
        _disam_native_config(), trace, meta, pack_context, str_list
    )


def decode_payload_strings_native(blob, indices, blob_ofs, blob_end):
    if not is_native_available():
        return None
    return native_accel.decode_payload_strings(
        blob, indices, blob_ofs, blob_end, _runtime._SCENE_STRING_XOR_MULTIPLIER
    )


def compare_payload_traces_native(left, right):
    if not is_native_available():
        return None
    return native_accel.compare_payload_traces(left, right)


def _lzss_matches(src, window_size, max_match_len):
    src_cnt = len(src)
    root = window_size
    unused = window_size + 1
    parent = [unused] * (window_size + 2)
    sml = [unused] * (window_size + 2)
    big = [unused] * (window_size + 2)
    parent[0] = root
    parent[root] = 0
    big[root] = 0
    heads = [src[0]] * window_size
    offsets = [0] * window_size
    src_index = 0
    window_top = 0
    match_size = 0
    match_target = 0
    while src_index < src_cnt:
        yield src_index, match_size, window_top, match_target
        replace_cnt = match_size or 1
        for step in range(replace_cnt):
            src_index += 1
            window_top = (window_top + 1) % window_size
            node_parent = parent[window_top]
            if node_parent != unused:
                if big[window_top] == unused:
                    following = sml[window_top]
                elif sml[window_top] == unused:
                    following = big[window_top]
                else:
                    predecessor = sml[window_top]
                    while big[predecessor] != unused:
                        predecessor = big[predecessor]
                    predecessor_parent = parent[predecessor]
                    following = sml[predecessor]
                    parent[following] = predecessor_parent
                    if big[predecessor_parent] == predecessor:
                        big[predecessor_parent] = following
                    else:
                        sml[predecessor_parent] = following
                    if sml[node_parent] == window_top:
                        sml[node_parent] = predecessor
                    else:
                        big[node_parent] = predecessor
                    parent[predecessor] = node_parent
                    sml[predecessor] = sml[window_top]
                    big[predecessor] = big[window_top]
                    parent[sml[window_top]] = predecessor
                    parent[big[window_top]] = predecessor
                    parent[window_top] = unused
                    node_parent = unused
                if node_parent != unused:
                    parent[following] = node_parent
                    if big[node_parent] == window_top:
                        big[node_parent] = following
                    else:
                        sml[node_parent] = following
                    parent[window_top] = unused
            match_size = 0
            src_left = src_cnt - src_index
            if src_left == 0:
                break
            matching_loop_cnt = max_match_len
            if matching_loop_cnt > src_left:
                matching_loop_cnt = src_left
            target = big[root]
            offsets[window_top] = src_index
            first = src[src_index]
            heads[window_top] = first
            prefix_len = 1 if step + 1 == replace_cnt else matching_loop_cnt
            prefix = src[src_index : src_index + prefix_len] if prefix_len > 1 else None
            while True:
                if prefix_len == 1:
                    result = first - heads[target]
                else:
                    other = offsets[target]
                    other_prefix = src[other : other + prefix_len]
                    if prefix > other_prefix:
                        result = 1
                    elif prefix < other_prefix:
                        result = -1
                    else:
                        result = 0
                if result == 0:
                    other = offsets[target]
                    matched = prefix_len
                    while matched < matching_loop_cnt:
                        result = src[src_index + matched] - src[other + matched]
                        if result:
                            break
                        matched += 1
                    match_size = matched
                    match_target = target
                    if matched == matching_loop_cnt:
                        node_parent = parent[target]
                        if sml[node_parent] == target:
                            sml[node_parent] = window_top
                        else:
                            big[node_parent] = window_top
                        parent[window_top] = node_parent
                        sml[window_top] = sml[target]
                        big[window_top] = big[target]
                        parent[sml[target]] = window_top
                        parent[big[target]] = window_top
                        parent[target] = unused
                        break
                    prefix_len = matched + 1
                    prefix = src[src_index : src_index + prefix_len]
                children = big if result >= 0 else sml
                child = children[target]
                if child == unused:
                    children[target] = window_top
                    parent[window_top] = target
                    big[window_top] = unused
                    sml[window_top] = unused
                    break
                target = child


def _py_lzss_pack(src: bytes, suppress_empty_tail_group: bool = False) -> bytes:
    if not src:
        return b""
    if len(src) > 0xFFFFFFFF:
        raise ValueError("LZSS source size exceeds 32 bits")
    INDEX_BITS = 12
    BREAK_EVEN = 1
    LENGTH_BITS = 16 - INDEX_BITS
    LOOK_AHEAD = (1 << LENGTH_BITS) + BREAK_EVEN
    WINDOW_SIZE = 1 << INDEX_BITS
    pack_buf = bytearray(b"\0" * 8)
    pack_data = bytearray(1 + (3 * 8))
    pack_bit_count = 0
    pack_data_count = 1
    bit_mask = (1, 2, 4, 8, 16, 32, 64, 128)
    for src_index, match_size, window_top, match_target in _lzss_matches(
        src, WINDOW_SIZE, LOOK_AHEAD
    ):
        if match_size <= BREAK_EVEN:
            pack_data[0] |= bit_mask[pack_bit_count]
            pack_data[pack_data_count] = src[src_index]
            pack_data_count += 1
        else:
            tok = ((window_top - match_target) % WINDOW_SIZE) << LENGTH_BITS
            tok |= match_size - BREAK_EVEN - 1
            pack_data[pack_data_count : pack_data_count + 2] = tok.to_bytes(2, "little")
            pack_data_count += 2
        pack_bit_count += 1
        if pack_bit_count == 8:
            pack_buf.extend(pack_data[:pack_data_count])
            pack_bit_count = 0
            pack_data_count = 1
            pack_data[0] = 0
    if pack_data_count > 1 or (pack_data_count == 1 and not suppress_empty_tail_group):
        pack_buf.extend(pack_data[:pack_data_count])
    if len(pack_buf) > 0xFFFFFFFF:
        raise ValueError("LZSS packed size exceeds 32 bits")
    struct.pack_into("<II", pack_buf, 0, len(pack_buf), len(src))
    return bytes(pack_buf)


def _py_lzss32_pack(src: bytes) -> bytes:
    if not src:
        return b""
    if (len(src) & 3) != 0:
        raise ValueError("lzss32: source size is not a multiple of 4")
    if len(src) > 0xFFFFFFFF:
        raise ValueError("LZSS source size exceeds 32 bits")
    src_cnt = len(src) // 4
    dwords = struct.unpack(f"<{src_cnt}I", src)
    INDEX_BITS = 12
    BREAK_EVEN = 0
    LENGTH_BITS = 16 - INDEX_BITS
    LOOK_AHEAD = (1 << LENGTH_BITS) + BREAK_EVEN
    WINDOW_SIZE = 1 << INDEX_BITS
    pack_buf = bytearray(b"\0" * 8)
    pack_data = bytearray(1 + (3 * 8))
    pack_bit_count = 0
    pack_data_count = 1
    bit_mask = (1, 2, 4, 8, 16, 32, 64, 128)
    for src_index, match_size, window_top, match_target in _lzss_matches(
        dwords, WINDOW_SIZE, LOOK_AHEAD
    ):
        if match_size <= BREAK_EVEN:
            pack_data[0] |= bit_mask[pack_bit_count]
            v = dwords[src_index]
            pack_data[pack_data_count] = v & 0xFF
            pack_data[pack_data_count + 1] = (v >> 8) & 0xFF
            pack_data[pack_data_count + 2] = (v >> 16) & 0xFF
            pack_data_count += 3
        else:
            tok = ((window_top - match_target) % WINDOW_SIZE) << LENGTH_BITS
            tok |= match_size - BREAK_EVEN - 1
            pack_data[pack_data_count : pack_data_count + 2] = tok.to_bytes(2, "little")
            pack_data_count += 2
        pack_bit_count += 1
        if pack_bit_count == 8:
            pack_buf.extend(pack_data[:pack_data_count])
            pack_bit_count = 0
            pack_data_count = 1
            pack_data[0] = 0
    pack_buf.extend(pack_data[:pack_data_count])
    if len(pack_buf) > 0xFFFFFFFF:
        raise ValueError("LZSS packed size exceeds 32 bits")
    struct.pack_into("<II", pack_buf, 0, len(pack_buf), len(src))
    return bytes(pack_buf)


def _py_lzss32_unpack(src: bytes) -> bytes:
    if not src:
        return b""
    if len(src) < 8:
        raise ValueError("lzss32 short")
    _, org = struct.unpack_from("<II", src, 0)
    p = 8
    out = bytearray()
    ap = out.append
    while len(out) < org:
        if p >= len(src):
            raise ValueError("lzss32 eof")
        flags = src[p]
        p += 1
        for _ in range(8):
            if len(out) >= org:
                break
            if flags & 1:
                if p + 3 > len(src):
                    raise ValueError("lzss32 eof")
                ap(src[p])
                ap(src[p + 1])
                ap(src[p + 2])
                ap(255)
                p += 3
            else:
                if p + 2 > len(src):
                    raise ValueError("lzss32 eof")
                tok = src[p] | (src[p + 1] << 8)
                p += 2
                off = (tok >> 4) * 4
                ln = ((tok & 15) + 1) * 4
                if off == 0:
                    raise ValueError("lzss32 off0")
                s = len(out) - off
                if s < 0:
                    raise ValueError("lzss32 back")
                for i in range(ln):
                    if len(out) >= org:
                        break
                    ap(out[s + i])
            flags >>= 1
    return bytes(out)


def _py_lzss_unpack(src: bytes, require_complete: bool) -> bytes:
    if not src:
        return b""
    if len(src) < 8:
        raise ValueError("lzss short")
    _, org = struct.unpack_from("<II", src, 0)
    if org == 0:
        return b""
    si = 8
    out = bytearray()
    while len(out) < org:
        if si >= len(src):
            raise ValueError("lzss eof")
        fl = src[si]
        si += 1
        for bit in range(8):
            if len(out) >= org:
                break
            if fl & 1:
                if si >= len(src):
                    raise ValueError("lzss eof")
                out.append(src[si])
                si += 1
            else:
                if si + 2 > len(src):
                    raise ValueError("lzss eof")
                tok = src[si] | (src[si + 1] << 8)
                si += 2
                off = tok >> 4
                ln = (tok & 0xF) + 2
                if off == 0:
                    raise ValueError("lzss off0")
                st = len(out) - off
                if st < 0:
                    raise ValueError("lzss back")
                if require_complete and ln > org - len(out):
                    raise ValueError("lzss match exceeds output size")
                for j in range(min(ln, org - len(out))):
                    out.append(out[st + j])
            fl >>= 1
            if require_complete and len(out) == org:
                empty_tail = bit == 7 and si + 1 == len(src) and src[si] == 0
                if fl or (si != len(src) and not empty_tail):
                    raise ValueError("lzss trailing data")
    return bytes(out)


def _py_xor_cycle_inplace(b, code, st=0):
    if not code:
        return
    n = len(code)
    for i in range(len(b)):
        b[i] ^= code[(st + i) % n]


_SMD5_S = tuple(
    [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
)
_SMD5_K = tuple(int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64))


def _py_smd5_digest(data: bytes) -> bytes:
    total = len(data)
    alpha = (total + 1) & 0x3F
    add_cnt = 1 + (56 - alpha) + 8 if alpha <= 56 else 1 + (56 + (64 - alpha)) + 8
    add_data = bytearray(73)
    add_data[0] = 0x80
    struct.pack_into("<I", add_data, add_cnt - 8, (total << 3) & 0xFFFFFFFF)
    st = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    data_cnt = total
    nokori = total
    off = 0
    while True:
        if nokori >= 64:
            blk = data[off : off + 64]
            off += 64
            nokori -= 64
            data_cnt -= 64
        elif nokori > 0:
            blk = bytearray(64)
            blk[:nokori] = data[off : off + nokori]
            blk[nokori:] = add_data[: 64 - nokori]
            nokori = 0
            data_cnt = 0
        else:
            blk = add_data[:64]
        X = struct.unpack("<16I", blk)
        a, b, c, d = st
        for i in range(64):
            if i < 16:
                f = (b & c) | (~b & d)
                g = i
            elif i < 32:
                f = (b & d) | (c & ~d)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | ~d)
                g = (7 * i) % 16
            tmp = (a + f + _SMD5_K[i] + X[g]) & 0xFFFFFFFF
            a, d, c, b = (
                d,
                c,
                b,
                (b + (((tmp << _SMD5_S[i]) & 0xFFFFFFFF) | (tmp >> (32 - _SMD5_S[i]))))
                & 0xFFFFFFFF,
            )
        st = [
            (st[0] + a) & 0xFFFFFFFF,
            (st[1] + b) & 0xFFFFFFFF,
            (st[2] + c) & 0xFFFFFFFF,
            (st[3] + d) & 0xFFFFFFFF,
        ]
        if data_cnt == 0:
            break
    return struct.pack("<4I", *st)


def _py_tile_copy(d, s, bx, by, t, tx, ty, repx, repy, rev, lim):
    if not d or not s or tx <= 0 or ty <= 0:
        return
    x0 = ((-repx) % tx) if repx <= 0 else ((tx - (repx % tx)) % tx)
    y0 = ((-repy) % ty) if repy <= 0 else ((ty - (repy % ty)) % ty)
    pixels = min(len(d), len(s)) // 4
    mask_size = len(t)
    for y in range(by):
        row = y * bx
        width = min(bx, pixels - row)
        if width <= 0:
            break
        mask_row = ((y0 + y) % ty) * tx
        for x in range(width):
            mask_idx = mask_row + ((x0 + x) % tx)
            if mask_idx >= mask_size:
                continue
            v = t[mask_idx]
            i = (row + x) * 4
            if (v >= lim) if not rev else (v < lim):
                d[i : i + 4] = s[i : i + 4]


def lzss_pack(src: bytes, suppress_empty_tail_group: bool = False) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.lzss_pack(src, suppress_empty_tail_group)
    return _py_lzss_pack(src, suppress_empty_tail_group)


def lzss_unpack(src: bytes, *, require_complete: bool = False) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.lzss_unpack(src, require_complete)
    return _py_lzss_unpack(src, require_complete)


def lzss32_pack(src: bytes) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.lzss32_pack(src)
    return _py_lzss32_pack(src)


def lzss32_unpack(src: bytes) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.lzss32_unpack(src)
    return _py_lzss32_unpack(src)


def xor_cycle_inplace(b, code, st=0):
    if _USE_NATIVE and not _runtime._LEGACY_FULL and isinstance(b, bytearray):
        native_accel.xor_cycle_inplace(b, bytes(code), st)
    else:
        _py_xor_cycle_inplace(b, code, st)


def smd5_digest(data: bytes) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.smd5_digest(data)
    return _py_smd5_digest(data)


def tile_copy(d, s, bx, by, t, tx, ty, repx, repy, rev, lim):
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        d_arr = bytearray(d) if isinstance(d, memoryview) else d
        s_bytes = bytes(s) if isinstance(s, memoryview) else s
        native_accel.tile_copy(
            d_arr, s_bytes, bx, by, bytes(t), tx, ty, repx, repy, bool(rev), lim
        )
        if isinstance(d, memoryview):
            d[:] = d_arr
    else:
        _py_tile_copy(d, s, bx, by, t, tx, ty, repx, repy, rev, lim)


_MSVCRT_MULTIPLIER = 214013
_MSVCRT_INCREMENT = 2531011
_MSVCRT_BYTE_STATE_BITS = 24
_MSVCRT_BYTE_PERIOD = 1 << _MSVCRT_BYTE_STATE_BITS


def msvcrt_rand15(state: int):
    s = (int(state) * _MSVCRT_MULTIPLIER + _MSVCRT_INCREMENT) & 0xFFFFFFFF
    return s, (s >> 16) & 0x7FFF


def _msvcrt_jump_powers():
    multiplier = _MSVCRT_MULTIPLIER
    increment = _MSVCRT_INCREMENT
    while True:
        yield multiplier, increment
        increment = ((multiplier + 1) * increment) & 0xFFFFFFFF
        multiplier = (multiplier * multiplier) & 0xFFFFFFFF


def msvcrt_advance(state: int, steps: int) -> int:
    powers = _msvcrt_jump_powers()
    while steps > 0:
        multiplier, increment = next(powers)
        if steps & 1:
            state = (multiplier * state + increment) & 0xFFFFFFFF
        steps >>= 1
    return state


def msvcrt_rand_byte(state: int):
    s, v = msvcrt_rand15(state)
    return s, v & 0xFF


def _msvcrt_matches_bytes(state, expected_bytes):
    for expected in expected_bytes:
        state, value = msvcrt_rand_byte(state)
        if value != expected:
            return False
    return True


def _py_find_rand_skip(seed: int, pattern: bytes, start_skip: int):
    first, tail = pattern[0], pattern[1:]
    candidate_count = 1 << 16
    origin, value = msvcrt_rand_byte(msvcrt_advance(seed, start_skip))
    state = origin
    for skip in range(candidate_count):
        if value == first and _msvcrt_matches_bytes(state, tail):
            return start_skip + skip
        state, value = msvcrt_rand_byte(state)

    jump_powers = tuple(islice(_msvcrt_jump_powers(), _MSVCRT_BYTE_STATE_BITS))
    earliest = _MSVCRT_BYTE_PERIOD
    first_candidate = first * candidate_count
    for candidate in range(first_candidate, first_candidate + candidate_count):
        if not _msvcrt_matches_bytes(candidate, tail):
            continue
        state = origin
        distance = 0
        for bit, (multiplier, increment) in enumerate(jump_powers):
            step = 1 << bit
            if (state ^ candidate) & step:
                state = (multiplier * state + increment) & 0xFFFFFFFF
                distance |= step
        earliest = min(earliest, distance)
    return start_skip + earliest if earliest < _MSVCRT_BYTE_PERIOD else None


def find_rand_skip(seed: int, pattern: bytes, start_skip: int = 0):
    seed = int(seed) & 0xFFFFFFFF
    start_skip = max(0, int(start_skip))
    pattern = bytes(pattern)
    if not pattern:
        return start_skip
    start_in_period = start_skip % _MSVCRT_BYTE_PERIOD
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        found = native_accel.find_rand_skip(seed, pattern, start_in_period)
    else:
        found = _py_find_rand_skip(seed, pattern, start_in_period)
    return None if found is None else start_skip - start_in_period + found


def _py_palette_bgra(palette, indices: bytes) -> bytes:
    out = bytearray(len(indices) * 4)
    offset = 0
    for index in indices:
        struct.pack_into("<I", out, offset, palette[index])
        offset += 4
    return bytes(out)


def palette_bgra(palette, indices: bytes) -> bytes:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return native_accel.palette_bgra(palette, indices)
    return _py_palette_bgra(palette, indices)


@lru_cache(maxsize=512)
def _png_blank_block(size):
    encoder = zlib.compressobj(1, wbits=-15, strategy=zlib.Z_RLE)
    return encoder.compress(bytes(size)) + encoder.flush(zlib.Z_SYNC_FLUSH)


def _png_blank(size):
    limit = 1024 * 1024
    if size <= limit:
        return _png_blank_block(size)
    count, tail = divmod(size, limit)
    blocks = _png_blank_block(limit) * count
    return blocks + _png_blank_block(tail) if tail else blocks


def _py_png_idat(data, width, height, chips):
    events = {}
    for index, (_, y, _, h, _) in enumerate(chips):
        events.setdefault(y, []).append(index)
        events.setdefault(y + h, []).append(index)

    output = bytearray(b"\x78\x01")
    pending = bytearray()
    checksum = 1

    def flush(final):
        nonlocal checksum
        while len(pending) >= 65535 or (final and pending):
            size = min(len(pending), 65535)
            block = pending[:size]
            del pending[:size]
            output.extend(struct.pack("<BHH", 0, size, 65535 - size))
            output.extend(block)
            checksum = zlib.adler32(block, checksum)

    def gap(size):
        nonlocal checksum
        if size <= 12:
            pending.extend(bytes(size))
        else:
            flush(True)
            output.extend(_png_blank(size))
            a = checksum & 0xFFFF
            b = ((checksum >> 16) + size * a) % 65521
            checksum = (b << 16) | a

    pitch = width * 4 + 1
    line = bytearray(width * 4)
    view = memoryview(data)
    cursor = 0
    active = set()
    sources = []
    spans = []
    for y in range(height):
        if y in events:
            active.symmetric_difference_update(events[y])
            sources = [chips[i] for i in sorted(active)]
            spans = []
            for left, right in sorted(
                (x * 4, (x + w) * 4) for x, _, w, _, _ in sources
            ):
                if spans and left <= spans[-1][1]:
                    spans[-1] = spans[-1][0], max(right, spans[-1][1])
                else:
                    spans.append((left, right))
        if not sources:
            continue
        for x, top, w, _, offset in sources:
            length = w * 4
            pos = offset + (y - top) * length
            line[x * 4 : x * 4 + length] = view[pos : pos + length]
        base = y * pitch + 1
        for left, right in spans:
            gap(base + left - cursor)
            pixels = line[left:right]
            pixels[::4], pixels[2::4] = pixels[2::4], pixels[::4]
            pending.extend(pixels)
            flush(False)
            cursor = base + right
    gap(pitch * height - cursor)
    flush(True)
    output.extend(b"\x01\x00\x00\xff\xff")
    output.extend(struct.pack(">I", checksum))
    return output


def png_idat(data: bytes, width: int, height: int, chips):
    if is_native_available():
        try:
            result = native_accel.png_idat(data, width, height, chips, _png_blank)
            if isinstance(result, bytes) and result:
                return result
        except Exception:
            pass
    return _py_png_idat(data, width, height, chips)


def _shuffle_parameters(count):
    for width in range(2, count + 1):
        mask = draws = 0
        while mask < width - 1:
            mask = ((mask << 15) | 0x7FFF) & 0xFFFFFFFF
            draws += 1
        yield width, draws, (mask + 1) // width * width


def _draw_shuffle_index(state, width, draws, limit):
    while True:
        state, value = msvcrt_rand15(state)
        for _ in range(1, draws):
            state, part = msvcrt_rand15(state)
            value = ((value << 15) | part) & 0xFFFFFFFF
        if value < limit:
            return state, value % width


def _py_msvcrand_shuffle_inplace(state: int, a) -> int:
    state = int(state) & 0xFFFFFFFF
    for width, draws, limit in _shuffle_parameters(len(a)):
        state, index = _draw_shuffle_index(state, width, draws, limit)
        a[width - 1], a[index] = a[index], a[width - 1]
    return state


def msvcrand_shuffle_inplace(state: int, a) -> int:
    if _USE_NATIVE and not _runtime._LEGACY_FULL:
        return int(native_accel.msvcrand_shuffle_inplace(int(state) & 0xFFFFFFFF, a))
    return _py_msvcrand_shuffle_inplace(state, a)
