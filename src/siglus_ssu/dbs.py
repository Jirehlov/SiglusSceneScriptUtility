import struct
import sys
import csv
import re
from collections import Counter
from heapq import nsmallest
from . import ascii_lower, const as C
from .native_ops import (
    is_native_available,
    lzss_pack,
    lzss_unpack,
    msvcrt_advance,
    msvcrt_rand_byte,
    xor_cycle_inplace,
)
from .common import (
    content_digest,
    format_value,
    open_atomic_output,
    parse_integer,
    read_bytes,
)
from .path_policy import open_read


def _xor32_inplace(barr, code):
    if not barr:
        return
    n = (len(barr) // 4) * 4
    code = int(code) & 0xFFFFFFFF
    if is_native_available() and isinstance(barr, bytearray):
        tail = barr[n:]
        xor_cycle_inplace(barr, struct.pack("<I", code), 0)
        barr[n:] = tail
        return
    words = memoryview(barr).cast("B")[:n].cast("I")
    code = int.from_bytes(struct.pack("<I", code), sys.byteorder)
    for i in range(len(words)):
        words[i] ^= code


def _dbs_plane_xor_merge(data: bytes) -> bytes | None:
    size = len(data)
    yl = size // (C.DBS_MAP_WIDTH * 4)
    if yl <= 0:
        return None
    codes = b"".join(
        struct.pack(
            "<I",
            C.DBS_XOR32_CODE_A
            if C.DBS_TILE[y * C.DBS_TILE_WIDTH + x % C.DBS_TILE_WIDTH] >= 128
            else C.DBS_XOR32_CODE_B,
        )
        for y in range(C.DBS_TILE_HEIGHT)
        for x in range(C.DBS_MAP_WIDTH)
    )
    dst = bytearray(data)
    xor_cycle_inplace(dst, codes, 0)
    end = yl * C.DBS_MAP_WIDTH * 4
    dst[end:] = b"\0" * (size - end)
    return bytes(dst)


def dbs_unpack(blob):
    if not blob or len(blob) < 12:
        return 0, b""
    m_type = struct.unpack_from("<i", blob, 0)[0]
    packed = bytearray(blob[4:])
    _xor32_inplace(packed, C.DBS_XOR32_CODE)
    unpack_data = lzss_unpack(bytes(packed))
    if not unpack_data:
        return m_type, b""
    merged = _dbs_plane_xor_merge(unpack_data)
    if merged is None:
        return m_type, b""
    return m_type, merged


def _dbs_str_end(m_type: int, sblob: bytes, ofs: int) -> int:
    if not 0 <= ofs < len(sblob):
        raise ValueError(f"dbs string offset {ofs} out of range (size {len(sblob)})")
    if m_type == 0:
        end = sblob.find(b"\0", ofs)
    else:
        end = sblob.find(b"\0\0", ofs)
        while end >= 0 and end % 2:
            end = sblob.find(b"\0\0", end + 1)
    if end < 0:
        raise ValueError(f"dbs unterminated string at offset {ofs}")
    return end


def _dbs_get_str(m_type: int, sblob: bytes, ofs: int) -> str:
    end = _dbs_str_end(m_type, sblob, ofs)
    encoding = "cp932" if m_type == 0 else "utf-16le"
    return sblob[ofs:end].decode(encoding, errors="replace")


def parse_dbs(m_type: int, data: bytes):
    if (not data) or len(data) < 28:
        raise ValueError("dbs expanded data too small")
    (
        raw_data_size,
        row_cnt,
        col_cnt,
        raw_row_ofs,
        raw_col_ofs,
        raw_data_ofs,
        raw_str_ofs,
    ) = struct.unpack_from("<7i", data, 0)
    row_cnt = int(row_cnt)
    col_cnt = int(col_cnt)
    if row_cnt < 0 or col_cnt < 0:
        raise ValueError("dbs negative row/col count")

    def _try_scale(scale: int):
        data_size = int(raw_data_size)
        row_ofs = int(raw_row_ofs) * scale
        col_ofs = int(raw_col_ofs) * scale
        data_ofs = int(raw_data_ofs) * scale
        str_ofs = int(raw_str_ofs) * scale
        if data_size <= 0:
            data_size = len(data)
        else:
            data_size = data_size * scale
        if data_size > len(data):
            data_size = len(data)
        row_hdr_sz = row_cnt * 4
        col_hdr_sz = col_cnt * 8
        cell_cnt = row_cnt * col_cnt
        if cell_cnt > 1_000_000_000:
            return None
        dt_sz = cell_cnt * 4
        if not (
            28 <= row_ofs <= col_ofs <= data_ofs <= str_ofs <= data_size <= len(data)
        ):
            return None
        if row_ofs + row_hdr_sz > col_ofs:
            return None
        if col_ofs + col_hdr_sz > data_ofs:
            return None
        if data_ofs + dt_sz > str_ofs:
            return None
        return (data_size, row_ofs, col_ofs, data_ofs, str_ofs, scale)

    chosen = _try_scale(1)
    if chosen is None:
        chosen = _try_scale(4)
    if chosen is None:
        raise ValueError("dbs offset out of range")
    data_size, row_ofs, col_ofs, data_ofs, str_ofs, ofs_scale = chosen
    row_calls = []
    if row_cnt:
        row_calls = list(struct.unpack_from(f"<{row_cnt:d}i", data, row_ofs))
    col_headers = []
    str_blob = data[str_ofs:data_size]
    stride = col_cnt * 4
    max_str_ofs = -1
    for i in range(col_cnt):
        call_no, data_type = struct.unpack_from("<2i", data, col_ofs + i * 8)
        col_headers.append((int(call_no), int(data_type)))
        if data_type & 0xFF != ord("S"):
            continue
        for pos in range(data_ofs + i * 4, data_ofs + row_cnt * stride, stride):
            ofs = struct.unpack_from("<I", data, pos)[0]
            if m_type and ofs % 2:
                raise ValueError(f"dbs unaligned UTF-16 string offset {ofs}")
            if ofs > max_str_ofs:
                max_str_ofs = ofs
    if max_str_ofs >= 0:
        _dbs_str_end(m_type, str_blob, max_str_ofs)
    return {
        "m_type": int(m_type),
        "data_size": int(data_size),
        "row_cnt": row_cnt,
        "col_cnt": col_cnt,
        "row_header_offset": int(row_ofs),
        "column_header_offset": int(col_ofs),
        "data_offset": int(data_ofs),
        "str_offset": int(str_ofs),
        "offset_scale": int(ofs_scale),
        "row_calls": row_calls,
        "col_headers": col_headers,
        "str_blob": str_blob,
        "data_blob": data,
    }


def _print_call_diffs(label, before, after):
    if before == after:
        return
    print()
    print(f"{label} call_no diffs:")
    delta = Counter(after)
    delta.subtract(before)
    changes = nsmallest(
        C.MAX_LIST_PREVIEW, (item for item, count in delta.items() if count)
    )
    if not changes:
        print("  (same entries, different order)")
        return
    print("  occurrence changes (file2 - file1, preview):")
    for item in changes:
        if isinstance(item, tuple):
            number, kind = item
            print(
                f"  call_no={number} data_type={chr(kind & 0xFF)!r}: {delta[item]:+d}"
            )
        else:
            print(f"  call_no={item}: {delta[item]:+d}")


def compare_dbs(b1: bytes, b2: bytes) -> int:
    try:
        t1, u1 = dbs_unpack(b1)
        t2, u2 = dbs_unpack(b2)
    except Exception as e:
        print(f"dbs: unpack failed: {e}")
        return 1
    print("dbs structural compare:")
    print(f"  m_type_1={int(t1):d}  unpacked_sha256_1={content_digest(u1)}")
    print(f"  m_type_2={int(t2):d}  unpacked_sha256_2={content_digest(u2)}")

    def print_byte_diff():
        shared = min(len(u1), len(u2))
        limit = min(shared, 1024 * 1024)
        for i in range(limit):
            if u1[i] != u2[i]:
                print(f"  first_diff_offset={i:d}")
                return
        if limit < shared:
            print(f"  no byte differences in the first {limit:d} bytes")
        elif len(u1) != len(u2):
            print(f"  first_diff_offset={shared:d}")

    try:
        s1 = parse_dbs(t1, u1)
        if u1 == u2 and int(t1) == int(t2):
            print("  identical after XOR+LZSS unpack")
            return 0
        s2 = parse_dbs(t2, u2)
    except Exception as e:
        print(f"  parse failed: {e}")
        print_byte_diff()
        return 1

    diffs = []
    for k in (
        "m_type",
        "data_size",
        "row_cnt",
        "col_cnt",
        "row_header_offset",
        "column_header_offset",
        "data_offset",
        "str_offset",
    ):
        if s1[k] != s2[k]:
            diffs.append((k, s1[k], s2[k]))
    if diffs:
        print()
        print("header diffs:")
        for k, a, b in diffs:
            print(f"  {k}: {a!r} -> {b!r}")
    r1 = s1["row_calls"]
    r2 = s2["row_calls"]
    c1 = s1["col_headers"]
    c2 = s2["col_headers"]
    if r1 == r2 and c1 == c2:
        rc = s1["row_cnt"]
        cc = s1["col_cnt"]
        total = rc * cc
        limit = min(total, 2_000_000)
        print()
        print(f"cell diffs (scan {limit:d} / {total:d} cells):")
        dif_cnt = 0
        sblob1 = s1["str_blob"]
        sblob2 = s2["str_blob"]
        base1 = s1["data_offset"]
        base2 = s2["data_offset"]
        for idx in range(limit):
            o1 = base1 + idx * 4
            o2 = base2 + idx * 4
            v1 = struct.unpack_from("<I", s1["data_blob"], o1)[0]
            v2 = struct.unpack_from("<I", s2["data_blob"], o2)[0]
            r, c = divmod(idx, cc)
            col_call_no, dt = c1[c]
            if chr(dt & 0xFF) == "S":
                v1 = _dbs_get_str(t1, sblob1, int(v1))
                v2 = _dbs_get_str(t2, sblob2, int(v2))
            elif v1 != v2:
                v1 = struct.unpack("<i", struct.pack("<I", v1))[0]
                v2 = struct.unpack("<i", struct.pack("<I", v2))[0]
            if v1 == v2:
                continue
            print(
                f"  r={r:d} c={c:d} col_call_no={col_call_no:d}: "
                f"{format_value(v1)} -> {format_value(v2)}"
            )
            dif_cnt += 1
            if dif_cnt >= 20:
                print("  ... (stopped after 20 diffs)")
                break
        if dif_cnt == 0:
            print("  (no diffs found in scanned region)")
        if total > limit:
            print("  note: table is large; scan was capped")
    else:
        _print_call_diffs("row", r1, r2)
        _print_call_diffs("column", c1, c2)
        print()
        print("unpacked byte-level diff:")
        print_byte_diff()
    return 0


def _dbs_cell_to_text(m_type: int, info: dict, col_idx: int, raw_val: int) -> str:
    _, dt = info["col_headers"][col_idx]
    ch = chr(dt & 0xFF) if 32 <= (dt & 0xFF) <= 126 else ""
    if ch == "S":
        return _dbs_get_str(m_type, info["str_blob"], raw_val)
    v = raw_val
    if v >= 0x80000000:
        v -= 0x100000000
    return str(v)


_MSVCRT_RAND_STATE = 1


def reset_msvcrt_rand(seed: int = 1) -> None:
    global _MSVCRT_RAND_STATE
    _MSVCRT_RAND_STATE = int(seed) & 0xFFFFFFFF


def burn_msvcrt_rand(n: int) -> None:
    global _MSVCRT_RAND_STATE
    _MSVCRT_RAND_STATE = msvcrt_advance(_MSVCRT_RAND_STATE, n)


def _msvcrt_rand_byte() -> int:
    global _MSVCRT_RAND_STATE
    _MSVCRT_RAND_STATE, value = msvcrt_rand_byte(_MSVCRT_RAND_STATE)
    return value


_DECIMAL_PREFIX = re.compile(
    rf"^[{C.UNICODE_WHITESPACE}]*([+-]?[{C.UNICODE_DECIMAL_RANGES}]+)"
)


def _wtoi_prefix(s: str, path, line, column, field="call number"):
    m = _DECIMAL_PREFIX.match(s)
    if not m:
        return None
    try:
        value = parse_integer(m.group(1))
    except ValueError:
        value = None
    if value is None or not -(1 << 31) <= value < 1 << 31:
        raise ValueError(
            f"{path}:{line}:{column}: {field} must fit a signed 32-bit integer"
        )
    return value


def _read_official_csv(csv_path: str):
    csv.field_size_limit(2**31 - 1)
    with open_read(csv_path, mode="r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        rows = []
        row_lines = []
        while True:
            line_no = reader.line_num + 1
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:
                raise ValueError(
                    f"{csv_path}:{line_no}: CSV parse error: {exc}"
                ) from exc
            rows.append(row)
            row_lines.append(line_no)
    datano_i = None
    datatype_i = None
    for i, row in enumerate(rows):
        if not row:
            continue
        k = ascii_lower(row[0].strip(C.UNICODE_WHITESPACE))
        if k == "#datano" and datano_i is None:
            datano_i = i
        if k == "#datatype" and datatype_i is None:
            datatype_i = i
        if datano_i is not None and datatype_i is not None:
            break
    if datano_i is None:
        raise ValueError("#DATANO not found")
    if datatype_i is None:
        raise ValueError("#DATATYPE not found")
    datano_row = rows[datano_i]
    datatype_row = rows[datatype_i]
    max_cols = max(len(datano_row), len(datatype_row))
    col_specs = []
    for ci in range(1, max_cols):
        call_no = _wtoi_prefix(
            datano_row[ci] if ci < len(datano_row) else "",
            csv_path,
            row_lines[datano_i],
            ci + 1,
        )
        if call_no is None:
            continue
        datatype = (datatype_row[ci] if ci < len(datatype_row) else "").strip(
            C.UNICODE_WHITESPACE
        )
        t = ascii_lower(datatype)
        if t == "s":
            dt = 83
        elif t == "v":
            dt = 86
        else:
            raise ValueError(
                f"invalid datatype for call number {int(call_no)}: {datatype!r}"
            )
        col_specs.append((ci, int(call_no), int(dt)))
    if not col_specs:
        raise ValueError("no columns found in #DATANO/#DATATYPE")
    data_rows = []
    data_lines = []
    row_calls = []
    for i, row in enumerate(rows[datatype_i + 1 :], datatype_i + 1):
        if not row:
            continue
        if len(row) > max_cols:
            raise ValueError(
                f"{csv_path}:{row_lines[i]}:{max_cols + 1}: "
                f"CSV row has {len(row)} fields, expected at most {max_cols}"
            )
        row_call = _wtoi_prefix(row[0], csv_path, row_lines[i], 1)
        if row_call is None:
            continue
        row_calls.append(int(row_call))
        data_rows.append(row)
        data_lines.append(row_lines[i])
    return col_specs, row_calls, data_rows, data_lines


def export_one_dbs_to_csv(dbs_path: str, out_csv_path: str) -> None:
    blob = read_bytes(dbs_path)
    m_type, expanded = dbs_unpack(blob)
    info = parse_dbs(m_type, expanded)
    row_cnt = info["row_cnt"]
    col_cnt = info["col_cnt"]
    data_ofs = info["data_offset"]
    data_blob = info["data_blob"]
    cols = info["col_headers"]
    head_datano = ["#DATANO"]
    head_dtype = ["#DATATYPE"]
    for call_no, dt in cols:
        head_datano.append(str(int(call_no)))
        ch = chr(int(dt) & 0xFF) if 32 <= (int(dt) & 0xFF) <= 126 else ""
        if ch == "S":
            head_dtype.append("S")
        elif ch == "V":
            head_dtype.append("V")
        else:
            head_dtype.append("")
    with open_atomic_output(
        out_csv_path, "w", exclusive=True, encoding="utf-8-sig", newline=""
    ) as f:
        w = csv.writer(f, lineterminator="\r\n")
        w.writerow(head_datano)
        w.writerow(head_dtype)
        row_calls = info["row_calls"]
        for r in range(row_cnt):
            row = [str(row_calls[r])]
            base = data_ofs + (r * col_cnt * 4)
            for c in range(col_cnt):
                raw_val = struct.unpack_from("<I", data_blob, base + c * 4)[0]
                row.append(_dbs_cell_to_text(m_type, info, c, raw_val))
            w.writerow(row)


def build_dbs_from_csv(
    csv_path: str, *, m_type: int = 1, expected_size: int | None = None
) -> bytes:
    col_specs, row_calls, data_rows, data_lines = _read_official_csv(csv_path)
    row_cnt = len(row_calls)
    col_cnt = len(col_specs)
    row_ofs = 28
    col_ofs = row_ofs + row_cnt * 4
    data_ofs = col_ofs + col_cnt * 8
    str_ofs = data_ofs + row_cnt * col_cnt * 4
    if str_ofs >= 1 << 31:
        raise ValueError(f"{csv_path}: database exceeds signed 32-bit offsets")
    prefix = bytearray(str_ofs)
    str_blob = bytearray()
    struct.pack_into(
        "<7i", prefix, 0, 0, row_cnt, col_cnt, row_ofs, col_ofs, data_ofs, str_ofs
    )
    for i, call_no in enumerate(row_calls):
        struct.pack_into("<i", prefix, row_ofs + i * 4, int(call_no))
    for i, (_csv_idx, call_no, dt) in enumerate(col_specs):
        struct.pack_into("<2i", prefix, col_ofs + i * 8, int(call_no), int(dt))
    string_encoding = "cp932" if m_type == 0 else "utf-16le"
    for r in range(row_cnt):
        row = data_rows[r]
        line_no = data_lines[r]
        base = data_ofs + (r * col_cnt * 4)
        for c in range(col_cnt):
            csv_idx, call_no, dt = col_specs[c]
            cell = row[csv_idx] if csv_idx < len(row) else ""
            if dt == 83:
                if "\0" in cell:
                    raise ValueError(
                        f"{csv_path}:{line_no}:{csv_idx + 1}: "
                        f"U+0000 in string for call {call_no}"
                    )
                ofs = len(str_blob)
                try:
                    encoded = (cell + "\0").encode(string_encoding)
                except UnicodeEncodeError as exc:
                    raise ValueError(
                        f"{csv_path}:{line_no}:{csv_idx + 1}: "
                        f"cannot encode value for call {call_no}: "
                        f"{cell[exc.start : exc.end]!r}"
                    ) from exc
                if str_ofs + ofs + len(encoded) >= 1 << 31:
                    raise ValueError(
                        f"{csv_path}:{line_no}:{csv_idx + 1}: "
                        "database exceeds signed 32-bit size"
                    )
                str_blob.extend(encoded)
                struct.pack_into("<I", prefix, base + c * 4, int(ofs))
            else:
                v = _wtoi_prefix(cell, csv_path, line_no, csv_idx + 1, "V value")
                struct.pack_into("<i", prefix, base + c * 4, v or 0)
    data_size = str_ofs + len(str_blob)
    struct.pack_into("<i", prefix, 0, int(data_size))
    expanded = bytes(prefix) + bytes(str_blob)
    align = int(C.DBS_MAP_WIDTH * 4)
    padded_size = (len(expanded) + (align - 1)) // align * align
    dst = bytearray(padded_size)
    dst[: len(expanded)] = expanded
    if padded_size > len(expanded):
        st = len(expanded) + 1
        if st < padded_size:
            for i in range(st, padded_size):
                dst[i] = _msvcrt_rand_byte()
    header = struct.pack("<i", int(m_type))
    merged = _dbs_plane_xor_merge(bytes(dst))
    packed = bytearray(lzss_pack(merged, suppress_empty_tail_group=True))
    if expected_size == len(header) + len(packed) + 1:
        packed = bytearray(lzss_pack(merged))
    _xor32_inplace(packed, C.DBS_XOR32_CODE)
    return header + packed
