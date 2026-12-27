import json
import struct
import sys
import re
from collections import Counter, OrderedDict
from io import BytesIO
from pathlib import Path
from . import ascii_lower, const as C
from .native_ops import (
    lzss_unpack,
    lzss_pack,
    lzss32_pack,
    lzss32_unpack as lzss32,
    xor_cycle_inplace,
    palette_bgra,
    png_idat,
)
from .common import (
    directory_lock,
    find_named_path,
    find_named_paths,
    first_option_token,
    is_option_token,
    open_atomic_output,
    parse_integer,
    read_bytes,
    split_end_of_options,
)
from .path_policy import (
    check_output_inputs,
    same_file_path,
    open_read,
    read_directory,
    read_file_stat,
    resolve_read_path,
    windows_filename_key,
    validate_input_paths,
)

try:
    from PIL import Image, ImageChops
except Exception:
    Image = None
    ImageChops = None
_G00_TYPE_DESC = {
    0: "type0 (LZSS32 BGRA)",
    1: "type1 (LZSS paletted)",
    2: "type2 (cuts)",
    3: "type3 (JPEG xor)",
}
_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg")
_JPEG_SUFFIXES = (".jpg", ".jpeg")
_PNG_GREY_SCALES = {"L;2": 85, "L;4": 17}
_SIMPLE_G00_TYPES = (0, 1, 3)
_SIMPLE_EXT = {0: ".png", 1: ".png", 3: ".jpeg"}
_SIMPLE_COMP = {0: "LZSS32", 1: "LZSS"}
_TYPE2_SOURCE_CACHE_BYTES = 64 * 1024 * 1024
_TYPE2_MAX_IMPLICIT_SLOTS = 65_536
if len(C.G00_XOR_T) != 256:
    raise SystemExit(f"bad G00_XOR_T: {len(C.G00_XOR_T)}")


def need_pil():
    if Image is None:
        raise RuntimeError("need pillow: pip install pillow")


def _trim_image_edges(img):
    full = (0, 0, *img.size)
    if "A" in img.getbands():
        alpha = img.getchannel("A")
        bbox = alpha.getbbox()
        if alpha.getextrema()[0] == 255:
            rgb = img.convert("RGB")
            bg = Image.new("RGB", rgb.size, rgb.getpixel((0, 0)))
            bbox = ImageChops.difference(rgb, bg).getbbox()
    else:
        rgb = img.convert("RGB")
        bg = Image.new("RGB", rgb.size, rgb.getpixel((0, 0)))
        bbox = ImageChops.difference(rgb, bg).getbbox()
    if bbox and bbox != full:
        return img.crop(bbox), True
    return img, False


def lzss(b: bytes) -> bytes:
    if not b:
        raise ValueError("lzss short")
    return lzss_unpack(b)


def de_xor(b: bytes) -> bytes:
    out = bytearray(b)
    xor_cycle_inplace(out, C.G00_XOR_T, 0)
    return bytes(out)


def _check_type0_size(w: int, h: int, size: int):
    if not w or not h or size != w * h * 4:
        raise ValueError(f"type0 pixel data size mismatch: {w}x{h}, {size} bytes")


def _parse_simple_g00(d: bytes):
    if len(d) < 5:
        raise ValueError("g00 short")
    w, h = struct.unpack_from("<HH", d, 1)
    if d[0] == 0:
        if len(d) < 13:
            raise ValueError("type0 LZSS32 header is truncated")
        _, size = struct.unpack_from("<II", d, 5)
        _check_type0_size(w, h, size)
    return w, h, d[5:]


def _decode_simple_g00_bgra(t: int, pay: bytes, w: int, h: int) -> bytes:
    if t == 0:
        bgra = lzss32(pay)
        _check_type0_size(w, h, len(bgra))
        return bgra
    return type1_bgra(lzss(pay), w, h)


def type1_bgra(unp: bytes, w: int, h: int) -> bytes:
    if len(unp) < 2:
        raise ValueError("type1 short")
    pc = struct.unpack_from("<H", unp, 0)[0]
    po = 2 + pc * 4
    n = w * h
    if len(unp) < po + n:
        raise ValueError("type1 short")
    pal = struct.unpack_from(f"<{pc}I", unp, 2)
    idx = unp[po : po + n]
    return palette_bgra(pal, idx)


class _PngParts(list):
    def write(self, data):
        self.append(data)
        return len(data)


def _png_parts(data, width, height, chips):
    need_pil()
    from PIL import PngImagePlugin

    idat = png_idat(data, width, height, chips)
    parts = _PngParts([b"\x89PNG\r\n\x1a\n"])
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    PngImagePlugin.putchunk(parts, b"IHDR", header)
    chunk_size = 16 * 1024 * 1024
    for offset in range(0, len(idat), chunk_size):
        PngImagePlugin.putchunk(parts, b"IDAT", idat[offset : offset + chunk_size])
    PngImagePlugin.putchunk(parts, b"IEND")
    return parts


def _encode_png_bgra(bgra: bytes, w: int, h: int, trim: bool):
    need_pil()
    img = Image.frombytes("RGBA", (w, h), bgra, "raw", "BGRA")
    if trim:
        img, _cropped = _trim_image_edges(img)
    output = BytesIO()
    img.save(output, "PNG")
    return (output.getvalue(),)


def _type2_unp_and_cuts(d: bytes):
    if len(d) < 9:
        raise ValueError("type2 header is truncated")
    w, h, cut_cnt = struct.unpack_from("<HHi", d, 1)
    comp_off = 9 + cut_cnt * 24
    if cut_cnt < 0 or comp_off > len(d):
        raise ValueError("invalid type2 outer cut table")

    unp = lzss(d[comp_off:])
    table_end = 4 + cut_cnt * 8
    if len(unp) < table_end or struct.unpack_from("<I", unp, 0)[0] != cut_cnt:
        raise ValueError("invalid type2 inner cut table")
    cuts = []
    stored_blocks = set()
    for index, (offset, length) in enumerate(
        struct.iter_unpack("<Ii", memoryview(unp)[4:table_end])
    ):
        if length == 0:
            continue
        size = abs(length)
        if offset < table_end or size < C.G00_CUT_SZ or offset + size > len(unp):
            raise ValueError(f"type2 cut {index} is outside the image data")
        if length > 0:
            stored_blocks.add((offset, size))
        elif (offset, size) not in stored_blocks:
            raise ValueError(f"type2 cut {index} does not refer to an earlier block")
        cuts.append((index, offset, size))
    return w, h, cut_cnt, comp_off, unp, cuts


_G00_SPEC_RE = re.compile(
    rf"^(?P<path>.+?\.g00)(?::cut(?P<cut>[{C.UNICODE_DECIMAL_RANGES}]+))?$",
    re.ASCII | re.IGNORECASE,
)
_IMAGE_CUT_RE = re.compile(rf"^(.*)_cut([{C.UNICODE_DECIMAL_RANGES}]{{3,}})$")


def _parse_g00_spec(s: str):
    m = _G00_SPEC_RE.match(s)
    if not m:
        raise ValueError(f"bad g00 spec: {s}")
    raw_path = Path(m.group("path"))
    p = Path(resolve_read_path(raw_path, kind="file"))
    cut_s = m.group("cut")
    cut = parse_integer(cut_s) if cut_s is not None else None
    label = raw_path.stem
    if cut is not None:
        label = f"{label}_cut{cut:03d}"
    return p, cut, label


def _decode_type3_jpeg(payload: bytes) -> bytes:
    jpeg = de_xor(payload)
    if not jpeg.startswith(b"\xff\xd8"):
        raise ValueError("G00 type3 payload is not JPEG")
    pos = 2
    in_scan = saw_scan = False
    while pos < len(jpeg):
        if in_scan:
            pos = jpeg.find(b"\xff", pos)
            if pos < 0:
                break
        elif jpeg[pos] != 0xFF:
            break
        while pos < len(jpeg) and jpeg[pos] == 0xFF:
            pos += 1
        if pos == len(jpeg):
            break
        marker = jpeg[pos]
        pos += 1
        if marker == 0x01 or (in_scan and (marker == 0 or 0xD0 <= marker <= 0xD7)):
            continue
        if marker == 0xD9 and saw_scan:
            return jpeg
        if marker == 0 or 0xD0 <= marker <= 0xD9 or pos + 2 > len(jpeg):
            break
        length = struct.unpack_from(">H", jpeg, pos)[0]
        in_scan = marker == 0xDA
        if length < (8 if in_scan else 2) or pos + length > len(jpeg):
            break
        saw_scan |= in_scan
        pos += length
    raise ValueError("G00 type3 JPEG data is incomplete")


def _simple_to_pil(t: int, pay: bytes, w: int, h: int):
    if t == 3:
        with Image.open(BytesIO(_decode_type3_jpeg(pay)), formats=["JPEG"]) as image:
            return image.convert("RGBA")
    return Image.frombytes(
        "RGBA", (w, h), _decode_simple_g00_bgra(t, pay, w, h), "raw", "BGRA"
    )


def _decode_g00_main_layer(path, cut_index, type2_archives, reuse):
    if path in type2_archives:
        unp, cut_index_map = type2_archives[path] if reuse else type2_archives.pop(path)
    else:
        data = read_bytes(path)
        if not data:
            raise ValueError("empty")
        type_id = data[0]
        if type_id in _SIMPLE_G00_TYPES:
            if cut_index is not None:
                raise ValueError(f"{path}: cut{cut_index:03d} requires type 2")
            w, h, payload = _parse_simple_g00(data)
            return _simple_to_pil(type_id, payload, w, h), (0, 0)
        if type_id != 2:
            raise ValueError(f"unsupported type for merge: {type_id}")
        _, _, _, _, unp, cuts = _type2_unp_and_cuts(data)
        if not cuts:
            raise ValueError("type2 no cuts")
        cut_index_map = {index: (offset, size) for index, offset, size in cuts}
        if reuse:
            type2_archives[path] = unp, cut_index_map
    if cut_index is None:
        o, s = next(iter(cut_index_map.values()))
    else:
        entry = cut_index_map.get(cut_index)
        if entry is None:
            raise ValueError(f"type2 cut not found: cut{cut_index:03d}")
        o, s = entry
    block = unp[o : o + s]
    canvas, cw, ch = _render_cut_canvas(block)
    return Image.frombytes("RGBA", (cw, ch), canvas, "raw", "BGRA"), _type2_cut_header(
        block
    )["center"]


def _warn_overwrite(path: Path):
    if path.is_file():
        print(f"[WARN] overwriting existing file: {path}", file=sys.stderr)


def merge_g00_files(g00_paths, output_dir=None, trim: bool = False):
    specs = [_parse_g00_spec(x) for x in g00_paths]
    ps = [str(path) for path, _, _ in specs]
    remaining = Counter(ps)
    validate_input_paths(remaining, allow_same_file=True)
    need_pil()
    type2_archives = {}
    for index, (path, (_, cut, _)) in enumerate(zip(ps, specs, strict=True)):
        remaining[path] -= 1
        image, xy = _decode_g00_main_layer(
            path, cut, type2_archives, reuse=remaining[path] > 0
        )
        if index == 0:
            base_img, base_xy = image, xy
        else:
            dx = int(base_xy[0]) - int(xy[0])
            dy = int(base_xy[1]) - int(xy[1])
            base_img.alpha_composite(image, dest=(dx, dy))
    if output_dir:
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = Path.cwd()
    out_name = "+".join([lab for (_p, _c, lab) in specs]) + ".png"
    out_path = out_dir / out_name
    if trim:
        base_img, _cropped = _trim_image_edges(base_img)
    check_output_inputs([out_path], ps)
    _warn_overwrite(out_path)
    with open_atomic_output(out_path) as output:
        base_img.save(output, "PNG")
    return out_path


def _encode_simple(t, pay, w, h, trim):
    if t == 3:
        jpeg = _decode_type3_jpeg(pay)
        if not trim:
            return (jpeg,)
        need_pil()
        with Image.open(BytesIO(jpeg), formats=["JPEG"]) as img:
            image, cropped = _trim_image_edges(img)
            if not cropped:
                return (jpeg,)
            output = BytesIO()
            image.save(output, "JPEG")
            return (output.getvalue(),)
    bgra = _decode_simple_g00_bgra(t, pay, w, h)
    if t == 0 and not trim:
        return _png_parts(bgra, w, h, [(0, 0, w, h, 0)])
    return _encode_png_bgra(bgra, w, h, trim)


def _type2_extract_meta(ci: int, blk: bytes, outer_rects, dst_name: str):
    hdr = _type2_cut_header(blk)
    ox0, oy0, ox1, oy1, _, _ = outer_rects[ci]
    return {
        "index": ci,
        "source": dst_name,
        "center": hdr["center"],
        "canvas": hdr["canvas"],
        "canvas_rect": {"x0": ox0, "y0": oy0, "x1": ox1, "y1": oy1},
    }


def extract_outputs(path, out, trim):
    d = read_bytes(resolve_read_path(path, kind="file"))
    if not d:
        raise ValueError("empty")
    pre = path.stem
    t = d[0]
    if t in _SIMPLE_G00_TYPES:
        w, h, pay = _parse_simple_g00(d)
        dst = out / f"{pre}{_SIMPLE_EXT[t]}"
        parts = () if dst.is_file() else _encode_simple(t, pay, w, h, trim)
        yield dst, parts, None
        return
    if t != 2:
        raise ValueError("unknown type")
    need_pil()
    canvas_w, canvas_h, cut_cnt, comp_off, unp, cuts = _type2_unp_and_cuts(d)
    outer_rects = list(struct.iter_unpack("<6i", memoryview(d)[9:comp_off]))
    del d
    layout_path = out / f"{pre}.type2.json"
    cuts_meta = None if trim or layout_path.is_file() else [None] * cut_cnt
    for ci, o, s in cuts:
        dst = out / (f"{pre}.png" if cut_cnt == 1 else f"{pre}_cut{ci:03d}.png")
        exists = dst.is_file()
        if exists and cuts_meta is None:
            yield dst, (), None
            continue
        block = unp[o : o + s]
        check = None
        if cuts_meta is not None:
            meta = _type2_extract_meta(ci, block, outer_rects, dst.name)
            cuts_meta[ci] = meta
            check = layout_path, meta["canvas"]
        if exists:
            yield dst, (), check
        elif trim:
            yield dst, _encode_png_bgra(*_render_cut_canvas(block), trim), None
        else:
            yield dst, _png_parts(block, *_cut_chips(block)), check
    if not trim:
        parts = ()
        if cuts_meta is not None:
            parts = (_type2_layout_json(canvas_w, canvas_h, cuts_meta),)
        yield layout_path, parts, None


def publish_output(dst, parts, check, writer):
    if parts:
        is_text = isinstance(parts[0], str)
        options = {"encoding": "utf-8", "newline": "\r\n"} if is_text else {}
        try:
            with (
                writer,
                open_atomic_output(
                    dst,
                    "w" if is_text else "wb",
                    exclusive=True,
                    sync=False,
                    **options,
                ) as output,
            ):
                output.writelines(parts)
            return True
        except FileExistsError:
            if not dst.is_file():
                raise
    if check is not None:
        layout_path, canvas = check
        with Image.open(dst, formats=["PNG"]) as image:
            if image.size != canvas:
                raise ValueError(
                    f"cannot write {layout_path.name}: existing PNG {dst} "
                    f"has size {image.size}, expected {canvas}. "
                    "Use a separate output directory for untrimmed extraction."
                )
            image.load()
    return False


def _analyze_simple(t: int, pay: bytes, w: int, h: int):
    print("WH:", f"{w}x{h}")
    codec = _SIMPLE_COMP.get(t)
    if codec is None:
        print("JPEG(sig):", de_xor(pay[:2]).hex(), "(expect ffd8)")
        return
    arc, org = struct.unpack_from("<II", pay, 0)
    print(f"{codec}: arc={arc} org={org}")


def analyze_one(p: str):
    d = read_bytes(p)
    if not d:
        raise ValueError("empty")
    t = d[0]
    print("File:", p)
    print("Size:", len(d))
    print("Type:", t)
    if t in _SIMPLE_G00_TYPES:
        w, h, pay = _parse_simple_g00(d)
        _analyze_simple(t, pay, w, h)
        return
    if t != 2:
        raise ValueError("unknown type")
    w, h, cut_cnt, comp_off, unp, cuts = _type2_unp_and_cuts(d)
    print("Canvas:", f"{w}x{h}")
    print("CutCnt:", cut_cnt)
    arc, org = struct.unpack_from("<II", d, comp_off)
    print(f"LZSS: arc={arc} org={org}")
    print("CutTableCnt:", cut_cnt, "ValidCuts:", len(cuts))
    for ci, offset, _ in cuts[:50]:
        ct, cc, x, y, dx, dy, cx, cy, cw, ch = struct.unpack_from(
            "<B x H 8i", unp, offset
        )
        print(
            f"  Cut{ci:03d}: cut={cw}x{ch} disp=({x},{y},{dx},{dy}) center=({cx},{cy}) chips={cc} type={ct}"
        )
    if len(cuts) > 50:
        print("  ...")


def iter_g00(p):
    p = Path(resolve_read_path(p))
    if p.is_file():
        return [p]
    _, entries = read_directory(p)
    return sorted(
        validate_input_paths(
            Path(entry.path)
            for entry in entries
            if entry.is_file() and ascii_lower(entry.name).endswith(".g00")
        )
    )


def _validate_extract_outputs(files):
    sources = {windows_filename_key(p.stem): p for p in files}
    candidates = {}
    for name, path in sources.items():
        match = re.fullmatch(r"(.*)_cut[0-9]{3,}", name)
        if match is not None and match[1] in sources:
            base = sources[match[1]]
            candidates[str(base)] = base
            candidates[str(path)] = path
    targets = {}
    for path in sorted(candidates.values(), key=str):
        data = read_bytes(path)
        if not data:
            raise ValueError(f"empty g00: {path}")
        t = data[0]
        pre = path.stem
        if t in _SIMPLE_G00_TYPES:
            _parse_simple_g00(data)
            names = [f"{pre}{_SIMPLE_EXT[t]}"]
        elif t == 2:
            _w, _h, cut_cnt, _off, _unp, cuts = _type2_unp_and_cuts(data)
            names = [
                f"{pre}.png" if cut_cnt == 1 else f"{pre}_cut{ci:03d}.png"
                for ci, _o, _s in cuts
            ]
        else:
            raise ValueError(f"unknown g00 type: {path}")
        for name in names:
            key = windows_filename_key(name)
            previous = targets.get(key)
            if previous is not None:
                raise ValueError(
                    f"output path collision: {previous} and {path} -> {name}"
                )
            targets[key] = path


def run_extract(inp, out_dir, trim: bool = False):
    out_dir = Path(out_dir)
    try:
        fs = iter_g00(inp)
    except (FileNotFoundError, NotADirectoryError):
        print(f"[!] input not found: {inp}", file=sys.stderr)
        return 1
    if not fs:
        print(f"[!] no .g00 files found: {inp}", file=sys.stderr)
        return 1
    try:
        _validate_extract_outputs(fs)
    except (EOFError, OSError, ValueError, struct.error) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)
    from .parallel import parallel_g00_extract

    ok, sk, bad = parallel_g00_extract(fs, out_dir, trim=trim)
    print(f"Done. OK={ok} SKIP={sk} FAIL={bad}")
    return 0 if bad == 0 else 1


def _img_base_and_cut(p: Path):
    stem = p.stem
    m = _IMAGE_CUT_RE.match(stem)
    if m:
        return m.group(1), parse_integer(m.group(2))
    return stem, None


def _is_image_file(p: Path) -> bool:
    return ascii_lower(p.suffix) in _IMAGE_SUFFIXES


def _is_jpeg_file(p: Path) -> bool:
    return ascii_lower(p.suffix) in _JPEG_SUFFIXES


def _png16_rgba(source, key):
    if isinstance(key, tuple):
        with Image.open(source.fp, formats=["PNG"]) as low:
            low.tile[0] = low.tile[0]._replace(args="RGB;16L")
            low.info["transparency"] = tuple(value & 255 for value in key)
            low_alpha = low.convert("RGBA").getchannel("A")
        high = source
        high.info["transparency"] = tuple(value >> 8 for value in key)
    else:
        samples = source.tobytes("raw", "I;16B")
        low = Image.frombytes("L", source.size, samples[1::2])
        low_alpha = low.point(lambda value: 0 if value == key & 255 else 255)
        high = Image.frombytes("L", source.size, samples[::2])
        high.info["transparency"] = key >> 8
    rgba = high.convert("RGBA")
    rgba.putalpha(ImageChops.lighter(rgba.getchannel("A"), low_alpha))
    return rgba


def _load_image_bgra(p: Path):
    need_pil()
    p = Path(resolve_read_path(p, kind="file"))
    with Image.open(p) as source:
        key = source.info.get("transparency")
        raw_mode = (
            source.tile[0][3] if source.format == "PNG" and key is not None else None
        )
        if raw_mode in ("I;16B", "RGB;16B"):
            rgba = _png16_rgba(source, key)
        elif source.mode in ("I", "I;16"):
            rgba = source.point(lambda value: value / 256).convert("L").convert("RGBA")
        else:
            if raw_mode in _PNG_GREY_SCALES:
                source.info["transparency"] = key * _PNG_GREY_SCALES[raw_mode]
            rgba = source.convert("RGBA")
        w, h = rgba.size
        return rgba.tobytes("raw", "BGRA"), w, h


def _load_type3_jpeg(path: Path):
    if not _is_jpeg_file(path):
        raise ValueError("type3 expects .jpg/.jpeg input")
    need_pil()
    data = read_bytes(resolve_read_path(path, kind="file"))
    with Image.open(BytesIO(data), formats=["JPEG"]) as image:
        image.load()
        width, height = image.size
    return data, width, height


def _force_bgra_opaque(bgra: bytes):
    pixels = len(bgra) // 4
    if bgra[3::4].count(255) == pixels:
        return bgra, False
    buf = bytearray(bgra)
    buf[3::4] = b"\xff" * pixels
    return bytes(buf), True


def _load_type0_image_bgra(p: Path):
    bgra, w, h = _load_image_bgra(p)
    bgra, changed = _force_bgra_opaque(bgra)
    if changed:
        print(f"[WARN] type0 G00 ignores alpha; forced opaque: {p}", file=sys.stderr)
    return bgra, w, h


def _cut_chips(blk: bytes):
    _, chip_count, _, _, _, _, _, _, cw, ch = struct.unpack_from("<B x H 8i", blk, 0)
    if not (0 < cw <= 0xFFFF and 0 < ch <= 0xFFFF):
        raise ValueError("invalid cut canvas dimensions")
    chips = []
    pos = C.G00_CUT_SZ
    for _ in range(chip_count):
        if pos + C.G00_CHIP_SZ > len(blk):
            raise ValueError("cut block chip header short")
        px, py, _ctype, xl, yl = struct.unpack_from("<HHB x HH", blk, pos)
        if xl == 0 or yl == 0 or px + xl > cw or py + yl > ch:
            raise ValueError("chip out of bounds")
        pos += C.G00_CHIP_SZ
        end = pos + xl * yl * 4
        if end > len(blk):
            raise ValueError("cut block chip data short")
        chips.append((px, py, xl, yl, pos))
        pos = end
    return cw, ch, chips


def _render_cut_canvas(blk: bytes):
    cw, ch, chips = _cut_chips(blk)
    view = memoryview(blk)
    canvas = bytearray(cw * ch * 4)
    for px, py, xl, yl, offset in chips:
        row_bytes = xl * 4
        for ry in range(yl):
            so = offset + ry * row_bytes
            do = ((py + ry) * cw + px) * 4
            canvas[do : do + row_bytes] = view[so : so + row_bytes]
    return bytes(canvas), cw, ch


def _type2_cut_header(blk: bytes):
    cx, cy, cw, ch = struct.unpack_from("<4i", blk, 20)
    return {"center": (cx, cy), "canvas": (cw, ch)}


def _type2_layout_json(canvas_w: int, canvas_h: int, cuts_meta):
    payload = {
        "type": 2,
        "canvas": {"width": int(canvas_w), "height": int(canvas_h)},
        "cuts": [],
    }
    centers = [c["center"] for c in cuts_meta if c is not None]
    if centers:
        first_center = centers[0]
        if all(c == first_center for c in centers):
            payload["default_center"] = {
                "x": int(first_center[0]),
                "y": int(first_center[1]),
            }
    for meta in cuts_meta:
        if meta is None:
            payload["cuts"].append(None)
            continue
        cx, cy = meta["center"]
        cw, ch = meta["canvas"]
        entry = {
            "index": int(meta["index"]),
            "source": meta["source"],
            "source_rect": {"x": 0, "y": 0, "w": int(cw), "h": int(ch)},
            "canvas_rect": meta["canvas_rect"],
        }
        if payload.get("default_center") != {"x": int(cx), "y": int(cy)}:
            entry["center"] = {"x": int(cx), "y": int(cy)}
        payload["cuts"].append(entry)
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def _resolve_refer_base(refer_arg, base_name: str):
    try:
        reference = Path(resolve_read_path(refer_arg))
        if reference.is_dir():
            name = f"{base_name}.g00"
            selected = find_named_path(reference, name)
            if not selected:
                raise FileNotFoundError(reference / name)
            reference = Path(selected)
        return Path(resolve_read_path(reference, kind="file"))
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError(f"missing refer g00: {exc}") from None


def _resolve_create_out(inp: Path, out_arg, base_name: str):
    if out_arg is None:
        out_dir = inp.parent
        return out_dir / f"{base_name}.g00"
    outp = Path(out_arg)
    if outp.exists() and outp.is_dir():
        return outp / f"{base_name}.g00"
    if ascii_lower(outp.suffix) == ".g00" or (outp.exists() and outp.is_file()):
        outp.parent.mkdir(parents=True, exist_ok=True)
        return outp
    outp.mkdir(parents=True, exist_ok=True)
    return outp / f"{base_name}.g00"


def _infer_create_type(img_p: Path, type_opt):
    if type_opt is not None:
        return type_opt
    if _is_jpeg_file(img_p):
        return 3
    return 0


def _crop_bgra(bgra: bytes, full_w: int, x0: int, y0: int, w: int, h: int) -> bytes:
    if x0 == 0 and y0 == 0 and w == full_w and len(bgra) == w * h * 4:
        return bgra
    out = bytearray(w * h * 4)
    mv = memoryview(bgra)
    for y in range(h):
        so = ((y0 + y) * full_w + x0) * 4
        do = y * w * 4
        out[do : do + w * 4] = mv[so : so + w * 4]
    return bytes(out)


def _official_type2_tile_type_view(
    bgra: bytes, full_w: int, px: int, py: int, tw: int, th: int
) -> int:
    start = (py * full_w + px) * 4
    if bgra[start + 3] == 255:
        opaque_row = b"\xff" * tw
        for y in range(th):
            start = ((py + y) * full_w + px) * 4
            if bgra[start + 3 : start + tw * 4 : 4] != opaque_row:
                return 1
        return 0
    if bgra[start : start + 4] != b"\0" * 4:
        return 1
    zero_row = b"\0" * (tw * 4)
    for y in range(th):
        start = ((py + y) * full_w + px) * 4
        if bgra[start : start + tw * 4] != zero_row:
            return 1
    return 2


def _official_type2_tiles(bgra: bytes, w: int, h: int):
    nx = (w + 7) // 8
    ny = (h + 7) // 8
    tiles = []
    for ty in range(ny):
        row = []
        py = ty * 8
        th = min(8, h - py)
        for tx in range(nx):
            px = tx * 8
            tw = min(8, w - px)
            t = _official_type2_tile_type_view(bgra, w, px, py, tw, th)
            row.append({"type": t, "x": px, "y": py, "w": tw, "h": th})
        tiles.append(row)
    return tiles


def _official_type2_group_chips(tiles):
    ny = len(tiles)
    nx = len(tiles[0]) if ny else 0
    chips = []
    bbox = None
    for want in (0, 1):
        for ty in range(ny):
            for tx in range(nx):
                if tiles[ty][tx]["type"] != want:
                    continue
                x = tx
                row_w = 0
                while x < nx and tiles[ty][x]["type"] == want:
                    row_w += tiles[ty][x]["w"]
                    tiles[ty][x]["type"] = 2
                    x += 1
                height = tiles[ty][tx]["h"]
                y = ty + 1
                while y < ny:
                    rx = tx
                    this_w = 0
                    this_n = 0
                    while rx < nx and this_w <= row_w and tiles[y][rx]["type"] == want:
                        this_w += tiles[y][rx]["w"]
                        tiles[y][rx]["type"] = 2
                        rx += 1
                        this_n += 1
                    if this_w != row_w:
                        for back in range(this_n):
                            tiles[y][tx + back]["type"] = want
                        break
                    height += tiles[y][tx]["h"]
                    y += 1
                px = tiles[ty][tx]["x"]
                py = tiles[ty][tx]["y"]
                chip_w = row_w
                chip_h = height
                chips.append((px, py, want, chip_w, chip_h))
                x1 = px + chip_w - 1
                y1 = py + chip_h - 1
                if bbox is None:
                    bbox = [px, py, x1, y1]
                else:
                    bbox[0] = min(bbox[0], px)
                    bbox[1] = min(bbox[1], py)
                    bbox[2] = max(bbox[2], x1)
                    bbox[3] = max(bbox[3], y1)
    if bbox is None:
        bbox = [-1, -1, -1, -1]
    return chips, tuple(bbox)


def _build_type2_official_cut_block(bgra: bytes, w: int, h: int, cx=0, cy=0) -> bytes:
    tiles = _official_type2_tiles(bgra, w, h)
    chips, bbox = _official_type2_group_chips(tiles)
    x, y, x1, y1 = bbox
    dx = x1 - x + 1
    dy = y1 - y + 1
    cut_hdr = bytearray(C.G00_CUT_SZ)
    struct.pack_into(
        "<B x H 8i",
        cut_hdr,
        0,
        1,
        len(chips),
        int(x),
        int(y),
        int(dx),
        int(dy),
        int(cx),
        int(cy),
        int(w),
        int(h),
    )
    parts = [bytes(cut_hdr)]
    for px, py, ctype, xl, yl in chips:
        hdr = bytearray(C.G00_CHIP_SZ)
        struct.pack_into(
            "<HHB x HH", hdr, 0, int(px), int(py), int(ctype), int(xl), int(yl)
        )
        parts.append(bytes(hdr))
        parts.append(_crop_bgra(bgra, w, px, py, xl, yl))
    return b"".join(parts)


_LAYOUT_FILE_SUFFIXES = (".json", ".jsonc")
_LAYOUT_BASE_STRIP_SUFFIXES = (".g00", ".type2", ".layout")
_LAYOUT_SIDECAR_SUFFIXES = (
    ".g00.json",
    ".g00.jsonc",
    ".type2.json",
    ".type2.jsonc",
    ".json",
    ".jsonc",
)


def _strip_json_comments(text: str) -> str:
    out = []
    i = 0
    in_string = False
    escaped = False
    while i < len(text):
        ch = text[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < len(text) and text[i + 1] == "/":
            out.extend((" ", " "))
            i += 2
            while i < len(text) and text[i] not in "\r\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < len(text) and text[i + 1] == "*":
            out.extend((" ", " "))
            i += 2
            while i < len(text):
                if text[i] == "*" and i + 1 < len(text) and text[i + 1] == "/":
                    out.extend((" ", " "))
                    i += 2
                    break
                out.append(text[i] if text[i] in "\r\n" else " ")
                i += 1
            else:
                raise ValueError("unterminated JSON block comment")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_layout_file(p: Path) -> bool:
    name = ascii_lower(p.name)
    return name.endswith(_LAYOUT_FILE_SUFFIXES)


def _layout_base_name(p: Path) -> str:
    name = p.name
    lower_name = ascii_lower(name)
    for suf in reversed(_LAYOUT_FILE_SUFFIXES):
        if lower_name.endswith(suf):
            name = name[: -len(suf)]
            lower_name = ascii_lower(name)
            break
    for suf in _LAYOUT_BASE_STRIP_SUFFIXES:
        if lower_name.endswith(suf):
            name = name[: -len(suf)]
            break
    return name


def _find_layout_sidecar(inp_p: Path):
    candidates = []
    for suf in _LAYOUT_SIDECAR_SUFFIXES:
        candidates.append(inp_p.with_suffix(inp_p.suffix + suf))
        candidates.append(inp_p.with_suffix(suf))
    paths = find_named_paths(inp_p.parent, (path.name for path in candidates))
    for candidate in candidates:
        selected = paths.get(windows_filename_key(candidate.name))
        if selected is not None:
            return Path(selected)
    return None


def _layout_integer(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        return parse_integer(value)
    raise ValueError(f"type2 layout expected an integer, got {type(value).__name__}")


def _parse_json_xy(obj, field_name: str):
    if obj is None:
        return None
    if isinstance(obj, dict):
        if "x" in obj and "y" in obj:
            return _layout_integer(obj["x"]), _layout_integer(obj["y"])
    if isinstance(obj, (list, tuple)) and len(obj) == 2:
        return _layout_integer(obj[0]), _layout_integer(obj[1])
    raise ValueError(f"{field_name} must be {{x,y}} or [x,y]")


def _parse_json_canvas(obj):
    if isinstance(obj, dict) and "width" in obj and "height" in obj:
        w = _layout_integer(obj["width"])
        h = _layout_integer(obj["height"])
    elif isinstance(obj, (list, tuple)) and len(obj) == 2:
        w = _layout_integer(obj[0])
        h = _layout_integer(obj[1])
    else:
        raise ValueError("type2 layout canvas must be {width,height} or [width,height]")
    if w <= 0 or h <= 0:
        raise ValueError("type2 layout canvas width/height must be positive")
    return w, h


def _parse_json_rect(obj, field_name: str):
    if obj is None:
        return None
    if isinstance(obj, dict):
        if all(k in obj for k in ("x", "y", "w", "h")):
            x = _layout_integer(obj["x"])
            y = _layout_integer(obj["y"])
            w = _layout_integer(obj["w"])
            h = _layout_integer(obj["h"])
        elif all(k in obj for k in ("x0", "y0", "x1", "y1")):
            x = _layout_integer(obj["x0"])
            y = _layout_integer(obj["y0"])
            w = _layout_integer(obj["x1"]) - x + 1
            h = _layout_integer(obj["y1"]) - y + 1
        else:
            raise ValueError(f"{field_name} must use x/y/w/h or x0/y0/x1/y1")
    elif isinstance(obj, (list, tuple)) and len(obj) == 4:
        x, y, w, h = map(_layout_integer, obj)
    else:
        raise ValueError(f"{field_name} must be a rect object or [x,y,w,h]")
    if w <= 0 or h <= 0:
        raise ValueError(f"{field_name} width/height must be positive")
    return x, y, w, h


def _load_type2_layout_json(config_path: Path, default_source_hint: Path | None = None):
    try:
        with open_read(
            config_path, mode="r", encoding="utf-8-sig", errors="replace"
        ) as f:
            text = _strip_json_comments(f.read())
        obj = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"invalid type2 layout json: {config_path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("type2 layout root must be a JSON object")
    if "type" in obj and _layout_integer(obj["type"]) != 2:
        raise ValueError("type2 layout json type must be 2")
    if "canvas" not in obj:
        raise ValueError("type2 layout json requires canvas")
    canvas_w, canvas_h = _parse_json_canvas(obj["canvas"])
    defaults = obj.get("defaults") if isinstance(obj.get("defaults"), dict) else {}
    default_source = obj.get("default_source", defaults.get("source"))
    if default_source is None and default_source_hint is not None:
        default_source = default_source_hint
    default_center = _parse_json_xy(
        obj.get("default_center", defaults.get("center")), "default_center"
    ) or (0, 0)
    cuts_in = obj.get("cuts")
    if not isinstance(cuts_in, list):
        raise ValueError("type2 layout json requires cuts[]")
    cut_limit = min(len(cuts_in) + _TYPE2_MAX_IMPLICIT_SLOTS, (0xFFFFFFFF - 4) // 8)
    cuts = []
    sources = {}
    for raw in cuts_in:
        if raw is not None and not isinstance(raw, dict):
            raise ValueError("each cuts[] entry must be an object or null")
        index = raw.get("index") if raw is not None else None
        idx = len(cuts) if index is None else _layout_integer(index)
        if not 0 <= idx < cut_limit:
            raise ValueError(f"cut index must be in 0..{cut_limit - 1}")
        if idx >= len(cuts):
            cuts.extend([None] * (idx + 1 - len(cuts)))
        elif cuts[idx] is not None:
            raise ValueError(f"duplicate cut index: {idx}")
        if raw is None:
            continue
        source = raw.get("source", default_source)
        if source is None:
            raise ValueError(
                "type2 layout cut is missing source and no default source was provided"
            )
        if isinstance(source, str):
            source = source.replace("\\", "/")
        candidate = str(config_path.parent / source)
        if candidate not in sources:
            sources[candidate] = resolve_read_path(candidate, kind="file")
        source_rect = _parse_json_rect(
            raw.get("source_rect", raw.get("crop", raw.get("rect"))),
            "cuts[].source_rect/rect",
        )
        canvas_rect = _parse_json_rect(
            raw.get("canvas_rect", raw.get("target_rect")),
            "cuts[].canvas_rect/target_rect",
        )
        center = _parse_json_xy(raw.get("center"), "cuts[].center") or default_center
        cuts[idx] = {
            "source": sources[candidate],
            "source_rect": source_rect,
            "canvas_rect": canvas_rect,
            "center": center,
        }
    return {
        "canvas": (canvas_w, canvas_h),
        "cuts": cuts,
        "sources": sources.values(),
    }


def _build_type2_official_g00_from_image(
    img_p: Path | None, layout, decode_image
) -> bytes:
    cache = {}

    def _load_source(path):
        path = str(path)
        if path not in cache:
            cache[path] = decode_image(path)
        return cache[path]

    if layout is not None:
        canvas_w, canvas_h = layout["canvas"]
        cuts = layout["cuts"]
    else:
        _, canvas_w, canvas_h = _load_source(img_p)
        cuts = [
            {
                "source": img_p,
                "source_rect": (0, 0, canvas_w, canvas_h),
                "canvas_rect": (0, 0, canvas_w, canvas_h),
                "center": (0, 0),
            }
        ]
    unp = bytearray()
    unp += struct.pack("<I", len(cuts))
    table_pos = len(unp)
    unp += b"\x00" * (8 * len(cuts))
    outer = bytearray()
    entries = []
    for c in cuts:
        if c is None:
            outer += struct.pack("<6i", 0, 0, 0, 0, 0, 0)
            entries.append((len(unp), 0))
            continue
        src_bgra, src_w, src_h = _load_source(c["source"])
        source_rect = c.get("source_rect")
        canvas_rect = c.get("canvas_rect")
        if source_rect is None and canvas_rect is None:
            source_rect = (0, 0, src_w, src_h)
            canvas_rect = (0, 0, src_w, src_h)
        elif source_rect is None:
            tx, ty, tw, th = canvas_rect
            if src_w != tw or src_h != th:
                raise ValueError(
                    "cuts[] entry omits source_rect, but source image size does not match canvas_rect size"
                )
            source_rect = (0, 0, tw, th)
        elif canvas_rect is None:
            sx, sy, sw, sh = source_rect
            canvas_rect = (sx, sy, sw, sh)
        sx, sy, sw, sh = source_rect
        tx, ty, tw, th = canvas_rect
        if sw != tw or sh != th:
            raise ValueError(
                "source_rect and canvas_rect must have the same width/height"
            )
        if not (
            0 <= sx < src_w
            and 0 <= sy < src_h
            and sx + sw <= src_w
            and sy + sh <= src_h
        ):
            raise ValueError("source_rect is out of bounds")
        if not (
            0 <= tx < canvas_w
            and 0 <= ty < canvas_h
            and tx + tw <= canvas_w
            and ty + th <= canvas_h
        ):
            raise ValueError("canvas_rect is out of bounds")
        cx, cy = c["center"]
        crop = _crop_bgra(src_bgra, src_w, sx, sy, sw, sh)
        blk = _build_type2_official_cut_block(crop, sw, sh, cx, cy)
        off = len(unp)
        unp += blk
        entries.append((off, len(blk)))
        outer += struct.pack("<6i", tx, ty, tx + tw - 1, ty + th - 1, cx, cy)
    for i, (off, size) in enumerate(entries):
        struct.pack_into("<II", unp, table_pos + i * 8, off, size)
    hdr = bytearray()
    hdr.append(2)
    hdr += struct.pack("<HH", canvas_w, canvas_h)
    hdr += struct.pack("<i", len(cuts))
    hdr += bytes(outer)
    return bytes(hdr) + lzss_pack(bytes(unp), suppress_empty_tail_group=True)


def _report_single_update(report, img_p: Path, wh: tuple[int, int], changed: bool):
    report["base_wh"] = wh
    report["updates"] = [
        {"image": str(img_p), "cut": None, "wh": wh, "changed": changed}
    ]


def _build_g00_from_image(img_p: Path | None, g00_type: int, layout, decode_image):
    if g00_type == 0:
        bgra, w, h = _load_type0_image_bgra(img_p)
        return bytes([0]) + struct.pack("<HH", w, h) + lzss32_pack(bgra)
    if g00_type == 3:
        jpeg, w, h = _load_type3_jpeg(img_p)
        return bytes([3]) + struct.pack("<HH", w, h) + de_xor(jpeg)
    if g00_type == 1:
        raise ValueError("type1 create is not implemented yet; use --refer to update")
    if g00_type == 2:
        return _build_type2_official_g00_from_image(img_p, layout, decode_image)
    raise ValueError(f"unsupported create type: {g00_type}")


def _plan_type2_updates(unp: bytes, cuts: list, updates: list):
    cut_map = {ci: (o, s) for ci, o, s in cuts}
    single = len(cuts) == 1
    planned = []
    seen = {}
    for img_p, ci in updates:
        if ci is None:
            if not single:
                raise ValueError("type2 multiple cuts: require _cut### filename")
            ci = cuts[0][0]
        if ci not in cut_map:
            raise ValueError(f"type2 cut not found: {ci}")
        previous = seen.get(ci)
        if previous is not None:
            raise ValueError(
                f"duplicate update for cut{ci:03d}: {previous} and {img_p}"
            )
        seen[ci] = img_p
        o, s = cut_map[ci]
        blk = unp[o : o + s]
        canvas, cw, ch = _render_cut_canvas(blk)
        bgra, w, h = _load_image_bgra(img_p)
        if (w, h) != (cw, ch):
            raise ValueError(
                f"cut size mismatch for cut{ci:03d}: image={w}x{h} base={cw}x{ch}"
            )
        planned.append(
            {
                "image": img_p,
                "cut": ci,
                "wh": (w, h),
                "changed": bgra != canvas,
                "blk": blk,
                "bgra": bgra,
            }
        )
    return planned


def _rebuild_type2_cut_block(
    blk: bytes, bgra_canvas: bytes, width: int, height: int
) -> bytes:
    rebuilt = _build_type2_official_cut_block(bgra_canvas, width, height)
    return blk[:2] + rebuilt[2:20] + blk[20 : C.G00_CUT_SZ] + rebuilt[C.G00_CUT_SZ :]


def _apply_updates_to_g00(base_bytes: bytes, updates: list, type_expect, report: dict):
    if not base_bytes:
        raise ValueError("empty base g00")
    t = base_bytes[0]
    if type_expect is not None and t != type_expect:
        raise ValueError(f"base type={t} != --type {type_expect}")
    if t in (0, 1, 3):
        if len(updates) != 1 or updates[0][1] is not None:
            raise ValueError("this g00 type expects a single image (no _cut###)")
    if t == 0:
        img_p, _ = updates[0]
        bw, bh, payload = _parse_simple_g00(base_bytes)
        bgra, w, h = _load_type0_image_bgra(img_p)
        if (w, h) != (bw, bh):
            raise ValueError(f"size mismatch: image={w}x{h} base={bw}x{bh}")
        base_bgra = _decode_simple_g00_bgra(t, payload, bw, bh)
        is_changed = base_bgra != bgra
        _report_single_update(report, img_p, (bw, bh), is_changed)
        if not is_changed:
            return base_bytes
        return bytes([0]) + struct.pack("<HH", w, h) + lzss32_pack(bgra)
    if t == 3:
        img_p, _ = updates[0]
        bw, bh, payload = _parse_simple_g00(base_bytes)
        jpeg, w, h = _load_type3_jpeg(img_p)
        if (w, h) != (bw, bh):
            raise ValueError(f"size mismatch: image={w}x{h} base={bw}x{bh}")
        base_jpeg = _decode_type3_jpeg(payload)
        is_changed = base_jpeg != jpeg
        _report_single_update(report, img_p, (bw, bh), is_changed)
        if not is_changed:
            return base_bytes
        return bytes([3]) + struct.pack("<HH", bw, bh) + de_xor(jpeg)
    if t == 1:
        img_p, _ = updates[0]
        bgra, w, h = _load_image_bgra(img_p)
        bw, bh = struct.unpack_from("<HH", base_bytes, 1)
        if (w, h) != (bw, bh):
            raise ValueError(f"size mismatch: image={w}x{h} base={bw}x{bh}")
        unp = lzss(base_bytes[5:])
        base_bgra = type1_bgra(unp, w, h)
        is_changed = base_bgra != bgra
        _report_single_update(report, img_p, (bw, bh), is_changed)
        if not is_changed:
            return base_bytes
        pc = struct.unpack_from("<H", unp, 0)[0]
        po = 2 + pc * 4
        n = w * h
        pal = list(struct.unpack_from(f"<{pc}I", unp, 2))
        idx = bytearray(n)
        pal_map = {v: i for i, v in enumerate(pal)}
        mv = memoryview(bgra)
        for i in range(n):
            v = struct.unpack_from("<I", mv, i * 4)[0]
            j = pal_map.get(v)
            if j is None:
                raise ValueError(
                    "type1 pixel not in base palette; cannot repack losslessly"
                )
            idx[i] = j
        new_unp = bytearray(unp)
        new_unp[po : po + n] = idx
        return (
            bytes([1])
            + struct.pack("<HH", w, h)
            + lzss_pack(bytes(new_unp), suppress_empty_tail_group=True)
        )
    if t == 2:
        bw, bh, cut_cnt, off, unp, cuts = _type2_unp_and_cuts(base_bytes)
        if not cuts:
            raise ValueError("type2 no cuts")
        planned = _plan_type2_updates(unp, cuts, updates)
        changed = any(item["changed"] for item in planned)
        report["base_wh"] = (bw, bh)
        report["valid_cuts"] = len(cuts)
        report["updates"] = [
            {
                "image": str(item["image"]),
                "cut": item["cut"],
                "wh": item["wh"],
                "changed": item["changed"],
            }
            for item in planned
        ]
        if not changed:
            return base_bytes
        repl = {
            item["cut"]: _rebuild_type2_cut_block(
                item["blk"], item["bgra"], *item["wh"]
            )
            for item in planned
            if item["changed"]
        }
        by_range = {}
        for index, offset, size in cuts:
            by_range.setdefault((offset, size), []).append(index)
        table_end = 4 + cut_cnt * 8
        out = bytearray(unp[:table_end])
        pos = table_end
        for (offset, size), indices in sorted(by_range.items()):
            if offset < pos:
                raise ValueError("overlapping type2 cut blocks")
            out.extend(unp[pos:offset])
            pos = offset + size
            unchanged = [index for index in indices if index not in repl]
            if unchanged:
                for position, index in enumerate(unchanged):
                    entry = 4 + index * 8
                    length = struct.unpack_from("<i", unp, entry + 4)[0]
                    struct.pack_into(
                        "<Ii", out, entry, len(out), size if position == 0 else length
                    )
                out.extend(unp[offset:pos])
            for index in indices:
                block = repl.get(index)
                if block is not None:
                    struct.pack_into("<Ii", out, 4 + index * 8, len(out), len(block))
                    out.extend(block)
        out.extend(unp[pos:])
        return base_bytes[:off] + lzss_pack(bytes(out), suppress_empty_tail_group=True)
    raise ValueError("unknown type")


def _print_update_report(
    base_path: Path, rep: dict, base_bytes: bytes, new_bytes: bytes
):
    t = base_bytes[0]
    desc = _G00_TYPE_DESC[t]
    print(f"[*] refer={base_path}")
    print(f"    Type: {t} ({desc})")
    bw, bh = rep["base_wh"]
    print(f"    BaseWH: {bw}x{bh}")
    if rep.get("valid_cuts") is not None:
        print(f"    ValidCuts: {rep['valid_cuts']}")
    for u in rep["updates"]:
        cut = u["cut"]
        w, h = u["wh"]
        cut_s = f" cut{cut:03d}" if cut is not None else ""
        st = "CHG" if u["changed"] else "SAME"
        print(f"    [{st}]{cut_s} {u['image']} {w}x{h}")
    if new_bytes == base_bytes:
        print("    Result: unchanged (skip)")
    else:
        print(f"    Result: updated ({len(base_bytes)} -> {len(new_bytes)} bytes)")


def _print_create_report(
    out_path: Path,
    t: int,
    new_bytes: bytes,
    source: Path | None,
    layout: Path | None,
):
    desc = _G00_TYPE_DESC[t]
    print(f"[*] create={out_path}")
    print(f"    Type: {t} ({desc})")
    if layout is not None:
        print(f"    Layout: {layout}")
    else:
        print(f"    Source: {source}")
    print(f"    Result: created ({len(new_bytes)} bytes)")


def _resolve_compose_dir(out_arg, default_dir: Path):
    if out_arg is None:
        return default_dir
    out_dir = Path(out_arg)
    if out_dir.is_dir():
        return out_dir
    if out_dir.is_file() or ascii_lower(out_dir.suffix) == ".g00":
        raise ValueError("output must be a directory when input is a directory")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def _create_g00_files(targets, type_opt, *, use_sidecars=True):
    plans = []
    source_paths = {}
    for inp, out_path in targets:
        kind = _infer_create_type(inp, type_opt)
        image = inp if _is_image_file(inp) else None
        layout_path = None
        layout = None
        validate_input_paths([inp], seen=source_paths, allow_same_file=True)
        if kind == 2:
            if image is None:
                layout_path = inp
            elif use_sidecars:
                layout_path = _find_layout_sidecar(inp)
            if layout_path is not None:
                layout = _load_type2_layout_json(layout_path, default_source_hint=image)
                validate_input_paths(
                    [layout_path, *layout["sources"]],
                    seen=source_paths,
                    allow_same_file=True,
                )
        plans.append((out_path, kind, image, layout_path, layout))

    check_output_inputs(
        (out_path for out_path, *_ in plans), source_paths.values(), distinct=True
    )
    remaining_uses = Counter(
        source
        for _, _, _, _, layout in plans
        if layout is not None
        for source in set(layout["sources"])
    )
    cached_sources = OrderedDict()
    cached_bytes = 0

    def decode_image(path):
        nonlocal cached_bytes
        remaining = remaining_uses[path]
        if remaining:
            remaining_uses[path] -= 1
        cached = cached_sources.pop(path, None)
        if cached is None and remaining <= 1:
            return _load_image_bgra(path)
        if cached is not None:
            cached_bytes -= len(cached[1][0])
        info = read_file_stat(path)
        version = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        image = (
            cached[1]
            if cached is not None and cached[0] == version
            else _load_image_bgra(path)
        )
        image_bytes = len(image[0])
        if remaining > 1 and image_bytes <= _TYPE2_SOURCE_CACHE_BYTES:
            while cached_bytes + image_bytes > _TYPE2_SOURCE_CACHE_BYTES:
                _, (_, evicted) = cached_sources.popitem(last=False)
                cached_bytes -= len(evicted[0])
            cached_sources[path] = version, image
            cached_bytes += image_bytes
        return image

    for out_path, kind, image, layout_path, layout in plans:
        data = _build_g00_from_image(image, kind, layout, decode_image)
        _warn_overwrite(out_path)
        with open_atomic_output(out_path) as output:
            output.write(data)
        _print_create_report(out_path, kind, data, source=image, layout=layout_path)
        print(f"    Output: {out_path}")


def _update_g00_file(base_path, out_path, updates, type_opt):
    parent = out_path.resolve().parent
    parent.mkdir(parents=True, exist_ok=True)
    with directory_lock(parent / ".siglus-g00.lockdir", timeout=30):
        check_output_inputs([out_path], (image for image, _ in updates))
        in_place = same_file_path(out_path, base_path)
        base_bytes = read_bytes(base_path)
        report = {}
        data = _apply_updates_to_g00(base_bytes, updates, type_opt, report)
        changed = data != base_bytes
        if not in_place:
            _warn_overwrite(out_path)
        if changed or not in_place:
            with open_atomic_output(
                out_path, expected=base_bytes if in_place else None
            ) as output:
                output.write(data)
        _print_update_report(base_path, report, base_bytes, data)
        print(f"    Output: {out_path}")
    return changed


def _run_compose_file(ip: Path, out_arg, type_opt, refer_arg=None):
    do_update = refer_arg is not None
    if _is_image_file(ip):
        base_name, cut_idx = _img_base_and_cut(ip)
    elif _is_layout_file(ip):
        if do_update:
            raise ValueError("json input does not support --refer")
        if type_opt != 2:
            raise ValueError("json input is only accepted with --type 2")
        base_name, cut_idx = _layout_base_name(ip), None
    else:
        raise ValueError(
            f"unsupported input type (expected PNG, JPEG or a Type 2 layout): {ip}"
        )
    base_path = _resolve_refer_base(refer_arg, base_name) if do_update else None
    out_path = (
        base_path
        if do_update and out_arg is None
        else _resolve_create_out(ip, out_arg, base_name)
    )
    if do_update:
        _update_g00_file(base_path, out_path, [(ip, cut_idx)], type_opt)
    else:
        if cut_idx is not None:
            raise ValueError("create mode does not support _cut### inputs")
        _create_g00_files([(ip, out_path)], type_opt)
    return 0


def _run_type2_layout_dir(ip: Path, out_arg, type_opt, refer_arg):
    if refer_arg is not None or type_opt != 2:
        return None
    _, entries = read_directory(ip)
    cfgs = [
        Path(entry.path)
        for entry in sorted(entries, key=lambda entry: entry.name)
        if entry.is_file() and _is_layout_file(Path(entry.path))
    ]
    if not cfgs:
        return None
    validate_input_paths(cfgs)
    targets = {}
    for cfg in cfgs:
        base_name = _layout_base_name(cfg)
        key = windows_filename_key(base_name)
        previous = targets.get(key)
        if previous is not None:
            raise ValueError(
                f"output path collision: {previous[1]} and {cfg} -> {base_name}.g00"
            )
        targets[key] = (base_name, cfg)
    out_dir = _resolve_compose_dir(out_arg, ip)
    print(f"Compose(create:type2-json): {ip} -> {out_dir} ({len(cfgs)} layouts)")
    _create_g00_files(
        ((cfg, out_dir / f"{base_name}.g00") for base_name, cfg in targets.values()),
        type_opt,
    )
    print(f"Done. Targets={len(cfgs)} CREATED={len(cfgs)}")
    return 0


def _run_compose_dir(ip: Path, out_arg, type_opt, refer_arg=None):
    done = _run_type2_layout_dir(ip, out_arg, type_opt, refer_arg)
    if done is not None:
        return done
    _, entries = read_directory(ip)
    imgs = [
        Path(entry.path)
        for entry in sorted(entries, key=lambda entry: entry.name)
        if entry.is_file() and _is_image_file(Path(entry.path))
    ]
    if not imgs:
        raise ValueError(f"no PNG or JPEG files found: {ip}")
    validate_input_paths(imgs)
    groups = {}
    for p in imgs:
        base_name, cut_idx = _img_base_and_cut(p)
        key = windows_filename_key(base_name)
        if key not in groups:
            groups[key] = (base_name, [])
        groups[key][1].append((p, cut_idx))
    do_update = refer_arg is not None
    if not do_update:
        for base_name, ups in groups.values():
            if len(ups) > 1:
                raise ValueError(
                    f"output path collision: {ups[0][0]} and {ups[1][0]} -> {base_name}.g00"
                )
            if ups[0][1] is not None:
                raise ValueError(
                    f"create mode does not support multi-cut target: {base_name}"
                )
    total = len(groups)
    if do_update:
        refer_dir = Path(resolve_read_path(refer_arg, kind="dir"))
        out_dir = _resolve_compose_dir(out_arg, refer_dir)
        print(
            f"Compose(update): {ip} refer={refer_arg} -> {out_dir} ({len(imgs)} images, {total} targets)"
        )
        references = find_named_paths(
            refer_dir, (f"{base_name}.g00" for base_name, _ in groups.values())
        )
        plans = []
        for base_name, updates in groups.values():
            name = f"{base_name}.g00"
            reference = references.get(windows_filename_key(name))
            if reference is None:
                raise ValueError(f"missing refer g00: {refer_dir / name}")
            base_path = Path(reference)
            out_path = base_path if out_arg is None else out_dir / name
            plans.append((base_path, out_path, updates))
        check_output_inputs(
            (out_path for _, out_path, _ in plans),
            imgs,
            distinct=True,
            paired_inputs=((base_path, out_path) for base_path, out_path, _ in plans),
        )
        changed = 0
        for base_path, out_path, updates in plans:
            changed += _update_g00_file(base_path, out_path, updates, type_opt)
        print(f"Done. Targets={total} UPDATED={changed} SAME={total - changed}")
    else:
        out_dir = _resolve_compose_dir(out_arg, ip)
        print(
            f"Compose(create): {ip} -> {out_dir} ({len(imgs)} images, {total} targets)"
        )
        _create_g00_files(
            (
                (updates[0][0], out_dir / f"{base_name}.g00")
                for base_name, updates in groups.values()
            ),
            type_opt,
            use_sidecars=False,
        )
        print(f"Done. Targets={total} CREATED={total}")
    return 0


def run_compose(inp: str, out_arg, type_opt, refer_arg=None):
    try:
        ip = Path(resolve_read_path(inp))
    except (FileNotFoundError, NotADirectoryError):
        print(f"[!] input not found: {inp}", file=sys.stderr)
        return 1
    return (
        _run_compose_file(ip, out_arg, type_opt, refer_arg)
        if ip.is_file()
        else _run_compose_dir(ip, out_arg, type_opt, refer_arg)
    )


def _parse_compose_args(args):
    type_opt = None
    refer_arg = None
    rest = []
    option_args, positional_args = split_end_of_options(args[1:])
    i = 0
    while i < len(option_args):
        a = option_args[i]
        if a in ("--type", "--t"):
            if i + 1 >= len(option_args) or is_option_token(option_args[i + 1]):
                return None
            try:
                type_opt = parse_integer(option_args[i + 1], 0)
            except Exception:
                return None
            i += 2
            continue
        if a == "--refer":
            if i + 1 >= len(option_args) or is_option_token(option_args[i + 1]):
                return None
            refer_arg = option_args[i + 1]
            i += 2
            continue
        if is_option_token(a):
            return None
        rest.append(a)
        i += 1
    if positional_args is not None:
        rest.extend(positional_args)
    if len(rest) not in (1, 2):
        return None
    return type_opt, refer_arg, rest[0], rest[1] if len(rest) == 2 else None


def _parse_merge_args(args):
    if len(args) < 2:
        return None
    layers = []
    output_dir = None
    trim = False
    option_args, positional_args = split_end_of_options(args[1:])
    i = 0
    while i < len(option_args):
        a = option_args[i]
        if a == "--trim":
            trim = True
            i += 1
            continue
        if a in ("--o", "-o", "--output", "--output-dir"):
            if (
                i + 1 >= len(option_args)
                or is_option_token(option_args[i + 1])
                or output_dir is not None
            ):
                return None
            output_dir = option_args[i + 1]
            i += 2
            continue
        if is_option_token(a):
            return None
        layers.append(a)
        i += 1
    if positional_args is not None:
        layers.extend(positional_args)
    return (layers, output_dir, trim) if len(layers) >= 2 else None


def main(argv):
    args = list(argv)
    if not args:
        return 2
    if args[0] == "--a":
        option_args, positional_args = split_end_of_options(args[1:])
        if first_option_token(option_args) is not None:
            return 2
        if positional_args is not None:
            option_args.extend(positional_args)
        if len(option_args) != 1:
            return 2
        try:
            analyze_one(resolve_read_path(option_args[0], kind="file"))
        except (EOFError, OSError, ValueError, struct.error) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        return 0
    if args[0] == "--x":
        option_args, positional_args = split_end_of_options(args[1:])
        trim = "--trim" in option_args
        rest = [a for a in option_args if a != "--trim"]
        if first_option_token(rest) is not None:
            return 2
        if positional_args is not None:
            rest.extend(positional_args)
        return run_extract(rest[0], rest[1], trim=trim) if len(rest) == 2 else 2
    if args[0] == "--c":
        parsed = _parse_compose_args(args)
        if parsed is None:
            return 2
        type_opt, refer_arg, inp, out_arg = parsed
        try:
            return run_compose(inp, out_arg, type_opt, refer_arg=refer_arg)
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return 1
    if args[0] == "--m":
        parsed = _parse_merge_args(args)
        if parsed is None:
            return 2
        layers, output_dir, trim = parsed
        try:
            out_p = merge_g00_files(layers, output_dir=output_dir, trim=trim)
            print(f"Merge: {out_p}")
            return 0
        except Exception as e:
            print(f"[!] {e}", file=sys.stderr)
            return 1
    return 2
