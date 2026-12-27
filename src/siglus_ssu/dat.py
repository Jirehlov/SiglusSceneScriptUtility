import json
import hashlib
import os
import struct
import sys
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from itertools import chain, islice
import siglus_ssu as _runtime
from .path_policy import read_file_stat, resolve_read_path, validate_input_paths
from . import const as C
from .native_ops import (
    _disam_native_config,
    disassemble_scn_bytes_native,
    is_native_available,
    native_accel,
)
from .common import (
    hx,
    fmt_ts,
    format_value,
    content_digest,
    I32_STRUCT,
    I32_PAIR_STRUCT,
    read_struct_list,
    max_pair_end,
    add_gap_sections,
    print_sections,
    diff_kv,
    build_sections,
    read_bytes,
    write_text,
    write_unique_bytes,
    looks_like_siglus_dat,
    new_disam_stats,
    add_elapsed_seconds,
    read_scn_metadata,
    read_scn_payload_header,
    decode_utf16le_strings,
    write_status,
    write_disam_totals,
    format_exe_el_source,
    xor_scene_string,
)


def decode_xor_utf16le_strings(dat, idx_pairs, blob_ofs, blob_end, *, indices=None):
    out = []
    if blob_ofs < 0 or blob_end < blob_ofs or blob_ofs > len(dat):
        return out
    blob_end = max(0, min(blob_end, len(dat)))
    selected = (
        enumerate(idx_pairs)
        if indices is None
        else ((index, idx_pairs[index]) for index in indices)
    )
    for si, (o, ln) in selected:
        if o < 0 or ln < 0:
            out.append("")
            continue
        a = blob_ofs + o * 2
        b = a + ln * 2
        if b > blob_end:
            out.append("")
            continue
        try:
            raw = xor_scene_string(dat[a:b], si)
            out.append(raw.decode("utf-16le", "surrogatepass"))
        except (UnicodeDecodeError, ValueError):
            out.append("")
    return out


_DECOMPILE_CACHE_BYTES = 256 * 1024 * 1024


def _build_decompile_hints(bundles):
    def _hint_status(bundle):
        name = os.path.basename(str(bundle.get("dat_path") or "")) or str(
            bundle.get("scene_name") or "<unknown>"
        )
        write_status(f"Building hints {name} ...")

    try:
        if is_native_available():
            cached_bundles = {}
            remaining_bytes = _DECOMPILE_CACHE_BYTES

            def native_bundles():
                nonlocal remaining_bytes
                bundle = next(bundles, None)
                while bundle is not None:
                    _hint_status(bundle)
                    yield bundle
                    cached = bundle["trace"].render_cache(remaining_bytes)
                    if cached is not None:
                        trace, retained_bytes = cached
                        dat_path = bundle["dat_path"]
                        cached_bundles[dat_path] = {
                            "trace": trace,
                            "dat_path": dat_path,
                            "complete": True,
                        }
                        remaining_bytes -= retained_bytes
                    try:
                        bundle = bundles.send(remaining_bytes)
                    except StopIteration:
                        return

            hints = native_accel.build_decompile_hints(
                _disam_native_config(), native_bundles()
            )
            if hints is not None:
                hints["cached_bundles"] = cached_bundles
            return hints
        from .decompiler import build_decompile_hints

        return build_decompile_hints(bundles, status=_hint_status)
    except Exception as exc:
        sys.stderr.write(f"decompile: failed to build hints: {exc}\n")
        return None


def _payload_metadata_trace(meta, pack_context):
    out = []
    names = meta.get("raw_names") or {}

    def emit(op, **fields):
        event = {"op": op}
        event.update({key: value for key, value in fields.items() if value is not None})
        out.append(event)

    for op, key in (("meta_label", "label_list"), ("meta_z_label", "z_label_list")):
        offsets = [int(value) for value in meta.get(key) or []]
        if key == "z_label_list":
            while offsets and offsets[-1] == 0:
                offsets.pop()
        emit(op, offsets=offsets)
    for command_id, offset in meta.get("cmd_label_list") or []:
        emit("meta_command_label", id=int(command_id), offset=int(offset))
    for op, key in (
        ("meta_scene_property_name_index", "scn_prop_name_index_list"),
        ("meta_scene_command_name_index", "scn_cmd_name_index_list"),
        ("meta_call_property_name_index", "call_prop_name_index_list"),
    ):
        for idx, (offset, size) in enumerate(meta.get(key) or []):
            emit(op, id=int(idx), offset=int(offset), size=int(size))

    prop_list = meta.get("scn_prop_list") or []
    prop_names = names.get("scn_prop_names") or []
    for idx in range(max(len(prop_list), len(prop_names))):
        item = prop_list[idx] if idx < len(prop_list) else None
        emit(
            "meta_scene_property",
            id=int(idx),
            form=int(item[0]) if item is not None else None,
            size=int(item[1]) if item is not None else None,
            name=str(prop_names[idx]) if idx < len(prop_names) else None,
        )

    command_list = meta.get("scn_cmd_list") or []
    command_names = names.get("scn_cmd_names") or []
    for idx in range(max(len(command_list), len(command_names))):
        emit(
            "meta_scene_command",
            id=int(idx),
            offset=int(command_list[idx]) if idx < len(command_list) else None,
            name=str(command_names[idx]) if idx < len(command_names) else None,
        )

    for idx, name in enumerate(names.get("call_prop_names") or []):
        emit("meta_call_property", id=int(idx), name=str(name))

    for idx, value in enumerate(meta.get("read_flag_list") or []):
        emit("meta_read_flag", id=int(idx), value=int(value))

    prepared = (pack_context or {}).get("_payload_prepared")
    if prepared is None:
        out.extend(_payload_pack_trace(pack_context))
    else:
        _, commands = prepared
        out.extend(commands.get((pack_context or {}).get("payload_scene_name"), ()))
    return out


def _payload_pack_trace(pack_context):
    out = []

    def emit(op, **fields):
        out.append(
            {
                "op": op,
                **{key: value for key, value in fields.items() if value is not None},
            }
        )

    context = pack_context or {}
    emit(
        "meta_pack_property_count",
        value=int(context.get("inc_property_cnt", 0) or 0),
    )
    for item in context.get("inc_property_defs") or []:
        emit(
            "meta_pack_property",
            id=item["id"],
            form=item["form"],
            size=item["size"],
            name=item["name"],
        )

    scene_names = context.get("scene_names") or []
    emit(
        "meta_pack_command_count",
        value=int(context.get("inc_command_cnt", 0) or 0),
    )
    for item in context.get("inc_command_defs") or []:
        scene_no = item["scn_no"]
        scene = str(scene_names[scene_no]) if 0 <= scene_no < len(scene_names) else None
        emit(
            "meta_pack_command",
            id=item["id"],
            name=item["name"],
            scene=scene,
            scene_no=scene_no if scene is None else None,
            offset=item["offset"],
        )
    return out


def prepare_payload_context(context):
    common = []
    commands = {}
    for event in _payload_pack_trace(context):
        if event["op"] == "meta_pack_command" and "scene" in event:
            commands.setdefault(event["scene"], []).append(event)
        else:
            common.append(event)
    prepared = dict(context or {})
    prepared["_payload_prepared"] = (_payload_trace_hash_bundles(common), commands)
    return prepared


def dat_disassembly_bundle(
    blob,
    dat_path=None,
    *,
    pack_context=None,
    scene_no=None,
    scene_name=None,
    emit_text=True,
    trace_profile=None,
    annotation_budget=None,
    with_trace=True,
    koe_filter=(),
    validated=False,
):
    try:
        payload_trace = trace_profile == "payload"
        literal_dialogues = trace_profile == "literal_dialogues"
        if len(blob) < C.SCN_HDR_SIZE:
            return None
        if (
            not emit_text
            and with_trace
            and trace_profile == "decompile"
            and is_native_available()
        ):
            header = (
                read_scn_payload_header(blob)
                if validated
                else read_validated_scn_header(blob)
            )
            if not header:
                return None
            trace, complete = native_accel.disassemble_scene_dat(
                _disam_native_config(),
                blob,
                header,
                pack_context,
                annotation_budget,
                _runtime._SCENE_STRING_XOR_MULTIPLIER,
            )
            return {
                "dat_path": dat_path,
                "scene_no": scene_no,
                "scene_name": scene_name,
                "trace": trace,
                "dis": None,
                "complete": complete,
            }
        sections, meta = dat_sections(
            blob, with_raw_names=emit_text or payload_trace, with_sections=emit_text
        )
        h = meta["header"]
        so = h["scn_ofs"]
        ss = h["scn_size"]
        if so < 0 or ss < 0 or so + ss > len(blob):
            return None
        scn = blob[so : so + ss]
        str_idx = meta["str_index_list"]
        str_blob_ofs = h.get("str_list_ofs", 0)
        str_blob_end = meta["str_blob_end"]
        label_list = meta["label_list"]
        z_label_list = meta["z_label_list"]
        parse_status = {}
        parameters = dict(
            scn=scn,
            label_list=label_list,
            z_label_list=z_label_list,
            cmd_label_list=meta.get("cmd_label_list"),
            scn_prop_defs=meta.get("scn_prop_defs"),
            scn_cmd_names=meta.get("scn_cmd_names"),
            call_prop_names=(
                (meta.get("raw_names") or {}).get("call_prop_names")
                if payload_trace
                else meta.get("call_prop_names")
            ),
            pack_context=pack_context,
            with_trace=with_trace,
            emit_text=emit_text,
            trace_profile=trace_profile,
        )
        if koe_filter:
            parameters["koe_filter"] = koe_filter
        if literal_dialogues:
            if is_native_available() and not meta["cmd_label_list"]:
                result = disassemble_scn_bytes_native(
                    {**parameters, "str_list": [], "string_count": len(str_idx)},
                    annotation_budget,
                    parse_status,
                )
                if parse_status.get("literal_dialogues") and parse_status["complete"]:
                    return {
                        "literal_dialogues": decode_xor_utf16le_strings(
                            blob, str_idx, str_blob_ofs, str_blob_end, indices=result[1]
                        ),
                        "complete": validated or scn_structure_valid(blob),
                    }
                parse_status.clear()
            parameters["trace_profile"] = None
        str_list = None
        if str_idx and payload_trace:
            from .native_ops import decode_payload_strings_native

            str_list = decode_payload_strings_native(
                blob, str_idx, str_blob_ofs, str_blob_end
            )
        if str_list is None:
            str_list = (
                decode_xor_utf16le_strings(blob, str_idx, str_blob_ofs, str_blob_end)
                if str_idx
                else []
            )
        parameters["str_list"] = str_list
        result = disassemble_scn_bytes_native(
            parameters,
            annotation_budget,
            parse_status,
            meta if trace_profile == "decompile" and with_trace else None,
        )
        if result is None:
            from .disam import disassemble_scn_bytes

            result = disassemble_scn_bytes(**parameters, parse_status=parse_status)
        dis, trace = result if with_trace else (result, None)
        if payload_trace and with_trace:
            from .native_ops import complete_payload_trace_native

            native = complete_payload_trace_native(trace, meta, pack_context, str_list)
            if native is not None:
                trace = native
            else:
                trace = _payload_metadata_trace(meta, pack_context) + list(trace or [])
        return {
            "header": h,
            "sections": sections,
            "meta": meta,
            "command_ranges": parse_status["command_ranges"],
            "str_list": str_list,
            "label_list": label_list,
            "z_label_list": z_label_list,
            "pack_context": dict(pack_context or {}),
            "scene_no": scene_no,
            "scene_name": scene_name,
            "dat_path": dat_path,
            "trace": trace,
            "dis": dis,
            "complete": parse_status["complete"]
            and (validated or scn_structure_valid(blob)),
        }
    except Exception:
        return None


def _pack_context_bytes(context):
    if not context:
        return b""
    section = "\n\n---- pack_context ----" + "".join(
        f"\n{key}: {format_value(value)}"
        for key, value in context.items()
        if key != "_global_elements"
    )
    return section.replace("\n", "\r\n").encode("utf-8")


def _write_dat_txt(
    dat_path, blob, out_dir, stats, bundle, *, emit_text=True, pack_bytes=None
):
    h = bundle.get("header") or {}
    str_list = bundle.get("str_list") or []
    label_list = bundle.get("label_list") or []
    z_label_list = bundle.get("z_label_list") or []
    dis = bundle.get("dis") or []
    so = int(h.get("scn_ofs", 0) or 0)
    ss = int(h.get("scn_size", 0) or 0)
    ended_unexpectedly = not bundle.get("complete")
    if ended_unexpectedly:
        stats["ended_unexpectedly"] += 1
        print(f"Disassembly of {os.path.basename(str(dat_path))} ended unexpectedly.")
    if not emit_text:
        return str(dat_path)
    out_name = os.path.basename(str(dat_path)) + ".txt"
    out_path = os.path.join(str(out_dir), out_name)
    lines = []
    lines.append("==== DAT DISASSEMBLY ====")
    lines.append(f"file: {dat_path}")
    lines.append(f"size: {len(blob):d}")
    lines.append(f"header_size: {int(h.get('header_size', 0) or 0):d}")
    lines.append(f"scn_ofs: {hx(so)}")
    lines.append(f"scn_size: {ss:d}")
    lines.append(f"str_cnt: {int(h.get('str_cnt', 0) or 0):d}")
    lines.append(f"label_cnt: {int(h.get('label_cnt', 0) or 0):d}")
    lines.append(f"z_label_cnt: {int(h.get('z_label_cnt', 0) or 0):d}")
    lines.append(f"cmd_label_cnt: {int(h.get('cmd_label_cnt', 0) or 0):d}")
    lines.append(f"scn_prop_cnt: {int(h.get('scn_prop_cnt', 0) or 0):d}")
    lines.append(f"scn_cmd_cnt: {int(h.get('scn_cmd_cnt', 0) or 0):d}")
    lines.append(f"namae_cnt: {int(h.get('namae_cnt', 0) or 0):d}")
    lines.append(f"read_flag_cnt: {int(h.get('read_flag_cnt', 0) or 0):d}")
    if bundle["scene_no"] is not None:
        lines.append(f"scene_no: {bundle['scene_no']:d}")
    if bundle.get("scene_name") not in (None, ""):
        lines.append(f"scene_name: {bundle.get('scene_name')}")
    lines.append("")
    lines.append("---- header ----")
    for key, value in h.items():
        lines.append(f"{key}: {value:d}")
    meta = bundle.get("meta") or {}
    for key in (
        "str_index_list",
        "cmd_label_list",
        "scn_prop_list",
        "scn_prop_names",
        "scn_prop_name_index_list",
        "scn_cmd_list",
        "scn_cmd_names",
        "scn_cmd_name_index_list",
        "call_prop_names",
        "call_prop_name_index_list",
    ):
        lines.append("")
        lines.append(f"---- {key} ----")
        values = (meta.get("raw_names") or {}).get(key, meta.get(key)) or []
        for idx, value in enumerate(values):
            lines.append(f"[{idx:d}] {format_value(value)}")
    if pack_bytes is None:
        pack_bytes = _pack_context_bytes(bundle["pack_context"])
    header = "\n".join(lines).replace("\n", "\r\n").encode("utf-8")
    lines = ["", "", "---- str_list (xor utf16le) ----"]
    for i, s in enumerate(str_list or []):
        lines.append(f"[{i:d}] {format_value(s)}")
    lines.append("")
    lines.append("---- namae_list ----")
    for idx, sid in enumerate(meta["namae_list"]):
        text = str_list[sid] if 0 <= sid < len(str_list) else None
        lines.append(
            f"[{idx:d}] str[{sid:d}] {format_value(text) if text is not None else ''}".rstrip()
        )
    lines.append("")
    lines.append("---- read_flag_list ----")
    for idx, line in enumerate(meta["read_flag_list"]):
        lines.append(f"[{idx:d}] line {line:d}")
    lines.append("")
    lines.append("---- label_list ----")
    for i, ofs in enumerate(label_list):
        lines.append(f"L{i:d} = {ofs & 0xFFFFFFFF:08X}")
    lines.append("")
    lines.append("---- z_label_list ----")
    for i, ofs in enumerate(z_label_list):
        lines.append(f"Z{i:d} = {ofs & 0xFFFFFFFF:08X}")
    used = [(0, min(C.SCN_HDR_SIZE, len(blob)))]
    used.extend(
        (start, end)
        for start, end, kind, _ in bundle.get("sections") or []
        if kind not in {"H", "G", "S", "s", "n", "Q"}
    )
    for name in ("str", "scn_prop_name", "scn_cmd_name", "call_prop_name"):
        base = int(h.get(f"{name}_list_ofs", 0))
        for offset, length in meta.get(f"{name}_index_list") or []:
            start = base + offset * 2
            end = start + length * 2
            if base >= 0 and offset >= 0 and 0 <= start <= end <= len(blob):
                used.append((start, end))
    gaps = []
    add_gap_sections(gaps, used, len(blob))
    if gaps:
        lines.append("")
        lines.append("---- uncovered_bytes ----")
        for start, end, _, _ in gaps:
            for offset in range(start, end, 16):
                lines.append(
                    f"{offset:08X}: {blob[offset : min(offset + 16, end)].hex(' ')}"
                )
    lines.append("")
    lines.append("---- scn_bytes disassembly ----")
    if not isinstance(dis, bytes):
        lines.extend(dis)
        dis = b""
    lines.append("")
    body = "\n".join(lines).replace("\n", "\r\n").encode("utf-8")
    return write_unique_bytes(out_path, header, pack_bytes, body, dis)


def _write_support_inc_lines(root, lines):
    out_path = os.path.join(root, "__decompiled.inc")
    merged = []
    seen = set()
    for decl in lines:
        text = decl.strip(C.UNICODE_WHITESPACE)
        if not text or text in seen:
            continue
        seen.add(text)
        merged.append(text)
    if merged:
        write_text(out_path, "\n".join(merged) + "\n", enc="utf-8")


def _write_decompiled_ss(dat_path, bundle, out_dir, hints):
    try:
        out_root = os.path.join(out_dir, "decompiled")
        stem = os.path.splitext(os.path.basename(str(dat_path)))[0]
        out_path = os.path.join(out_root, stem + ".ss")
        if "_native" in hints:
            source = native_accel.decompile_source(
                _disam_native_config(), bundle, hints["_native"]
            )
        else:
            from .decompiler import _Decompiler

            text = _Decompiler(bundle, hints=hints).decompile()
            source = text.replace("\n", "\r\n").encode("utf-8")
        return write_unique_bytes(out_path, source, sync=False)
    except Exception as exc:
        sys.stderr.write(f"decompile: {dat_path}: {exc}\n")
        return None


def process_dat_output_items(
    items, stats, decompile=False, *, emit_text=True, publish_dat=None, scene_sizes=()
):
    from .parallel import get_max_workers

    workers = (
        min(get_max_workers() * 2, 8) if decompile and is_native_available() else 1
    )
    if workers > 1:
        _disam_native_config()
    ready_items = []
    written_paths = []
    failed_paths = []
    annotation_budget = _DECOMPILE_CACHE_BYTES if decompile and not emit_text else None
    disassembly_finished = False

    def ordered_results(executor):
        if executor is None:
            for args in disassembly_jobs(items):
                yield disassemble(*args)
            return
        pending = deque()
        queue_limit = (2 if emit_text else 4) * workers
        byte_limit = 16 * 1024 * 1024
        queued_bytes = 0
        source = iter(items)
        priority = None
        if not emit_text and publish_dat is not None:
            sizes = list(islice(scene_sizes, queue_limit * 4))
            largest = max(sizes, default=0)
            if largest * workers > sum(sizes) and 2 * largest <= byte_limit:
                index = sizes.index(largest)
                preview = deque(islice(source, index + 1)) if index >= workers else ()
                if preview:
                    item = preview[-1]
                    priority = (
                        item,
                        executor.submit(
                            disassemble, item.copy(), annotation_budget, b""
                        ),
                    )
                    source = chain(
                        (preview.popleft() for _ in range(len(preview))), source
                    )
                    queued_bytes = largest
                    queue_limit -= 1
        for args in disassembly_jobs(source):
            if priority is not None and args[0] is priority[0]:
                pending.append((priority[1], largest))
                priority = None
                queue_limit += 1
                continue
            size = len(args[0]["blob"])
            while pending and (
                len(pending) >= queue_limit or queued_bytes + size > byte_limit
            ):
                future, used = pending.popleft()
                queued_bytes -= used
                yield future.result()
            pending.append((executor.submit(disassemble, *args), size))
            queued_bytes += size
        while pending:
            future, _ = pending.popleft()
            yield future.result()

    def disassembly_jobs(source):
        last_context = None
        pack_bytes = b""
        for item in source:
            name = os.path.basename(item["dat_path"])
            write_status(f"Disassembling {name} ...")
            context = item.get("pack_context")
            if emit_text and context is not last_context:
                pack_bytes = _pack_context_bytes(context)
                last_context = context
            yield item, annotation_budget, pack_bytes

    def disassemble(item, budget, pack_bytes):
        if publish_dat is not None:
            try:
                path = publish_dat(item)
                if path is None:
                    return None, None, None, 0
                item["dat_path"] = path
            except OSError as exc:
                sys.stderr.write(f"Failed to write {item['dat_path']}: {exc}\n")
                return item, None, None, 0
        dat_path = item["dat_path"]
        blob = item["blob"]
        bundle = dat_disassembly_bundle(
            blob,
            dat_path,
            pack_context=item.get("pack_context"),
            scene_no=item.get("scene_no"),
            scene_name=item.get("scene_name"),
            with_trace=decompile,
            trace_profile="decompile" if decompile else None,
            annotation_budget=budget,
            emit_text=emit_text,
            validated=publish_dat is not None,
        )
        if bundle is None:
            return item, None, None, 0
        local_stats = {"ended_unexpectedly": 0}
        try:
            out_path = _write_dat_txt(
                dat_path,
                blob,
                item["out_dir"],
                local_stats,
                bundle,
                emit_text=emit_text,
                pack_bytes=pack_bytes,
            )
        except Exception:
            out_path = None
        del bundle["dis"]
        return item, bundle, out_path, local_stats["ended_unexpectedly"]

    def iter_bundles(executor):
        nonlocal annotation_budget, disassembly_finished
        results = ordered_results(executor)
        while True:
            started = time.perf_counter()
            result = next(results, None)
            if result is None:
                disassembly_finished = True
                return
            add_elapsed_seconds(
                stats, "disassembly_seconds", time.perf_counter() - started
            )
            item, bundle, out_path, ended = result
            if item is None:
                continue
            stats["ended_unexpectedly"] += ended
            dat_path = item["dat_path"]
            if not out_path:
                failed_paths.append(dat_path)
                continue
            if decompile and not bundle["complete"]:
                sys.stderr.write(f"decompile: incomplete disassembly: {dat_path}\n")
                failed_paths.append(dat_path)
                continue
            written_paths.append(out_path)
            if decompile:
                ready_items.append(
                    {
                        "dat_path": dat_path,
                        "out_dir": item["out_dir"],
                        "pack_context": item.get("pack_context"),
                        "scene_no": item.get("scene_no"),
                        "scene_name": item.get("scene_name"),
                        "size": len(item["blob"]),
                    }
                )
            del item, result
            annotation_budget = yield bundle

    def decompile_jobs(cached_bundles):
        for item in sorted(ready_items, key=lambda value: value["size"], reverse=True):
            dat_path = item["dat_path"]
            write_status(f"Decompiling {os.path.basename(dat_path)} ...")
            yield item, cached_bundles.pop(dat_path, None)

    def render(item, bundle):
        dat_path = item["dat_path"]
        if bundle is None:
            try:
                bundle = dat_disassembly_bundle(
                    read_bytes(dat_path),
                    dat_path,
                    pack_context=item["pack_context"],
                    scene_no=item["scene_no"],
                    scene_name=item["scene_name"],
                    emit_text=False,
                    trace_profile="decompile",
                )
            except OSError:
                bundle = None
        if bundle is None or not bundle["complete"]:
            return dat_path
        if not _write_decompiled_ss(dat_path, bundle, item["out_dir"], hints):
            return dat_path
        return None

    with (
        ThreadPoolExecutor(max_workers=workers) if workers > 1 else nullcontext()
    ) as executor:
        bundles = iter_bundles(executor)
        if not decompile:
            for bundle in bundles:
                del bundle
        else:
            started = time.perf_counter()
            disassembly_before = stats["disassembly_seconds"]
            hints = _build_decompile_hints(bundles)
            if hints is not None:
                try:
                    out_root = os.path.join(ready_items[0]["out_dir"], "decompiled")
                    os.makedirs(out_root, exist_ok=True)
                    _write_support_inc_lines(out_root, hints["inc_lines"])
                except Exception as exc:
                    sys.stderr.write(
                        f"decompile: failed to write shared declarations: {exc}\n"
                    )
                    hints = None
            add_elapsed_seconds(
                stats,
                "decompile_hints_seconds",
                time.perf_counter()
                - started
                - (stats["disassembly_seconds"] - disassembly_before),
            )
            if hints is None:
                failed_paths.extend(item["dat_path"] for item in ready_items)
            else:
                started = time.perf_counter()
                jobs = decompile_jobs(hints.pop("cached_bundles", {}))
                if executor is None:
                    rendered = (render(*job) for job in jobs)
                else:
                    futures = [executor.submit(render, *job) for job in jobs]
                    rendered = (future.result() for future in futures)
                failed_paths.extend(path for path in rendered if path)
                add_elapsed_seconds(
                    stats, "decompile_seconds", time.perf_counter() - started
                )
    return {
        "written": written_paths,
        "failed_paths": failed_paths,
        "failed": bool(failed_paths) or not disassembly_finished,
    }


def _write_dat_disassembly(dat_path, blob, out_dir, stats):
    write_status(f"Disassembling {os.path.basename(str(dat_path))} ...")
    started = time.perf_counter()
    try:
        bundle = dat_disassembly_bundle(blob, dat_path, with_trace=False)
        if bundle is None:
            raise ValueError("scene data could not be parsed")
        out_path = _write_dat_txt(dat_path, blob, out_dir, stats, bundle)
    except Exception as exc:
        sys.stderr.write(f"failed to disassemble {dat_path}: {exc}\n")
        return None
    add_elapsed_seconds(stats, "disassembly_seconds", time.perf_counter() - started)
    return out_path


def read_validated_scn_header(blob):
    header = read_scn_payload_header(blob)
    if not header:
        return {}
    size = len(blob)
    cursor = C.SCN_HDR_SIZE
    for name, count_key, item_size in (
        ("str", "str_cnt", None),
        ("scn", "scn_size", 1),
        ("label_list", "label_cnt", 4),
        ("z_label_list", "z_label_cnt", 4),
        ("cmd_label_list", "cmd_label_cnt", 8),
        ("scn_prop_list", "scn_prop_cnt", 8),
        ("scn_prop_name", "scn_prop_name_cnt", None),
        ("scn_cmd_list", "scn_cmd_cnt", 4),
        ("scn_cmd_name", "scn_cmd_name_cnt", None),
        ("call_prop_name", "call_prop_name_cnt", None),
        ("namae_list", "namae_cnt", 4),
        ("read_flag_list", "read_flag_cnt", 4),
    ):
        count = header[count_key]
        if count < 0:
            return {}
        if item_size is not None:
            if header[f"{name}_ofs"] != cursor:
                return {}
            cursor += count * item_size
            continue
        index_end = cursor + count * I32_PAIR_STRUCT.size
        if (
            header[f"{name}_index_list_ofs"] != cursor
            or header[f"{name}_index_cnt"] != count
            or header[f"{name}_list_ofs"] != index_end
            or index_end > size
        ):
            return {}
        pairs = I32_PAIR_STRUCT.iter_unpack(memoryview(blob)[cursor:index_end])
        if name == "str":
            pairs = sorted(pairs)
        units = 0
        for offset, length in pairs:
            if offset != units or length < 0:
                return {}
            units += length
        cursor = index_end + units * 2
    if cursor != size:
        return {}
    for value in read_struct_list(
        blob, header["namae_list_ofs"], header["namae_cnt"], I32_STRUCT
    ):
        if not 0 <= value < header["str_cnt"]:
            return {}
    return header


def scn_structure_valid(blob):
    return bool(read_validated_scn_header(blob))


def _payload_trace_normalize_value(ev, key, value):
    if key == "value" and ev.get("text") is not None:
        return None
    if not isinstance(value, (dict, list)):
        return value
    out = []
    pending = [(key, value, out)]
    while pending:
        name, item, target = pending.pop()
        if item is None or (name == "value" and ev.get("text") is not None):
            continue
        if isinstance(item, dict):
            result = {}
            pending.extend((k, item[k], result) for k in sorted(item, reverse=True))
        elif isinstance(item, list):
            result = []
            pending.extend((name, child, result) for child in reversed(item))
        else:
            result = item
        if isinstance(target, dict):
            target[name] = result
        else:
            target.append(result)
    return out[0]


def _payload_trace_json(value):
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except RecursionError:
        parts = []
        pending = [(False, value)]
        while pending:
            literal, item = pending.pop()
            if literal:
                parts.append(item)
            elif isinstance(item, dict):
                parts.append("{")
                pending.append((True, "}"))
                for index, key in reversed(list(enumerate(sorted(item)))):
                    pending.append((False, item[key]))
                    pending.append((True, json.dumps(key, ensure_ascii=False) + ": "))
                    if index:
                        pending.append((True, ", "))
            elif isinstance(item, list):
                parts.append("[")
                pending.append((True, "]"))
                for index, child in reversed(list(enumerate(item))):
                    pending.append((False, child))
                    if index:
                        pending.append((True, ", "))
            else:
                parts.append(json.dumps(item, ensure_ascii=False, sort_keys=True))
        text = "".join(parts)
    return text.encode("utf-8", "surrogatepass")


def _payload_trace_hash_bundles(trace):
    full_h = hashlib.sha256()
    no_text_h = hashlib.sha256()
    full_size = 0
    no_text_size = 0
    full_wrote_line = False
    no_text_wrote_line = False

    def _update(hasher, size, wrote_line, norm):
        if not norm:
            return size, wrote_line
        data = _payload_trace_json(norm)
        if wrote_line:
            hasher.update(b"\n")
            size += 1
        hasher.update(data)
        size += len(data)
        return size, True

    for ev in trace:
        full_norm = {}
        no_text_norm = {}
        for key in sorted(ev):
            if key.startswith("_"):
                continue
            val = _payload_trace_normalize_value(ev, key, ev[key])
            if val is not None:
                full_norm[key] = val
                if key != "text":
                    no_text_norm[key] = val
        full_size, full_wrote_line = _update(
            full_h, full_size, full_wrote_line, full_norm
        )
        no_text_size, no_text_wrote_line = _update(
            no_text_h, no_text_size, no_text_wrote_line, no_text_norm
        )
    return {
        "full": {"size": full_size, "sha256": full_h.hexdigest()},
        "no_text": {"size": no_text_size, "sha256": no_text_h.hexdigest()},
    }


def _scn_payload_bundle(blob, pack_context, scene_name, with_trace):
    if blob is None:
        return None
    payload_context = dict(pack_context or {})
    if scene_name is not None:
        payload_context["payload_scene_name"] = str(scene_name)
    if not scn_structure_valid(blob):
        return {"status": "INCOMPLETE"}
    bundle = dat_disassembly_bundle(
        blob,
        pack_context=payload_context,
        scene_name=scene_name,
        emit_text=False,
        trace_profile="payload",
        with_trace=with_trace,
        validated=True,
    )
    if bundle is None:
        return None
    if not bundle["complete"]:
        return {"status": "INCOMPLETE"}
    prepared = payload_context.get("_payload_prepared")
    return {
        "trace": bundle["trace"],
        "common": prepared[0] if prepared else None,
        "strings": bundle["str_list"],
    }


def compare_scn_payload(
    left,
    right,
    *,
    pack_context1=None,
    pack_context2=None,
    scene_name=None,
    pack_context_equal=None,
):
    from .native_ops import compare_payload_traces_native

    identical = left == right and (
        pack_context1 == pack_context2
        if pack_context_equal is None
        else pack_context_equal
    )
    bundle1 = _scn_payload_bundle(left, pack_context1, scene_name, not identical)
    bundle2 = (
        bundle1
        if identical
        else _scn_payload_bundle(right, pack_context2, scene_name, True)
    )
    if any(b and b.get("status") == "INCOMPLETE" for b in (bundle1, bundle2)):
        return "INCOMPLETE"
    if not bundle1 or not bundle2:
        return "-"
    if identical:
        return "same"
    native = compare_payload_traces_native(bundle1["trace"], bundle2["trace"])
    if native is not None:
        return native
    strings1, strings2 = bundle1["strings"], bundle2["strings"]
    if bundle1["common"] != bundle2["common"] or len(strings1) != len(strings2):
        return "real_diff"
    hashes1 = _payload_trace_hash_bundles(bundle1["trace"])
    hashes2 = _payload_trace_hash_bundles(bundle2["trace"])
    if hashes1["full"] == hashes2["full"] and Counter(strings1) == Counter(strings2):
        return "same"
    if hashes1["no_text"] == hashes2["no_text"]:
        return "text_only"
    return "real_diff"


def dat_sections(blob, *, with_raw_names=True, with_sections=True):
    n = len(blob)

    def _validate_header_size(hs, n, default):
        if hs < default or hs > n:
            return default
        return hs

    h, hs, used, secs, sec, sec_fixed = build_sections(
        blob,
        C.SCN_HDR_FIELDS,
        C.SCN_HDR_SIZE,
        _validate_header_size,
        collect=with_sections,
    )
    sec(0, hs, "H", "scene_header")
    str_idx = read_struct_list(
        blob,
        h.get("str_index_list_ofs", 0),
        h.get("str_index_cnt", 0),
        I32_PAIR_STRUCT,
    )
    str_blob_end = h.get("str_list_ofs", 0) + max_pair_end(str_idx) * 2
    sec_fixed(
        h.get("str_index_list_ofs", 0),
        h.get("str_index_cnt", 0),
        8,
        "I",
        "str_index_list",
    )
    if h.get("str_list_ofs", 0) > 0 and str_blob_end > h.get("str_list_ofs", 0):
        sec(h.get("str_list_ofs", 0), str_blob_end, "S", "str_list (xor-encoded utf16)")
    so = h.get("scn_ofs", 0)
    ss = h.get("scn_size", 0)
    if so > 0 and ss > 0:
        sec(so, so + ss, "B", "scn_bytes")
    sec_fixed(
        h.get("label_list_ofs", 0), h.get("label_cnt", 0), 4, "L", "label_list (i32)"
    )
    sec_fixed(
        h.get("z_label_list_ofs", 0),
        h.get("z_label_cnt", 0),
        4,
        "Z",
        "z_label_list (i32)",
    )
    sec_fixed(
        h.get("cmd_label_list_ofs", 0),
        h.get("cmd_label_cnt", 0),
        8,
        "C",
        "cmd_label_list (i32,i32)",
    )
    sec_fixed(
        h.get("scn_prop_list_ofs", 0),
        h.get("scn_prop_cnt", 0),
        8,
        "P",
        "scn_prop_list (i32,i32)",
    )
    sec_fixed(
        h.get("scn_prop_name_index_list_ofs", 0),
        h.get("scn_prop_name_index_cnt", 0),
        8,
        "p",
        "scn_prop_name_index_list",
    )
    sec_fixed(
        h.get("scn_cmd_list_ofs", 0),
        h.get("scn_cmd_cnt", 0),
        4,
        "K",
        "scn_cmd_list (i32)",
    )
    sec_fixed(
        h.get("scn_cmd_name_index_list_ofs", 0),
        h.get("scn_cmd_name_index_cnt", 0),
        8,
        "k",
        "scn_cmd_name_index_list",
    )
    sec_fixed(
        h.get("call_prop_name_index_list_ofs", 0),
        h.get("call_prop_name_index_cnt", 0),
        8,
        "q",
        "call_prop_name_index_list",
    )
    sec_fixed(
        h.get("namae_list_ofs", 0), h.get("namae_cnt", 0), 4, "N", "namae_list (i32)"
    )
    sec_fixed(
        h.get("read_flag_list_ofs", 0),
        h.get("read_flag_cnt", 0),
        4,
        "R",
        "read_flag_list (i32)",
    )
    scn_meta = read_scn_metadata(blob, h)
    label_list = scn_meta.get("label_list") or []
    z_label_list = scn_meta.get("z_label_list") or []
    cmd_label_list = scn_meta.get("cmd_label_list") or []
    scn_prop_list = scn_meta.get("scn_prop_list") or []
    spn_idx = scn_meta.get("scn_prop_name_index_list") or []
    spn_end = int(scn_meta.get("scn_prop_name_blob_end", 0) or 0)
    if h.get("scn_prop_name_list_ofs", 0) > 0 and spn_end > h.get(
        "scn_prop_name_list_ofs", 0
    ):
        sec(h.get("scn_prop_name_list_ofs", 0), spn_end, "s", "scn_prop_name_list")
    scn_cmd_list = scn_meta.get("scn_cmd_list") or []
    scn_idx = scn_meta.get("scn_cmd_name_index_list") or []
    scn_end = int(scn_meta.get("scn_cmd_name_blob_end", 0) or 0)
    if h.get("scn_cmd_name_list_ofs", 0) > 0 and scn_end > h.get(
        "scn_cmd_name_list_ofs", 0
    ):
        sec(h.get("scn_cmd_name_list_ofs", 0), scn_end, "n", "scn_cmd_name_list")
    cpn_idx = scn_meta.get("call_prop_name_index_list") or []
    cpn_end = int(scn_meta.get("call_prop_name_blob_end", 0) or 0)
    if h.get("call_prop_name_list_ofs", 0) > 0 and cpn_end > h.get(
        "call_prop_name_list_ofs", 0
    ):
        sec(h.get("call_prop_name_list_ofs", 0), cpn_end, "Q", "call_prop_name_list")
    namae_list = scn_meta.get("namae_list") or []
    read_flag_list = scn_meta.get("read_flag_list") or []
    if with_sections:
        add_gap_sections(secs, used, n)
    scn_prop_names = scn_meta.get("scn_prop_name_list") or []
    meta = {
        "header": h,
        "str_blob_end": str_blob_end,
        "str_index_list": str_idx,
        "label_list": label_list,
        "z_label_list": z_label_list,
        "cmd_label_list": cmd_label_list,
        "scn_prop_list": scn_prop_list,
        "scn_prop_names": scn_prop_names,
        "scn_prop_name_index_list": spn_idx,
        "scn_prop_defs": [
            {
                "code": i,
                "form": int(it[0]),
                "extra": int(it[1]),
                "name": (
                    str(scn_prop_names[i])
                    if 0 <= i < len(scn_prop_names) and scn_prop_names[i] is not None
                    else ""
                ),
            }
            for i, it in enumerate(scn_prop_list or [])
            if isinstance(it, (list, tuple)) and len(it) >= 2
        ],
        "scn_cmd_list": scn_cmd_list,
        "scn_cmd_names": scn_meta.get("scn_cmd_name_list") or [],
        "scn_cmd_name_index_list": scn_idx,
        "call_prop_names": scn_meta.get("call_prop_name_list") or [],
        "call_prop_name_index_list": cpn_idx,
        "namae_list": namae_list,
        "read_flag_list": read_flag_list,
    }
    if with_raw_names:
        meta["raw_names"] = {
            f"{name}s": decode_utf16le_strings(
                blob,
                indices,
                h.get(f"{name}_list_ofs", 0),
                len(blob),
                errors="surrogatepass",
                strip_null=False,
                on_error="append_default",
                allow_empty_blob=True,
            )
            for name, indices in (
                ("scn_prop_name", spn_idx),
                ("scn_cmd_name", scn_idx),
                ("call_prop_name", cpn_idx),
            )
        }
    return secs, meta


def dat(path, blob: bytes, disam_out_dir=None) -> int:
    if len(blob) < C.SCN_HDR_SIZE:
        print("too small for dat header")
        return 1
    secs, meta = dat_sections(blob)
    h = meta.get("header") or {}
    print("header:")
    print(f"  header_size={h.get('header_size', 0):d}")
    print(f"  scn_ofs={hx(h.get('scn_ofs', 0))}  scn_size={h.get('scn_size', 0):d}")
    print("counts:")
    print(
        f"  str_cnt={h.get('str_cnt', 0):d}  label_cnt={h.get('label_cnt', 0):d}  z_label_cnt={h.get('z_label_cnt', 0):d}  cmd_label_cnt={h.get('cmd_label_cnt', 0):d}"
    )
    print(
        f"  scn_prop_cnt={h.get('scn_prop_cnt', 0):d}  scn_cmd_cnt={h.get('scn_cmd_cnt', 0):d}"
    )
    print(
        f"  namae_cnt={h.get('namae_cnt', 0):d}  read_flag_cnt={h.get('read_flag_cnt', 0):d}"
    )
    sp = (meta.get("raw_names") or {}).get("scn_prop_names") or []
    if sp:
        pv = sp[: C.MAX_LIST_PREVIEW]
        print(
            f"scn_prop_names (preview): {', '.join(map(format_value, pv)) + (' ...' if len(sp) > len(pv) else '')}"
        )
    sc = (meta.get("raw_names") or {}).get("scn_cmd_names") or []
    if sc:
        pv = sc[: C.MAX_LIST_PREVIEW]
        print(
            f"scn_cmd_names (preview): {', '.join(map(format_value, pv)) + (' ...' if len(sc) > len(pv) else '')}"
        )
    cp = (meta.get("raw_names") or {}).get("call_prop_names") or []
    if cp:
        pv = cp[: C.MAX_LIST_PREVIEW]
        print(
            f"call_prop_names (preview): {', '.join(map(format_value, pv)) + (' ...' if len(cp) > len(pv) else '')}"
        )
    print()
    print_sections(secs, len(blob))
    if not disam_out_dir:
        return 0
    disam_stats = new_disam_stats()
    out_txt = _write_dat_disassembly(path, blob, disam_out_dir, disam_stats)
    if not out_txt:
        print(f"failed to write: {path}.txt")
        return 1
    print()
    print(f"wrote: {out_txt}")
    write_disam_totals(disam_stats)
    return 0


def decode_scn_dat_with_candidates(blob: bytes, candidates=None):
    if looks_like_siglus_dat(blob):
        return bytes(blob)
    from . import textmap as _textmap

    cands = candidates or []
    if not cands:
        cands = [b""]
    for cand in cands:
        src = cand if isinstance(cand, dict) else {"exe_el": cand, "kind": "bytes"}
        exe_el = src.get("exe_el")
        sys.stderr.write(f"key source try: {format_exe_el_source(src)}\n")
        try:
            parsed, plain_blob, _enc = _textmap._parse_scn_dat_with_decrypt(
                blob, exe_el
            )
        except Exception:
            parsed = None
        if parsed:
            sys.stderr.write(f"key source accepted: {format_exe_el_source(src)}\n")
            return bytes(plain_blob)
        sys.stderr.write(
            f"key source rejected, falling back: {format_exe_el_source(src)}\n"
        )
    return bytes(blob)


def _parse_gameexe_ini_configs(txt):
    from . import GEI

    configs = {}
    for line in txt.split("\n"):
        key, separator, value = line.partition("=")
        key = key.strip(" \t\r")
        if separator and key:
            index = GEI.bgm_index(key)
            group = f"#BGM.{index}" if index is not None else key
            configs.setdefault(group, []).append((key, value.strip(" \t\r")))
    return configs


def analyze_gameexe_dat(path, explicit_angou: str = ""):
    from . import GEI

    try:
        path = resolve_read_path(path, kind="file")
    except (FileNotFoundError, NotADirectoryError):
        sys.stderr.write(f"not found: {path}\n")
        return 1
    blob = read_bytes(path)
    st = read_file_stat(path)
    print("==== Analyze ====")
    print(f"file: {path}")
    print("type: gameexe_dat")
    print(f"size: {len(blob):d} bytes ({hx(len(blob))})")
    print(f"mtime: {fmt_ts(st.st_mtime)}")
    print(f"sha256: {content_digest(blob)}")
    print()
    if not blob or len(blob) < 8:
        print("invalid gameexe.dat: too small")
        return 1
    hdr0, mode = struct.unpack_from("<ii", blob, 0)
    payload_size = max(0, len(blob) - 8)
    try:
        info, _ = GEI.read_gameexe_dat(path, blob, explicit_angou=explicit_angou)
    except Exception as e:
        sys.stderr.write(str(e) + "\n")
        return 1
    print("==== Meta ====")
    print(f"header0: {int(hdr0):d}")
    print(f"mode: {int(mode):d}")
    print(f"payload_size: {payload_size:d} bytes ({hx(payload_size)})")
    if int(mode) != 0:
        print(f"exe_el: {('present' if info.get('used_exe_el') else 'missing')}")
    lz0, lz1 = info.get("lzss_header") or (0, 0)
    print(f"lzss_header: {int(lz0):d}, {int(lz1):d}")
    print(
        f"lzss_size: {int(info.get('lzss_size', 0) or 0):d} bytes ({hx(int(info.get('lzss_size', 0) or 0))})"
    )
    print(
        f"raw_size: {int(info.get('raw_size', 0) or 0):d} bytes ({hx(int(info.get('raw_size', 0) or 0))})"
    )
    print()
    print("==== Structure ====")
    print("0x00000000: header (<ii>) 8 bytes")
    print(f"0x00000008: payload {payload_size:d} bytes")
    print(f"0x00000008: lzss_header (<II>) {int(lz0):d}, {int(lz1):d}")
    return 0


def compare_gameexe_dat(p1, p2, explicit_angou: str = ""):
    from . import GEI

    try:
        p1 = resolve_read_path(p1, kind="file")
        p2 = resolve_read_path(p2, kind="file")
    except (FileNotFoundError, NotADirectoryError) as exc:
        sys.stderr.write(f"not found: {exc.filename or exc}\n")
        return 1
    validate_input_paths([p1, p2], allow_same_file=True)
    b1 = read_bytes(p1)
    b2 = read_bytes(p2)
    if (not b1) or len(b1) < 8 or (not b2) or len(b2) < 8:
        sys.stderr.write("invalid Gameexe.dat: too small\n")
        return 1
    try:
        _, t1 = GEI.read_gameexe_dat(p1, b1, explicit_angou=explicit_angou)
        _, t2 = GEI.read_gameexe_dat(p2, b2, explicit_angou=explicit_angou)
    except Exception as e:
        sys.stderr.write(str(e) + "\n")
        return 1
    c1 = _parse_gameexe_ini_configs(t1)
    c2 = _parse_gameexe_ini_configs(t2)
    keys = sorted(set(c1.keys()) | set(c2.keys()))
    diffs = []
    for k in keys:
        v1 = c1.get(k)
        v2 = c2.get(k)
        if v1 == v2:
            continue
        diffs.append((k, v1, v2))
    if not diffs:
        print("Configs are identical.")
        return 0

    def format_values(group, entries):
        if not entries:
            return "<missing>"
        return " | ".join(
            value if key == group else f"{key}={value}" for key, value in entries
        )

    for k, v1, v2 in diffs:
        print(f"{k}: {format_values(k, v1)} -> {format_values(k, v2)}")
    return 0


def compare_dat(
    p1,
    p2,
    b1: bytes,
    b2: bytes,
    compare_payload=False,
    disam_to_input_dir=False,
) -> int:
    m1 = dat_sections(b1, with_raw_names=False)[1]
    m2 = dat_sections(b2, with_raw_names=False)[1]
    h1 = m1.get("header") or {}
    h2 = m2.get("header") or {}
    diffs = [
        diff_kv(k, h1.get(k), h2.get(k))
        for k in C.SCN_HDR_FIELDS
        if h1.get(k) != h2.get(k)
    ]
    if diffs:
        print("Header differences:")
        for d in diffs:
            print("  " + d)
    else:
        print("Header: identical")

    def _cmp_list(title, a, b):
        if a == b:
            print(f"{title}: identical ({len(a):d})")
            return
        print(f"{title}: different (len1={len(a):d} len2={len(b):d})")
        for i in range(min(12, max(len(a), len(b)))):
            v1 = a[i] if i < len(a) else None
            v2 = b[i] if i < len(b) else None
            if v1 != v2:
                print(f"  [{i:d}] {format_value(v1)} -> {format_value(v2)}")

    _cmp_list(
        "scn_prop_names",
        m1.get("scn_prop_names") or [],
        m2.get("scn_prop_names") or [],
    )
    _cmp_list(
        "scn_cmd_names",
        m1.get("scn_cmd_names") or [],
        m2.get("scn_cmd_names") or [],
    )
    _cmp_list(
        "call_prop_names",
        m1.get("call_prop_names") or [],
        m2.get("call_prop_names") or [],
    )
    payload_status = None
    if compare_payload:
        result = compare_scn_payload(b1, b2)
        payload_status = {"same": "identical", "-": "unavailable"}.get(result, result)
        print("payload compare (normalized scene runtime semantics): " + payload_status)
    if disam_to_input_dir:
        disam_stats = new_disam_stats()
        out1_dir = os.path.dirname(str(p1)) or "."
        out2_dir = os.path.dirname(str(p2)) or "."
        out1 = _write_dat_disassembly(p1, b1, out_dir=out1_dir, stats=disam_stats)
        out2 = _write_dat_disassembly(p2, b2, out_dir=out2_dir, stats=disam_stats)
        if out1 or out2:
            print()
        if out1:
            print(f"wrote: {out1}")
        else:
            print(f"failed to write: {p1}.txt")
        if out2:
            print(f"wrote: {out2}")
        else:
            print(f"failed to write: {p2}.txt")
        write_disam_totals(disam_stats)
        if not out1 or not out2:
            return 1
    return 1 if payload_status == "INCOMPLETE" else 0
