import struct
import os
from . import ascii_lower, const as C, video
from .common import (
    collect_batch_files,
    eprint,
    fmt_kv,
    hint_help,
    parse_integer,
    parse_main_argv,
    prepare_batch_paths,
    run_batch,
    split_end_of_options,
    first_option_token,
    is_option_token,
)
from .path_policy import check_output_inputs, resolve_read_path, validate_input_paths


def _build_hi24_ranges(hi24):
    ranges = []
    s = 0
    cur = hi24[0]
    for i in range(1, len(hi24)):
        v = hi24[i]
        if v != cur:
            ranges.append((s, i - 1, cur))
            s = i
            cur = v
    ranges.append((s, len(hi24) - 1, cur))
    return ranges


def _warn_lossy_ogv_streams(path):
    try:
        stream_kinds = video.read_ogv_stream_kinds(path)
    except (EOFError, OSError, ValueError, struct.error):
        return
    if len(stream_kinds) <= 1 or "theora" not in stream_kinds:
        return
    all_streams = ",".join(stream_kinds)
    eprint(
        "warning: lossy conversion: "
        f"input .ogv streams={all_streams}; "
        "-v --c keeps only the first theora stream and ignores all other streams"
    )


def _confirm_overwrite(path):
    eprint(f"warning: output file already exists: {path}")
    eprint("Overwrite? [y/N]")
    try:
        return ascii_lower(input().strip(C.UNICODE_WHITESPACE)) in {"y", "yes"}
    except (EOFError, OSError, KeyboardInterrupt):
        return False


def _analyze_one(path):
    if ascii_lower(os.path.splitext(path)[1]) != ".omv":
        eprint("error: unsupported file type (expected .omv)")
        return 1
    try:
        info = video.read_omv_full_info(path)
    except (EOFError, OSError, ValueError, struct.error) as exc:
        eprint(f"error: analyze failed: {exc}")
        return 1
    basic = info.basic
    for key, value in (
        ("path", basic.path),
        ("type", "omv"),
        ("size_bytes", basic.size_bytes),
        ("oggs_offset", basic.oggs_offset),
        ("header_size", basic.header_size),
        ("ogv_size", basic.ogv_size),
    ):
        print(fmt_kv(key, value))
    if basic.stream_kinds:
        print(fmt_kv("streams", ",".join(basic.stream_kinds)))
    if info.outer:
        outer = info.outer
        print(fmt_kv("mode", outer.dword_28))
        print(fmt_kv("outer_header", "present"))
        for key, field in (
            ("outer_dword_0x28", "dword_28"),
            ("outer_dword_0x2c", "dword_2c"),
            ("outer_qword_0x30", "qword_30"),
            ("outer_dword_0x3c", "dword_3c"),
            ("outer_dword_0x40", "dword_40"),
            ("outer_dword_0x44", "dword_44"),
            ("outer_dword_0x48", "dword_48"),
            ("outer_dword_0x4c", "dword_4c"),
            ("outer_dword_0x50", "dword_50"),
        ):
            print(fmt_kv(key, getattr(outer, field)))
        print(fmt_kv("ogg_data_offset", info.ogg_data_offset))
    else:
        print(fmt_kv("outer_header", "absent"))
    if info.table_a:
        first = info.table_a[0]
        print(fmt_kv("tableA_entries", len(info.table_a)))
        print(
            fmt_kv(
                "tableA_0",
                f"page_no={first.page_no},bytes={first.page_bytes},x0={first.x0},back={first.back_link},aux0={first.aux0}",
            )
        )
    if info.table_b:
        first = info.table_b[0]
        print(fmt_kv("tableB_entries", len(info.table_b)))
        print(
            fmt_kv(
                "tableB_0",
                f"seq={first.seq},page_no={first.page_no},flags_lo8={first.flags & 255},time_ms={first.time_ms}",
            )
        )
        hi24 = [e.flags & 0xFFFFFF00 for e in info.table_b]
        uniq = sorted(set(hi24))
        ranges = _build_hi24_ranges(hi24)
        rs = [
            f"{a}:0x{v:06X}" if a == b else f"{a}-{b}:0x{v:06X}" for a, b, v in ranges
        ]
        print(fmt_kv("flags_hi24_variants", ",".join(rs)))
        print(fmt_kv("flags_hi24_variant_count", len(uniq)))
    if info.outer and (info.table_b or info.outer.dword_50):
        matches = info.outer.dword_50 == len(info.table_b)
        print(fmt_kv("expected_frames_match", int(matches)))
    if info.theora_serial is not None:
        print(fmt_kv("theora_serial", info.theora_serial))
    if info.theora_fps_num and info.theora_fps_den:
        print(fmt_kv("theora_fps", f"{info.theora_fps_num}/{info.theora_fps_den}"))
    if info.theora_kfgshift is not None:
        print(fmt_kv("theora_kfgshift", info.theora_kfgshift))
    if info.theora_pixfmt is not None:
        print(fmt_kv("theora_pixfmt", info.theora_pixfmt))
    if info.theora_pic_w and info.theora_pic_h:
        print(fmt_kv("theora_pic", f"{info.theora_pic_w}x{info.theora_pic_h}"))
    return 0


def main(argv):
    mode, argv, rc = parse_main_argv(argv, hint_help)
    if rc is not None:
        return rc
    argv, positional_args = split_end_of_options(argv)
    if mode == "a":
        unknown_option = first_option_token(argv)
        if unknown_option is not None:
            eprint(f"error: unknown option: {unknown_option}")
            return 2
        if positional_args is not None:
            argv.extend(positional_args)
        if len(argv) != 1:
            eprint("error: expected 1 input file for --a")
            hint_help()
            return 2
        try:
            inp = resolve_read_path(argv[0], kind="file")
        except (FileNotFoundError, NotADirectoryError):
            eprint(f"input not found: {argv[0]}")
            return 1
        return _analyze_one(inp)
    if mode == "c":
        mode_override = None
        flags_hi24 = 0
        mode_specified = False
        flags_specified = False
        refer_path = None

        def _parse_flags_spec(s):
            s = str(s).strip(C.UNICODE_WHITESPACE)
            if ":" not in s:
                if "," in s:
                    raise ValueError(
                        "flags list needs ranges: use start-end:0xXXXXXX,..."
                    )
                return parse_integer(s, 0)
            parts = (p.strip(C.UNICODE_WHITESPACE) for p in s.split(","))
            out = []
            for part in filter(None, parts):
                bounds, flags = part.split(":", 1)
                value = parse_integer(flags.strip(C.UNICODE_WHITESPACE), 0) & 0xFFFFFF00
                bounds = bounds.strip(C.UNICODE_WHITESPACE)
                if "-" in bounds:
                    start, end = (
                        bound.strip(C.UNICODE_WHITESPACE)
                        for bound in bounds.split("-", 1)
                    )
                    first = parse_integer(start) if start else 0
                    last = parse_integer(end) if end else None
                else:
                    first = last = parse_integer(bounds)
                out.append((first, last, value))
            return out

        positional = []
        i = 0
        while i < len(argv):
            a = argv[i]
            if a == "--mode":
                if i + 1 >= len(argv) or is_option_token(argv[i + 1]):
                    eprint("error: --mode expects a value")
                    return 2
                try:
                    mode_override = parse_integer(argv[i + 1], 0)
                except ValueError:
                    eprint("error: --mode expects an integer")
                    return 2
                mode_specified = True
                i += 2
                continue
            if a == "--flags":
                if i + 1 >= len(argv) or is_option_token(argv[i + 1]):
                    eprint("error: --flags expects a value")
                    return 2
                try:
                    flags_hi24 = _parse_flags_spec(argv[i + 1])
                    flags_specified = True
                except ValueError as e:
                    eprint(f"error: --flags {e}")
                    return 2
                i += 2
                continue
            if a == "--refer":
                if i + 1 >= len(argv) or is_option_token(argv[i + 1]):
                    eprint("error: --refer expects a path to .omv")
                    return 2
                refer_path = argv[i + 1]
                i += 2
                continue
            if is_option_token(a):
                eprint(f"error: unknown option: {a}")
                return 2
            positional.append(a)
            i += 1
        if positional_args is not None:
            positional.extend(positional_args)
        if len(positional) != 2:
            eprint("error: expected <input_ogv> <output_omv_or_dir> for --c")
            hint_help()
            return 2
        outp = positional[1]
        if not str(outp).strip(C.UNICODE_WHITESPACE):
            eprint("error: output path must not be empty")
            return 2
        try:
            inp = resolve_read_path(positional[0], kind="file")
        except (FileNotFoundError, NotADirectoryError):
            eprint(f"input not found: {positional[0]}")
            return 1
        treat_dir = (
            os.path.isdir(outp)
            or outp.endswith(("/", "\\"))
            or os.path.splitext(outp)[1] == ""
        )
        if treat_dir:
            stem = os.path.splitext(os.path.basename(inp))[0]
            outp2 = os.path.join(outp, stem + ".omv")
        else:
            outp2 = outp
        if refer_path is not None:
            try:
                refer_path = resolve_read_path(refer_path, kind="file")
            except (FileNotFoundError, NotADirectoryError):
                eprint(f"refer not found: {refer_path}")
                return 1
            try:
                validate_input_paths((inp, refer_path))
                ref_info = video.read_omv_full_info(refer_path)
            except (EOFError, OSError, ValueError, struct.error) as exc:
                eprint(f"error: refer analyze failed: {exc}")
                return 1
            if ref_info.outer is None or not ref_info.table_b:
                eprint("error: refer .omv missing outer header or tableB")
                return 1
            if ref_info.outer.dword_50 != len(ref_info.table_b):
                eprint("error: refer .omv frame count does not match tableB")
                return 1
            if not mode_specified:
                mode_override = ref_info.outer.dword_28
            if not flags_specified:
                hi24 = [e.flags & 0xFFFFFF00 for e in ref_info.table_b]
                uniq = sorted(set(hi24))
                if len(uniq) == 1:
                    flags_hi24 = uniq[0]
                else:
                    flags_hi24 = _build_hi24_ranges(hi24)
        try:
            inputs = (inp,) if refer_path is None else (inp, refer_path)
            check_output_inputs([outp2], inputs)
            overwrite = os.path.lexists(outp2)
            if overwrite and not _confirm_overwrite(outp2):
                eprint("Not overwriting - exiting")
                return 1
            _warn_lossy_ogv_streams(inp)
            video.build_omv_from_ogv(
                inp,
                outp2,
                exclusive=not overwrite,
                mode=mode_override,
                flags_hi24=flags_hi24,
            )
        except (EOFError, OSError, ValueError, struct.error) as exc:
            eprint(f"error: build failed: {exc}")
            return 1
        print(fmt_kv("wrote", outp2))
        return 0
    unknown_option = first_option_token(argv)
    if unknown_option is not None:
        eprint(f"error: unknown option: {unknown_option}")
        return 2
    if positional_args is not None:
        argv.extend(positional_args)
    inp, out_root, src_is_dir, rc = prepare_batch_paths(
        argv, hint_help, "error: expected <input> <output_dir> for --x"
    )
    if rc is not None:
        return rc
    if not src_is_dir and ascii_lower(os.path.splitext(inp)[1]) != ".omv":
        eprint("error: unsupported file type (expected .omv)")
        return 1
    files, rc = collect_batch_files(inp, src_is_dir, [".omv"], "no .omv files found")
    if rc is not None:
        return rc

    outputs = {}
    for src_path in files:
        rel = (
            os.path.relpath(src_path, inp) if src_is_dir else os.path.basename(src_path)
        )
        outputs[src_path] = os.path.join(out_root, os.path.splitext(rel)[0] + ".ogv")
    try:
        check_output_inputs(outputs.values(), files, distinct=True)
    except (OSError, ValueError) as exc:
        eprint(f"video output: {exc}")
        return 1

    def _proc(src_path):
        out_path = outputs[src_path]
        overwrite = os.path.lexists(out_path)
        if overwrite and not _confirm_overwrite(out_path):
            raise ValueError("Not overwriting")
        video.extract_ogv_from_omv(src_path, out_path, exclusive=not overwrite)
        return 1, out_path

    return run_batch(files, _proc)
