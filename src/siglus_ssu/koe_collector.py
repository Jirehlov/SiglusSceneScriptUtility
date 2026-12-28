import csv
import operator
import os
import re
from bisect import bisect_left, bisect_right
from collections import OrderedDict, defaultdict, deque, namedtuple
from dataclasses import dataclass, field as dataclass_field
from functools import cached_property, lru_cache
from itertools import chain, product
from types import SimpleNamespace

from . import const as C
from . import dat
from . import pck
from . import sound
from .word_count import MAX_EXPANDED_TEXT
from .disam import KOE_NO_LINE, KOE_TRACE_SITE
from .common import (
    I32_PAIR_STRUCT,
    I32_STRUCT,
    ascii_lower,
    parse_integer,
    to_i32,
    scn_expression_tables,
    split_element_code,
    eprint,
    read_bytes,
    open_atomic_output,
    is_auxiliary_dat_name,
    looks_like_siglus_pck,
    consume_angou_option,
    iter_exe_el_sources,
    looks_like_siglus_dat,
    split_end_of_options,
    is_option_token,
    read_scn_payload_header,
    read_struct_list,
)
from .path_policy import (
    check_output_inputs,
    open_read,
    read_directory,
    resolve_read_path,
    walk_read_directory,
    validate_input_paths,
    windows_filename_key,
)

_WINDOWS_RESERVED_DIR_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"{prefix}{digit}" for prefix in ("com", "lpt") for digit in "123456789¹²³"}
)
_KOE_RESERVED_DIR_NAMES = frozenset({"unreferenced", "koe_master.csv"})


def _safe_role_dir_name(value) -> str:
    raw = "" if value is None else str(value)
    if not raw:
        return "%EMPTY"
    trailing_start = len(raw)
    while trailing_start > 0 and raw[trailing_start - 1] in " .":
        trailing_start -= 1
    parts = []
    for index, char in enumerate(raw):
        if (
            char == "%"
            or ord(char) < 32
            or "\ud800" <= char <= "\udfff"
            or char in '<>:"/\\|?*'
            or (index >= trailing_start and char in " .")
        ):
            parts.extend(
                f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass")
            )
        else:
            parts.append(char)
    name = "".join(parts)
    device_base = windows_filename_key(raw.split(".", 1)[0].rstrip(" "))
    if (
        windows_filename_key(name) in _KOE_RESERVED_DIR_NAMES
        or device_base in _WINDOWS_RESERVED_DIR_NAMES
    ):
        name = f"%5F{name}"
    return name


def _progress_koe(count: int, koe_no: int):
    if count == 1 or count % 100 == 0:
        eprint(f"koe: processing {count}: KOE({int(koe_no):09d})")


def _duration_from_path(path: str):
    try:
        return sound.read_ogg_duration_seconds(path)
    except (OSError, ValueError, EOFError):
        return None


def _duration_from_ovk_entry_ogg(entry, ogg: bytes):
    try:
        return sound.estimate_ogg_duration_seconds(ogg, entry.sample_count)
    except (ValueError, EOFError):
        return None


def _iter_scene_dat_paths(scene_root: str):
    if os.path.isfile(scene_root):
        if ascii_lower(scene_root).endswith(".dat"):
            return [scene_root]
        return []
    if not os.path.isdir(scene_root):
        return []
    out = []
    for base, files in walk_read_directory(scene_root):
        for name in files:
            if ascii_lower(name).endswith(".dat"):
                out.append(os.path.join(base, name))
    out.sort()
    return out


def _bundle_relpath(bundle, scene_root: str):
    source = bundle.get("koe_source")
    if source:
        return source.replace("\\", "/")
    dat_path = bundle["dat_path"]
    if os.path.isdir(scene_root):
        return os.path.relpath(dat_path, scene_root).replace("\\", "/")
    return os.path.basename(dat_path)


def _iter_scene_bundles(scene_root: str, explicit_angou: str, read_paths):
    koe_filter = _operand_tables(C.CONST_PROFILE).koe_filter
    pck_name = os.path.basename(scene_root)
    if os.path.isfile(scene_root) and ascii_lower(pck_name).endswith(".pck"):
        read_paths.add(scene_root)
        blob = read_bytes(scene_root)
        if not looks_like_siglus_pck(blob):
            raise ValueError(f"koe: not a Siglus scene PCK: {scene_root}")
        hdr = pck.parse_i32_header(blob, C.PACK_HDR_FIELDS, C.PACK_HDR_SIZE)
        for item in pck.iter_pck_scene_dat_items(
            blob,
            input_pck=scene_root,
            hdr=hdr,
            explicit_angou=explicit_angou,
            read_paths=read_paths,
        ):
            scene_blob = item.get("blob")
            rel = str(item.get("relpath") or "")
            scene_name = item.get("scene_name")
            scene_no = item.get("scene_no")
            pack_context = item.get("pack_context")
            display = f"{pck_name}!{rel.replace('\\', '/')}"
            try:
                bundle = dat.dat_disassembly_bundle(
                    scene_blob,
                    os.path.abspath(scene_root) + "!" + rel.replace("/", "!"),
                    pack_context=pack_context,
                    scene_no=scene_no,
                    scene_name=scene_name,
                    emit_text=False,
                    trace_profile="koe",
                    koe_filter=koe_filter,
                )
            except Exception:
                bundle = None
            if not isinstance(bundle, dict):
                raise ValueError(f"koe: failed to disassemble scene: {display}")
            bundle["koe_source"] = display
            yield bundle, scene_blob
        return
    candidates_by_dir = {}
    scene_paths = {}
    directory_mode = os.path.isdir(scene_root)
    for dat_path in _iter_scene_dat_paths(scene_root):
        read_paths.add(dat_path)
        try:
            blob = read_bytes(dat_path)
        except OSError as exc:
            raise ValueError(
                f"koe: could not read scene DAT {dat_path}: {exc}"
            ) from exc
        if not looks_like_siglus_dat(blob):
            directory = os.path.dirname(os.path.abspath(dat_path))
            if directory not in candidates_by_dir:
                candidates_by_dir[directory] = list(
                    iter_exe_el_sources(
                        base_dir=directory,
                        explicit_angou=explicit_angou,
                        read_paths=read_paths,
                    )
                )
            blob = dat.decode_scn_dat_with_candidates(
                blob, candidates_by_dir[directory]
            )
        if not looks_like_siglus_dat(blob):
            if directory_mode and is_auxiliary_dat_name(dat_path):
                continue
            raise ValueError(f"koe: could not decode scene DAT: {dat_path}")
        bundle = dat.dat_disassembly_bundle(
            blob,
            dat_path,
            emit_text=False,
            trace_profile="koe",
            koe_filter=koe_filter,
        )
        if not isinstance(bundle, dict):
            raise ValueError(f"koe: failed to disassemble scene: {dat_path}")
        validate_input_paths([dat_path], seen=scene_paths)
        yield bundle, blob


_WINDOW_VOICES = frozenset(
    f"{owner}.{name}"
    for owner in (C.FM_GLOBAL, C.FM_MWND)
    for name in ("koe", "koe_play_wait", "koe_play_wait_key")
)
_STANDALONE_VOICES = frozenset(
    {
        f"{owner}.{name}"
        for owner in (C.FM_GLOBAL, C.FM_MWND)
        for name in ("exkoe", "exkoe_play_wait", "exkoe_play_wait_key")
    }
    | {f"{C.FM_GLOBAL}.{C.EXKOE_VOID_NAME}", "se.play_by_koe_no"}
)
_HISTORY_TEXT = "msgbk.add_msg"
_NAME_ALIAS = "global.namae"
_NAME_DELIMITERS = re.compile(rf"[{C.UNICODE_BRACKET_QUOTE_RANGES}]")
_COMMAND_KINDS = {
    **dict.fromkeys(_WINDOW_VOICES, "voice"),
    **dict.fromkeys(_STANDALONE_VOICES, "standalone"),
    "msgbk.add_koe": "history_voice",
    "msgbk.add_namae": "history_name",
    _HISTORY_TEXT: "history_text",
    "msgbk.insert_msg": "history_insert",
    "global.farcall": "farcall",
    "syscom.call_ex": "farcall_ex",
}
_SOUND_COMMANDS = frozenset(
    (
        "pcmch.play",
        "pcmch.ready",
        "pcmevent.start_loop",
        "pcmevent.start_oneshot",
        "pcmevent.start_random",
    )
)
_PLAYBACK_WAITS = frozenset(
    ("global.koe_wait", "global.koe_wait_key", "global.timewait", "global.timewait_key")
)
_SURROGATE = re.compile("[\ud800-\udfff]")
_NON_BMP = re.compile("[\ud800-\udfff\U00010000-\U0010ffff]")
_STRING_OPERATIONS = {
    "math.tostr_by_code": (1,),
    "str.cnt": (0,),
    "str.mid": (1, 2),
    "str.search": (1,),
}
_DIALOGUE_OPERATIONS = {"str.left": (1,), "math.tostr": (1,), "math.limit": (3,)}
_LIST_FORMS = {
    C.FM_INT: (C.FM_INTLIST, C.FM_INTLISTREF),
    C.FM_STR: (C.FM_STRLIST, C.FM_STRLISTREF),
}
_VOICE_KINDS = frozenset({"voice", "history_voice", "standalone"})
_SCRIPT_CALLS = frozenset({"call", "farcall", "gosub"})
_REFERENCE_EFFECTS = _VOICE_KINDS | _SCRIPT_CALLS
_CALL_EFFECTS = _SCRIPT_CALLS | {"farcall_ex", "schedule"}
_FACT_CHECKPOINTS = _CALL_EFFECTS | {
    "assign",
    "branch",
    "history_mode",
    "set_window",
    "unknown",
    "return",
    "end",
}
_FLOW = {C.CD_GOTO: None, C.CD_GOTO_TRUE: True, C.CD_GOTO_FALSE: False}
_STACK_ONLY = frozenset(
    {
        C.CD_NONE,
        C.CD_NL,
        C.CD_PUSH,
        C.CD_POP,
        C.CD_COPY,
        C.CD_COPY_ELM,
        C.CD_PROPERTY,
        C.CD_ELM_POINT,
        C.CD_ARG,
        C.CD_DEC_PROP,
        C.CD_OPERATE_1,
        C.CD_OPERATE_2,
    }
)
_WINDOW_WRITES = frozenset(
    {
        "name",
        "text",
        "voice",
        "next",
        "newline",
        "indent",
        "r",
        "close",
        "hide",
        "pause",
    }
)
_DIALOGUE_PRESENTATION = (
    _WINDOW_WRITES
    | _VOICE_KINDS
    | {
        "open",
        "set_window",
        "history_next",
        "history_name",
        "history_text",
    }
)
_WINDOW_MODES = {
    "msg_block": "open",
    "set_namae": "name",
    "print": "text",
    "r": "r",
    "page": "close",
    "clear": "close",
    "multi_msg": "multi",
    "next_msg": "next",
    "nl": "newline",
    "nli": "newline",
    "pp": "pause",
    "wait_msg": "wait",
    "msg_pp_block": "wait",
    "ruby": "wait",
    "indent": "indent",
    "clear_indent": "wait",
    "rep_pos": "wait",
    "close": "hide",
    "close_wait": "hide",
    "close_nowait": "hide",
    "end_close": "hide",
    "open": "wait",
    "open_wait": "wait",
    "open_nowait": "wait",
    "set_face": "wait",
    "clear_face": "wait",
    "start_slide_msg": "wait",
    "end_slide_msg": "wait",
    "msgbtn": "wait",
    "color": "wait",
    "size": "wait",
}
_QUIET_COMMANDS = frozenset(
    f"{owner}.{name}"
    for owner, members in (
        ("allevent", "check end wait"),
        (
            "bgm",
            "check get_play_pos pause play play_oneshot ready resume set_volume "
            "set_volume_max set_volume_min stop wait_fade wait_fade_key",
        ),
        ("bgmtable", "set_listen_by_name"),
        ("cgtable", "get_flag_no_by_name set_look_by_name"),
        (
            "counter",
            "check_active check_value get reset set start start_frame "
            "start_frame_loop start_frame_loop_real start_real stop wait wait_key",
        ),
        ("database", "check_item find_num find_str get_num get_str"),
        ("effect", "init"),
        ("excall", "check_alloc is_excall"),
        ("frameaction", "end is_end_action"),
        ("frameactionlist", "get_size resize"),
        ("g00buf", "load"),
        ("g00buflist", "free_all"),
        (
            C.FM_GLOBAL,
            "capture capture_free disp frame get_line_no get_mwnd get_scene_name "
            "get_title koe_check koe_check_get_chara_no koe_check_get_koe_no "
            "koe_check_is_ex_koe koe_get_volume koe_set_volume koe_set_volume_max "
            "koe_set_volume_min koe_wait koe_wait_key namae nop savepoint set_title "
            "set_waku timewait timewait_key wait_wipe wipe_end",
        ),
        (
            "group",
            "end get_decided_no get_hit_no init start start_cancel",
        ),
        ("input", "clear next"),
        (
            "intevent",
            "check end loop loop_real set set_real turn turn_once wait wait_key yure "
            "yure_once",
        ),
        ("inteventlist", "resize"),
        (C.FM_INTLIST, "get_size"),
        ("key", "is_down is_up on_down on_down_up on_up"),
        ("mask", "create init"),
        (
            "math",
            "abs cos limit linear max min rand sin sqrt timetable tostr tostr_by_code "
            "tostr_zen tostr_zero",
        ),
        ("mouse", "clear get_pos_x get_pos_y pos_x pos_y wheel"),
        (
            C.FM_MWND,
            "check_open get_close_anime_time get_close_anime_type get_filter_file "
            "get_open_anime_time get_open_anime_type get_waku_file get_window_pos_x "
            "get_window_pos_y init_filter_file init_waku_file init_window_pos "
            "set_close_anime_time set_close_anime_type set_filter_file "
            "set_open_anime_time set_open_anime_type set_waku_file "
            "set_window_moji_cnt set_window_pos",
        ),
        (
            "object",
            "change_file create create_copy_from create_movie create_movie_loop "
            "create_number create_rect create_string create_weather exist_type free "
            "get_button_hit_state get_file_name get_pat_cnt get_size_x get_size_y "
            "get_size_z get_type init load_gan pause_movie resume_movie set_button "
            "set_button_pushkeep set_button_state_disable set_button_state_normal "
            "set_button_state_select set_center set_center_rep "
            "set_child_sort_type_default set_clip set_number set_number_param set_pos "
            "set_rotate set_scale set_src_clip set_string set_string_param "
            "set_weather_param_type_a set_weather_param_type_b start_gan wait_movie "
            "wait_movie_key",
        ),
        ("objectlist", "get_size resize"),
        ("pcm", "play stop"),
        (
            "pcmch",
            "check pause play play_loop ready resume set_volume set_volume_max "
            "set_volume_min stop wait wait_fade wait_fade_key wait_key",
        ),
        ("pcmevent", "check start_loop start_oneshot start_random stop"),
        (
            "quake",
            "check end start start_all start_all_nowait start_all_wait "
            "start_all_wait_key start_nowait start_wait start_wait_key wait wait_key",
        ),
        ("screen", "shake"),
        (
            "script",
            "check_skip end_auto_mode end_bgmfade get_message_speed "
            "set_auto_mode_moji_cnt set_auto_savepoint_off set_auto_savepoint_on "
            "set_ctrl_skip_disable set_ctrl_skip_enable set_end_msg_by_key_disable "
            "set_end_msg_by_key_enable set_message_nowait_flag set_message_speed "
            "set_message_speed_default set_mouse_disp_off set_mouse_disp_on "
            "set_msg_async_mode_off set_msg_async_mode_on set_msg_async_mode_on_once "
            "set_msg_back_disable set_msg_back_enable set_mwnd_anime_off_flag "
            "set_shortcut_disable set_shortcut_enable set_skip_disable "
            "set_skip_enable set_skip_trigger",
        ),
        ("se", "play stop"),
        (
            C.FM_STR,
            "cnt get_code left left_len len lower mid mid_len right search "
            "search_last tonum upper",
        ),
        (C.FM_STRLIST, "get_size"),
        (
            "syscom",
            "change_save check_replay_koe copy_save end_save get_all_onoff "
            "get_auto_mode_min_wait get_auto_mode_moji_wait get_auto_mode_onoff_flag "
            "get_auto_skip_onoff_flag get_charakoe_onoff get_filter_color_a "
            "get_font_decoration get_global_extra_switch_onoff get_hide_mwnd_onoff_flag "
            "get_koe_onoff get_koemode get_message_nowait get_message_speed "
            "get_no_mwnd_anime_onoff get_no_wipe_anime_onoff get_replay_koe_chara_no "
            "get_save_cnt get_save_exist get_wheel_next_message_onoff save "
            "set_auto_mode_onoff_flag "
            "set_auto_skip_onoff_flag set_bgmfade_volume_default set_font_decoration "
            "set_global_extra_switch_onoff set_global_extra_switch_onoff_default "
            "set_hide_mwnd_enable_flag set_msg_back_enable_flag set_mwnd_btn_disable "
            "set_mwnd_btn_enable set_mwnd_btn_touch_disable "
            "set_mwnd_btn_touch_enable set_no_mwnd_anime_onoff_default "
            "set_skip_wipe_anime_onoff set_skip_wipe_anime_onoff_default "
            "set_sound_onoff set_syscom_menu_disable set_syscom_menu_enable",
        ),
        (
            "system",
            "check_active check_debug_flag check_file_exist check_file_exist_save_dir "
            "debug_messagebox_ok debug_write_log get_language",
        ),
    )
    for name in members.split()
)
_IGNORED_TRACE_COMMANDS = tuple(
    sorted(
        _QUIET_COMMANDS.difference(
            _STRING_OPERATIONS,
            _PLAYBACK_WAITS,
            _SOUND_COMMANDS,
            {_NAME_ALIAS},
        )
        | {
            f"{owner}.{member}"
            for owner in (C.FM_GLOBAL, C.FM_MWND)
            for member, mode in _WINDOW_MODES.items()
            if mode == "wait"
        }
    )
)
_IGNORED_DIALOGUE_COMMANDS = tuple(
    name for name in _IGNORED_TRACE_COMMANDS if name not in _DIALOGUE_OPERATIONS
)
_IGNORED_HISTORY_COMMANDS = tuple(
    name
    for name in _IGNORED_DIALOGUE_COMMANDS
    if name not in ("object.create", "script.set_auto_mode_moji_cnt")
)
_INT_UNARY = {
    C.OP_PLUS: operator.pos,
    C.OP_MINUS: operator.neg,
    C.OP_TILDE: operator.invert,
}
_INT_BINARY = {
    C.OP_PLUS: operator.add,
    C.OP_MINUS: operator.sub,
    C.OP_MULTIPLE: operator.mul,
    C.OP_AND: operator.and_,
    C.OP_OR: operator.or_,
    C.OP_HAT: operator.xor,
    C.OP_EQUAL: operator.eq,
    C.OP_NOT_EQUAL: operator.ne,
    C.OP_LESS: operator.lt,
    C.OP_LESS_EQUAL: operator.le,
    C.OP_GREATER: operator.gt,
    C.OP_GREATER_EQUAL: operator.ge,
    C.OP_LOGICAL_AND: lambda a, b: bool(a and b),
    C.OP_LOGICAL_OR: lambda a, b: bool(a or b),
}
_EQUAL_INT_RESULTS = {
    C.OP_MINUS: 0,
    C.OP_HAT: 0,
    C.OP_EQUAL: 1,
    C.OP_NOT_EQUAL: 0,
    C.OP_LESS: 0,
    C.OP_LESS_EQUAL: 1,
    C.OP_GREATER: 0,
    C.OP_GREATER_EQUAL: 1,
}
_NEGATED_COMPARISON = {
    C.OP_EQUAL: C.OP_NOT_EQUAL,
    C.OP_NOT_EQUAL: C.OP_EQUAL,
    C.OP_LESS: C.OP_GREATER_EQUAL,
    C.OP_LESS_EQUAL: C.OP_GREATER,
    C.OP_GREATER: C.OP_LESS_EQUAL,
    C.OP_GREATER_EQUAL: C.OP_LESS,
}
_REVERSED_COMPARISON = {
    C.OP_LESS: C.OP_GREATER,
    C.OP_LESS_EQUAL: C.OP_GREATER_EQUAL,
    C.OP_GREATER: C.OP_LESS,
    C.OP_GREATER_EQUAL: C.OP_LESS_EQUAL,
}


@dataclass(frozen=True, slots=True)
class _Parameter:
    form: int
    slot: int


@dataclass(frozen=True, slots=True)
class _CallArgument:
    form: int
    slot: int


@dataclass(frozen=True, slots=True)
class _CallResult:
    pc: int
    form: int


@dataclass(frozen=True, slots=True)
class _NameAlias:
    name: str


@dataclass(frozen=True, slots=True)
class _NameTemplate:
    parts: tuple[str | _NameAlias, ...]
    single_unit_names: bool = False
    sampled_unit: bool = False


@dataclass(frozen=True, slots=True)
class _TemplateOffset:
    offset: int
    widths: frozenset[tuple[_NameAlias, int]]


_PROJECTED_SCALARS = (int, str, _NameTemplate, _TemplateOffset)


@dataclass(frozen=True, slots=True)
class _Flag:
    bank: int
    index: object


@dataclass(frozen=True, slots=True)
class _SceneProperty:
    index: int
    form: int
    scene: str | int | None
    subscript: object = None


@dataclass(frozen=True, slots=True)
class _MessageWindow:
    stage: tuple
    index: object

    def resolve(self, facts):
        stage = tuple(_evaluate(part, facts) for part in self.stage)
        index = _evaluate(self.index, facts)
        if (
            type(index) is not int
            or index < 0
            or any(type(part) is not int or part < 0 for part in stage)
        ):
            return False
        if len(stage) == 1:
            stage = (
                C.ELM_GLOBAL_STAGE,
                _operand_tables(C.CONST_PROFILE).stage_receivers.index(stage[0]),
            )
        return (
            self
            if stage == self.stage and index == self.index
            else _MessageWindow(stage, index)
        )


_SCALAR_REFERENCES = (_Parameter, _CallArgument, _Flag, _SceneProperty)


@dataclass(frozen=True, slots=True)
class _IntRange:
    start: int = -(1 << 31)
    stop: int = 1 << 31
    excluded: frozenset = frozenset()

    def constrain(self, opcode, value):
        start, stop, excluded = self.start, self.stop, self.excluded
        if opcode == C.OP_EQUAL:
            return value if start <= value < stop and value not in excluded else None
        if opcode == C.OP_NOT_EQUAL:
            excluded |= {value}
        elif opcode in (C.OP_LESS, C.OP_LESS_EQUAL):
            stop = min(stop, value + (opcode == C.OP_LESS_EQUAL))
        else:
            start = max(start, value + (opcode == C.OP_GREATER))
        while start in excluded:
            start += 1
        while stop - 1 in excluded:
            stop -= 1
        if start >= stop:
            return None
        if stop == start + 1:
            return start
        return _IntRange(
            start, stop, frozenset(item for item in excluded if start < item < stop)
        )


_Operation = namedtuple(
    "_Operation", "opcode operands compares_strings", defaults=(False,)
)
_SYMBOLIC_VALUES = (*_SCALAR_REFERENCES, _Operation, _CallResult, _NameAlias)


def _uses_call_result(value):
    return isinstance(value, _CallResult) or (
        isinstance(value, _Operation)
        and any(_uses_call_result(part) for part in value.operands)
    )


@dataclass(frozen=True, slots=True)
class _Effect:
    kind: str
    args: tuple = ()
    window: _MessageWindow | bool | None = None
    waits_for_voice: bool = False


_FIXED_COMMANDS = {
    **dict.fromkeys(("global.jump", "global.owari"), _Effect("end")),
    "msgbk.go_next_msg": _Effect("history_next"),
    "global.clear_msgbk": _Effect("history_clear"),
    "script.set_msg_back_on": _Effect("history_mode", (True,)),
    "script.set_msg_back_off": _Effect("history_mode", (False,)),
    "script.ignore_r_on": _Effect("ignore_r", (True,)),
    "script.ignore_r_off": _Effect("ignore_r", (False,)),
    "global.wipe": _Effect("stage_copy"),
    "global.mask_wipe": _Effect("stage_copy"),
    "global.wipe_all": _Effect("stage_copy"),
    "global.mask_wipe_all": _Effect("stage_copy"),
    "global.koe_stop": _Effect("optional_close"),
}


@dataclass(frozen=True, slots=True)
class _Routine:
    effects: tuple
    writes: frozenset | None = frozenset()
    values: tuple = ()
    unknown_voices: frozenset = dataclass_field(default=frozenset(), compare=False)

    def apply(self, facts):
        facts = _discard_facts(facts, self.writes)
        return (*facts, *self.values) if self.values else facts


_Instruction = namedtuple("_Instruction", "pc line effect")
_HistoryEntry = namedtuple(
    "_HistoryEntry",
    "entry parser anchor scope argument body speaker render_arg bindings arrivals",
)
_FormattedBody = namedtuple("_FormattedBody", "rendered source")
_Dialogue = namedtuple(
    "_Dialogue",
    "name body late_name ignore_r possible_cut current history_enabled opened_window",
)
_UNKNOWN = _Effect("unknown")
_UNKNOWN_VOICE = _Effect("standalone", (None,))
_SELECTED_WINDOW = object()
_HISTORY_ENABLED = object()
_MAX_FLOW_STATES = 2048


def _body_text(pieces, *, trailing_layout=False):
    if not pieces:
        return ""
    end = len(pieces)
    while end and (
        pieces[end - 1] is None
        or trailing_layout
        and not pieces[end - 1].strip(" \u3000")
    ):
        end -= 1
    visible = pieces[:end]
    rendered = "".join("\n" if piece is None else piece for piece in visible)
    if None in visible:
        return _FormattedBody(
            rendered, "".join(piece for piece in visible if piece is not None)
        )
    return rendered


def _explicit_history_text(effects):
    name = ""
    if effects and effects[0].kind == "history_name":
        name = effects[0].args[0]
        effects = effects[1:]
    if (
        type(name) is not str
        or not effects
        or any(
            item.kind != "history_text" or type(item.args[0]) is not str
            for item in effects
        )
    ):
        return None
    body = "".join(item.args[0] for item in effects)
    return (name, body) if body else None


def _compare_strings(opcode, left, right, *, exact=False):
    left, right = ascii_lower(left), ascii_lower(right)
    if exact:
        if _NON_BMP.search(left) or _NON_BMP.search(right):
            left = left.encode("utf-16-be", "surrogatepass")
            right = right.encode("utf-16-be", "surrogatepass")
    elif not (
        left == right
        or not left
        or not right
        or left.isascii()
        and right.isascii()
        or opcode in (C.OP_EQUAL, C.OP_NOT_EQUAL)
        and all(
            ord(char) not in C.UNICODE_NON_ASCII_CASE_MAPPED
            for text in (left, right)
            for char in text
        )
    ):
        return None
    return int(_INT_BINARY[opcode](left, right))


@lru_cache(maxsize=4096)
def _bmp_length(text):
    return None if _NON_BMP.search(text) else len(text)


def _combine_offsets(left, right, sign=1):
    if type(right) is int:
        if type(left) is int:
            return to_i32(left + sign * right)
        return _TemplateOffset(to_i32(left.offset + sign * right), left.widths)
    if type(left) is int:
        if sign == 1:
            return _TemplateOffset(to_i32(left + right.offset), right.widths)
        return _TemplateOffset(
            to_i32(left - right.offset),
            frozenset((name, -width) for name, width in right.widths),
        )
    offset = to_i32(left.offset + sign * right.offset)
    if sign == -1 and left.widths == right.widths:
        return offset
    widths = dict(left.widths)
    for name, width in right.widths:
        widths[name] = widths.get(name, 0) + sign * width
    reduced = frozenset((name, width) for name, width in widths.items() if width)
    return _TemplateOffset(offset, reduced) if reduced else offset


def _compare_template_offsets(opcode, left, right):
    delta = _combine_offsets(left, right, -1)
    compare = _INT_BINARY[opcode]
    if type(delta) is int:
        return int(compare(delta, 0))
    lower = (
        delta.offset if all(width >= 0 for _, width in delta.widths) else float("-inf")
    )
    upper = (
        delta.offset if all(width <= 0 for _, width in delta.widths) else float("inf")
    )
    if opcode in (C.OP_EQUAL, C.OP_NOT_EQUAL):
        return int(opcode == C.OP_NOT_EQUAL) if lower > 0 or upper < 0 else None
    smaller, larger = compare(lower, 0), compare(upper, 0)
    return int(smaller) if smaller == larger else None


def _template_text(parts, single_unit_names, *, read_code_unit=False):
    merged = []
    length = 0
    for part in parts:
        if not part:
            continue
        length += len(part) if type(part) is str else 1
        if length > MAX_EXPANDED_TEXT:
            return None
        if type(part) is str and merged and type(merged[-1]) is str:
            merged[-1] += part
        else:
            merged.append(part)
    if not merged:
        return ""
    if len(merged) == 1 and type(merged[0]) is str:
        return merged[0]
    if any(type(part) is str and _bmp_length(part) is None for part in merged):
        return None
    sampled = read_code_unit and single_unit_names and len(merged) == 1
    return _NameTemplate(tuple(merged), single_unit_names, sampled)


def _template_names(text):
    if not isinstance(text, _NameTemplate):
        return ()
    return tuple(part for part in text.parts if isinstance(part, _NameAlias))


def _template_width(part, single_unit_names):
    if type(part) is str:
        return len(part)
    if single_unit_names:
        return 1
    return _TemplateOffset(0, frozenset(((part, 1),)))


def _split_template(parts, position, single_unit_names):
    if type(position) is int and position <= 0:
        return (), parts
    offset = 0
    for index, part in enumerate(parts):
        distance = _combine_offsets(position, offset, -1)
        if distance == 0:
            return parts[:index], parts[index:]
        if type(distance) is int and type(part) is str and 0 < distance < len(part):
            return (*parts[:index], part[:distance]), (
                part[distance:],
                *parts[index + 1 :],
            )
        offset = _combine_offsets(offset, _template_width(part, single_unit_names))
    distance = _combine_offsets(position, offset, -1)
    return (parts, ()) if type(distance) is int and distance >= 0 else None


@lru_cache(maxsize=4096)
def _template_string_operation(opcode, args, read_code_unit):
    template = args[0]
    parts = template.parts
    single = template.single_unit_names
    if opcode in ("str.cnt", "str.search"):
        needle = None
        if opcode == "str.search":
            if type(args[1]) is not str:
                return None
            needle = ascii_lower(args[1])
            if not needle:
                return 0
        offset = 0
        for part in parts:
            if needle is not None and type(part) is str:
                index = ascii_lower(part).find(needle)
                if index >= 0:
                    return _combine_offsets(offset, index)
            offset = _combine_offsets(offset, _template_width(part, single))
        if needle is None:
            return None if single and len(parts) == 1 else offset
        if len(parts) > 1 and _NAME_DELIMITERS.fullmatch(needle):
            return -1
        if all(
            ascii_lower(part.name).startswith(needle)
            for part in parts
            if isinstance(part, _NameAlias)
        ):
            return -1
        return None
    start, *lengths = (0, args[1]) if opcode == "str.left" else args[1:]
    if type(start) not in (int, _TemplateOffset):
        return None
    split = _split_template(parts, start, single)
    if split is None:
        return None
    _, suffix = split
    if not lengths:
        return _template_text(suffix, single)
    (length,) = lengths
    if type(length) not in (int, _TemplateOffset):
        return None
    if type(start) is int and start < 0:
        length = _combine_offsets(start, length)
    split = _split_template(suffix, length, single)
    return (
        _template_text(split[0], single, read_code_unit=read_code_unit)
        if split is not None
        else None
    )


def _string_operation(opcode, args, *, read_code_unit=False):
    text = args[0]
    if opcode == "math.tostr_by_code":
        if type(text) is int:
            code = text & 0xFFFF
            if code and not 0xD800 <= code <= 0xDFFF:
                return chr(code)
        return None
    if type(text) is _NameTemplate:
        return _template_string_operation(opcode, args, read_code_unit)
    length = _bmp_length(text) if type(text) is str else None
    if length is None:
        return None
    if opcode == "str.left":
        size = args[1]
        return text[: max(size, 0)] if type(size) is int else None
    if opcode == "str.cnt":
        return length
    if opcode == "str.search":
        needle = args[1]
        return (
            ascii_lower(text).find(ascii_lower(needle)) if type(needle) is str else None
        )
    offset, *rest = args[1:]
    if type(offset) is not int or (rest and type(rest[0]) is not int):
        return None
    start = max(0, min(length, offset))
    end = max(start, to_i32(offset + rest[0])) if rest else length
    return text[start:end]


def _concrete_ref(ref, facts):
    if isinstance(ref, _Flag) and type(ref.index) is not int:
        index = _evaluate(ref.index, facts)
        return _Flag(ref.bank, index) if type(index) is int and index >= 0 else None
    if (
        isinstance(ref, _SceneProperty)
        and ref.subscript is not None
        and type(ref.subscript) is not int
    ):
        index = _evaluate(ref.subscript, facts)
        if type(index) is not int or index < 0:
            return None
        return _SceneProperty(ref.index, ref.form, ref.scene, index)
    return ref


def _evaluate(value, bindings=()):
    if value is None or type(value) in (str, int):
        return value
    if isinstance(value, (_CallResult, _NameAlias)):
        return bindings.get(value) if type(bindings) is dict else None
    if isinstance(value, _SCALAR_REFERENCES):
        if not bindings:
            return None
        ref = _concrete_ref(value, bindings)
        bound = (
            bindings.get(ref)
            if type(bindings) is dict
            else next((data for param, data in bindings if param == ref), None)
        )
        return bound if type(bound) in _PROJECTED_SCALARS else None
    if not isinstance(value, _Operation):
        return value
    return _operate(
        value.opcode,
        tuple(_evaluate(arg, bindings) for arg in value.operands),
        exact_strings=type(bindings) is dict,
    )


@lru_cache(maxsize=4096)
def _record_expression(value):
    if isinstance(value, _Operation):
        opcode = value.opcode
        args = tuple(map(_record_expression, value.operands))
        if len(args) == 2:
            left, right = args
            binary = _INT_BINARY.get(opcode)

            def evaluate(fields):
                a, b = left(fields), right(fields)
                if binary is not None and type(a) is int and type(b) is int:
                    return to_i32(int(binary(a, b)))
                return _operate(opcode, (a, b), exact_strings=True)

            return evaluate
        if len(args) == 1:
            (operand,) = args
            return lambda fields: _operate(
                opcode, (operand(fields),), exact_strings=True
            )
        if opcode == "str.mid" and len(args) == 3 and value.operands[-1] == 1:
            receiver, start, _ = args
            return lambda fields: _string_operation(
                opcode, (receiver(fields), start(fields), 1), read_code_unit=True
            )
        return lambda fields: _operate(
            opcode, tuple(arg(fields) for arg in args), exact_strings=True
        )
    if isinstance(value, (*_SCALAR_REFERENCES, _CallResult, _NameAlias)):
        if (isinstance(value, _Flag) and type(value.index) is not int) or (
            isinstance(value, _SceneProperty)
            and value.subscript is not None
            and type(value.subscript) is not int
        ):
            return lambda fields: _evaluate(value, fields)
        return lambda fields: (
            item if type(item := fields.get(value)) in _PROJECTED_SCALARS else None
        )
    return lambda fields: value


def _operate(opcode, args, *, exact_strings=False):
    if opcode in _STRING_OPERATIONS or opcode == "str.left":
        return _string_operation(opcode, args)
    if all(type(arg) is int for arg in args):
        op = (_INT_UNARY if len(args) == 1 else _INT_BINARY).get(opcode)
        if op is not None:
            return to_i32(int(op(*args)))
        if len(args) == 2 and opcode in (C.OP_DIVIDE, C.OP_AMARI):
            a, b = args
            if b == 0 or (a, b) == (-(1 << 31), -1):
                return None
            quotient = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                quotient = -quotient
            return quotient if opcode == C.OP_DIVIDE else a - b * quotient
        if len(args) == 2 and opcode in (C.OP_SL, C.OP_SR, C.OP_SR3):
            a, b = args
            if not 0 <= b < 32:
                return None
            if opcode == C.OP_SR:
                return a >> b
            mask = (1 << 32) - 1
            return to_i32(a << b if opcode == C.OP_SL else (a & mask) >> b)
    if len(args) == 2:
        left, right = args
        if type(left) is _TemplateOffset or type(right) is _TemplateOffset:
            if type(left) not in (int, _TemplateOffset) or type(right) not in (
                int,
                _TemplateOffset,
            ):
                return None
            if opcode == C.OP_PLUS:
                return _combine_offsets(left, right)
            if opcode == C.OP_MINUS:
                return _combine_offsets(left, right, -1)
            if opcode in _NEGATED_COMPARISON:
                return _compare_template_offsets(opcode, left, right)
            return None
        if type(left) is _NameTemplate or type(right) is _NameTemplate:
            if (
                opcode == C.OP_PLUS
                and type(left) in (str, _NameTemplate)
                and type(right) in (str, _NameTemplate)
            ):
                before = left.parts if type(left) is _NameTemplate else (left,)
                after = right.parts if type(right) is _NameTemplate else (right,)
                single = (
                    type(left) is _NameTemplate
                    and left.single_unit_names
                    or type(right) is _NameTemplate
                    and right.single_unit_names
                )
                return _template_text((*before, *after), single)
            if left == right and opcode in _NEGATED_COMPARISON:
                return int(_INT_BINARY[opcode](0, 0))
            if opcode in (C.OP_EQUAL, C.OP_NOT_EQUAL) and (
                type(left) is _NameTemplate
                and left.sampled_unit
                and type(right) is str
                or type(right) is _NameTemplate
                and right.sampled_unit
                and type(left) is str
            ):
                return int(opcode == C.OP_NOT_EQUAL)
            return None
    if len(args) == 2 and type(args[0]) is str:
        left, right = args
        if type(right) is str:
            if opcode == C.OP_PLUS and len(left) + len(right) <= MAX_EXPANDED_TEXT:
                return left + right
            if opcode in _NEGATED_COMPARISON:
                return _compare_strings(opcode, left, right, exact=exact_strings)
        elif type(right) is int and opcode == C.OP_MULTIPLE:
            if len(left) * right <= MAX_EXPANDED_TEXT:
                return left * right
    return None


@lru_cache(maxsize=8192)
def _references(value):
    if isinstance(value, _Flag) and type(value.index) is not int:
        return {value} | _references(value.index)
    if (
        isinstance(value, _SceneProperty)
        and value.subscript is not None
        and type(value.subscript) is not int
    ):
        return {value} | _references(value.subscript)
    if isinstance(value, _SCALAR_REFERENCES):
        return {value}
    if isinstance(value, _Operation):
        return set().union(*(_references(arg) for arg in value.operands))
    return set()


def _discard_facts(facts, writes):
    if writes is None:
        return tuple(
            (key, value)
            for key, value in facts
            if key is not _HISTORY_ENABLED
            and not any(
                isinstance(ref, (_Flag, _SceneProperty)) for ref in _references(key)
            )
        )
    if not writes:
        return facts
    banks = {
        ref.bank
        for ref in writes
        if isinstance(ref, _Flag) and type(ref.index) is not int
    }
    properties = {
        (ref.scene, ref.index)
        for ref in writes
        if isinstance(ref, _SceneProperty) and type(ref.subscript) is not int
    }
    if not banks and not properties:
        return tuple(
            (key, value)
            for key, value in facts
            if key not in writes and writes.isdisjoint(_references(key))
        )
    return tuple(
        (key, value)
        for key, value in facts
        if key not in writes
        and all(
            ref not in writes
            and not (isinstance(ref, _Flag) and ref.bank in banks)
            and not (
                isinstance(ref, _SceneProperty) and (ref.scene, ref.index) in properties
            )
            for ref in _references(key)
        )
    )


@lru_cache(maxsize=8192)
def _assign_facts(facts, target, value):
    if target is None or isinstance(target, _NameAlias):
        return tuple(
            item for item in facts if item[0] in (_SELECTED_WINDOW, _HISTORY_ENABLED)
        )
    ref = _concrete_ref(target, facts)
    known = _evaluate(value, facts)
    remaining = _discard_facts(facts, {ref if ref is not None else target})
    return (
        (*remaining, (ref, known))
        if ref is not None and known is not None and len(remaining) < 32
        else remaining
    )


@lru_cache(maxsize=8192)
def _stable_condition(value):
    if isinstance(value, _Flag):
        return type(value.index) is int
    if isinstance(value, _SCALAR_REFERENCES):
        return True
    if isinstance(value, _Operation):
        return all(_stable_condition(operand) for operand in value.operands)
    return type(value) in (int, str)


def _unresolved_comparison(value, facts):
    if not isinstance(value, _Operation):
        return False
    if value.compares_strings:
        operands = tuple(_evaluate(term, facts) for term in value.operands)
        return (
            all(type(term) is str for term in operands)
            and _compare_strings(value.opcode, *operands) is None
        )
    return any(_unresolved_comparison(term, facts) for term in value.operands)


def _branch_facts(condition, truth, facts):
    if isinstance(condition, _SCALAR_REFERENCES):
        ref, literal, opcode = _concrete_ref(condition, facts), 0, C.OP_NOT_EQUAL
    elif isinstance(condition, _Operation) and condition.opcode in _NEGATED_COMPARISON:
        if condition.compares_strings:
            return _test_facts(condition, truth, facts)
        opcode = condition.opcode
        left, right = condition.operands
        if isinstance(right, _SCALAR_REFERENCES) and _evaluate(right, facts) is None:
            left, right = right, left
            opcode = _REVERSED_COMPARISON.get(opcode, opcode)
        literal = _evaluate(right, facts)
        if not isinstance(left, _SCALAR_REFERENCES) or type(literal) is not int:
            return _test_facts(condition, truth, facts)
        ref = _concrete_ref(left, facts)
    else:
        return _test_facts(condition, truth, facts)
    if ref is None:
        return facts
    if not truth:
        opcode = _NEGATED_COMPARISON[opcode]
    current = next((value for key, value in facts if key == ref), None)
    if type(current) is int:
        return facts if _INT_BINARY[opcode](current, literal) else None
    domain = current if isinstance(current, _IntRange) else _IntRange()
    narrowed = domain.constrain(opcode, literal)
    if narrowed is None:
        return None
    if narrowed == current or current is None and len(facts) >= 32:
        return facts
    return _bind_condition(facts, ref, narrowed)


def _bind_condition(facts, ref, value):
    narrowed = (*(item for item in facts if item[0] != ref), (ref, value))
    related = False
    for predicate, truth in facts:
        if isinstance(predicate, _Operation) and ref in _references(predicate):
            related = True
            if type(value) is int:
                actual = _evaluate(predicate, narrowed)
                if type(actual) is int and bool(actual) != truth:
                    return None
    return narrowed if not related or _relations_hold(narrowed) else None


def _relations_hold(facts):
    predicates = [
        (key, truth)
        for key, truth in facts
        if isinstance(key, _Operation) and key.opcode in (C.OP_EQUAL, C.OP_LESS)
    ]
    if not predicates:
        return True
    parents = {term: term for predicate, _ in predicates for term in predicate.operands}

    def root(term):
        while (parent := parents.get(term, term)) != term:
            parents[term] = parents[parent]
            term = parents[term]
        return term

    for predicate, truth in predicates:
        if predicate.opcode == C.OP_EQUAL and truth:
            a, b = predicate.operands
            parents[root(a)] = root(b)

    def value_of(term):
        if not isinstance(term, _Operation):
            return _evaluate(term, facts)
        args = tuple(value_of(operand) for operand in term.operands)
        result = _operate(term.opcode, args)
        if (
            result is None
            and not term.compares_strings
            and len(args) == 2
            and term.opcode in _EQUAL_INT_RESULTS
            and _stable_condition(term)
        ):
            left, right = term.operands
            if root(left) == root(right):
                return _EQUAL_INT_RESULTS[term.opcode]
        return result

    outgoing = defaultdict(dict)
    incoming = defaultdict(dict)

    def add_relation(a, b, gap):
        if gap > outgoing[a].get(b, -1):
            outgoing[a][b] = incoming[b][a] = gap

    differences = []
    for predicate, truth in predicates:
        a, b = map(root, predicate.operands)
        if predicate.opcode == C.OP_EQUAL:
            if not truth:
                if a == b:
                    return False
                differences.append((a, b))
        else:
            if not truth:
                a, b = b, a
            if a == b and truth:
                return False
            add_relation(a, b, int(truth))
    domains = {}
    strings = defaultdict(set)
    bindings = dict(facts)
    for term in parents:
        group = root(term)
        value = value_of(term)
        if type(value) is str:
            if any(
                _compare_strings(C.OP_EQUAL, value, other) == 0
                for other in strings[group]
            ):
                return False
            strings[group].add(value)
            continue
        bound = bindings.get(term)
        if type(value) is int:
            bound = _IntRange(value, value + 1)
        if isinstance(bound, _IntRange):
            prior = domains.get(group, _IntRange())
            domains[group] = _IntRange(
                max(prior.start, bound.start),
                min(prior.stop, bound.stop),
                prior.excluded | bound.excluded,
            )
    for middle in incoming.keys() & outgoing.keys():
        for a, first in incoming[middle].items():
            for b, second in outgoing[middle].items():
                gap = first + second
                if a == b and gap:
                    return False
                add_relation(a, b, gap)
    numeric = {
        root(term)
        for predicate, _ in predicates
        if not predicate.compares_strings
        for term in predicate.operands
    }
    limits = {group: domains.get(group, _IntRange()) for group in numeric}
    lower = {group: bound.start for group, bound in limits.items()}
    for a, values in strings.items():
        for b, gap in outgoing.get(a, {}).items():
            if a in numeric and b in numeric:
                continue
            opcode = C.OP_LESS if gap else C.OP_LESS_EQUAL
            if any(
                _compare_strings(opcode, left, right) == 0
                for left in values
                for right in strings.get(b, ())
            ):
                return False
    pending = deque(numeric)
    while pending:
        group = pending.popleft()
        bound = limits[group]
        bottom = lower[group]
        while bottom < bound.stop and bottom in bound.excluded:
            bottom += 1
        if bottom >= bound.stop:
            return False
        lower[group] = bottom
        for other, gap in outgoing.get(group, {}).items():
            if other in lower and bottom + gap > lower[other]:
                lower[other] = bottom + gap
                pending.append(other)
    fixed = {
        group: minimum
        for group, minimum in lower.items()
        if limits[group].stop
        - minimum
        - sum(minimum <= n < limits[group].stop for n in limits[group].excluded)
        == 1
    }
    distinct = all(
        not (b in outgoing.get(a, ()) and a in outgoing.get(b, ()))
        and not (a in fixed and b in fixed and fixed[a] == fixed[b])
        and not any(
            _compare_strings(C.OP_EQUAL, left, right) == 1
            for left in strings.get(a, ())
            for right in strings.get(b, ())
        )
        for a, b in differences
    )
    return distinct and _finite_disequalities_hold(differences, limits, lower, outgoing)


def _finite_disequalities_hold(differences, limits, lower, outgoing):
    small = {
        group
        for a, b in differences
        for group in (a, b)
        if group in lower and limits[group].stop - lower[group] <= 16
    }
    distinct = [(a, b) for a, b in differences if a in small and b in small]
    if not distinct:
        return True
    choices = {}
    count = 1
    for a, b in distinct:
        for group in (a, b):
            if group in choices:
                continue
            bound = limits[group]
            values = tuple(
                n for n in range(lower[group], bound.stop) if n not in bound.excluded
            )
            count *= len(values)
            if count > 512:
                return True
            choices[group] = values
    ordered = [
        (a, b, gap)
        for a in choices
        for b, gap in outgoing.get(a, {}).items()
        if b in choices
    ]
    for values in product(*choices.values()):
        binding = dict(zip(choices, values))
        if all(binding[a] != binding[b] for a, b in distinct) and all(
            binding[a] + gap <= binding[b] for a, b, gap in ordered
        ):
            return True
    return False


def _test_facts(condition, truth, facts):
    if not isinstance(condition, _Operation) or not _stable_condition(condition):
        return facts
    opcode = condition.opcode
    if condition.compares_strings:
        lhs, rhs = condition.operands
        condition = _Operation(
            opcode,
            tuple(
                ascii_lower(term) if type(term) is str else term for term in (lhs, rhs)
            ),
            True,
        )
    if opcode in (C.OP_EQUAL, C.OP_NOT_EQUAL):
        lhs, rhs = condition.operands
        if lhs == rhs:
            return facts if truth == (opcode == C.OP_EQUAL) else None
        truth = truth == (opcode == C.OP_EQUAL)
        condition = _Operation(
            C.OP_EQUAL, frozenset((lhs, rhs)), condition.compares_strings
        )
    elif opcode in (C.OP_GREATER, C.OP_LESS_EQUAL, C.OP_GREATER_EQUAL):
        lhs, rhs = condition.operands
        if opcode in (C.OP_GREATER, C.OP_LESS_EQUAL):
            lhs, rhs = rhs, lhs
        if opcode != C.OP_GREATER:
            truth = not truth
        condition = _Operation(C.OP_LESS, (lhs, rhs), condition.compares_strings)
    if condition.opcode == C.OP_LESS and condition.operands[0] == condition.operands[1]:
        return None if truth else facts
    for key, value in facts:
        if key == condition:
            return facts if truth == value else None
    narrowed = (*facts, (condition, truth))
    if condition.opcode in (C.OP_EQUAL, C.OP_LESS) and not _relations_hold(narrowed):
        return None
    return narrowed if len(facts) < 32 else facts


@lru_cache(maxsize=8192)
def _branch_options(condition, truth, facts, limit=32):
    value = _evaluate(condition, facts)
    if type(value) is int:
        return (facts,) if bool(value) == truth else ()
    if (
        limit > 1
        and isinstance(condition, _Operation)
        and condition.opcode in (C.OP_LOGICAL_AND, C.OP_LOGICAL_OR)
    ):
        lhs, rhs = condition.operands
        conjunction = condition.opcode == C.OP_LOGICAL_AND
        options = (
            []
            if conjunction == truth
            else list(_branch_options(lhs, truth, facts, limit // 2))
        )
        options.extend(
            result
            for first in _branch_options(lhs, conjunction, facts, limit // 2)
            for result in _branch_options(rhs, truth, first, limit // 2)
        )
        if len(options) <= limit:
            return tuple(dict.fromkeys(options))
    updated = _branch_facts(condition, truth, facts)
    return (updated,) if updated is not None else ()


def _consistent_fields(before, after):
    exact = set(before) & set(after)
    if exact:
        return exact
    for field in ("rendered", "source"):
        common = {(name, getattr(body, field, body)) for name, body in before} & {
            (name, getattr(body, field, body)) for name, body in after
        }
        if common:
            return common
    names = {name for name, _ in chain(before, after)}
    if len(names) == 1:
        return {(next(iter(names)), "")}
    texts = {getattr(body, "rendered", body) for _, body in before} & {
        getattr(body, "rendered", body) for _, body in after
    }
    if not texts:
        texts = {getattr(body, "source", body) for _, body in before} & {
            getattr(body, "source", body) for _, body in after
        }
    return {("", text) for text in texts} or {("", "")}


def _select_window(facts, window):
    remaining = tuple(item for item in facts if item[0] is not _SELECTED_WINDOW)
    target = window.resolve(facts) if isinstance(window, _MessageWindow) else None
    return (*remaining, (_SELECTED_WINDOW, target)) if target else remaining


def _set_history_mode(facts, enabled):
    return (
        *(item for item in facts if item[0] is not _HISTORY_ENABLED),
        (_HISTORY_ENABLED, enabled),
    )


def _window_effect(effect, window, current=None, facts=()):
    if effect.kind.removesuffix("_argument") not in _WINDOW_WRITES:
        return effect

    source = effect.window
    if source is None:
        source = current
    elif isinstance(source, _MessageWindow):
        source = source.resolve(facts)
    if source == window and source is not False:
        return effect
    if (
        isinstance(source, _MessageWindow)
        and isinstance(window, _MessageWindow)
        and (
            source.index != window.index
            or len(source.stage) == len(window.stage) == 2
            and source.stage != window.stage
        )
    ):
        return None
    return _UNKNOWN


_FACT_TRANSFERS = {
    "assign": _assign_facts,
    "set_window": _select_window,
    "history_mode": _set_history_mode,
}


@lru_cache(maxsize=12)
def _operand_tables(profile):
    elements = scn_expression_tables(profile).elements
    form_code = C._FORM_CODE
    list_forms = {
        form_code[form]: tuple(map(form_code.__getitem__, forms))
        for form, forms in _LIST_FORMS.items()
    }
    flag_banks = frozenset(
        code
        for (_, code), info in elements.items()
        if info["parent"] == C.FM_GLOBAL
        and info["ret"] in list_forms[form_code[C.FM_INT]]
        and len(info["name"]) == 1
        and info["name"] in "abcdefglmxz"
    )
    arities = _STRING_OPERATIONS | _DIALOGUE_OPERATIONS
    operations = {
        info["q"]: (
            info["ret"],
            {
                key: tuple(form_code[arg["form"]] for arg in spec["arg_list"])
                for key, spec in info["arg_map"].items()
                if key >= 0 and len(spec["arg_list"]) in arities[info["q"]]
            },
        )
        for info in elements.values()
        if info["q"] in arities
    }
    stages = (C.ELM_GLOBAL_BACK, C.ELM_GLOBAL_FRONT, C.ELM_GLOBAL_NEXT)
    roots = (C.ELM_GLOBAL_CUR_CALL, *stages)
    dialogue_roots = (
        *roots,
        *flag_banks,
        C.ELM_GLOBAL_S,
        C.ELM_GLOBAL_M,
        C.ELM_GLOBAL_EXCALL,
    )
    stack_ops = bytes(sorted(_STACK_ONLY))
    return SimpleNamespace(
        flag_banks=flag_banks,
        operations=operations,
        list_forms=list_forms,
        stage_receivers=stages,
        layout_properties=frozenset(
            (
                C.ELM_OBJECT_DISP,
                C.ELM_OBJECT_WIPE_COPY,
                C.ELM_OBJECT_TR,
                C.ELM_OBJECT_LAYER,
            )
        ),
        koe_filter=(_IGNORED_TRACE_COMMANDS, stack_ops, roots),
        dialogue_filter=(_IGNORED_DIALOGUE_COMMANDS, stack_ops, dialogue_roots),
        history_filter=(_IGNORED_HISTORY_COMMANDS, stack_ops, dialogue_roots),
    )


class _Operands:
    def __init__(self, bundle, blob, *, dialogue=False):
        self.dialogue = dialogue
        h = bundle["header"]
        self.data = memoryview(blob)[h["scn_ofs"] : h["scn_ofs"] + h["scn_size"]]
        positions, self.ops, self.sites, commands, assignments = bundle["trace"]
        self.assignment_paths = dict(assignments)
        self.offsets = memoryview(positions).cast("I")
        self.calls = {row[0]: row for row in commands}
        self.results = {}
        self.strings = bundle["str_list"]
        self.int_form = C.resolve_form_code(C.FM_INT)
        self.str_form = C.resolve_form_code(C.FM_STR)
        self.int_ref = C.resolve_form_code(C.FM_INTREF)
        self.str_ref = C.resolve_form_code(C.FM_STRREF)
        context = bundle["pack_context"]
        self.scene = bundle["scene_no"]
        if self.scene is None:
            self.scene = bundle["dat_path"] or bundle["scene_name"]
        self.global_properties = context.get("inc_property_defs") or ()
        offset = context.get("inc_property_cnt", 0)
        self.scene_properties = {
            offset + row["code"]: row["form"] for row in bundle["meta"]["scn_prop_defs"]
        }
        self.tables = _operand_tables(C.CONST_PROFILE)
        self.flag_banks = self.tables.flag_banks
        self.call_banks = {self.str_form: C.ELM_CALL_K}
        if not C.EARLY_BYTECODE:
            self.call_banks[self.int_form] = C.ELM_CALL_L
        self.cur_call = C.ELM_GLOBAL_CUR_CALL
        history = dialogue or any(row[1] == _HISTORY_TEXT for row in commands)
        self.string_operations = self.tables.operations
        self.list_forms = self.tables.list_forms if history else {}
        self.string_banks = {C.ELM_GLOBAL_S, C.ELM_GLOBAL_M}

    def integer_at(self, pc):
        return I32_STRUCT.unpack_from(self.data, pc + 1)[0]

    def push(self, i):
        if i >= 0 and self.ops[i] == C.CD_PUSH:
            return I32_PAIR_STRUCT.unpack_from(self.data, self.offsets[i] + 1)
        return None

    def pushed_int(self, i):
        operand = self.push(i)
        if operand is not None and operand[0] == self.int_form:
            return operand[1]
        return None

    def argument_forms(self, pc):
        count = I32_STRUCT.unpack_from(self.data, pc + 5)[0]
        return tuple(
            form
            for (form,) in I32_STRUCT.iter_unpack(
                self.data[pc + 9 : pc + 9 + 4 * count]
            )
        )

    def passes_reference(self, pc):
        return not {self.int_ref, self.str_ref}.isdisjoint(self.argument_forms(pc))

    def statement_root(self, i, floor):
        start = self.ops.rfind(bytes((C.CD_NL,)), floor, i)
        if start < 0 or start + 2 >= i or self.ops[start + 1] != C.CD_ELM_POINT:
            return None
        return self.pushed_int(start + 2)

    def traced_assignment(self, path, form):
        root, member, *indices = path
        if root == self.cur_call:
            if not indices and member is not None:
                owner, slot = split_element_code(member)
                if owner == C.ELM_OWNER_CALL_PROP:
                    return _Parameter(form, slot)
            if (
                len(indices) == 2
                and member == self.call_banks.get(form)
                and indices[0] == C.ELM_ARRAY
                and indices[1] is not None
            ):
                return _CallArgument(form, indices[1])
        if len(indices) == 1 and member == C.ELM_ARRAY:
            banks = self.flag_banks if form == self.int_form else self.string_banks
            if root in banks:
                return _Flag(root, indices[0])
        return None

    def user_property(self, i, floor, forms):
        if i - 1 < floor or self.ops[i - 1] != C.CD_ELM_POINT:
            return None
        code = self.pushed_int(i)
        if code is None:
            return None
        owner, slot = split_element_code(code)
        if owner != C.ELM_OWNER_USER_PROP:
            return None
        if slot < len(self.global_properties):
            declared, scene = self.global_properties[slot]["form"], None
        else:
            declared, scene = self.scene_properties.get(slot), self.scene
        return _SceneProperty(slot, declared, scene) if declared in forms else None

    def reference(self, i, floor, form, depth=0):
        if form == self.str_form and self.list_forms and i - 3 >= floor:
            command = self.calls.get(self.offsets[i])
            if (
                command is not None
                and command[1] == _NAME_ALIAS
                and len(command[4]) == 1
                and not command[5]
                and type(command[4][0]) is str
                and self.pushed_int(i - 2) == C.ELM_GLOBAL_NAMAE
                and self.ops[i - 3] == C.CD_ELM_POINT
            ):
                return _NameAlias(command[4][0]), i - 4
        prop = self.user_property(i, floor, (form,))
        if prop is not None:
            return prop, i - 2
        slot = self.pushed_int(i) if i >= floor else None
        if (
            i - 3 >= floor
            and slot is not None
            and slot >= 0
            and self.pushed_int(i - 1) == C.ELM_ARRAY
        ):
            if form in self.list_forms:
                prop = self.user_property(i - 2, floor, self.list_forms[form])
                if prop is not None:
                    return _SceneProperty(prop.index, form, prop.scene, slot), i - 4
            if (
                i - 4 >= floor
                and form in self.call_banks
                and self.pushed_int(i - 2) == self.call_banks[form]
                and self.pushed_int(i - 3) == self.cur_call
                and self.ops[i - 4] == C.CD_ELM_POINT
            ):
                return _CallArgument(form, slot), i - 5
        if slot is not None and i - 1 >= floor:
            start = i - 1
            if i - 2 >= floor and self.pushed_int(start) == self.cur_call:
                start -= 1
            elif not C.EARLY_BYTECODE:
                start = None
            if start is not None and self.ops[start] == C.CD_ELM_POINT:
                owner, number = split_element_code(slot)
                if owner == C.ELM_OWNER_CALL_PROP:
                    return _Parameter(form, number), start - 1
        banks = self.flag_banks if form == self.int_form else self.string_banks
        if i - 3 >= floor:
            if slot is None:
                index, start = self.scalar(i, floor, self.int_form, depth + 1)
            else:
                index, start = slot, i - 1
            if index is None or type(index) is int and index < 0 or start - 2 < floor:
                return None, i
            if self.dialogue and self.pushed_int(start) == C.ELM_ARRAY:
                prop = self.user_property(
                    start - 1, floor, self.list_forms.get(form, ())
                )
                if prop is not None:
                    return _SceneProperty(
                        prop.index, form, prop.scene, index
                    ), start - 3
            bank = self.pushed_int(start - 1)
            if (
                bank in banks
                and self.pushed_int(start) == C.ELM_ARRAY
                and self.ops[start - 2] == C.CD_ELM_POINT
            ):
                return _Flag(bank, index), start - 3
        return None, i

    def emote_chara_assignment(self, i, floor):
        if (
            i - 5 < floor
            or self.ops[i - 5] != C.CD_ELM_POINT
            or self.pushed_int(i) != C.ELM_OBJECT_EMOTE_KOE_CHARA_NO
            or self.pushed_int(i - 2) != C.ELM_ARRAY
            or self.pushed_int(i - 3) != C.ELM_STAGE_OBJECT
        ):
            return False
        stage, subscript = self.pushed_int(i - 4), self.pushed_int(i - 1)
        return (
            stage in self.tables.stage_receivers
            and subscript is not None
            and subscript >= 0
        )

    def switch_operand(self, i, floor, form, depth):
        if i - 1 < floor or self.integer_at(self.offsets[i]) != form:
            return None, i
        j = i - 1
        while j - 3 >= floor:
            if (
                self.ops[j] not in (C.CD_GOTO_TRUE, C.CD_GOTO_FALSE)
                or self.ops[j - 1] != C.CD_OPERATE_2
                or self.ops[j - 2] != C.CD_PUSH
                or self.ops[j - 3] != C.CD_COPY
            ):
                break
            j -= 4
        value, _ = self.scalar(j, floor, form, depth + 1)
        return value, i - 1

    def scalar(self, i, floor, form, depth=0):
        if i < floor or depth >= 24:
            return None, i
        op, pc = self.ops[i], self.offsets[i]
        if op == C.CD_PUSH:
            actual, value = self.push(i)
            if actual == form == self.str_form:
                return self.strings[value], i - 1
            if actual == form == self.int_form:
                return value, i - 1
        elif op == C.CD_PROPERTY:
            if i - 1 >= floor and self.ops[i - 1] == C.CD_COPY_ELM:
                value, _ = self.reference(i - 2, floor, form, depth)
                return value, i - 2
            value, start = self.reference(i - 1, floor, form, depth)
            if value is not None:
                return value, start
        elif op == C.CD_COPY:
            return self.switch_operand(i, floor, form, depth)
        elif op == C.CD_COMMAND:
            command = self.calls.get(pc)
            if command is None:
                return None, i
            _, name, code, _, values, named = command
            spec = (
                self.string_operations.get(name)
                if self.list_forms or name == "math.tostr_by_code"
                else None
            )
            if spec is None:
                if (
                    code is not None
                    and not named
                    and len(values) <= 64
                    and split_element_code(code)[0] == C.ELM_OWNER_USER_CMD
                    and I32_STRUCT.unpack_from(self.data, pc + 5)[0] == len(values)
                    and (
                        I32_STRUCT.unpack_from(self.data, pc + 9 + 4 * len(values))[0]
                        == form
                        if C.EARLY_BYTECODE
                        else I32_PAIR_STRUCT.unpack_from(
                            self.data, pc + 9 + 4 * len(values)
                        )
                        == (0, form)
                    )
                ):
                    _, start = self.arguments(i, floor, values, depth + 1)
                    if (
                        start is not None
                        and start > floor
                        and self.pushed_int(start) == code
                        and self.ops[start - 1] == C.CD_ELM_POINT
                    ):
                        result = _CallResult(pc, form)
                        self.results[pc] = result
                        return result, start - 2
                return None, i
            overload, count = I32_PAIR_STRUCT.unpack_from(self.data, pc + 1)
            output, overloads = spec
            forms = overloads.get(overload)
            if (
                output != form
                or forms is None
                or count != len(forms)
                or named
                or any(
                    I32_STRUCT.unpack_from(self.data, pc + 9 + k * 4)[0] != arg
                    for k, arg in enumerate(reversed(forms))
                )
            ):
                return None, i
            args, start = self.arguments(i, floor, [None] * count, depth + 1)
            if start is not None and self.push(start) == (
                self.int_form,
                code,
            ):
                if name.startswith("math."):
                    if (
                        start - 2 >= floor
                        and self.pushed_int(start - 1) == C.ELM_GLOBAL_MATH
                        and self.ops[start - 2] == C.CD_ELM_POINT
                    ):
                        return _Operation(name, args), start - 3
                    return None, i
                receiver, end = self.reference(
                    start - 1, floor, self.str_form, depth + 1
                )
                if receiver is not None:
                    return _Operation(name, (receiver, *args)), end
        elif op == C.CD_OPERATE_1 and form == self.int_form == self.integer_at(pc):
            value, start = self.scalar(i - 1, floor, form, depth + 1)
            return _Operation(self.data[pc + 5], (value,)), start
        elif op == C.CD_OPERATE_2:
            left, right = I32_PAIR_STRUCT.unpack_from(self.data, pc + 1)
            opcode = self.data[pc + 9]
            output = (
                self.str_form
                if left == self.str_form
                and (
                    right == self.str_form
                    and opcode == C.OP_PLUS
                    or right == self.int_form
                    and opcode == C.OP_MULTIPLE
                )
                else self.int_form
            )
            if form == output:
                rvalue, start = self.scalar(i - 1, floor, right, depth + 1)
                if start < i - 1:
                    lvalue, start = self.scalar(start, floor, left, depth + 1)
                    return _Operation(
                        opcode,
                        (lvalue, rvalue),
                        left == right == self.str_form
                        and opcode in _NEGATED_COMPARISON,
                    ), start
        return None, i

    def arguments(self, i, floor, values, depth=0):
        pc = self.offsets[i]
        forms_start = pc + 9
        count = len(values)
        if count > 64 or count != I32_STRUCT.unpack_from(self.data, pc + 5)[0]:
            return tuple(values), None
        result = list(values)
        arg_end = i - 1
        for k in range(count - 1, -1, -1):
            form = I32_STRUCT.unpack_from(self.data, forms_start + 4 * (count - 1 - k))[
                0
            ]
            if form not in (self.int_form, self.str_form):
                return tuple(result), None
            value, start = self.scalar(arg_end, floor, form, depth)
            if start == arg_end:
                return tuple(result), None
            folded = _evaluate(value)
            result[k] = value if folded is None else folded
            arg_end = start
        return tuple(result), arg_end

    def message_window(self, i, floor):
        number, end = self.scalar(i, floor, self.int_form)
        if (
            number is None
            or end - 3 < floor
            or self.pushed_int(end) != C.ELM_ARRAY
            or self.pushed_int(end - 1) != C.ELM_STAGE_MWND
        ):
            return None
        stage = self.pushed_int(end - 2)
        if stage in self.tables.stage_receivers and self.ops[end - 3] == C.CD_ELM_POINT:
            return _MessageWindow((stage,), number)
        stage, end = self.scalar(end - 2, floor, self.int_form)
        if (
            stage is not None
            and end - 2 >= floor
            and self.pushed_int(end) == C.ELM_ARRAY
            and self.pushed_int(end - 1) == C.ELM_GLOBAL_STAGE
            and self.ops[end - 2] == C.CD_ELM_POINT
        ):
            return _MessageWindow((C.ELM_GLOBAL_STAGE, stage), number)
        return None

    def command(self, i, floor, command):
        pc, name, code, positional, values, named = command
        q = name or ""
        owner, _, member = q.partition(".")
        named = named or {}
        if self.dialogue and owner == C.FM_GLOBAL and code == C.ELM_GLOBAL__IAPP_DUMMY:
            return None
        if (
            q == "global.__iapp_dummy2"
            and values
            and values[0] == C.IAPPDC_TABLE_FLAG_SET
        ):
            return None
        if q in ("frameaction.start", "frameaction.start_real"):
            if len(values) >= 2 and type(values[1]) is str:
                return _Effect("schedule", (values[1],))
            return _UNKNOWN
        if q in _SOUND_COMMANDS:
            if "koe_no" in named and any(val is None for val in values):
                values, _ = self.arguments(i, floor, values)
                if len(named) == len(values) - positional:
                    named = dict(zip(named, values[positional:]))
            names = values[: min(positional, 1)]
            if owner == "pcmevent":
                names = [
                    value[0]
                    for value in values[:positional]
                    if type(value) is list and value
                ]
            file_name = named.get(
                "file_name", next((name for name in names if name != ""), "")
            )
            if (
                "koe_no" in named
                and file_name == ""
                and named.get("bgm_name", "") == ""
            ):
                value = named["koe_no"]
                if value is None or _uses_call_result(value):
                    return _UNKNOWN_VOICE
                return _Effect("standalone", (value,))
        mode = _WINDOW_MODES.get(member) if owner in (C.FM_GLOBAL, C.FM_MWND) else None
        if q in _QUIET_COMMANDS:
            return None
        if q in (
            "intlist.init",
            "strlist.init",
            "intlist.clear",
            "intlist.resize",
            "strlist.resize",
            "intlist.sets",
        ):
            prop = None
            if self.list_forms and member == "init" and not values:
                form = self.int_form if owner == C.FM_INTLIST else self.str_form
                prop = self.user_property(i - 2, floor, self.list_forms[form])
            return _Effect("assign", (prop, None))
        if q in _FIXED_COMMANDS:
            return _FIXED_COMMANDS[q]
        if q == "global.set_mwnd":
            form = I32_STRUCT.unpack_from(self.data, pc + 9)[0]
            if form == self.int_form:
                index, _ = self.scalar(i - 1, floor, self.int_form)
                window = _MessageWindow((C.ELM_GLOBAL_FRONT,), index)
            elif form == C.resolve_form_code(C.FM_MWND):
                window = self.message_window(i - 1, floor)
            else:
                window = None
            return _Effect("set_window", window=window)
        if owner == C.FM_GLOBAL and mode and mode not in ("text", "name"):
            return _Effect(mode, (True,) if member == "clear" else ())
        kind = _COMMAND_KINDS.get(q, mode)
        if kind is None:
            if code is None or split_element_code(code)[0] != C.ELM_OWNER_USER_CMD:
                return _UNKNOWN
            kind = "call"
        cursor = None
        override = kind == "standalone" and "koe_no" in named
        explicit = owner == C.FM_MWND and kind != "standalone"
        if explicit or any(val is None for val in values[:positional]) or override:
            values, cursor = self.arguments(i, floor, values)
        if override:
            if len(named) == len(values) - positional:
                named = dict(zip(named, values[positional:]))
            return _Effect("standalone", (named["koe_no"],))
        args = tuple(
            value
            if type(value) in (str, int) or isinstance(value, _SYMBOLIC_VALUES)
            else None
            for value in values[:positional]
        )
        if kind == "call":
            return _Effect(kind, (split_element_code(code)[1], *args))
        if kind in _VOICE_KINDS and not args:
            return _UNKNOWN
        window = (
            self.message_window(cursor - 1, floor)
            if explicit
            and cursor is not None
            and self.push(cursor) == (self.int_form, code)
            else None
        )
        if explicit and window is None and not (self.dialogue and kind == "text"):
            return _Effect("standalone", args) if kind == "voice" else _UNKNOWN
        if kind in ("text", "name", "history_text", "history_name", "history_insert"):
            args = (args[0] if len(args) == 1 else None,)
        if q == "mwnd.clear":
            args = (True,)
        return _Effect(
            kind,
            args,
            window,
            kind == "voice" and member in ("koe_play_wait", "koe_play_wait_key"),
        )


def _has_entry_in_range(entries, start, end):
    index = bisect_left(entries, start)
    return index < len(entries) and entries[index] < end


def _sites_between(sites, start, end):
    first = bisect_right(sites, start, key=operator.itemgetter(0))
    for index in range(first, len(sites)):
        site = sites[index]
        if site[0] >= end:
            break
        yield site


class _ScriptScene:
    def __init__(self, bundle, blob, root, *, dialogue=False):
        self.z_labels = bundle["z_label_list"]
        self.commands = dict(bundle["meta"]["cmd_label_list"])
        command_names = bundle["meta"]["scn_cmd_names"]
        self.ascii_command_names = all(
            name is not None and name.isascii() for name in command_names
        )
        self.command_names = {
            ascii_lower(name): i + bundle["pack_context"].get("inc_command_cnt", 0)
            for i, name in enumerate(command_names)
            if name and name.isascii()
        }
        self.ranges = bundle["command_ranges"]
        reader = _Operands(bundle, blob, dialogue=dialogue)
        ops, offsets = reader.ops, reader.offsets
        labels = bundle["label_list"]
        non_command_entries = {0, *self.z_labels}
        for opcode in (C.CD_GOSUB, C.CD_GOSUBSTR):
            token = bytes((opcode,))
            i = ops.find(token)
            while i >= 0:
                non_command_entries.add(labels[reader.integer_at(offsets[i])])
                i = ops.find(token, i + 1)
        starts = non_command_entries | self.ranges.keys()
        targets = starts | set(labels)
        boundaries = iter(
            sorted(
                i
                for pc in targets
                if (i := bisect_left(offsets, pc)) < len(ops) and offsets[i] == pc
            )
        )
        self.parameters = {}
        self.projection_defaults = {}
        for pc, stop in self.ranges.items():
            j = bisect_left(offsets, pc)
            if j == len(ops) or offsets[j] != pc:
                continue
            params = []
            while ops[j] == C.CD_DEC_PROP:
                form = reader.integer_at(offsets[j])
                params.append(_Parameter(form, len(params)))
                j += 1
            if ops[j] == C.CD_ARG:
                self.parameters[pc] = tuple(params)
                if not reader.list_forms:
                    continue
                values = []
                slot = len(params)
                last = bisect_left(offsets, stop)
                j += 1
                while j < last and ops[j] in (C.CD_NL, C.CD_DEC_PROP):
                    if ops[j] == C.CD_DEC_PROP:
                        form = reader.integer_at(offsets[j])
                        if form not in (reader.int_form, reader.str_form):
                            break
                        values.append(
                            (
                                _Parameter(form, slot),
                                "" if form == reader.str_form else 0,
                            )
                        )
                        slot += 1
                    j += 1
                later = ops.find(bytes((C.CD_DEC_PROP,)), j, last)
                self.projection_defaults[pc] = (
                    tuple(values),
                    stop if later < 0 else offsets[later],
                )
        self.events = []
        self.object_writes = set()
        self.local_writes = {}
        if dialogue:
            self.non_command_entries = sorted(non_command_entries)
            self.bytecode = reader.data, ops, offsets
            self.dialogue_sites = {}
            literals = (
                set(map(ascii_lower, reader.strings)) if self.command_names else ()
            )
            self.named_commands = {
                command
                for name, command in self.command_names.items()
                if name in literals
            }
            self.name_keys = {
                values[0]
                for _, qualified, code, _, values, named in reader.calls.values()
                if qualified == _NAME_ALIAS
                and code == C.ELM_GLOBAL_NAMAE
                and not named
                and len(values) == 1
                and type(values[0]) is str
                and values[0]
            }
            self.reference_writes = set()
            self.farcall_forms = {}
            self.object_creates = []
            self.message_timing = []
            self.external_writes = set()
        else:
            self.path = _bundle_relpath(bundle, root)
            self.name = bundle["scene_name"]
            self.number = bundle["scene_no"]
            self.ref_sites = []
            unknown_sounds = []
            self.after_close = set()
            self.caption_starts = set()
            self.waited_voices = set()
            self.layout_sites = set()
            self.toggles = set()
            self.ignore_states = None
        branches = []
        history_texts = []
        preceding_close = False
        floor = 0
        boundary = next(boundaries, len(ops))
        for i, line in KOE_TRACE_SITE.iter_unpack(reader.sites):
            while boundary <= i:
                floor = boundary
                boundary = next(boundaries, len(ops))
            pc, op = offsets[i], ops[i]
            if op == C.CD_COMMAND:
                command = reader.calls.get(pc)
                if command is None:
                    preceding_close = False
                    continue
                if dialogue and command[1] in (
                    "object.create",
                    "script.set_auto_mode_moji_cnt",
                ):
                    args, start = reader.arguments(i, floor, command[4])
                    if start is not None and args:
                        sites = (
                            self.object_creates
                            if command[1] == "object.create"
                            else self.message_timing
                        )
                        sites.append((pc, args[0]))
                effect = reader.command(i, floor, command)
                if effect is _UNKNOWN_VOICE:
                    effect = None
                    if not dialogue:
                        previous_pc = self.events[-1].pc if self.events else -1
                        labelled = any(previous_pc < start <= pc for start in targets)
                        unknown_sounds.append((len(self.events), labelled))
                if not dialogue:
                    if (
                        command[1] == "global.__iapp_dummy"
                        and command[2] == C.ELM_GLOBAL__IAPP_DUMMY
                        and tuple(command[4][:2])
                        == (C.IAPPDC_TEXT_DUMMY, C.IAPPDC_TEXT_DUMMY_CODE_NORMAL)
                    ):
                        self.caption_starts.add(len(self.events))
                    elif (
                        self.caption_starts
                        and command[1] in _PLAYBACK_WAITS
                        and self.events[-1].effect.kind == "voice"
                        and (
                            not command[4]
                            or type(command[4][0]) is int
                            and command[4][0] > 0
                        )
                    ):
                        self.waited_voices.add(len(self.events) - 1)
                    if command[1] == "mwnd.set_waku":
                        self.layout_sites.add(len(self.events))
                    if preceding_close and effect is not None:
                        self.after_close.add(len(self.events))
                    preceding_close = (
                        effect is not None
                        and effect.kind == "hide"
                        and not (command[1] or "").endswith(".end_close")
                    )
                if effect is None:
                    continue
                if dialogue and (effect.kind in _CALL_EFFECTS or effect is _UNKNOWN):
                    if reader.passes_reference(pc):
                        self.reference_writes.add(len(self.events))
                    if effect.kind == "farcall" and not command[5]:
                        forms = reader.argument_forms(pc)
                        if len(effect.args) == len(forms) and all(
                            form in (reader.int_form, reader.str_form) for form in forms
                        ):
                            self.farcall_forms[pc] = forms[::-1]
                if (
                    dialogue
                    and effect == _Effect("assign", (None, None))
                    and (command[1] or "").startswith(("intlist.", "strlist."))
                    and reader.statement_root(i, floor) == C.ELM_GLOBAL_EXCALL
                ):
                    self.external_writes.add(len(self.events))
                if dialogue and command[1] in ("global.print", "mwnd.print"):
                    self.dialogue_sites[pc] = len(self.events)
                    if effect is _UNKNOWN:
                        effect = _Effect("text", (None,))
            elif op in _FLOW:
                condition = None
                if op != C.CD_GOTO:
                    condition = reader.scalar(i - 1, floor, reader.int_form)[0]
                branches.append(len(self.events))
                effect = _Effect(
                    "branch", (labels[reader.integer_at(pc)], _FLOW[op], condition)
                )
                if not (
                    i >= 3
                    and ops[i - 3] == C.CD_COPY
                    and ops[i - 1] == C.CD_OPERATE_2
                    and op != C.CD_GOTO
                ):
                    floor = i + 1
            elif op in (C.CD_TEXT, C.CD_NAME):
                text, _ = reader.scalar(i - 1, floor, reader.str_form)
                effect = _Effect("text" if op == C.CD_TEXT else "name", (text,))
                if dialogue and op == C.CD_TEXT:
                    self.dialogue_sites[pc] = len(self.events)
            elif op in (C.CD_GOSUB, C.CD_GOSUBSTR):
                lid, count = I32_PAIR_STRUCT.unpack_from(reader.data, pc + 1)
                args, _ = reader.arguments(i, floor, [None] * min(count, 64))
                effect = _Effect("gosub", (labels[lid], *args))
            elif op == C.CD_ASSIGN:
                forms = I32_PAIR_STRUCT.unpack_from(reader.data, pc + 1)
                if forms in (
                    (reader.int_ref, reader.int_form),
                    (reader.str_ref, reader.str_form),
                ):
                    value, start = reader.scalar(i - 1, floor, forms[1])
                    ref, _ = (
                        reader.reference(start, floor, forms[1])
                        if start < i - 1
                        else (None, start)
                    )
                    if (
                        ref is None
                        and reader.list_forms
                        and reader.emote_chara_assignment(start, floor)
                    ):
                        continue
                    path = reader.assignment_paths.get(pc)
                    if dialogue and ref is None:
                        if path is not None:
                            ref = reader.traced_assignment(path, forms[1])
                        else:
                            root = reader.statement_root(i, floor)
                            if (
                                root is None
                                or root == reader.cur_call
                                or split_element_code(root)[0] == C.ELM_OWNER_CALL_PROP
                            ):
                                self.reference_writes.add(len(self.events))
                    effect = _Effect("assign", (ref, value))
                    if C.EARLY_BYTECODE and isinstance(ref, _Parameter):
                        self.local_writes[len(self.events)] = ref.slot
                    if path is not None:
                        if dialogue and path[0] == C.ELM_GLOBAL_EXCALL:
                            self.external_writes.add(len(self.events))
                        if (
                            len(path) == 2
                            and path[0] == C.ELM_GLOBAL_CUR_CALL
                            and path[1] is not None
                        ):
                            owner, slot = split_element_code(path[1])
                            if owner == C.ELM_OWNER_CALL_PROP:
                                self.local_writes[len(self.events)] = slot
                        elif (
                            (len(path) == 5 or dialogue and len(path) > 5)
                            and path[0] in reader.tables.stage_receivers
                            and path[1] == C.ELM_STAGE_OBJECT
                            and path[2] == C.ELM_ARRAY
                        ):
                            self.object_writes.add(len(self.events))
                            if (
                                not dialogue
                                and forms[0] == reader.int_ref
                                and path[4] in reader.tables.layout_properties
                            ):
                                self.layout_sites.add(len(self.events))
                else:
                    effect = _UNKNOWN
            elif op in (C.CD_RETURN, C.CD_EOF):
                if op == C.CD_RETURN:
                    args = ()
                    if reader.list_forms and reader.integer_at(pc) == 1:
                        form = I32_STRUCT.unpack_from(reader.data, pc + 5)[0]
                        if form in (reader.int_form, reader.str_form):
                            args = (reader.scalar(i - 1, floor, form)[0],)
                    effect = _Effect("return", args)
                else:
                    effect = _Effect("end")
                floor = i + 1
            else:
                effect = _UNKNOWN
            if effect.kind == "history_text":
                history_texts.append(len(self.events))
            elif not dialogue:
                if effect.kind in _REFERENCE_EFFECTS:
                    self.ref_sites.append(len(self.events))
                elif effect.kind in ("ignore_r", "history_mode"):
                    self.toggles.add(effect)
            self.events.append(
                _Instruction(pc, None if line == KOE_NO_LINE else line, effect)
            )
            if (
                not dialogue
                and op == C.CD_COMMAND
                and effect.kind in _CALL_EFFECTS
                and reader.passes_reference(pc)
            ):
                self.events.append(
                    self.events[-1]._replace(effect=_Effect("assign", (None, None)))
                )
        self.pcs = tuple(ins.pc for ins in self.events)
        self.call_results = reader.results
        for i in branches:
            pc, line, effect = self.events[i]
            target, taken, condition = effect.args
            self.events[i] = _Instruction(
                pc, line, _Effect("branch", (self.index(target), taken, condition))
            )
        self.record_points = defaultdict(list)
        if history_texts:
            command_starts = self.command_starts
            for i in history_texts:
                end = bisect_left(command_starts, self.pcs[i])
                if end and self.pcs[i] < self.ranges[command_starts[end - 1]]:
                    self.record_points[command_starts[end - 1]].append(i)
        self.entries = frozenset(self.index(pc) for pc in starts)
        self.predecessors = [[] for _ in self.events]
        self.reachable = set()
        pending = list(self.entries)
        count = len(self.events)
        while pending:
            i = pending.pop()
            while i < count and i not in self.reachable:
                self.reachable.add(i)
                kind = self.events[i].effect.kind
                if kind in ("return", "end"):
                    break
                if kind == "branch":
                    for j in self.successors(i):
                        if j < count:
                            self.predecessors[j].append(i)
                            pending.append(j)
                    break
                if i + 1 < count:
                    self.predecessors[i + 1].append(i)
                i += 1
        if dialogue:
            return
        self.unknown_sounds = 0
        for i, labelled in unknown_sounds:
            if labelled:
                self.unknown_sounds += i in self.reachable
                continue
            kind, args = self.events[i - 1].effect.kind, self.events[i - 1].effect.args
            self.unknown_sounds += (
                i - 1 in self.reachable
                and kind not in ("return", "end")
                and (kind != "branch" or args[1] is not None)
            )
        self.fact_points = list(range(len(self.events)))
        for i, previous in enumerate(self.predecessors):
            if i not in self.entries and len(previous) == 1:
                (j,) = previous
                if j < i and self.events[j].effect.kind not in _FACT_CHECKPOINTS:
                    self.fact_points[i] = self.fact_points[j]

    @cached_property
    def command_starts(self):
        return sorted(self.ranges)

    @cached_property
    def dialogue_command_cycles(self):
        references = C.resolve_form_code(C.FM_INTREF), C.resolve_form_code(C.FM_STRREF)
        commands = {}
        for start, end in self.ranges.items():
            if (
                start not in self.parameters
                or any(p.form in references for p in self.parameters[start])
                or _has_entry_in_range(self.non_command_entries, start, end)
                or _has_entry_in_range(self.command_starts, start + 1, end)
            ):
                continue
            first, last = self.index(start), self.index(end)
            if all(
                first <= pred < last
                for i in range(first, last)
                for pred in self.predecessors[i]
            ):
                commands[start] = any(
                    pred >= i
                    for i in range(first, last)
                    for pred in self.predecessors[i]
                )
        return commands

    def dialogue_scope(self, sn, pc):
        pos = bisect_right(self.command_starts, pc)
        if pos:
            start = self.command_starts[pos - 1]
            if pc < self.ranges[start] and start in self.dialogue_command_cycles:
                return sn, start, self.ranges[start]
        return None

    def index(self, pc):
        return bisect_left(self.pcs, pc)

    def successors(self, i, bindings=()):
        effect = self.events[i].effect
        kind, args = effect.kind, effect.args
        if kind == "branch":
            dest, taken, condition = args
            if taken is None or dest == i + 1:
                return (dest,)
            value = _evaluate(condition, bindings)
            if type(value) is int:
                return (dest if bool(value) == taken else i + 1,)
            return (i + 1, dest)
        if kind in ("return", "end"):
            return ()
        return (i + 1,)

    def paths(self, i, facts):
        dest, taken, condition = self.events[i].effect.args
        if taken is None:
            return ((dest, facts),)
        value = _evaluate(condition, facts)
        if type(value) is int:
            return ((dest if bool(value) == taken else i + 1, facts),)
        return tuple(
            (successor, updated)
            for successor, truth in ((dest, taken), (i + 1, not taken))
            for updated in _branch_options(condition, truth, facts)
        )

    def detached_wait(self, i, effect):
        if (
            not effect.waits_for_voice
            or i not in self.after_close
            or i in self.entries
            or i + 1 >= len(self.events)
            or self.predecessors[i] != [i - 1]
        ):
            return False
        before = self.events[i - 1].effect
        after = self.events[i + 1].effect
        return (
            before.kind == "hide"
            and after.kind == "open"
            and before.window == effect.window == after.window
        )

    def starts_message(self, i):
        return (
            i > 0
            and i not in self.entries
            and (self.predecessors[i] == [i - 1] or i not in self.reachable)
            and self.events[i - 1].effect == _Effect("open")
            and self.events[i].effect.kind == "voice"
            and self.events[i].effect.window is None
            and not self.events[i].effect.waits_for_voice
        )

    def waited_message(self, i):
        window = self.events[i].effect.window
        if (
            i + 1 >= len(self.events)
            or self.events[i + 1].effect != _Effect("close", (True,), window)
            or i + 1 in self.entries
            or self.predecessors[i + 1] != [i]
        ):
            return None
        return self.previous_message(i)

    def resumed_speaker(self, i):
        if (
            i < 2
            or i + 2 >= len(self.events)
            or not self.starts_message(i)
            or self.events[i - 2].effect != _Effect("pause")
            or self.events[i + 1].effect != _Effect("open")
            or self.events[i + 2].effect.kind != "text"
            or self.events[i + 2].effect.window is not None
            or any(
                j in self.entries or self.predecessors[j] != [j - 1]
                for j in (i - 1, i + 1, i + 2)
            )
        ):
            return ""
        message = self.previous_message(i - 2, skip_voices=True)
        return message[0] if message is not None else ""

    def mobile_caption(self, i):
        if (
            i < 2
            or i not in self.waited_voices
            or not self.starts_message(i)
            or i - 1 in self.entries
            or self.predecessors[i - 1] != [i - 2]
            or self.events[i - 2].effect != _Effect("r")
        ):
            return None
        return self.previous_message(i - 2, caption=True)

    def previous_message(self, i, *, caption=False, skip_voices=False):
        window = self.events[i].effect.window
        pieces = []
        name = None
        while i not in self.entries and self.predecessors[i] == [i - 1]:
            i -= 1
            effect = self.events[i].effect
            if effect.window != window:
                break
            if effect.kind == "open" or skip_voices and effect.kind == "voice":
                continue
            if caption and i in self.caption_starts:
                body = _body_text(tuple(reversed(pieces)))
                return (name or "", body) if body else None
            if name is not None:
                break
            if effect.kind == "newline":
                pieces.append(None)
            elif effect.kind == "text" and type(effect.args[0]) is str:
                pieces.append(effect.args[0])
            elif effect.kind == "name" and type(effect.args[0]) is str and pieces:
                name = effect.args[0]
                if not caption:
                    body = _body_text(tuple(reversed(pieces)))
                    return (name, body) if body else None
            else:
                break
        return None

    def layout_join(self, index, window, current, facts):
        pending = {j: {()} for j in self.successors(index, facts)}
        traversed = 0
        while pending:
            j = min(pending)
            layouts = pending.pop(j)
            if not index < j < len(self.events):
                return None
            if not pending:
                first, *others = layouts
                for layout in others:
                    length = next(
                        (n for n, (a, b) in enumerate(zip(first, layout)) if a != b),
                        min(len(first), len(layout)),
                    )
                    first = first[:length]
                return j, first
            traversed += len(layouts)
            if traversed >= 64:
                return None
            effect = _window_effect(self.events[j].effect, window, current, facts)
            kind = effect.kind if effect is not None else None
            if kind in ("open", "indent"):
                dests = (j + 1,)
            elif kind == "branch":
                dests = self.successors(j, facts)
                if any(next_index <= j for next_index in dests):
                    return None
            elif kind == "newline":
                dests = (j + 1,)
                layouts = {(*layout, effect) for layout in layouts}
            elif (
                kind == "text"
                and j + 1 < len(self.events)
                and self.events[j + 1].effect.kind == "indent"
                and _window_effect(self.events[j + 1].effect, window, current, facts)
                not in (None, _UNKNOWN)
                and type(effect.args[0]) is str
                and effect.args[0]
                and not effect.args[0].strip(" \u3000")
            ):
                dests = (j + 2,)
                layouts = {(*layout, effect) for layout in layouts}
            else:
                return None
            for target in dests:
                pending.setdefault(target, set()).update(layouts)
        return None

    def ignore_r_at(self, index):
        if self.ignore_states is None:
            self.ignore_states = states = bytearray(len(self.events))
            if any(effect.kind == "ignore_r" for effect in self.toggles):
                pending = [(i, 3) for i in self.entries if i < len(states)]
                while pending:
                    i, arriving = pending.pop()
                    merged = states[i] | arriving
                    if merged == states[i]:
                        continue
                    states[i] = merged
                    effect = self.events[i].effect
                    kind, args = effect.kind, effect.args
                    out = merged
                    if kind == "ignore_r":
                        out = 2 if args[0] else 1
                    elif kind in _CALL_EFFECTS or kind == "unknown":
                        out = 3
                    pending.extend(
                        (j, out) for j in self.successors(i) if j < len(states)
                    )
        mask = self.ignore_states[index]
        return mask == 2 if mask in (1, 2) else None


class _IncomingPaths:
    def __init__(self, scene):
        self.scene = scene
        self.paths = {}
        self.edges = {}
        self.operations = []
        self.operation_ids = {}
        self.replayed = {}

    def before(self, index, transfer):
        index = self.scene.fact_points[index]
        if index not in self.paths:
            if len(self.paths) >= 4096:
                self.paths.clear()
            self.paths[index] = self.find(index, transfer)
        return self.paths[index]

    def predecessors(self, i, transfer):
        if i in self.edges:
            return self.edges[i]
        scene = self.scene
        predecessors = []
        for j in scene.predecessors[i]:
            effect = scene.events[j].effect
            kind, args = effect.kind, effect.args
            action = None
            if j >= i or kind in ("unknown", "return", "end"):
                index = -1
            else:
                index = scene.fact_points[j]
                if kind in _FACT_TRANSFERS:
                    action = kind, (effect.window,) if kind == "set_window" else args
                elif kind == "branch":
                    target, taken, condition = args
                    if taken is not None and target != j + 1:
                        action = kind, (condition, (i == target) == taken)
                elif kind in _CALL_EFFECTS:
                    routine = transfer(effect)
                    if routine is None:
                        index = -1
                    elif isinstance(routine, _Effect):
                        action = "call", routine
                    elif routine.writes or routine.writes is None or routine.values:
                        action = "routine", routine
            op = None
            if action is not None:
                op = self.operation_ids.get(action)
                if op is None:
                    self.operation_ids[action] = op = len(self.operations)
                    self.operations.append(action)
            predecessors.append((j, index, op))
        self.edges[i] = predecessors
        return predecessors

    def replay(self, changes, transfer):
        if not changes:
            return ((),), False
        if changes in self.replayed:
            return self.replayed[changes]
        paths, incomplete = self.replay(changes[1:], transfer)
        kind, data = self.operations[changes[0]]
        if kind in _FACT_TRANSFERS:
            paths = tuple(_FACT_TRANSFERS[kind](facts, *data) for facts in paths)
        elif kind == "routine":
            paths = tuple(data.apply(facts) for facts in paths)
        elif kind == "call":
            paths = tuple(
                routine.apply(facts) if (routine := transfer(data, facts)) else ()
                for facts in paths
            )
        else:
            paths = tuple(
                dict.fromkeys(
                    option
                    for facts in paths
                    for option in _branch_options(*data, facts)
                )
            )
            if len(paths) > 32:
                first, *others = paths
                paths = (
                    tuple(item for item in first if all(item in v for v in others)),
                )
                incomplete = True
        if len(self.replayed) >= 8192:
            self.replayed.clear()
        self.replayed[changes] = paths, incomplete
        return paths, incomplete

    def find(self, start, transfer, *, loop_span=None):
        scene = self.scene
        start = scene.fact_points[start]
        pending = [(start, 0, ())]
        roots = set()
        visited = set()
        loop_headers = set()
        incomplete = False
        while pending:
            state = pending.pop()
            if state in visited:
                continue
            i, depth, changes = state
            if len(visited) >= 256:
                incomplete = True
                roots.add(changes)
                roots.update(rest for _, _, rest in pending)
                break
            visited.add(state)
            if (
                i in scene.entries
                or not scene.predecessors[i]
                or depth == 64
                or len(changes) >= 32
            ):
                incomplete |= depth == 64 or len(changes) >= 32
                roots.add(changes)
                continue
            for j, index, operation in self.predecessors(i, transfer):
                if (
                    loop_span is not None
                    and i == loop_span[0]
                    and i <= j < loop_span[1]
                ):
                    continue
                if index < 0:
                    if j >= i:
                        loop_headers.add(i)
                        incomplete = True
                    roots.add(changes)
                else:
                    prior = changes if operation is None else (*changes, operation)
                    pending.append((index, depth + 1, prior))
        if loop_span is None and len(loop_headers) == 1:
            replayed = self.replay_loop(next(iter(loop_headers)), start, transfer)
            if replayed is not None:
                return replayed, False
        result = set()
        for changes in roots:
            paths, uncertain = self.replay(changes, transfer)
            result.update(paths)
            incomplete |= uncertain
        return result, incomplete

    def replay_loop(self, header, stop, transfer):
        scene = self.scene
        if header >= stop:
            return None
        origin = entry = header
        previous = scene.events[header - 1].effect if header else _UNKNOWN
        if (
            previous.kind == "branch"
            and previous.args[1] is None
            and header < previous.args[0] <= stop
            and min(scene.predecessors[header]) >= header
        ):
            origin, entry = header - 1, previous.args[0]
        region = {header}
        pending = [stop, *(i for i in scene.predecessors[header] if i >= header)]
        while pending:
            i = pending.pop()
            if i in region:
                continue
            if (
                not header < i <= stop
                or i in scene.entries
                or not scene.predecessors[i]
                or len(region) >= 128
            ):
                return None
            region.add(i)
            pending.extend(
                j for j in scene.predecessors[i] if i != entry or j != origin
            )
        paths, incomplete = self.find(origin, transfer, loop_span=(header, stop))
        if incomplete or not paths:
            return None
        states = [(entry, path) for path in paths]
        visited = set()
        arrivals = set()
        while states:
            state = states.pop()
            if state in visited:
                continue
            i, facts = state
            if i == stop:
                arrivals.add(facts)
                continue
            if i not in region:
                continue
            if len(visited) >= 256:
                return None
            visited.add(state)
            effect = scene.events[i].effect
            kind, args = effect.kind, effect.args
            if kind == "branch":
                successors = scene.successors(i, facts)
                if len(successors) != 1:
                    return None
                (target,) = successors
                states.append((target, facts))
                continue
            if kind in ("unknown", "end", "return"):
                return None
            if kind in _FACT_TRANSFERS:
                data = (effect.window,) if kind == "set_window" else args
                facts = _FACT_TRANSFERS[kind](facts, *data)
            elif kind in _CALL_EFFECTS:
                routine = transfer(effect, facts)
                if routine is None:
                    return None
                facts = routine.apply(facts)
            states.append((i + 1, facts))
        return arrivals or None


def _dialogue_storage(ref):
    if isinstance(ref, _SceneProperty):
        return (_SceneProperty, ref.scene, ref.index)
    if isinstance(ref, _Flag):
        return (_Flag, ref.bank)
    return ref


def _dialogue_dependencies(events, positions):
    reads = set()
    writes = defaultdict(set)
    for ins in events:
        kind, args = ins.effect.kind, ins.effect.args
        if kind in _CALL_EFFECTS or kind == "unknown":
            return None
        if kind == "branch" or ins.pc in positions:
            reads.update(map(_dialogue_storage, _references(args[-1])))
        elif kind == "assign" and args[0] is not None:
            target, value = args
            dependencies = _references(value)
            if isinstance(target, _SceneProperty):
                dependencies = dependencies | _references(target.subscript)
            elif isinstance(target, _Flag):
                dependencies = dependencies | _references(target.index)
            writes[_dialogue_storage(target)].update(
                map(_dialogue_storage, dependencies)
            )
    pending = list(reads)
    while pending:
        for dependency in writes.get(pending.pop(), ()):
            if dependency not in reads:
                reads.add(dependency)
                pending.append(dependency)
    return reads


def _contains_text(value, ref):
    return value == ref or (
        isinstance(value, _Operation)
        and value.opcode == C.OP_PLUS
        and any(_contains_text(item, ref) for item in value.operands)
    )


def _history_fields(scene, first, stop, fields, *, arrivals=None):
    if not first <= stop <= first + 128:
        return None
    if arrivals is not None and first not in arrivals:
        return False
    skipped = False
    entries = {first: fields}
    for i in range(first, stop):
        fields = entries.pop(i, None)
        if fields is None:
            continue
        effect = scene.events[i].effect
        if i in scene.external_writes:
            fields = {
                ref: value
                for ref, value in fields.items()
                if isinstance(ref, _CallArgument)
            }
        elif effect.kind == "assign" and i not in scene.object_writes:
            target, value = effect.args
            fields = _assign_dialogue_value(fields, target, _evaluate(value, fields))
        elif (
            effect.kind in _SCRIPT_CALLS
            and arrivals is None
            and i not in scene.reference_writes
        ):
            fields = {
                ref: value
                for ref, value in fields.items()
                if isinstance(ref, _CallArgument)
            }
        elif effect.kind == "unknown" and arrivals is None:
            fields = {}
        elif effect.kind not in _DIALOGUE_PRESENTATION and effect.kind not in (
            "branch",
            "assign",
        ):
            return None
        for dest in scene.successors(i, fields):
            if arrivals is not None and dest not in arrivals:
                skipped = True
                continue
            if not i < dest <= stop:
                return None
            previous = entries.get(dest)
            entries[dest] = (
                fields.copy()
                if previous is None
                else {
                    ref: value
                    for ref, value in previous.items()
                    if fields.get(ref) == value
                }
            )
    if skipped:
        return None if stop in entries else False
    return entries.get(stop)


def _assign_dialogue_value(fields, target, value):
    if target is None:
        return {}
    ref = _concrete_ref(target, fields)
    if ref is None or isinstance(ref, _SceneProperty) and ref.subscript is None:
        fields = dict(_discard_facts(tuple(fields.items()), {target}))
    if ref is not None:
        if type(value) in _PROJECTED_SCALARS:
            fields[ref] = value
        else:
            fields.pop(ref, None)
    return fields


def _local_values(fields):
    return {
        ref: value
        for ref, value in fields.items()
        if isinstance(ref, (_Parameter, _CallResult))
    }


class _DialogueScenes(OrderedDict):
    def __init__(self, context, read_scene):
        super().__init__()
        self.context = context
        self.read_scene = read_scene

    def __getitem__(self, number):
        scene = super().__getitem__(number)
        self.move_to_end(number)
        return scene

    def __missing__(self, number):
        blob = self.read_scene(number)
        scene = None
        if blob:
            name = self.context["scene_names"][number]
            tables = _operand_tables(C.CONST_PROFILE)
            bundle = dat.dat_disassembly_bundle(
                blob,
                name + ".dat",
                pack_context=self.context,
                scene_no=number,
                scene_name=name,
                emit_text=False,
                trace_profile="koe",
                koe_filter=(
                    tables.history_filter
                    if all(marker in blob for marker in self.history_markers)
                    else tables.dialogue_filter
                ),
            )
            if bundle and bundle["complete"]:
                scene = _ScriptScene(bundle, blob, "", dialogue=True)
        self[number] = scene
        if len(self) > 32:
            self.popitem(last=False)
        return scene


class _ScriptProgram:
    def __init__(self, scenes, context, *, word_analysis=False):
        self.scenes = scenes
        self.word_analysis = word_analysis
        by_name = defaultdict(list)
        numbers = {}
        if word_analysis:
            for i, name in enumerate(context.get("scene_names", ())):
                by_name[ascii_lower(name)].append(i)
                numbers[i] = i
        else:
            for i, scene in enumerate(scenes):
                name = scene.name or os.path.splitext(os.path.basename(scene.path))[0]
                by_name[ascii_lower(name)].append(i)
                if scene.number is not None:
                    numbers[scene.number] = i
        self.names = {
            name: values[0] for name, values in by_name.items() if len(values) == 1
        }
        self.commands = {
            row["id"]: (numbers[row["scn_no"]], row["offset"])
            for row in context.get("inc_command_defs", ())
            if row["scn_no"] in numbers
        }
        self.command_names = {
            ascii_lower(row["name"]): row["id"]
            for row in context.get("inc_command_defs", ())
            if row["name"] and row["name"].isascii()
        }
        self.global_commands = context.get("inc_command_cnt", 0)
        self.complete_command_names = (
            len(context.get("scene_names", ())) == len(numbers) > 0
            and len(context.get("inc_command_defs", ())) == self.global_commands
            and all(
                row["name"].isascii() for row in context.get("inc_command_defs", ())
            )
        )
        self._control_cache = {}
        self._record_code = {}
        self._projections = {}
        if word_analysis:
            self._dialogue_dependencies = {}
            self._return_tails = {}
            self.forwarded = defaultdict(set)
            self.constant_dialogues = {}
            self.counted_dialogues = set()
            self.dialogue_callers = defaultdict(set)
            self.named_commands = set()
            self._command_name_sizes = set(map(len, self.command_names))
            self._commands_by_start = {}
            self.history_entries = {}
            self.name_keys = set()
            self._history_aliases = {}
            int_form = C.resolve_form_code(C.FM_INT)

            def signature(*elements):
                return bytes((C.CD_ELM_POINT,)) + b"".join(
                    bytes((C.CD_PUSH,)) + I32_PAIR_STRUCT.pack(int_form, element)
                    for element in elements
                )

            self.indexed_scenes = set()
            self.command_uses = defaultdict(dict)
            self.farcall_scenes = set()
            self.farcall_marker = signature(C.ELM_GLOBAL_FARCALL)[:-1]
            push = signature(C.create_elm_code(C.ELM_OWNER_USER_CMD, 0, 0))
            self.command_push_pattern = re.compile(
                re.escape(push[1:-4]) + b"(.." + re.escape(push[-2:]) + b")", re.DOTALL
            )
            self.name_marker = signature(C.ELM_GLOBAL_NAMAE)
            self.history_markers = (
                signature(C.ELM_GLOBAL_MSGBK, C.ELM_MSGBK_ADD_NAMAE),
                signature(C.ELM_GLOBAL_SCRIPT, C.ELM_SCRIPT_SET_AUTO_MODE_MOJI_CNT),
            )
            scenes.history_markers = self.history_markers
            return
        self._routine_cache = {}
        self._routine_tails = {}
        self._forward_cache = {}
        self._unknown_voices = {}
        self._dynamic_calls = defaultdict(set)
        self.unresolved_voices = 0
        self._incoming_calls = {}
        self._input_scene = None
        self._incoming_paths = None
        self._prefix_branches = {}
        self._name_parameters = {}
        self.record_writers = {}
        for sn, scene in enumerate(scenes):
            for pc, points in scene.record_points.items():
                if len(points) != 1:
                    continue
                (point,) = points
                scope = (sn, pc, scene.ranges[pc])
                definition = self.record_definition(scope, point)
                if definition is None:
                    kinds = {
                        ins.effect.kind for ins in scene.events[scene.index(pc) : point]
                    }
                    if (
                        not {"history_next", "history_name"}.issubset(kinds)
                        or "history_voice" in kinds
                    ):
                        continue
                self.record_writers[scope] = definition
        self.has_forwarded_voice = any(
            scene.events[i].effect.kind in _VOICE_KINDS
            and _evaluate(scene.events[i].effect.args[0]) is None
            for scene in scenes
            for i in scene.ref_sites
        )
        toggles = set().union(*(scene.toggles for scene in scenes))
        self.has_ignore_r = _Effect("ignore_r", (True,)) in toggles
        self.has_history_off = _Effect("history_mode", (False,)) in toggles

    def routine_targets(self, sn, effect, *, farcall_scenes=None):
        kind, args = effect.kind, effect.args
        if kind in ("call", "schedule"):
            if kind == "schedule":
                name = args[0]
                if not name.isascii():
                    return ()
                key = ascii_lower(name)
                cmd = self.command_names.get(
                    key, self.scenes[sn].command_names.get(key)
                )
                if cmd is None:
                    return ()
                values = ()
            else:
                cmd, *values = args
            if cmd < self.global_commands:
                target = self.commands.get(cmd)
                if target is None:
                    return ()
                s, expected = target
            else:
                s, expected = sn, None
            scene = self.scenes[s]
            if scene is None:
                return ()
            pc = scene.commands.get(cmd) if expected is None else expected
            if pc is None or self.word_analysis and scene.commands.get(cmd) != pc:
                return ()
            return (((s, pc, scene.ranges.get(pc)), tuple(values)),)
        if kind == "gosub":
            pc, *values = args
            return (((sn, pc, None), tuple(values)),)
        if kind in ("farcall", "farcall_ex") and args and type(args[0]) is str:
            scene = self.names.get(ascii_lower(args[0]))
            z = args[1] if len(args) > 1 else 0
            if scene is not None and (
                farcall_scenes is None or scene in farcall_scenes
            ):
                target = self.scenes[scene]
                if target is None:
                    return ()
                labels = target.z_labels
                if type(z) is int:
                    if 0 <= z < len(labels):
                        return (((scene, labels[z], None), args[2:]),)
                else:
                    return tuple(
                        ((scene, pc, None), args[2:]) for pc in dict.fromkeys(labels)
                    )
        return ()

    def dialogue_values(
        self, sn, positions=(), *, call_sites=(), scope=None, bindings=()
    ):
        scene = self.scenes[sn]
        if scene is None:
            return {}
        outputs = {
            scene.dialogue_sites[pc]: pc
            for pc in positions
            if pc in scene.dialogue_sites
            and (
                scope is not None
                or scene.events[scene.dialogue_sites[pc]].effect.args[0] is not None
            )
        }
        if not outputs and not call_sites:
            return {}
        printed_results = {
            arg
            for i in outputs
            if isinstance(arg := scene.events[i].effect.args[0], _CallResult)
        }
        if scope is None:
            first, last = 0, len(scene.events)
            inputs = {i: {} for i in scene.entries}
        else:
            _, start, end = scope
            first, last = scene.index(start), scene.index(end)
            fields = dict(scene.projection_defaults.get(start, ((),))[0])
            fields.update(zip(scene.parameters[start], bindings))
            inputs = {first: fields}
        pending = deque(sorted(inputs))
        queued = set(inputs)
        texts = {}
        steps = 4 * len(scene.events)
        while pending:
            i = pending.popleft()
            queued.remove(i)
            fields = inputs[i].copy()
            while i < last:
                steps -= 1
                if steps < 0:
                    return dict.fromkeys(
                        chain(
                            outputs.values(), (scene.events[j].pc for j in call_sites)
                        )
                    )
                ins = scene.events[i]
                kind, args = ins.effect.kind, ins.effect.args
                if i in call_sites:
                    bound = tuple(_evaluate(arg, fields) for arg in args)
                    previous = texts.get(ins.pc, bound)
                    texts[ins.pc] = tuple(
                        value if value == old else None
                        for value, old in zip(bound, previous)
                    )
                if i in outputs:
                    value = (
                        fields.get((args[0],)) if args[0] in printed_results else None
                    )
                    if value is None:
                        value = _evaluate(args[0], fields)
                    pc = outputs[i]
                    text = str(value) if type(value) in (int, str) else None
                    texts[pc] = text if texts.get(pc, text) == text else None
                elif i in scene.reference_writes and kind not in _CALL_EFFECTS:
                    fields.clear()
                elif kind == "assign":
                    if args[0] is not None:
                        fields = _assign_dialogue_value(
                            fields, args[0], _evaluate(args[1], fields)
                        )
                    elif i not in scene.object_writes:
                        fields = _local_values(fields)
                elif kind in _CALL_EFFECTS and (fields or ins.pc in scene.call_results):
                    result = scene.call_results.get(ins.pc)
                    bound = tuple(_evaluate(arg, fields) for arg in args)
                    targets = (
                        ()
                        if i in scene.reference_writes
                        else self.routine_targets(sn, _Effect(kind, bound))
                    )
                    control = None
                    value = None
                    printed = None
                    if len(targets) == 1:
                        ((target, params),) = targets
                        control = self.controls(target)
                        if (
                            result is not None
                            and control is not None
                            and not control[0]
                            and not control[2]
                        ):
                            value = self.project_value(target, params)
                        if value is None and result in printed_results:
                            callee = self.scenes[target[0]]
                            if target[1] in callee.record_points:
                                printed = self.project_value(
                                    target, params, record=True, printed=True
                                )
                    if i in scene.reference_writes:
                        fields.clear()
                    elif control is None or control[1] is None:
                        fields = _local_values(fields)
                    elif control[1]:
                        fields = dict(_discard_facts(tuple(fields.items()), control[1]))
                    if result is not None:
                        if result in printed_results:
                            if printed is None:
                                fields.pop((result,), None)
                            else:
                                fields[(result,)] = printed
                        if type(value) in (str, int):
                            fields[result] = value
                        else:
                            fields.pop(result, None)
                elif kind == "unknown":
                    fields = _local_values(fields)
                successors = scene.successors(i, fields)
                if (
                    successors == (i + 1,)
                    and i + 1 < last
                    and i + 1 not in scene.entries
                    and scene.predecessors[i + 1] == [i]
                ):
                    i += 1
                    continue
                for j in successors:
                    if not first <= j < last:
                        continue
                    previous = inputs.get(j)
                    merged = (
                        fields.copy()
                        if previous is None
                        else {
                            ref: value
                            for ref, value in previous.items()
                            if fields.get(ref) == value
                        }
                    )
                    if previous != merged:
                        inputs[j] = merged
                        if j not in queued:
                            queued.add(j)
                            pending.append(j)
                break
        return texts

    def separate_command_dialogues(self, sn, uses):
        scene = self.scenes[sn]
        if scene is None:
            return uses
        direct = []
        for text, pc in uses:
            scope = scene.dialogue_scope(sn, pc)
            if scope is None or pc not in scene.dialogue_sites:
                direct.append((text, pc))
                continue
            self.forwarded[scope].add(pc)
            if text is not None:
                self.constant_dialogues[sn, pc] = text
        return direct

    def commands_at(self, sn, start):
        by_start = self._commands_by_start.get(sn)
        if by_start is None:
            by_start = defaultdict(list)
            for command, pc in self.scenes[sn].commands.items():
                by_start[pc].append(command)
            self._commands_by_start[sn] = by_start
        return by_start.get(start, ())

    def called_by_name(self, scope):
        sn, start, _ = scope
        return any(
            command
            in (
                self.named_commands
                if command < self.global_commands
                else self.scenes[sn].named_commands
            )
            for command in self.commands_at(sn, start)
        )

    def command_dialogues(self, scope, args, *, active=(), nested_results=None):
        results = self._projections if nested_results is None else nested_results
        key = scope, args
        if key in results:
            return results[key]
        if scope in active or len(active) >= 12:
            return (None,)
        if nested_results is None:
            nested_results = {}
        sn = scope[0]
        collect = frozenset(self.forwarded[scope])
        texts = self.project_value(scope, args, collect=collect)
        if texts is None and "" in args:
            if self.forwards_empty_dialogue(scope, args, collect):
                texts = ()
        if texts is None:
            scene = self.scenes[sn]
            values = self.dialogue_values(
                sn,
                collect,
                call_sites={
                    scene.index(pc) for pc in collect if pc not in scene.dialogue_sites
                },
                scope=scope,
                bindings=args,
            )
            texts = ()
            for pc, value in sorted(values.items()):
                if pc in scene.dialogue_sites:
                    texts += (self.constant_dialogues.get((sn, pc), value),)
                    continue
                if value is None:
                    effect = scene.events[scene.index(pc)].effect
                    value = tuple(map(_evaluate, effect.args))
                for target, params in self.routine_targets(sn, _Effect("call", value)):
                    nested = self.command_dialogues(
                        target,
                        params,
                        active=(*active, scope),
                        nested_results=nested_results,
                    )
                    texts += nested if len(texts) + len(nested) <= 16384 else (None,)
        if any(text != "" for text in texts):
            self.counted_dialogues.add(scope)
        if len(results) < 8192:
            results[key] = texts
        return texts

    def forwards_empty_dialogue(self, scope, args, collect):
        sn, start, end = scope
        scene = self.scenes[sn]
        parameters = scene.parameters.get(start, ())
        if len(parameters) != len(args) or not collect <= scene.dialogue_sites.keys():
            return False
        empty = {p for p, value in zip(parameters, args) if value == ""}
        used = {scene.events[scene.dialogue_sites[pc]].effect.args[0] for pc in collect}
        if not used <= empty:
            return False
        codes = {C.create_elm_code(C.ELM_OWNER_CALL_PROP, 0, p.slot) for p in used}
        data, ops, offsets = scene.bytecode
        first, last = bisect_left(offsets, start), bisect_left(offsets, end)
        int_form = C.resolve_form_code(C.FM_INT)
        push = bytes((C.CD_PUSH,))
        i = first
        while (i := ops.find(push, i, last)) >= 0:
            if i + 1 == last or ops[i + 1] != C.CD_PROPERTY:
                form, code = I32_PAIR_STRUCT.unpack_from(data, offsets[i] + 1)
                if form == int_form and code in codes:
                    return False
            i += 1
        return True

    def index_dialogue_calls(self, sn, blob):
        self.indexed_scenes.add(sn)
        if self.farcall_marker in blob:
            self.farcall_scenes.add(sn)
        for match in self.command_push_pattern.finditer(blob):
            uses = self.command_uses[match[1]]
            count, called = uses.get(sn, (0, False))
            pos = match.start()
            uses[sn] = (
                count + 1,
                called or (pos > 0 and blob[pos - 1] == C.CD_ELM_POINT),
            )
        if not self.command_names:
            return
        header = read_scn_payload_header(blob)
        strings = read_struct_list(
            blob, header["str_index_list_ofs"], header["str_index_cnt"], I32_PAIR_STRUCT
        )
        for text in dat.decode_xor_utf16le_strings(
            blob,
            strings,
            header["str_list_ofs"],
            header["scn_ofs"],
            indices=[
                i
                for i, (_, size) in enumerate(strings)
                if size in self._command_name_sizes
            ],
        ):
            command = self.command_names.get(ascii_lower(text))
            if command is not None:
                self.named_commands.add(command)

    def note_dialogue_commands(self, sn, blob):
        self.index_dialogue_calls(sn, blob)
        names = self.name_marker in blob
        history = all(marker in blob for marker in self.history_markers)
        if not (names or history):
            return
        scene = self.scenes[sn]
        if scene is None:
            return
        if names:
            self.name_keys.update(scene.name_keys)
        if not history or not scene.object_creates or not scene.message_timing:
            return
        labels = sorted((set(scene.z_labels) - {0}) | scene.ranges.keys())
        dialogue_sites = sorted(scene.dialogue_sites)
        candidates = []
        timed_renderers = set()
        for start, end in zip(labels, (*labels[1:], scene.pcs[-1] + 1)):
            first, stop = scene.index(start), scene.index(end)
            if stop - first > 256 or _has_entry_in_range(dialogue_sites, start, end):
                continue
            pairs = [
                (i, scene.events[i].effect.args[0])
                for i in range(first + 1, stop)
                if scene.events[i].effect.kind == "history_text"
                and scene.events[i - 1].effect.kind == "history_name"
                and scene.predecessors[i] == [i - 1]
            ]
            if len(pairs) != 1:
                continue
            ((record, body),) = pairs
            speaker = scene.events[record - 1].effect.args[0]
            if not isinstance(body, _SceneProperty):
                continue
            witness = self.history_renderer(sn, record, end, body)
            if witness is None:
                continue
            render_arg, renderer, timed = witness
            parsers = [
                (i, call)
                for i in range(first, record)
                for call in (scene.events[i].effect,)
                if call.kind == "call"
                and len(call.args) == 2
                and isinstance(call.args[1], _CallArgument)
                and call.args[1].form == C.resolve_form_code(C.FM_STR)
            ]
            if len(parsers) != 1 or not any(
                scene.events[i].effect.kind == "history_next"
                for i in range(first, record)
            ):
                continue
            ((parser, call),) = parsers
            targets = self.routine_targets(sn, call)
            if len(targets) != 1:
                continue
            ((scope, (argument,)),) = targets
            control = self.controls(scope)
            if (
                control is None
                or control[0]
                or control[2]
                or control[1] is None
                or not {body, render_arg} <= control[1]
            ):
                continue
            bindings = {body, render_arg}
            bindings.update(
                ref
                for ref in _references(speaker)
                if isinstance(ref, (_SceneProperty, _Flag))
            )
            for i in range(parser + 1, record + 1):
                effect = scene.events[i].effect
                if effect.kind in ("assign", "branch"):
                    bindings.update(
                        ref
                        for ref in _references(effect.args[-1])
                        if isinstance(ref, (_SceneProperty, _Flag))
                    )
            anchor = record + 1
            following = scene.events[anchor].effect
            if following.kind == "branch" and following.args[1] is None:
                anchor = following.args[0]
            if not record < anchor < stop:
                continue
            identity = scope, renderer, body, render_arg
            if timed:
                timed_renderers.add(identity)
            arrivals = {anchor}
            pending = [anchor]
            while pending:
                for origin in scene.predecessors[pending.pop()]:
                    if parser < origin < anchor and origin not in arrivals:
                        arrivals.add(origin)
                        pending.append(origin)
            definition = _HistoryEntry(
                first,
                parser,
                anchor,
                scope,
                argument,
                body,
                speaker,
                render_arg,
                tuple(bindings),
                arrivals,
            )
            candidates.append((start, identity, definition))
        for start, identity, definition in candidates:
            if identity in timed_renderers:
                self.history_entries.setdefault(sn, {})[start] = definition

    def history_renderer(self, sn, record, end, body):
        scene = self.scenes[sn]
        first = scene.events[record].pc
        limits = []
        for site in _sites_between(scene.message_timing, first, end):
            if isinstance(site[1], _CallArgument):
                limits.append(site)
                if len(limits) == 2:
                    break
        timing = end
        cutoff = scene.index(end)
        timed = False
        if len(limits) == 1:
            ((clock, count),) = limits
            last = scene.index(clock)
            reads = [
                (j, ins.effect.args[1])
                for j in range(record + 1, last)
                for ins in (scene.events[j],)
                if ins.effect.kind == "assign" and ins.effect.args[0] == count
            ]
            if (
                reads
                and reads[0][1] == _Operation("str.cnt", (body,))
                and all(
                    scene.predecessors[j] == [j - 1] and j not in scene.entries
                    for j in range(reads[0][0] + 1, last)
                )
                and all(
                    isinstance(value, _Operation)
                    and value.opcode == "math.limit"
                    and value.operands[1] == count
                    for _, value in reads[1:]
                )
            ):
                cutoff, timing, timed = reads[0][0], clock, True
        for i in range(record + 1, cutoff):
            ins = scene.events[i]
            call = ins.effect
            result = scene.call_results.get(ins.pc)
            if call.kind != "call" or result is None or i + 1 >= len(scene.events):
                continue
            write = scene.events[i + 1].effect
            if write.kind != "assign" or write.args[1] != result:
                continue
            buffer = write.args[0]
            args = [
                arg
                for arg in call.args[1:]
                if isinstance(arg, _SceneProperty) and arg.form == result.form
            ]
            targets = self.routine_targets(sn, call)
            if (
                not isinstance(buffer, (_Flag, _SceneProperty))
                or len(args) != 1
                or len(targets) != 1
            ):
                continue
            ((renderer, _),) = targets
            control = self.controls(renderer)
            if control is None or control[0] or control[2]:
                continue
            for pc, operand in _sites_between(scene.object_creates, ins.pc, timing):
                if buffer not in _references(operand):
                    continue
                stored = ((buffer, True),)
                for j in range(i + 2, scene.index(pc)):
                    effect = scene.events[j].effect
                    if effect.kind == "assign":
                        target, value = effect.args
                        if target is None:
                            if (
                                j not in scene.object_writes
                                and j not in scene.external_writes
                            ):
                                break
                        elif target == buffer:
                            if not _contains_text(value, buffer):
                                break
                        elif not _discard_facts(stored, {target}):
                            break
                    elif effect.kind in _SCRIPT_CALLS:
                        calls = self.routine_targets(sn, effect)
                        if len(calls) != 1:
                            break
                        ((target, _),) = calls
                        control = self.controls(target)
                        if (
                            control is None
                            or control[2]
                            or not _discard_facts(stored, control[1])
                        ):
                            break
                    elif effect.kind == "unknown":
                        break
                else:
                    return args[0], renderer, timed
        return None

    def project_history(self, sn, definition, forms, args):
        scene = self.scenes[sn]
        slots = defaultdict(int)
        fields = {}
        for form, value in zip(forms, args):
            if type(value) in (int, str):
                fields[_CallArgument(form, slots[form])] = value
            slots[form] += 1
        prefix = _history_fields(scene, definition.entry, definition.parser, fields)
        if (
            prefix is None
            or type(text := prefix.get(definition.argument)) is not str
            or not text
        ):
            return None
        known = tuple(
            (ref, value)
            for ref, value in prefix.items()
            if isinstance(ref, (_SceneProperty, _Flag))
        )
        captured = self.history_capture(scene, definition, text, prefix, known)
        if captured is False:
            return ""
        if captured is not None and type(captured.get(definition.render_arg)) is str:
            if not captured[definition.render_arg]:
                return ""
            body = captured.get(definition.body)
            if type(body) is str:
                return body

        aliases = frozenset(
            alias
            for alias in self.history_aliases(definition.scope)
            if alias.name and alias.name in text
        )
        if not aliases:
            return None
        for single_unit_names in (False, True):
            bound = (
                *known,
                *(
                    (alias, _NameTemplate((alias,), single_unit_names))
                    for alias in aliases
                ),
            )
            captured = self.history_capture(scene, definition, text, prefix, bound)
            if captured is False and not single_unit_names:
                return ""
            if not captured:
                continue
            speaker = _template_names(_evaluate(definition.speaker, captured))
            body = captured.get(definition.body)
            rendered = captured.get(definition.render_arg)
            if isinstance(body, _NameTemplate):
                names = _template_names(body)
                if names == _template_names(rendered) and aliases.issubset(
                    (*speaker, *names)
                ):
                    return body
            elif (
                not single_unit_names
                and type(body) is str
                and type(rendered) is str
                and rendered
                and aliases.issubset(speaker)
            ):
                return body
        return None

    def history_aliases(self, scope):
        if scope not in self._history_aliases:
            sn, first, last = scope
            if last is None:
                return ()
            scene = self.scenes[sn]
            pending = [
                ins.effect.args[-1]
                for ins in scene.events[scene.index(first) : scene.index(last)]
                if ins.effect.kind in ("assign", "branch", "return") and ins.effect.args
            ]
            aliases = set()
            while pending:
                item = pending.pop()
                if isinstance(item, _NameAlias):
                    aliases.add(item)
                elif isinstance(item, _Operation):
                    pending.extend(item.operands)
            self._history_aliases[scope] = aliases
        return self._history_aliases[scope]

    def history_capture(self, scene, definition, text, prefix, known):
        values = self.project_fields(
            definition.scope, (text,), known=known, stores=definition.bindings
        )
        if values is None:
            return None
        fields = {
            ref: value
            for ref, value in prefix.items()
            if isinstance(ref, _CallArgument)
        }
        fields.update(
            (ref, value)
            for ref, value in zip(definition.bindings, values)
            if value is not None
        )
        return _history_fields(
            scene,
            definition.parser + 1,
            definition.anchor,
            fields,
            arrivals=definition.arrivals,
        )

    def note_forwarded_calls(self, sn, commands):
        scene = self.scenes[sn]
        if scene is None or not scene.parameters:
            return set()
        scopes = set()
        for i, ins in enumerate(scene.events):
            effect = ins.effect
            if (
                effect.kind != "call"
                or effect.args[0] not in commands
                or i in scene.reference_writes
            ):
                continue
            scope = scene.dialogue_scope(sn, ins.pc)
            if scope is not None:
                if scope not in self.forwarded:
                    scopes.add(scope)
                self.forwarded[scope].add(ins.pc)
        return scopes

    def forwarded_dialogues(self, sn, commands, completed):
        scene = self.scenes[sn]
        if scene is None:
            return
        calls = []
        variable_sites = set()
        for i, ins in enumerate(scene.events):
            effect = ins.effect
            if i in scene.reference_writes:
                continue
            if effect.kind == "farcall" and self.history_entries:
                targets = self.routine_targets(
                    sn, effect, farcall_scenes=self.history_entries
                )
                if len(targets) == 1:
                    ((scope, args),) = targets
                    definition = self.history_entries[scope[0]].get(scope[1])
                    if definition:
                        forms = scene.farcall_forms.get(ins.pc)
                        text = (
                            self.project_history(scope[0], definition, forms[2:], args)
                            if forms and len(forms) == len(args) + 2
                            else None
                        )
                        if isinstance(text, _NameTemplate):
                            yield " ".join(
                                part for part in text.parts if type(part) is str
                            )
                            yield None
                        else:
                            yield text
                continue
            if effect.kind == "call" and effect.args[0] in commands:
                caller = scene.dialogue_scope(sn, ins.pc)
                if caller is not None:
                    for scope, _ in self.routine_targets(sn, effect):
                        completed[scope] += 1
                        self.dialogue_callers[scope].add(caller)
                    continue
                calls.append(ins)
                if any(
                    _references(arg) or _uses_call_result(arg)
                    for arg in effect.args[1:]
                ):
                    variable_sites.add(i)
        bound = (
            self.dialogue_values(sn, call_sites=variable_sites)
            if variable_sites
            else {}
        )
        for ins in calls:
            values = bound.get(ins.pc)
            if values is None:
                values = tuple(map(_evaluate, ins.effect.args))
            for scope, args in self.routine_targets(sn, _Effect("call", values)):
                if scope in self.forwarded:
                    completed[scope] += 1
                    yield from self.command_dialogues(scope, args)

    def missing_schedule(self, sn, effect):
        if (
            effect.kind != "schedule"
            or not self.complete_command_names
            or not self.scenes[sn].ascii_command_names
        ):
            return False
        (name,) = effect.args
        key = ascii_lower(name)
        return (
            bool(name)
            and name.isascii()
            and key not in self.command_names
            and key not in self.scenes[sn].command_names
        )

    def controls(self, scope, *, empty_message=False):
        start = (scope, empty_message)
        if start in self._control_cache:
            return self._control_cache[start]
        pending = [scope]
        visited = set()
        boundaries = frozenset()
        history_boundary = False
        writes = frozenset()
        while pending:
            item = pending.pop()
            if item in visited:
                continue
            visited.add(item)
            key = (item, empty_message)
            if key in self._control_cache:
                result = self._control_cache[key]
                if result is None:
                    break
                cuts, changed, history_edge = result
                boundaries |= cuts
                history_boundary |= history_edge
                writes = None if writes is None or changed is None else writes | changed
                continue
            s, pc, end = item
            scene = self.scenes[s]
            entries = [scene.index(pc)]
            encountered = set()
            exits = False
            while entries:
                i = entries.pop()
                if i in encountered:
                    continue
                if i >= len(scene.events) or len(encountered) >= 32768:
                    break
                encountered.add(i)
                ins = scene.events[i]
                if end is not None and not pc <= ins.pc < end:
                    break
                kind = ins.effect.kind
                if kind in ("return", "end"):
                    exits = True
                    if kind == "end":
                        boundaries |= {kind}
                        history_boundary = True
                    continue
                if kind in _CALL_EFFECTS:
                    targets = self.routine_targets(s, ins.effect)
                    if not targets and not self.missing_schedule(s, ins.effect):
                        break
                    pending.extend(target for target, _ in targets)
                elif kind in (
                    "r",
                    "close",
                    "hide",
                    "optional_close",
                    "stage_copy",
                ):
                    if empty_message and kind == "close" and ins.effect.args == (True,):
                        boundaries |= {"clear"}
                    else:
                        boundaries |= {kind}
                elif kind == "assign":
                    ref = ins.effect.args[0]
                    if (
                        ref is None
                        and i not in scene.object_writes
                        or isinstance(ref, _NameAlias)
                    ):
                        writes = None
                    elif (
                        isinstance(ref, (_Flag, _SceneProperty)) and writes is not None
                    ):
                        writes |= {ref}
                elif kind == "history_mode":
                    if empty_message:
                        break
                    if writes is not None:
                        writes |= {_HISTORY_ENABLED}
                elif kind == "open":
                    history_boundary = True
                elif empty_message and (
                    kind == "set_window" or ins.effect == _Effect("text", ("",))
                ):
                    if kind == "set_window":
                        boundaries |= {kind}
                elif kind not in ("branch", "indent", "pause"):
                    break
                entries.extend(scene.successors(i))
            else:
                if exits:
                    continue
            break
        else:
            result = (boundaries, writes, history_boundary)
            if not boundaries and not history_boundary and writes == frozenset():
                self._control_cache.update(
                    ((item, empty_message), result) for item in visited
                )
            self._control_cache[start] = result
            return result
        self._control_cache[start] = None
        return None

    def expand(self, sn, effect, active=(), *, allow_close=False, history=False):
        targets = self.routine_targets(sn, effect)
        if not targets:
            return _Routine(()) if self.missing_schedule(sn, effect) else None
        result = None
        for scope, args in targets:
            control = self.controls(scope)
            if effect.kind == "farcall_ex" and control is None:
                return None
            if effect.kind == "schedule":
                if control is None or control[0] or control[2]:
                    return None
                routine = _Routine((), control[1])
            elif control is not None and (
                (not control[0] and not control[1])
                or (
                    history
                    and not control[2]
                    and (control[1] is None or _HISTORY_ENABLED not in control[1])
                )
            ):
                routine = _Routine((), control[1])
            elif control is not None and control[0] and allow_close:
                boundary = (
                    "stage_copy" if control[0] == {"stage_copy"} else "optional_close"
                )
                routine = _Routine((_Effect(boundary),), control[1])
            else:
                if len(active) >= 12 or scope in active:
                    return None
                key = (scope, args)
                if key not in self._routine_cache:
                    routine = self.routine_effects(scope, args, (*active, scope))
                    if len(self._routine_cache) < 8192:
                        self._routine_cache[key] = routine
                else:
                    routine = self._routine_cache[key]
                if routine is None and control is not None and not control[0]:
                    routine = _Routine((), control[1])
            if (
                routine is None
                or result is not None
                and routine.effects != result.effects
            ):
                return None
            if result is None:
                result = routine
            else:
                writes = (
                    None
                    if result.writes is None or routine.writes is None
                    else result.writes | routine.writes
                )
                values = tuple(
                    value for value in result.values if value in routine.values
                )
                result = _Routine(
                    routine.effects,
                    writes,
                    values,
                    result.unknown_voices | routine.unknown_voices,
                )
        return result

    def incoming_call(self, sn, effect, facts=None):
        operands = any(isinstance(value, _SYMBOLIC_VALUES) for value in effect.args)
        deferred = (
            operands
            and facts is None
            and any(_references(value) for value in effect.args)
        )
        if operands and not deferred:
            effect = _Effect(
                effect.kind,
                tuple(_evaluate(value, facts or ()) for value in effect.args),
                effect.window,
            )
        key = (sn, effect)
        if key in self._incoming_calls:
            return self._incoming_calls[key]
        targets = self.routine_targets(sn, effect)
        routine = None
        if targets:
            controls = tuple(self.controls(scope) for scope, _ in targets)
            if all(control is not None and not control[0] for control in controls):
                routine = (
                    effect
                    if deferred
                    and any(control[1] != frozenset() for control in controls)
                    else self.expand(sn, effect)
                )
        if len(self._incoming_calls) < 8192:
            self._incoming_calls[key] = routine
        return routine

    def inputs(self, sn, index):
        if sn != self._input_scene:
            self._input_scene = sn
            self._incoming_paths = _IncomingPaths(self.scenes[sn])
        return self._incoming_paths.before(
            index, lambda effect, facts=None: self.incoming_call(sn, effect, facts)
        )

    def routine_effects(self, scope, args, active, *, stop=None):
        sn, pc, end = scope
        scene = self.scenes[sn]
        params = scene.parameters.get(pc, ())
        if end is None and all(type(value) in (int, str) for value in args):
            ints = (value for value in args if type(value) is int)
            strings = (value for value in args if type(value) is str)
            bindings = tuple(
                (_CallArgument(C.resolve_form_code(form), i), value)
                for form, values in ((C.FM_INT, ints), (C.FM_STR, strings))
                for i, value in enumerate(values)
            )
        else:
            bindings = tuple(zip(params, args)) if len(params) == len(args) else ()
        pending = [(scene.index(pc), bindings, ())]
        seen = set()
        result = None
        writes = frozenset()
        exit_values = None
        unknown_voices = set()
        checkpoint = None
        branched = False
        answer = None
        while pending:
            i, env, emitted = pending.pop()
            state = (i, env, emitted)
            if state in seen:
                continue
            if len(seen) >= 256 or i >= len(scene.events):
                break
            seen.add(state)
            ins = scene.events[i]
            if end is not None and not pc <= ins.pc < end:
                break
            if (
                stop is None
                and checkpoint is None
                and not branched
                and not env
                and not emitted
            ):
                checkpoint = (active, i, writes)
                if checkpoint in self._routine_tails:
                    return self._routine_tails[checkpoint]
            kind, values = ins.effect.kind, ins.effect.args
            if i == stop or kind == "return":
                if stop is not None and i != stop:
                    break
                if result is not None and result != emitted:
                    break
                result = emitted
                resolved = {
                    (ref, value)
                    for ref, value in env
                    if ref is _HISTORY_ENABLED
                    or isinstance(ref, (_Flag, _SceneProperty))
                    and type(value) in (str, int)
                }
                exit_values = (
                    resolved if exit_values is None else exit_values & resolved
                )
                continue
            if len(emitted) >= 32 or kind in ("unknown", "end"):
                break
            if kind == "branch":
                paths = scene.paths(i, env)
                branched |= len(paths) > 1
                pending.extend((j, facts, emitted) for j, facts in paths)
                continue
            if kind == "assign":
                assigned = _concrete_ref(values[0], env)
                if i not in scene.object_writes:
                    env = _assign_facts(env, *values)
                if (
                    assigned is None
                    and i not in scene.object_writes
                    or isinstance(assigned, _NameAlias)
                ):
                    writes = None
                elif writes is not None and isinstance(
                    assigned, (_Flag, _SceneProperty)
                ):
                    writes |= {assigned}
            else:
                window = ins.effect.window
                if isinstance(window, _MessageWindow):
                    window = window.resolve(env)
                event = _Effect(
                    kind,
                    tuple(_evaluate(value, env) for value in values),
                    window,
                    ins.effect.waits_for_voice,
                )
                if kind in _CALL_EFFECTS:
                    if kind == "farcall" and values and type(values[0]) is not str:
                        self._dynamic_calls[sn, i].update(
                            (target, self.scenes[target].index(start))
                            for (target, start, _), _ in self.routine_targets(sn, event)
                        )
                    routine = self.expand(sn, event, active)
                    if routine is None:
                        break
                    unknown_voices |= routine.unknown_voices
                    emitted += routine.effects
                    env = routine.apply(env)
                    writes = (
                        None
                        if routine.writes is None or writes is None
                        else writes | routine.writes
                    )
                elif kind != "pause":
                    if kind == "history_mode":
                        env = _set_history_mode(env, values[0])
                        if writes is not None:
                            writes |= {_HISTORY_ENABLED}
                    if kind in _VOICE_KINDS and _evaluate(values[0]) is None:
                        if type(event.args[0]) is not int:
                            unknown_voices.add((sn, i))
                        event = _Effect(
                            kind + "_argument",
                            event.args,
                            event.window,
                            event.waits_for_voice,
                        )
                    emitted += (event,)
            pending.append((i + 1, env, emitted))
        else:
            if result is not None:
                constants = tuple(
                    pair for pair in exit_values if writes is None or pair[0] in writes
                )
                answer = _Routine(result, writes, constants, frozenset(unknown_voices))
        if checkpoint is not None and len(self._routine_tails) < 8192:
            self._routine_tails[checkpoint] = answer
        return answer

    def name_parameter(self, scope):
        sn, pc, end = scope
        scene = self.scenes[sn]
        params = scene.parameters.get(pc, ())
        if end is None or not params:
            return None
        first, stop = scene.index(pc), scene.index(end)
        pending = [(first, False)]
        visited = set()
        writes = set()
        parameter = None
        returned = False
        while pending:
            i, named = state = pending.pop()
            if state in visited:
                continue
            if not first <= i < stop or len(visited) >= _MAX_FLOW_STATES:
                return None
            visited.add(state)
            effect = scene.events[i].effect
            if effect.kind == "return":
                if not named:
                    return None
                returned = True
                continue
            if effect.kind == "name":
                ref = effect.args[0]
                if (
                    effect.window is not None
                    or ref not in params
                    or ref.form != C.resolve_form_code(C.FM_STR)
                    or parameter is not None
                    and parameter != ref
                ):
                    return None
                parameter, named = ref, True
            elif i in scene.local_writes:
                writes.add(scene.local_writes[i])
            elif i not in scene.layout_sites and effect.kind not in ("branch", "open"):
                return None
            pending.extend((j, named) for j in scene.successors(i))
        if returned and parameter.slot not in writes:
            return len(params), parameter.slot
        return None

    def record_definition(self, scope, i):
        sn, pc, end = scope
        scene = self.scenes[sn]
        first, last = scene.index(pc), scene.index(end)
        advance = i - 2
        if (
            advance <= first
            or advance in scene.entries
            or any(
                scene.predecessors[j] != [j - 1] or j in scene.entries
                for j in range(advance + 1, i + 1)
            )
        ):
            return None
        separator, name_write, text_write = (
            ins.effect for ins in scene.events[advance : i + 1]
        )
        if (
            separator.kind != "history_next"
            or name_write.kind != "history_name"
            or not isinstance(name_write.args[0], _SceneProperty)
            or not isinstance(text_write.args[0], _SceneProperty)
        ):
            return None
        speaker, body = name_write.args[0], text_write.args[0]
        stop = next(
            (
                j
                for j in range(first, min(advance, first + 64))
                if scene.events[j].effect.kind in _CALL_EFFECTS
            ),
            None,
        )
        if stop is None:
            return None
        source = scene.events[stop].effect
        if source.kind != "call" or len(source.args) != 2:
            return None
        targets = self.routine_targets(sn, source)
        if len(targets) != 1:
            return None
        ((parser, (argument,)),) = targets
        parameters = self.scenes[parser[0]].parameters.get(parser[1], ())
        if (
            parameters != (_Parameter(C.resolve_form_code(C.FM_STR), 0),)
            or not isinstance(argument, _SceneProperty)
            or (control := self.controls(parser)) is None
            or control[0]
            or control[2]
        ):
            return None
        open_message = _Effect("open")
        name = _Effect("name", (speaker,))
        text = _Effect("text", (body,))
        fields = {(ref.scene, ref.index) for ref in (speaker, body)}
        pending = [stop + 1]
        visited = set()
        prints_to_window = False
        while pending:
            j = pending.pop()
            if j == advance or j in visited:
                continue
            if not stop < j < last or j in scene.entries or len(visited) >= 64:
                return None
            visited.add(j)
            effect = scene.events[j].effect
            if (
                effect == open_message
                and j + 3 < last
                and tuple(ins.effect for ins in scene.events[j + 1 : j + 4])
                == (name, open_message, text)
                and all(
                    scene.predecessors[k] == [k - 1] and k not in scene.entries
                    for k in range(j + 1, j + 4)
                )
            ):
                prints_to_window = True
                continue
            if effect.kind == "assign":
                ref = effect.args[0]
                if ref is None or (
                    isinstance(ref, _SceneProperty) and (ref.scene, ref.index) in fields
                ):
                    return None
            elif effect.kind != "branch" and effect != open_message:
                return None
            successors = scene.successors(j)
            if any(k <= j for k in successors):
                return None
            pending.extend(successors)
        return stop, parser, argument, speaker, body, prints_to_window

    def dialogue_return_tail(self, sn, pc, end):
        scope = (sn, pc, end)
        if scope in self._return_tails:
            return self._return_tails[scope]
        scene = self.scenes[sn]
        control = self.controls(scope, empty_message=True)
        result = None
        if control is not None and not control[2]:
            pending = [scene.index(pc)]
            visited = set()
            formulas = set()
            writes = set()
            while pending:
                i = pending.pop()
                if i in visited:
                    continue
                if i in scene.reference_writes:
                    break
                visited.add(i)
                effect = scene.events[i].effect
                if effect.kind == "return":
                    formulas.add(effect.args[0] if effect.args else None)
                elif effect.kind == "assign":
                    if i in scene.local_writes:
                        writes.add(scene.local_writes[i])
                    elif isinstance(effect.args[0], _Parameter):
                        writes.add(effect.args[0].slot)
                pending.extend(scene.successors(i))
            else:
                if formulas and all(
                    type(value) is str
                    or isinstance(value, _Parameter)
                    and value.slot not in writes
                    for value in formulas
                ):
                    result = tuple(formulas)
        self._return_tails[scope] = result
        return result

    def project_fields(
        self,
        scope,
        args,
        *,
        known=(),
        capture=(),
        stores=(),
        record=False,
        printed=False,
        collect=(),
        active=(),
    ):
        sn, pc, end = scope
        scene = self.scenes[sn]
        parameters = scene.parameters.get(pc, ())
        if (
            len(parameters) != len(args)
            or not end
            or scope in active
            or len(active) >= 12
            or collect
            and scene.dialogue_command_cycles[pc]
        ):
            return None
        first, last = scene.index(pc), scene.index(end)
        if scope not in self._record_code:
            self._record_code[scope] = tuple(
                _record_expression(effect.args[-1])
                if effect.kind in ("assign", "branch", "return") and effect.args
                else None
                for i in range(first, last)
                for effect in (scene.events[i].effect,)
            )
        code = self._record_code[scope]
        live = output_flow = None
        if collect:
            key = scope, collect
            if key not in self._dialogue_dependencies:
                output_flow = {scene.index(point) for point in collect}
                previous = list(output_flow)
                while previous:
                    for j in scene.predecessors[previous.pop()]:
                        if first <= j < last and j not in output_flow:
                            previous.append(j)
                            output_flow.add(j)
                live = _dialogue_dependencies(
                    (scene.events[i] for i in sorted(output_flow)), collect
                )
                self._dialogue_dependencies[key] = live, output_flow
            else:
                live, output_flow = self._dialogue_dependencies[key]
        fields = dict(known)
        if not capture:
            defaults, declaration = scene.projection_defaults.get(pc, ((), end))
            fields.update(defaults)
            last = min(last, scene.index(declaration))
        fields.update(zip(parameters, args))
        strict_record = self.word_analysis and record and printed
        pending = [(first, fields, True, None, None, () if collect else None)]
        merged = set()
        record_forms = 0
        step_scale = (
            256
            if any(type(value) is _NameTemplate for value in fields.values())
            else 32
        )
        steps = min(
            16384, 512 + step_scale * sum(len(v) for v in args if type(v) is str)
        )
        answers = set()
        allowed = {"hide", "clear", "set_window", "stage_copy"} if record else ()
        scalar_forms = C.resolve_form_code(C.FM_INT), C.resolve_form_code(C.FM_STR)
        while pending:
            if collect and len(answers) > 1:
                return None
            i, fields, forward, name, history_name, body = pending.pop()
            while first <= i < last and steps:
                if collect and i not in output_flow:
                    answers.add(body)
                    break
                steps -= 1
                previous = scene.predecessors[i]
                if (forward or live is not None) and len(previous) > 1:
                    state = (i, frozenset(fields.items()), name, history_name, body)
                    if state in merged:
                        break
                    merged.add(state)
                ins = scene.events[i]
                effect = ins.effect
                kind, values = effect.kind, effect.args
                formula = code[i - first]
                if kind == "return":
                    if collect:
                        answers.add(body)
                    elif stores:
                        answers.add(tuple(fields.get(ref) for ref in stores))
                    elif capture:
                        speaker, body = capture
                        text = fields.get(body)
                        if type(text) is not str or not text:
                            return None
                        answers.add((fields.get(speaker), text))
                    else:
                        value = formula(fields) if formula else None
                        if not record:
                            answers.add(value)
                        elif strict_record:
                            if (
                                type(value) is not str
                                or body is None
                                and not value
                                or body is not None
                                and value
                                and value != body
                            ):
                                return None
                            record_forms |= bool(value) | (2 if body is not None else 0)
                            answers.add(value if body is None else body)
                        elif (
                            printed
                            and type(value) is str
                            and value
                            and name is not None
                        ):
                            answers.add((name, value))
                        elif value != -1:
                            return None
                    break
                if kind == "branch":
                    if strict_record and body is not None:
                        tail = self.dialogue_return_tail(sn, ins.pc, end)
                        if tail is not None:
                            returns = {_evaluate(value, fields) for value in tail}
                            if returns <= {"", body}:
                                record_forms |= 2 | (
                                    1 if body in returns and body else 0
                                )
                                answers.add(body)
                                break
                    dest, taken, _ = values
                    next_index = dest
                    if taken is not None and dest != i + 1:
                        value = formula(fields)
                        if type(value) is not int:
                            if record:
                                for j, bindings in scene.paths(
                                    i, tuple(fields.items())
                                ):
                                    pending.append(
                                        (
                                            j,
                                            dict(bindings),
                                            forward and j > i,
                                            name,
                                            history_name,
                                            body,
                                        )
                                    )
                                break
                            pending.append(
                                (
                                    dest,
                                    fields.copy(),
                                    forward and dest > i,
                                    name,
                                    history_name,
                                    body,
                                )
                            )
                            next_index = i + 1
                        elif bool(value) != taken:
                            next_index = i + 1
                    forward = forward and next_index > i
                    i = next_index
                    continue
                if kind == "assign":
                    ref = _concrete_ref(values[0], fields)
                    if self.word_analysis and values[0] is not None:
                        if live is None or _dialogue_storage(values[0]) in live:
                            fields = _assign_dialogue_value(
                                fields, values[0], formula(fields)
                            )
                    elif ref is None:
                        if i not in scene.object_writes:
                            return None
                    elif (
                        capture
                        and isinstance(ref, _SceneProperty)
                        and ref.form not in scalar_forms
                    ):
                        return None
                    else:
                        value = formula(fields)
                        if value is None:
                            fields.pop(ref, None)
                        else:
                            fields[ref] = value
                elif capture:
                    return None
                elif collect and kind == "text":
                    if ins.pc in collect:
                        text = self.constant_dialogues.get((sn, ins.pc))
                        if text is None:
                            text = _evaluate(values[0], fields)
                        if text != "":
                            if type(text) is int:
                                text = str(text)
                            body = (*body, text if type(text) is str else None)
                elif kind in _CALL_EFFECTS:
                    if self.word_analysis and i in scene.reference_writes:
                        return None
                    bound = tuple(_evaluate(value, fields) for value in values)
                    evaluated = _Effect(kind, bound)
                    targets = self.routine_targets(sn, evaluated)
                    if len(targets) != 1:
                        if (
                            self.word_analysis
                            or targets
                            or not self.missing_schedule(sn, evaluated)
                        ):
                            return None
                    else:
                        ((target, params),) = targets
                        if collect and ins.pc in collect:
                            forwarded = frozenset(self.forwarded.get(target, ()))
                            if not forwarded:
                                return None
                            texts = self.project_value(
                                target,
                                params,
                                active=(*active, scope),
                                collect=forwarded,
                            )
                            if texts is None or len(texts) > steps:
                                return None
                            if texts:
                                self.counted_dialogues.add(target)
                            steps -= len(texts)
                            body += texts
                            if i + 1 not in output_flow:
                                answers.add(body)
                                break
                            control = self.controls(target)
                        else:
                            control = self.controls(target, empty_message=record)
                            if (
                                control is None
                                or not control[0].issubset(allowed)
                                or (not record or kind == "schedule")
                                and control[2]
                            ):
                                return None
                        result = scene.call_results.get(ins.pc)
                        if result is not None:
                            value = self.project_value(
                                target, params, active=(*active, scope)
                            )
                            if value is None:
                                fields.pop(result, None)
                            else:
                                fields[result] = value
                        if control is None or control[1] is None:
                            fields = _local_values(fields)
                        elif control[1]:
                            fields = dict(
                                _discard_facts(tuple(fields.items()), control[1])
                            )
                elif record and kind == "history_next" and history_name is None:
                    history_name = ""
                elif record and kind == "history_name" and history_name is not None:
                    history_name = _evaluate(values[0], fields)
                    if type(history_name) is not str:
                        return None
                elif record and kind == "history_text" and history_name is not None:
                    value = _evaluate(values[0], fields)
                    if type(value) is not str or strict_record and body is not None:
                        return None
                    if strict_record:
                        body = value
                    elif value:
                        answers.add((history_name, value))
                        break
                    else:
                        return None
                elif record and printed and kind == "name" and effect.window is None:
                    raw = _evaluate(values[0], fields)
                    if type(raw) is not str or name is not None:
                        return None
                    name = fields.get(_NameAlias(raw), raw)
                elif collect:
                    if kind not in _DIALOGUE_PRESENTATION:
                        return None
                elif not record or kind not in ("open", "hide", "set_window", "pause"):
                    return None
                i += 1
            else:
                return None
        if stores and answers:
            first, *others = answers
            return tuple(
                value if all(other[i] == value for other in others) else None
                for i, value in enumerate(first)
            )
        if capture and answers:
            bodies = {body for _, body in answers}
            if len(bodies) == 1:
                names = {name for name, _ in answers}
                name = next(iter(names)) if len(names) == 1 else None
                return name if type(name) is str else "", next(iter(bodies))
        if strict_record and record_forms != 3:
            return None
        return next(iter(answers)) if len(answers) == 1 else None

    def project_value(
        self, scope, args, *, active=(), record=False, printed=False, collect=()
    ):
        key = (scope, args, active, record, printed, collect)
        if key not in self._projections:
            value = self.project_fields(
                scope,
                args,
                active=active,
                record=record,
                printed=printed,
                collect=collect,
            )
            if len(self._projections) >= 8192:
                return value
            self._projections[key] = value
        return self._projections[key]

    def display_controls(self, sn, effect, targets=None):
        kind = effect.kind
        if kind not in _CALL_EFFECTS:
            if kind in ("set_window", "stage_copy"):
                return {kind}
            if effect == _Effect("close", (True,), effect.window):
                return {"clear"}
            if kind in (
                "assign",
                "branch",
                "hide",
                "indent",
                "open",
                "pause",
            ) or effect == _Effect("text", ("",)):
                return frozenset()
            return None
        if targets is None:
            targets = self.routine_targets(sn, effect)
        if not targets:
            return None
        boundaries = frozenset()
        for scope, _ in targets:
            control = self.controls(scope, empty_message=True)
            if control is None or not control[0] <= {
                "clear",
                "hide",
                "set_window",
                "stage_copy",
            }:
                return None
            boundaries |= control[0]
        return boundaries

    def explicit_record(self, sn, start):
        scene = self.scenes[sn]
        if not self.record_writers or not scene.starts_message(start):
            return None
        pending = [start + 1]
        visited = set()
        writer = None
        changed_window = False
        while pending:
            i = pending.pop()
            if i in visited:
                continue
            if i >= len(scene.events) or len(visited) >= 64 or i in scene.entries:
                return None
            visited.add(i)
            effect = scene.events[i].effect
            targets = None
            if effect.kind in _CALL_EFFECTS:
                targets = self.routine_targets(sn, effect)
                if len(targets) == 1:
                    ((scope, args),) = targets
                    if scope in self.record_writers:
                        if writer is not None:
                            return None
                        writer = (scope, args, i, self.record_writers[scope])
                        continue
            boundaries = self.display_controls(sn, effect, targets)
            if boundaries is None:
                return None
            changed_window |= bool(boundaries - {"hide"})
            successors = scene.successors(i)
            if any(j <= i for j in successors):
                return None
            pending.extend(successors)
        if writer is None:
            return None
        scope, args, call, definition = writer
        if not any(type(value) is str and value for value in args):
            return None
        if definition is None:
            result = scene.call_results.get(scene.events[call].pc)
            printed = (
                result is not None
                and call + 1 < len(scene.events)
                and scene.predecessors[call + 1] == [call]
                and call + 1 not in scene.entries
                and scene.events[call + 1].effect == _Effect("text", (result,))
            )
            if changed_window and printed:
                return None
            return self.project_value(
                scope,
                tuple(_evaluate(value) for value in args),
                record=True,
                printed=printed,
            )
        stop, parser, argument, speaker, body, prints_to_window = definition
        if prints_to_window and changed_window:
            return None
        prefix = self.routine_effects(scope, args, (scope,), stop=stop)
        if prefix is None or prefix.effects:
            return None
        text = _evaluate(argument, prefix.values)
        if type(text) is not str or not text:
            return None
        return self.project_fields(
            parser, (text,), known=prefix.values, capture=(speaker, body)
        )

    def history_record_fields(self, sn, call, voice):
        if call.kind not in _SCRIPT_CALLS:
            return None
        targets = self.routine_targets(sn, call)
        if len(targets) != 1:
            return None
        (scene_no, pc, _), _ = targets[0]
        if pc not in self.scenes[scene_no].record_points:
            return None
        routine = self.expand(sn, call, allow_close=True)
        if routine is None or routine.writes != frozenset():
            return None
        effects = routine.effects
        if (
            len(effects) < 3
            or effects[0].kind != "history_voice_argument"
            or effects[0].args != voice.args
            or effects[-1].kind != "history_next"
        ):
            return None
        return _explicit_history_text(effects[1:-1])

    def matching_history_record(self, sn, start):
        scene = self.scenes[sn]
        if not self.has_forwarded_voice or not scene.starts_message(start):
            return None
        voice = scene.events[start].effect
        for i in range(start + 1, len(scene.events)):
            if i in scene.entries or scene.predecessors[i] != [i - 1]:
                return None
            if i in scene.layout_sites:
                continue
            pair = self.history_record_fields(sn, scene.events[i].effect, voice)
            return (i, pair) if pair is not None else None
        return None

    def ends_at_next_voice(self, sn, start, effect):
        controls = self.display_controls(sn, effect)
        if controls is None or "set_window" not in controls:
            return False
        scene = self.scenes[sn]
        pending = [start + 1]
        visited = set()
        complete = False
        while pending:
            i = pending.pop()
            if i in visited:
                continue
            if i >= len(scene.events) or i in scene.entries or len(visited) >= 256:
                return False
            visited.add(i)
            effect = scene.events[i].effect
            if (
                effect == _Effect("close", (True,))
                and i + 2 < len(scene.events)
                and scene.predecessors[i + 1] == [i]
                and scene.starts_message(i + 2)
            ):
                complete = True
                continue
            if self.display_controls(sn, effect) is None:
                return False
            pending.extend(scene.successors(i))
        return complete

    def before_window(self, sn, i, window, current, *, check_paths=False, facts=()):
        scene = self.scenes[sn]
        pending = [(i, "", None, facts)]
        visited = set()
        options = set()
        conditional = False
        while pending:
            state = pending.pop()
            if state in visited:
                continue
            visited.add(state)
            if len(visited) > _MAX_FLOW_STATES:
                return "", None
            index, name, ignore, arriving = state
            if index in scene.entries or not scene.predecessors[index]:
                options.add((name, ignore))
            for j in scene.predecessors[index]:
                effect = scene.events[j].effect
                if effect.kind == "branch" and len(scene.successors(j)) > 1:
                    conditional = True
                    if check_paths:
                        if arriving and not any(
                            target == index for target, _ in scene.paths(j, arriving)
                        ):
                            continue
                        if index not in self.prefix_branch_targets(sn, j):
                            continue
                before = arriving
                if effect.kind in _CALL_EFFECTS:
                    routine = self.expand(sn, effect, allow_close=True)
                    if routine is None:
                        options.add((name, ignore))
                        continue
                    effects = routine.effects
                    if arriving:
                        before = _discard_facts(arriving, routine.writes)
                else:
                    effects = (effect,)
                    if arriving and effect.kind == "assign":
                        target = effect.args[0]
                        before = (
                            _discard_facts(arriving, {target})
                            if target is not None
                            else ()
                        )
                prev_name, prev_ignore = name, ignore
                for effect in reversed(effects):
                    effect = _window_effect(effect, window, current, before)
                    if effect is None:
                        continue
                    kind, args = effect.kind.removesuffix("_argument"), effect.args
                    if kind in (
                        "text",
                        "voice",
                        "r",
                        "close",
                        "hide",
                        "set_window",
                        "next",
                        "unknown",
                    ):
                        options.add((prev_name, prev_ignore))
                        break
                    if kind in ("optional_close", "stage_copy"):
                        options.add((prev_name, prev_ignore))
                    if kind == "name":
                        value = _evaluate(args[0], before)
                        if type(value) is str and value:
                            prev_name = value if prev_name in ("", value) else None
                        elif value is None:
                            prev_name = None
                    elif kind == "ignore_r" and prev_ignore is None:
                        prev_ignore = args[0]
                else:
                    pending.append((j, prev_name, prev_ignore, before))
        if not options:
            return "", None
        names, flags = map(set, zip(*options))
        if conditional and len(names) > 1 and not check_paths:
            return self.before_window(
                sn, i, window, current, check_paths=True, facts=facts
            )
        return (
            next(iter(names)) if len(names) == 1 else None,
            next(iter(flags)) if len(flags) == 1 else None,
        )

    def prefix_branch_targets(self, sn, index):
        key = (sn, index)
        if key not in self._prefix_branches:
            scene = self.scenes[sn]
            paths, incomplete = self.inputs(sn, index)
            targets = (
                frozenset(scene.successors(index))
                if incomplete
                else frozenset(
                    target for facts in paths for target, _ in scene.paths(index, facts)
                )
            )
            if len(self._prefix_branches) >= 8192:
                self._prefix_branches.clear()
            self._prefix_branches[key] = targets
        return self._prefix_branches[key]

    def before_history(self, sn, i, prior):
        scene = self.scenes[sn]
        pending = [(i, tuple(reversed(prior)))]
        seen = set()
        options = set()
        prefix_kinds = (
            "history_name",
            "history_text",
            "history_insert",
            "history_next",
            "history_clear",
        )
        while pending:
            index, prefix = pending.pop()
            if (index, prefix) in seen:
                continue
            if len(seen) >= 256:
                self.history_prefix(prefix, options)
                for _, remaining in pending:
                    self.history_prefix(remaining, options)
                break
            seen.add((index, prefix))
            if index in scene.entries or not scene.predecessors[index]:
                self.history_prefix(prefix, options)
            for j in scene.predecessors[index]:
                effect = scene.events[j].effect
                if j >= index or effect.kind in (
                    "open",
                    "text",
                    "name",
                    "voice",
                    "unknown",
                    "end",
                    "return",
                ):
                    self.history_prefix(prefix, options)
                    continue
                if effect.kind in _CALL_EFFECTS:
                    routine = self.expand(sn, effect, history=True)
                    if routine is None or any(
                        item.kind.removesuffix("_argument")
                        not in (*prefix_kinds, "history_voice", "standalone")
                        for item in routine.effects
                    ):
                        self.history_prefix(prefix, options)
                        continue
                    previous = tuple(
                        item
                        for item in reversed(routine.effects)
                        if item.kind in prefix_kinds
                    )
                else:
                    previous = (effect,) if effect.kind in prefix_kinds else ()
                extended = (*prefix, *previous)
                if any(item.kind == "history_clear" for item in extended):
                    self.history_prefix(extended, options)
                else:
                    pending.append((j, extended))
        names = {name for name, _ in options}
        bodies = {body for _, body in options}
        return (
            next(iter(names)) if len(names) == 1 else None,
            next(iter(bodies)) if len(bodies) == 1 else None,
        )

    def history_prefix(self, prefix, options):
        name, body, has_text = None, None, None
        for effect in reversed(prefix):
            kind, args = effect.kind, effect.args
            if kind == "history_clear":
                name, body, has_text = "", (), False
            elif kind in ("history_next", "history_insert"):
                name = "" if has_text else None if has_text is None else name
                body, has_text = (), False
            if kind == "history_name" and args[0] != "":
                name = args[0] if type(args[0]) is str else None
            elif kind in ("history_text", "history_insert"):
                if type(args[0]) is str:
                    if args[0]:
                        has_text = True
                        if body is not None:
                            body = (*body, args[0])
                else:
                    body = None
                    if not has_text:
                        has_text = None
        options.add((name, body))

    def flag_before(self, sn, start, flag):
        scene = self.scenes[sn]
        pending = [start]
        seen = set()
        value = None
        witness = ((flag, 0),)
        while pending:
            i = pending.pop()
            if i in seen:
                continue
            if (
                i in scene.entries
                or not scene.predecessors[i]
                or len(seen) >= _MAX_FLOW_STATES
            ):
                return None
            seen.add(i)
            for j in scene.predecessors[i]:
                effect = scene.events[j].effect
                kind, args = effect.kind, effect.args
                found = None
                if kind == "branch":
                    dest, taken, condition = args
                    if taken is not None and dest != j + 1:
                        facts = _branch_facts(
                            condition, taken if dest == i else not taken, ()
                        )
                        found = _evaluate(flag, facts or ())
                elif kind == "assign":
                    target, assigned = args
                    if target is None and j not in scene.object_writes:
                        return None
                    if isinstance(target, _Flag) and target.bank == flag.bank:
                        index = _evaluate(target.index)
                        if type(index) is not int:
                            return None
                        if index == flag.index:
                            found = _evaluate(assigned)
                            if type(found) is not int:
                                return None
                elif kind in _CALL_EFFECTS:
                    targets = self.routine_targets(sn, effect)
                    if not targets and not self.missing_schedule(sn, effect):
                        return None
                    for scope, _ in targets:
                        control = self.controls(scope)
                        if control is None or not _discard_facts(witness, control[1]):
                            return None
                elif kind == "unknown":
                    return None
                if found is None:
                    pending.append(j)
                elif value is not None and value != found:
                    return None
                else:
                    value = found
        return value

    def multi_message(self, sn, start):
        scene = self.scenes[sn]
        events = scene.events
        if (
            start < 2
            or start + 1 >= len(events)
            or events[start - 2].effect != _Effect("multi")
            or not scene.starts_message(start)
            or start - 1 in scene.entries
            or start in scene.reachable
            and scene.predecessors[start - 1] != [start - 2]
        ):
            return None

        def speaker(effect):
            if effect.kind == "call":
                routine = self.expand(sn, effect)
                if routine is None:
                    return None
                effects = routine.effects
                if effects[:1] == (_Effect("open"),):
                    effects = effects[1:]
                if len(effects) != 1:
                    return None
                (effect,) = effects
            if (
                effect.kind == "name"
                and effect.window is None
                and type(effect.args[0]) is str
            ):
                return effect.args[0]
            return None

        first = start + 1
        if first in scene.entries:
            return None
        if events[first].effect == _Effect("open"):
            first += 1
        if first >= len(events) or first in scene.entries:
            return None
        heading = speaker(events[first].effect)
        if not heading:
            return None
        pending = [(first + 1, (), ())]
        visited = set()
        result = None
        while pending:
            state = pending.pop()
            if state in visited:
                continue
            i, body, segments = state
            if (
                i >= len(events)
                or i in scene.entries
                or len(visited) >= _MAX_FLOW_STATES
            ):
                return None
            visited.add(state)
            effect = events[i].effect
            kind, args = effect.kind, effect.args
            if effect.window is not None:
                return None
            if kind == "text" and type(args[0]) is str:
                body += (args[0],)
            elif kind == "newline" and body:
                body += (None,)
            elif kind in ("next", "r"):
                text = _body_text(body)
                if not text:
                    return None
                segments += (getattr(text, "rendered", text),)
                body = ()
                if kind == "r":
                    if len(segments) < 2 or result is not None and segments != result:
                        return None
                    result = segments
                    continue
            elif kind in ("open", "branch", "indent", "pause", "newline"):
                pass
            elif body or speaker(effect) is None:
                return None
            for j in scene.successors(i):
                if j <= i:
                    return None
                pending.append((j, body, segments))
        return None if result is None else {(heading, text) for text in result}

    def dialogue(
        self,
        sn,
        start,
        kind,
        prior=(),
        after=(),
        paths=((),),
        window=None,
        *,
        incomplete=False,
    ):
        if kind == "voice" and not prior and not after:
            scene = self.scenes[sn]
            caption = scene.mobile_caption(start)
            if caption is not None:
                name, body = caption
                return {(name, getattr(body, "rendered", body))}
            if scene.events[start].effect.waits_for_voice:
                waited = scene.waited_message(start)
                if waited is not None:
                    name, body = waited
                    return {(name, getattr(body, "rendered", body))}
            record = self.explicit_record(sn, start)
            if record is not None:
                return {record}
            if not self.has_ignore_r and (grouped := self.multi_message(sn, start)):
                return grouped
            if incomplete and start + 1 < len(scene.events):
                following = scene.events[start + 1].effect
                if following.kind == "branch":
                    refs = _references(following.args[2])
                    if len(refs) == 1:
                        (flag,) = refs
                        if (
                            isinstance(flag, _Flag)
                            and type(flag.index) is int
                            and any(_evaluate(flag, facts) is None for facts in paths)
                            and (value := self.flag_before(sn, start, flag)) is not None
                        ):
                            paths = {
                                (*_discard_facts(facts, {flag}), (flag, value))
                                for facts in paths
                            }
        windows = defaultdict(set)
        for facts in paths:
            current = next(
                (value for key, value in facts if key is _SELECTED_WINDOW), None
            )
            if kind == "history_voice":
                target = None
            else:
                target = (
                    window.resolve(facts)
                    if isinstance(window, _MessageWindow)
                    else window
                )
                if target is None:
                    target = current
                    for effect in reversed(prior):
                        if effect.kind == "set_window":
                            selected = effect.window
                            target = (
                                selected.resolve(facts)
                                if isinstance(selected, _MessageWindow)
                                else False
                            )
                            break
            windows[target, current].add(facts)
        outcomes = set()
        common = None
        for (target, current), states in windows.items():
            result = {("", "")}
            if target is not False:
                result = self.follow_dialogue(
                    sn, start, kind, prior, after, states, target, current, incomplete
                )
                if result is None and len(states) > 1:
                    pending = iter(states)
                    first = next(pending)
                    shared = set(first)
                    for facts in pending:
                        shared.intersection_update(facts)
                    result = self.follow_dialogue(
                        sn,
                        start,
                        kind,
                        prior,
                        after,
                        (tuple(fact for fact in first if fact in shared),),
                        target,
                        current,
                        True,
                    )
                if result is None:
                    result = {("", "")}
            outcomes.update(result)
            if incomplete:
                common = (
                    result if common is None else _consistent_fields(common, result)
                )
        return {
            (name, getattr(body, "rendered", body))
            for name, body in ((common if incomplete else outcomes) or ())
        } or {("", "")}

    def follow_dialogue(
        self, sn, start, kind, prior, after, paths, window, current, incomplete
    ):
        scene = self.scenes[sn]
        history = kind == "history_voice"
        if history:
            name, body = self.before_history(sn, start, prior)
            flag, prior = False, ()
        else:
            name, flag = self.before_window(sn, start, window, current)
            if name == "" and not prior and not after:
                name = scene.resumed_speaker(start)
            body = ()
            cut = 0
            selected = current
            for index, effect in enumerate(prior, 1):
                if effect.kind == "set_window":
                    receiver = effect.window
                    selected = (
                        receiver.resolve(())
                        if isinstance(receiver, _MessageWindow)
                        else False
                    )
                    continue
                effective = _window_effect(effect, window, selected)
                if effective is not None and effective.kind.removesuffix(
                    "_argument"
                ) in (
                    "r",
                    "close",
                    "hide",
                    "next",
                    "voice",
                    "text",
                ):
                    cut, current = index, selected
            if cut:
                name = ""
                prior = (
                    tuple(e for e in prior[:cut] if e.kind == "ignore_r") + prior[cut:]
                )
        if not self.has_ignore_r:
            flag = False
        elif flag is None:
            flag = scene.ignore_r_at(start)
        flags = (False, True) if flag is None else (flag,)
        pending = []
        result = {flag: set() for flag in flags}
        common = dict.fromkeys(flags)
        uncertain = incomplete
        for facts in paths:
            spelling = name
            if (
                name is None
                and facts
                and not incomplete
                and not history
                and scene.events[start].effect.kind == "voice"
            ):
                spelling, _ = self.before_window(
                    sn, start, window, current, check_paths=True, facts=facts
                )
            enabled = history and any(
                key is _HISTORY_ENABLED and value is True for key, value in facts
            )
            for assumed in flags:
                initial = _Dialogue(
                    spelling, body, False, assumed, None, current, enabled, None
                )
                state, _ = self.present(initial, prior, history, window, facts)
                if state is not None:
                    pending.append((start + 1, state, after, assumed, facts))
        visited = set()
        while pending:
            i, state, effects, assumed, facts = pending.pop()
            key = (i, state, effects, assumed, facts)
            if key in visited:
                continue
            visited.add(key)
            if len(visited) > _MAX_FLOW_STATES:
                return None
            if i >= len(scene.events):
                return {("", "")}
            if not effects:
                effect = scene.events[i].effect
                if effect.kind == "branch":
                    _, taken, condition = effect.args
                    if taken is not None:
                        unresolved = not _stable_condition(
                            condition
                        ) or _unresolved_comparison(condition, facts)
                        if (
                            not history
                            and (uncertain or unresolved)
                            and type(_evaluate(condition, facts)) is not int
                            and (
                                layout := scene.layout_join(
                                    i, window, state.current, facts
                                )
                            )
                            is not None
                        ):
                            target, shared = layout
                            uncertain |= unresolved
                            formatted, _ = self.present(
                                state, shared, history, window, facts
                            )
                            pending.append((target, formatted, (), assumed, facts))
                            continue
                        uncertain |= unresolved
                    pending.extend(
                        (j, state, (), assumed, bound)
                        for j, bound in scene.paths(i, facts)
                    )
                    continue
                if effect.kind == "assign":
                    facts = _assign_facts(facts, *effect.args)
                    pending.append((i + 1, state, (), assumed, facts))
                    continue
                evaluated = _Effect(
                    effect.kind,
                    tuple(_evaluate(v, facts) for v in effect.args),
                    effect.window,
                )
                if effect.kind in _CALL_EFFECTS:
                    routine = self.expand(
                        sn, evaluated, allow_close=not history, history=history
                    )
                    if (
                        routine is not None
                        and state.body
                        and state.possible_cut is None
                        and routine.effects == (_Effect("optional_close"),)
                        and evaluated.kind == "call"
                        and len(evaluated.args) > 1
                        and all(type(value) in (int, str) for value in evaluated.args)
                        and (resolved := self.expand(sn, evaluated)) is not None
                        and not resolved.effects
                    ):
                        routine = resolved
                    if (
                        routine is None
                        and not history
                        and i == start + 1
                        and scene.starts_message(start)
                        and evaluated.kind == "call"
                        and (targets := self.routine_targets(sn, evaluated))
                    ):
                        ((scope, arguments),) = targets
                        if scope not in self._name_parameters:
                            self._name_parameters[scope] = self.name_parameter(scope)
                        if (parameter := self._name_parameters[scope]) is not None:
                            count, slot = parameter
                            if count == len(arguments) and type(arguments[slot]) is str:
                                routine = _Routine(
                                    (_Effect("name", (arguments[slot],)),)
                                )
                    if routine is None:
                        effects = (
                            (_Effect("end"),)
                            if not history
                            and state.body
                            and not self.has_history_off
                            and scene.starts_message(start)
                            and self.ends_at_next_voice(sn, i, evaluated)
                            else (_UNKNOWN,)
                        )
                    else:
                        effects = routine.effects
                        if history and (
                            routine.writes is None or _HISTORY_ENABLED in routine.writes
                        ):
                            state = state._replace(
                                history_enabled=False, opened_window=None
                            )
                        facts = routine.apply(facts)
                else:
                    effects = (evaluated,)
                if (
                    not history
                    and i == start + 1
                    and not self.has_history_off
                    and not state.ignore_r
                    and state.name == ""
                    and state.body == ()
                    and state.possible_cut is None
                    and effects == (_Effect("stage_copy"),)
                    and scene.starts_message(start)
                    and i + 2 < len(scene.events)
                    and scene.events[i + 1].effect == _Effect("open")
                    and scene.events[i + 2].effect.kind == "name"
                    and scene.events[i + 2].effect.window is None
                    and scene.predecessors[i + 1] == [i]
                    and scene.predecessors[i + 2] == [i + 1]
                ):
                    effects = ()
                i += 1
            new, outcomes = self.present(state, effects, history, window, facts)
            if outcomes is not None:
                result[assumed].update(outcomes)
                prior_outcomes = common[assumed]
                common[assumed] = (
                    outcomes
                    if prior_outcomes is None or prior_outcomes == outcomes
                    else _consistent_fields(prior_outcomes, outcomes)
                )
            if new is not None:
                pending.append((i, new, (), assumed, facts))
        outcomes = iter(common.values() if uncertain else result.values())
        first = next(outcomes) or set()
        return (
            _consistent_fields(first, next(outcomes) or set())
            if len(result) > 1
            else first or {("", "")}
        )

    def present(self, state, effects, history, window, facts):
        name, body, late_name, ignore_r, possible_cut, current, enabled, opened = state
        for effect in effects:
            if not history:
                effect = _window_effect(effect, window, current, facts)
                if effect is None:
                    continue
            kind, args = effect.kind.removesuffix("_argument"), effect.args
            automatic_text = False
            if kind == "set_window":
                selected = effect.window
                current = (
                    selected.resolve(facts)
                    if isinstance(selected, _MessageWindow)
                    else False
                )
                if current != opened:
                    opened = None
                continue
            if kind == "history_mode":
                enabled = args[0]
                if not enabled:
                    opened = None
                continue
            if history:
                if kind in (
                    "r",
                    "close",
                    "hide",
                    "optional_close",
                    "stage_copy",
                ):
                    opened = None
                    continue
                if kind in ("open", "name", "text"):
                    receiver = effect.window
                    source = (
                        current
                        if receiver is None
                        else receiver.resolve(facts)
                        if isinstance(receiver, _MessageWindow)
                        else False
                    )
                    if (
                        enabled
                        and kind == "open"
                        and body == ()
                        and isinstance(source, _MessageWindow)
                    ):
                        opened = source
                        continue
                    if (
                        not enabled
                        or opened is None
                        or source != opened
                        or kind == "open"
                    ):
                        kind = "close"
                    elif kind == "name":
                        value = _evaluate(args[0])
                        if value != "" and value != name:
                            name = None
                        continue
                    else:
                        automatic_text = True
                if kind == "history_voice":
                    continue
                if kind == "history_next" and body == ():
                    continue
                if kind == "history_insert" and body == ():
                    kind = "text"
                elif kind in ("history_name", "history_text"):
                    kind = kind.removeprefix("history_")
                elif kind in (
                    "voice",
                    "next",
                    "multi",
                    "newline",
                    "history_next",
                    "history_insert",
                    "history_clear",
                ):
                    kind = "close"
            else:
                if kind.startswith("history_"):
                    continue
                if kind == "ignore_r":
                    ignore_r = args[0]
                    continue
                if kind == "r" and ignore_r:
                    continue
            optional_cut = kind in ("optional_close", "stage_copy")
            if kind == "name":
                value = _evaluate(args[0])
                if history:
                    if value != "":
                        name = value if type(value) is str else None
                elif body is None or body:
                    late_name = True
                elif type(value) is not str:
                    name = None
                elif value:
                    name = value if name in ("", value) else None
            elif kind == "text":
                if late_name:
                    return None, {("", "")}
                value = _evaluate(args[0])
                if body is not None and value != "":
                    body = (*body, str(value)) if type(value) in (str, int) else None
                if automatic_text and value != "":
                    opened = None
                    optional_cut = True
            elif kind == "newline":
                if body:
                    body += (None,)
            elif kind in (
                "r",
                "close",
                "next",
                "end",
                "return",
                "voice",
                "hide",
            ):
                complete = (
                    {("", "")}
                    if kind == "voice" and not body
                    else {(name or "", _body_text(body))}
                )
                if possible_cut is None or possible_cut == complete:
                    return None, complete
                if not history and body and kind != "voice":
                    without_layout = {
                        (name or "", _body_text(body, trailing_layout=True))
                    }
                    if without_layout == possible_cut:
                        return None, without_layout
                return None, _consistent_fields(possible_cut, complete)
            elif kind == "unknown":
                return None, {(name if name and body else "", "")}
            if optional_cut:
                earlier = frozenset(((name or "", _body_text(body)),))
                possible_cut = (
                    earlier
                    if possible_cut is None
                    else frozenset(_consistent_fields(earlier, possible_cut))
                )
        return _Dialogue(
            name, body, late_name, ignore_r, possible_cut, current, enabled, opened
        ), None

    def refs(self):
        unresolved = set()
        for sn, scene in enumerate(self.scenes):
            matched_records = {}
            for i in scene.ref_sites:
                ins = scene.events[i]
                kind, args = ins.effect.kind, ins.effect.args
                window = ins.effect.window
                callsite = (
                    f"{scene.path}:{ins.line}" if ins.line is not None else scene.path
                )
                if i in matched_records:
                    value, options = matched_records.pop(i)
                    self._unknown_voices[sn, i] = frozenset()
                    yield value, options, callsite
                elif kind in _VOICE_KINDS:
                    if kind == "voice" and scene.detached_wait(i, ins.effect):
                        kind = "standalone"
                    reachable = i in scene.reachable
                    literal = _evaluate(args[0])
                    known_id = type(literal) is int
                    if known_id:
                        if literal < 0:
                            continue
                    elif not reachable:
                        continue
                    elif not _references(args[0]):
                        unresolved.add((sn, i))
                        continue
                    paths, incomplete = (), False
                    if reachable and (not known_id or kind != "standalone"):
                        paths, incomplete = self.inputs(sn, i)
                        if not paths and known_id:
                            paths, incomplete = ((),), True
                    elif known_id and kind == "voice" and scene.starts_message(i):
                        paths, incomplete = ((),), True
                    if known_id:
                        bindings = {literal: paths}
                    else:
                        bindings = defaultdict(set)
                        for facts in paths:
                            value = _evaluate(args[0], facts)
                            if type(value) is not int:
                                unresolved.add((sn, i))
                            elif value >= 0:
                                bindings[value].add(facts)
                    for value, matching_paths in bindings.items():
                        options = (
                            {("", "")}
                            if not matching_paths or kind == "standalone"
                            else self.dialogue(
                                sn,
                                i,
                                kind,
                                paths=matching_paths,
                                window=window,
                                incomplete=incomplete,
                            )
                        )
                        if (
                            kind == "voice"
                            and known_id
                            and matching_paths
                            and not incomplete
                            and options == {("", "")}
                            and (record := self.matching_history_record(sn, i))
                            is not None
                        ):
                            writer, pair = record
                            options = {pair}
                            matched_records[writer] = value, options
                        yield value, options, callsite
                elif (
                    self.has_forwarded_voice
                    and i in scene.reachable
                    and any(type(value) is not str for value in args[1:])
                ):
                    following = i + 1
                    for value, options in self.forwarded_refs(sn, i, ins.effect):
                        if (
                            following < len(scene.events)
                            and (playback := scene.events[following].effect).kind
                            == "standalone"
                            and playback.args[0] == value
                            and following not in scene.entries
                            and scene.predecessors[following] == [i]
                            and (
                                pair := self.history_record_fields(
                                    sn, ins.effect, playback
                                )
                            )
                            is not None
                            and options == {pair}
                        ):
                            matched_records[following] = value, options
                        yield value, options, callsite
        self.unresolved_voices = self.count_unresolved(unresolved) + sum(
            scene.unknown_sounds for scene in self.scenes
        )

    def count_unresolved(self, voices):
        if not voices:
            return 0
        calls = defaultdict(set)
        for sn, scene in enumerate(self.scenes):
            for i in scene.reachable:
                effect = scene.events[i].effect
                if effect.kind in _CALL_EFFECTS:
                    for (target, pc, _), _ in self.routine_targets(sn, effect):
                        calls[target, self.scenes[target].index(pc)].add((sn, i))
        for call, starts in self._dynamic_calls.items():
            for start in starts:
                calls[start].add(call)
        entries = []
        rooted = []
        for sn, scene in enumerate(self.scenes):
            starts = set(scene.entries)
            if scene.z_labels and scene.index(scene.z_labels[0]):
                starts.discard(0)
            entries.append(starts)
            found = set()
            pending = [i for i in starts if (sn, i) not in calls]
            while pending:
                i = pending.pop()
                if i in scene.reachable and i not in found:
                    found.add(i)
                    pending.extend(scene.successors(i))
            rooted.append(found)
        count = 0
        for sn, i in voices:
            start = sn, self.scenes[sn].fact_points[i]
            following = {start: []}
            entered = set()
            supplied = set()
            pending = [start]
            while pending:
                site = s, j = pending.pop()
                if j in rooted[s]:
                    count += 1
                    break
                if j in entries[s]:
                    entered.add(site)
                previous = [(s, before) for before in self.scenes[s].predecessors[j]]
                for call in calls.get(site, ()):
                    unknown = self._unknown_voices.get(call)
                    if unknown is None or (sn, i) in unknown:
                        previous.append(call)
                    else:
                        supplied.add(site)
                for s, j in previous:
                    before = s, self.scenes[s].fact_points[j]
                    if before not in following:
                        following[before] = []
                        pending.append(before)
                    following[before].append(site)
            else:
                pending = list(supplied)
                while pending:
                    for site in following[pending.pop()]:
                        if site not in supplied:
                            supplied.add(site)
                            pending.append(site)
                count += not supplied or not entered <= supplied
        return count

    def can_forward(self, scope):
        if scope in self._forward_cache:
            return self._forward_cache[scope]
        pending = [scope]
        visited = set()
        while pending:
            target = pending.pop()
            if target in visited:
                continue
            visited.add(target)
            cached = self._forward_cache.get(target)
            if cached is False:
                continue
            if cached is True:
                self._forward_cache[scope] = True
                return True
            sn, pc, end = target
            scene = self.scenes[sn]
            indices = [scene.index(pc)]
            seen = set()
            while indices:
                i = indices.pop()
                if i in seen or i >= len(scene.events):
                    continue
                seen.add(i)
                ins = scene.events[i]
                if end is not None and not pc <= ins.pc < end:
                    continue
                kind, args = ins.effect.kind, ins.effect.args
                if kind in _VOICE_KINDS and _evaluate(args[0]) is None:
                    self._forward_cache[scope] = True
                    return True
                if kind in _SCRIPT_CALLS:
                    destinations = self.routine_targets(sn, ins.effect)
                    if kind == "farcall" and args and type(args[0]) is not str:
                        self._forward_cache[scope] = True
                        return True
                    pending.extend(dst for dst, _ in destinations)
                indices.extend(scene.successors(i))
        self._forward_cache.update(dict.fromkeys(visited, False))
        return False

    def forwarded_refs(self, sn, i, effect):
        if not any(
            self.can_forward(scope) for scope, _ in self.routine_targets(sn, effect)
        ):
            return
        paths, incomplete = self.inputs(sn, i)
        variants = defaultdict(set)
        for facts in paths:
            args = tuple(_evaluate(value, facts) for value in effect.args)
            variants[args].add(facts)
        refs = defaultdict(set)
        unknown_voices = set()
        for args, paths in variants.items():
            routine = self.expand(sn, _Effect(effect.kind, args), allow_close=True)
            if routine is None:
                unknown_voices = None
                continue
            if unknown_voices is not None:
                unknown_voices |= routine.unknown_voices
            events = routine.effects
            after_paths = {routine.apply(facts) for facts in paths}
            for j, event in enumerate(events):
                kind = event.kind.removesuffix("_argument")
                if kind == event.kind or kind not in _VOICE_KINDS:
                    continue
                koe_no = event.args[0]
                if type(koe_no) is not int or koe_no < 0:
                    continue
                if kind == "standalone" or (
                    len(events) == 1 and self.scenes[sn].detached_wait(i, event)
                ):
                    refs[koe_no].add(("", ""))
                    continue
                prefix = events[:j]
                suffix = events[j + 1 :]
                pairs = self.dialogue(
                    sn,
                    i,
                    kind,
                    prefix,
                    suffix,
                    after_paths,
                    event.window,
                    incomplete=incomplete,
                )
                if (
                    kind == "history_voice"
                    and pairs == {("", "")}
                    and (not incomplete or args == effect.args)
                    and prefix == (_Effect("history_next"),)
                    and (record := _explicit_history_text(suffix)) is not None
                ):
                    pairs = {record}
                refs[koe_no].update(pairs)
        self._unknown_voices[sn, i] = unknown_voices
        yield from refs.items()


def word_dialogue_program(context, read_scene):
    return _ScriptProgram(
        _DialogueScenes(context, read_scene), context, word_analysis=True
    )


def _scan_calls(scene_root: str, explicit_angou: str, read_paths):
    scenes = []
    context = {}
    for bundle, blob in _iter_scene_bundles(scene_root, explicit_angou, read_paths):
        if not bundle.get("complete"):
            raise ValueError(
                f"koe: incomplete scene disassembly: {_bundle_relpath(bundle, scene_root)}"
            )
        eprint(
            f"koe: scanning scene {len(scenes) + 1}: {_bundle_relpath(bundle, scene_root)}"
        )
        context = bundle["pack_context"]
        scenes.append(_ScriptScene(bundle, blob, scene_root))
    program = _ScriptProgram(scenes, context)
    return list(program.refs()), program.unresolved_voices, len(scenes)


def _multi_text_koe_nos(call_refs):
    first_texts = {}
    conflicts = set()
    for koe_no, pairs, _callsite in call_refs:
        if koe_no in conflicts:
            continue
        for _, text in pairs:
            if text and first_texts.setdefault(koe_no, text) != text:
                conflicts.add(koe_no)
                del first_texts[koe_no]
                break
    return sorted(conflicts)


def _format_koe_nos(koe_nos):
    return ", ".join(str(int(koe_no)) for koe_no in koe_nos) if koe_nos else "-"


def _index_ovk(voice_dir: str):
    scene_map = {}
    entries = {}
    ovk_tables = {}
    z_files = 0
    entry_count = 0
    ovk_paths = []
    if os.path.isdir(voice_dir):
        _, dir_entries = read_directory(voice_dir)
        for e in dir_entries:
            if e.is_file() and windows_filename_key(e.name).endswith(".ovk"):
                ovk_paths.append(e.path)
    elif os.path.isfile(voice_dir) and windows_filename_key(voice_dir).endswith(".ovk"):
        ovk_paths.append(voice_dir)
    ovk_paths.sort(key=lambda x: windows_filename_key(os.path.basename(x)))
    selected_paths = {}
    for ovk_idx, full in enumerate(ovk_paths, 1):
        fn = os.path.basename(full)
        eprint(f"koe: indexing ovk {ovk_idx}/{len(ovk_paths)}: {fn}")
        scene_no = sound.ovk_scene_no(fn)
        if scene_no is None:
            continue
        validate_input_paths([full], seen=selected_paths)
        z_files += 1
        scene_map.setdefault(scene_no, full)
        try:
            with open_read(full) as source:
                table = sound.read_ovk_table(source)
        except (OSError, EOFError, ValueError) as exc:
            raise ValueError(f"koe: could not read OVK index {full}: {exc}") from exc
        ovk_tables[full] = table
        entry_count += len(table)
        for entry in table:
            koe_no = sound.koe_no_from_entry(scene_no, entry.entry_no, full)
            entries.setdefault(koe_no, {})
    return (
        scene_map,
        entries,
        ovk_tables,
        len(ovk_paths),
        z_files,
        entry_count,
    )


def _format_duration(seconds: float) -> str:
    total_ms = int(round(max(float(seconds or 0.0), 0.0) * 1000.0))
    hours, rem = divmod(total_ms, 3600000)
    minutes, rem = divmod(rem, 60000)
    secs, millis = divmod(rem, 1000)
    return f"{hours:d}:{minutes:02d}:{secs:02d}.{millis:03d}"


def _format_duration_seconds_csv(duration) -> str:
    if duration is None:
        return ""
    return f"{max(float(duration), 0.0):.6f}"


def _extract_voice(path, ogg):
    try:
        with open_atomic_output(path, exclusive=True) as output:
            output.write(ogg)
    except FileExistsError:
        if not os.path.isfile(path):
            raise
        return False
    return True


def _write_master_csv(csv_path, entries, missing_entries, duration_by_koe):
    with open_atomic_output(
        csv_path, "w", encoding="utf-8-sig", errors="backslashreplace", newline=""
    ) as f:
        writer = csv.writer(f, lineterminator="\r\n")
        writer.writerow(["koe_no", "character", "text", "duration_sec", "callsite"])
        count = 0
        for koe_no in sorted(entries.keys() | missing_entries.keys()):
            refs = entries.get(koe_no, missing_entries.get(koe_no))
            duration = _format_duration_seconds_csv(duration_by_koe.get(koe_no))
            for (name, text), callsites in sorted((refs or {("", ""): ()}).items()):
                writer.writerow(
                    (koe_no, name, text, duration, ";".join(sorted(callsites)))
                )
                count += 1
    return count


def main(argv):
    try:
        args, explicit_angou = consume_angou_option(argv)
    except ValueError as e:
        eprint(str(e))
        return 2
    args, positional_args = split_end_of_options(args)
    usage_normal = (
        "usage: siglus-ssu -k [--stats-only] <scene_input> <voice_dir> <output_dir>"
    )
    usage_single = (
        "usage: siglus-ssu -k [--stats-only] --single KOE_NO <voice_dir> <output_dir>"
    )
    stats_only = False
    single_koe_no = None
    pos = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--stats-only":
            stats_only = True
            i += 1
            continue
        if arg == "--single" or arg.startswith("--single="):
            if arg == "--single":
                i += 1
                if i >= len(args) or is_option_token(args[i]):
                    eprint(usage_single)
                    return 2
                number = args[i]
            else:
                number = arg.partition("=")[2]
            try:
                single_koe_no = parse_integer(number)
            except ValueError:
                single_koe_no = -1
            if single_koe_no < 0:
                eprint("error: --single requires a non-negative integer KOE number")
                return 2
            i += 1
            continue
        if is_option_token(arg):
            eprint(f"error: unknown option: {arg}")
            return 2
        pos.append(arg)
        i += 1
    if positional_args is not None:
        pos.extend(positional_args)
    if single_koe_no is None:
        if len(pos) != 3:
            eprint(usage_normal)
            eprint(usage_single)
            return 2
        scene_root, voice_dir, out_dir = pos
        try:
            scene_root = resolve_read_path(scene_root)
        except (FileNotFoundError, NotADirectoryError):
            eprint(f"scene input not found: {scene_root}")
            return 1
    else:
        if len(pos) != 2:
            eprint(usage_single)
            return 2
        if explicit_angou:
            eprint("error: --angou is only valid when scanning scene input")
            return 2
        scene_root = ""
        voice_dir, out_dir = pos
    try:
        voice_dir = resolve_read_path(voice_dir)
    except (FileNotFoundError, NotADirectoryError):
        eprint(f"voice input not found: {voice_dir}")
        return 1
    read_paths = set()
    if explicit_angou:
        try:
            list(
                iter_exe_el_sources(
                    explicit_angou=explicit_angou, read_paths=read_paths
                )
            )
        except ValueError as e:
            eprint(str(e))
            return 2
    try:
        scene_map, entries, ovk_tables, ovk_files, z_files, entry_count = _index_ovk(
            voice_dir
        )
    except (OSError, ValueError) as exc:
        eprint(str(exc))
        return 1
    csv_path = ""
    if single_koe_no is None:
        csv_path = os.path.join(out_dir, "koe_master.csv")
        read_paths.update(ovk_tables)
        try:
            call_refs, unresolved_voices, scene_files = _scan_calls(
                scene_root, explicit_angou, read_paths
            )
            check_output_inputs([csv_path], read_paths)
        except (OSError, ValueError) as exc:
            eprint(str(exc))
            return 1
        if scene_files <= 0:
            eprint("No scene .dat files or supported .pck scenes found.")
            return 1
        missing_entries = {}
        missing_calls = 0
        for koe_no, pairs, callsite in call_refs:
            refs = entries.get(koe_no)
            if refs is None:
                missing_calls += 1
                refs = missing_entries.setdefault(koe_no, {})
            for name, text in pairs:
                pair = str(name or ""), str(text or "")
                refs.setdefault(pair, set()).add(callsite)
        referenced = sum(map(bool, entries.values()))
        unreferenced = len(entries) - referenced
        multi_text_koe_nos = _multi_text_koe_nos(call_refs)
        if any(
            _SURROGATE.search(f"{name}{text}")
            for _, pairs, _ in call_refs
            for name, text in pairs
        ):
            eprint(
                "koe: warning: scene text contains unpaired surrogates; "
                "check --const-profile and --string-xor-multiplier"
            )
    current_ovk = None

    def _close_current_ovk():
        nonlocal current_ovk
        if current_ovk is not None:
            current_ovk[1].close()
            current_ovk = None

    def read_audio(koe_no):
        nonlocal current_ovk
        scene_no, entry_no = divmod(koe_no, sound.KOE_ENTRIES_PER_SCENE)
        ovk_path = scene_map[scene_no]
        if current_ovk is None or current_ovk[0] != ovk_path:
            _close_current_ovk()
            source = open_read(ovk_path)
            try:
                table = sound.read_ovk_table(source)
                if table != ovk_tables[ovk_path]:
                    raise OSError(f"OVK index changed since planning: {ovk_path}")
                by_number = {}
                for entry in table:
                    by_number.setdefault(entry.entry_no, entry)
            except BaseException:
                source.close()
                raise
            current_ovk = ovk_path, source, by_number
        _, source, by_number = current_ovk
        entry = by_number[entry_no]
        return entry, sound.extract_ogg_bytes_from_ovk_stream(source, entry)

    os.makedirs(out_dir, exist_ok=True)
    total_rows = 0
    duration_by_koe = {}
    single = single_koe_no is not None
    single_found = not single or single_koe_no in entries
    selected = ([single_koe_no] if single_found else []) if single else sorted(entries)
    extracted = skipped = failed = 0
    total_duration_sec = 0.0
    duration_counted = duration_failed = processed_koe = 0

    try:
        for koe_no in selected:
            refs = entries[koe_no]
            path = out_dir
            if single:
                _progress_koe(1, koe_no)
            elif refs:
                names = {name for name, _ in refs if name}
                role = _safe_role_dir_name(next(iter(names)) if len(names) == 1 else "")
                path = os.path.join(out_dir, role)
            else:
                path = os.path.join(out_dir, "unreferenced")
            out_path = os.path.join(path, f"KOE({koe_no:09d}).ogg")
            existing = not stats_only and os.path.isfile(out_path)
            duration = read_error = None
            if not single or not existing:
                try:
                    entry, ogg = read_audio(koe_no)
                    if not single or stats_only:
                        duration = _duration_from_ovk_entry_ogg(entry, ogg)
                except Exception as exc:
                    read_error = exc
            if not single:
                duration_by_koe[koe_no] = duration
            count_duration = single or bool(refs)
            if count_duration and existing:
                duration = _duration_from_path(out_path)
            if not stats_only:
                if existing:
                    skipped += 1
                else:
                    if not single:
                        processed_koe += 1
                        _progress_koe(processed_koe, koe_no)
                    try:
                        if read_error is not None:
                            raise read_error
                        if _extract_voice(out_path, ogg):
                            extracted += 1
                        else:
                            skipped += 1
                        if single:
                            duration = _duration_from_ovk_entry_ogg(entry, ogg)
                    except Exception as exc:
                        failed += 1
                        duration = None
                        eprint(f"Failed to extract koe_no={koe_no}: {exc}")
            if count_duration:
                if duration is None:
                    duration_failed += 1
                else:
                    duration_counted += 1
                    total_duration_sec += float(duration)
    finally:
        _close_current_ovk()
    if single_koe_no is None:
        try:
            total_rows = _write_master_csv(
                csv_path, entries, missing_entries, duration_by_koe
            )
        except OSError as exc:
            eprint(f"koe: failed to write {csv_path}: {exc}")
            return 1
    summary = {}
    if stats_only:
        summary["Stats only"] = "yes"
    if single:
        summary["Single KOE"] = str(single_koe_no)
        if not single_found:
            summary["Single found"] = "no"
    summary.update(
        {"OVK entries": entry_count, "OVK files": ovk_files, "OVK z-files": z_files}
    )
    if not single:
        summary.update(
            {
                "Scene files": scene_files,
                "Scene callsites": len(call_refs),
                "Scene missing": missing_calls,
                "Scene unresolved": unresolved_voices,
                "KOE total": len(entries),
                "KOE referenced": referenced,
                "KOE unreferenced": unreferenced,
                "KOE multi-text": len(multi_text_koe_nos),
                "KOE multi-text no": _format_koe_nos(multi_text_koe_nos),
            }
        )
    elapsed = f"{total_duration_sec:,.3f} sec ({_format_duration(total_duration_sec)})"
    summary.update(
        {
            "Audio extracted": extracted,
            "Audio skipped": skipped,
            "Audio failed": failed,
            "Voice duration": elapsed if single else elapsed + " [referenced only]",
            "Duration counted": duration_counted,
            "Duration failed": duration_failed,
        }
    )
    if csv_path:
        summary.update({"CSV path": csv_path, "CSV rows": total_rows})
    summary["Out dir"] = out_dir
    eprint("")
    eprint("=== koe_collector summary ===")
    for label, value in summary.items():
        eprint(f"{label:17}: {value if isinstance(value, str) else format(value, ',')}")
    if not single_found:
        return 1
    return 1 if failed else 0
