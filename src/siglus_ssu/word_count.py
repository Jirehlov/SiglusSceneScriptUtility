import re
from bisect import bisect_right
from functools import lru_cache

from . import const as C

MAX_EXPANDED_TEXT = 1 << 20

_CJK_RANGES = (
    (0x3005, 0x3005),
    (0x3007, 0x3007),
    (0x3021, 0x3029),
    (0x3038, 0x303B),
    (0x3040, 0x3098),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FC, 0x30FF),
    (0x3100, 0x312F),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
    (0x16FE3, 0x16FE3),
    (0x16FF2, 0x16FF6),
    (0x1AFF0, 0x1AFF3),
    (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B000),
    (0x1B001, 0x1B11F),
    (0x1B120, 0x1B12F),
    (0x1B132, 0x1B132),
    (0x1B150, 0x1B168),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B73F),
    (0x2B740, 0x2B81F),
    (0x2B820, 0x2CEAF),
    (0x2CEB0, 0x2EBEF),
    (0x2EBF0, 0x2EE5F),
    (0x2F800, 0x2FA1D),
    (0x30000, 0x323AF),
    (0x323B0, 0x33479),
)
_CJK_RANGE_STARTS = tuple(start for start, _end in _CJK_RANGES)
_EXTRA_HANGUL_JAMO_RANGES = r"\u3130\u318F\uA97D-\uA97F\uD7C7-\uD7CA\uD7FC-\uD7FF"
_WORD_CONNECTORS = frozenset(
    {"'", "\u2019", "-", "_", "\u2010", "\u2011", "\ufe63", "\uff0d"}
)
_NUMBER_CONNECTORS = frozenset(
    {".", ",", "/", ":", "\uff0e", "\uff0c", "\uff0f", "\uff1a"}
)
_RUN_CONNECTORS = _WORD_CONNECTORS | _NUMBER_CONNECTORS
_KEYCAP_RE = re.compile(r"[0-9#*]\ufe0f?\u20e3")


_WORD_CHARACTER = re.compile(
    rf"(?P<mark>[{C.UNICODE_MARK_RANGES}])"
    rf"|(?P<decimal>[{C.UNICODE_DECIMAL_RANGES}])"
    rf"|(?P<word>[{C.UNICODE_NONDECIMAL_ALNUM_RANGES}{_EXTRA_HANGUL_JAMO_RANGES}])"
)


@lru_cache(maxsize=8192)
def _character_kind(ch):
    cp = ord(ch)
    if 0xFF66 <= cp <= 0xFF9D:
        return "halfwidth_kana"
    if 0xFF9E <= cp <= 0xFF9F:
        return "kana_mark"
    index = bisect_right(_CJK_RANGE_STARTS, cp) - 1
    if index >= 0 and cp <= _CJK_RANGES[index][1]:
        return "cjk"
    match = _WORD_CHARACTER.fullmatch(ch)
    return match.lastgroup if match is not None else ""


def _prev_non_mark(text: str, idx: int, lower: int) -> int:
    while idx >= lower and _character_kind(text[idx]) == "mark":
        idx -= 1
    return idx


def _next_non_mark(text: str, idx: int) -> int:
    while idx < len(text) and _character_kind(text[idx]) == "mark":
        idx += 1
    return idx


def _is_run_connector(text: str, idx: int, start: int) -> bool:
    next_idx = _next_non_mark(text, idx + 1)
    if next_idx >= len(text):
        return False
    prev_idx = _prev_non_mark(text, idx - 1, start)
    previous = _character_kind(text[prev_idx])
    following = _character_kind(text[next_idx])
    if text[idx] in _WORD_CONNECTORS:
        return previous in ("word", "decimal") and following in ("word", "decimal")
    return previous == following == "decimal"


def _consume_non_asian_run(text: str, start: int) -> int:
    i = start + 1
    while i < len(text):
        ch = text[i]
        if _character_kind(ch) in ("word", "decimal", "mark") or (
            ch in _RUN_CONNECTORS and _is_run_connector(text, i, start)
        ):
            i += 1
            continue
        break
    return i


def count_text_units(text: str) -> int:
    text = _KEYCAP_RE.sub(" ", str(text or ""))
    total = 0
    i = 0
    while i < len(text):
        kind = _character_kind(text[i])
        if kind in ("cjk", "halfwidth_kana", "kana_mark"):
            total += 1
            if (
                kind == "halfwidth_kana"
                and i + 1 < len(text)
                and _character_kind(text[i + 1]) == "kana_mark"
            ):
                i += 1
        elif kind in ("word", "decimal"):
            i = _consume_non_asian_run(text, i)
            total += 1
            continue
        i += 1
    return total
