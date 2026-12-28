from . import const as C
from .CA import is_zen
from .common import to_i32


_LA_SYMBOLS = {
    ">": (
        (">>>=", "SR3_ASSIGN"),
        (">>>", "SR3"),
        (">>=", "SR_ASSIGN"),
        (">>", "SR"),
        (">=", "GREATER_EQUAL"),
        (">", "GREATER"),
    ),
    "<": (
        ("<<=", "SL_ASSIGN"),
        ("<<", "SL"),
        ("<=", "LESS_EQUAL"),
        ("<", "LESS"),
    ),
    "+": (
        ("+=", "PLUS_ASSIGN"),
        ("+", "PLUS"),
    ),
    "-": (
        ("-=", "MINUS_ASSIGN"),
        ("-", "MINUS"),
    ),
    "*": (
        ("*=", "MULTIPLE_ASSIGN"),
        ("*", "MULTIPLE"),
    ),
    "/": (
        ("/=", "DIVIDE_ASSIGN"),
        ("/", "DIVIDE"),
    ),
    "%": (
        ("%=", "PERCENT_ASSIGN"),
        ("%", "PERCENT"),
    ),
    "&": (
        ("&=", "AND_ASSIGN"),
        ("&&", "LOGICAL_AND"),
        ("&", "AND"),
    ),
    "|": (
        ("|=", "OR_ASSIGN"),
        ("||", "LOGICAL_OR"),
        ("|", "OR"),
    ),
    "^": (
        ("^=", "HAT_ASSIGN"),
        ("^", "HAT"),
    ),
    "=": (
        ("==", "EQUAL"),
        ("=", "ASSIGN"),
    ),
    "!": (("!=", "NOT_EQUAL"),),
    "~": (("~", "TILDE"),),
    ".": ((".", "DOT"),),
    ",": ((",", "COMMA"),),
    ":": ((":", "COLON"),),
    "(": (("(", "OPEN_PAREN"),),
    ")": ((")", "CLOSE_PAREN"),),
    "[": (("[", "OPEN_BRACKET"),),
    "]": (("]", "CLOSE_BRACKET"),),
    "{": (("{", "OPEN_BRACE"),),
    "}": (("}", "CLOSE_BRACE"),),
}


KEYWORDS = {
    "command": "COMMAND",
    "property": "PROPERTY",
    "goto": "GOTO",
    "gosub": "GOSUB",
    "gosubstr": "GOSUBSTR",
    "return": "RETURN",
    "if": "IF",
    "elseif": "ELSEIF",
    "else": "ELSE",
    "for": "FOR",
    "while": "WHILE",
    "continue": "CONTINUE",
    "break": "BREAK",
    "switch": "SWITCH",
    "case": "CASE",
    "default": "DEFAULT",
}


def la_analize(pcad, *, skip_invalid=False):
    s = pcad["scn_text"] + "\0\0"
    sidecar = bool(pcad.get("sidecar")) or isinstance(pcad.get("scn_source_map"), list)
    cur_line = 1
    quoted_lines = 0
    atom_list = []
    str_list = []
    label_list = []
    label_map = {}
    unknown_list = []
    atom_span_list = []
    source_map = (
        pcad.get("scn_source_map")
        if sidecar and isinstance(pcad.get("scn_source_map"), list)
        else []
    )
    read_origins = pcad.get("read_flag_origins")
    read_flag_span_list = [] if isinstance(read_origins, list) else None
    line_starts = [0]
    if sidecar:
        for pos, ch in enumerate(str(pcad.get("scn_text", ""))):
            if ch == "\n":
                line_starts.append(pos + 1)

    macro_ends = iter(pcad.get("macro_ends", ()))
    macro_end = next(macro_ends, None)
    line_delta = 0

    def source_line(pos):
        nonlocal macro_end, line_delta
        while macro_end and pos >= macro_end[0]:
            line_delta = macro_end[1]
            macro_end = next(macro_ends, None)
        line = cur_line + quoted_lines + line_delta
        return min(line, macro_end[2]) if macro_end else line

    def err(line, msg):
        return None, {"line": line, "str": msg}

    def skip(i):
        nonlocal cur_line
        while 1:
            c = s[i]
            if c == "\0":
                return i, 0
            if c == "\n":
                i += 1
                cur_line += 1
                continue
            if c in " \t":
                i += 1
                continue
            return i, 1

    def fallback_span(start, end, line):
        line_index = max(0, min(int(line or 1) - 1, len(line_starts) - 1))
        line_start = line_starts[line_index]
        return {
            "line": line_index + 1,
            "start_char": max(0, start - line_start),
            "end_char": max(0, end - line_start),
            "text": s[start:end],
            "source_id": -1 if source_map else 0,
        }

    def token_span(start, end, line):
        if source_map:
            points = [
                source_map[pos]
                for pos in range(start, min(end, len(source_map)))
                if source_map[pos] is not None
            ]
            if points:
                lines = {int(point[0]) for point in points}
                sources = {int(point[3]) if len(point) > 3 else 0 for point in points}
                if len(lines) == 1 and len(sources) == 1:
                    chars = [int(point[1]) for point in points]
                    return {
                        "line": next(iter(lines)),
                        "start_char": min(chars),
                        "end_char": max(chars) + 1,
                        "text": s[start:end],
                        "source_id": next(iter(sources)),
                        "origin": points[0][4] if len(points[0]) > 4 else 0,
                    }
        return fallback_span(start, end, line)

    def read_flag_spans(start, end):
        ranges = set()
        for point in source_map[start:end]:
            if point is None:
                continue
            origin = point[4] if len(point) > 4 else 0
            if origin:
                line, left, right = read_origins[origin - 1]
            elif len(point) < 4 or point[3] == 0:
                line, left, right = point[0], point[1], point[1] + 1
            else:
                continue
            ranges.add((line - 1, left, right))
        merged = []
        for line, left, right in sorted(ranges):
            if merged and merged[-1][0] == line and left <= merged[-1][2]:
                merged[-1] = (line, merged[-1][1], max(merged[-1][2], right))
            else:
                merged.append((line, left, right))
        return merged

    i = 0
    while s[i] != "\0":
        i, ok = skip(i)
        if not ok:
            break
        opt = subopt = 0
        token_start = i
        line = source_line(i)
        c = s[i]
        if c == "\u3010":
            atom_type = C.LA_T["OPEN_SUMI"]
            i += 1
        elif c == "\u3011":
            atom_type = C.LA_T["CLOSE_SUMI"]
            i += 1
        elif is_zen(c):
            st = i
            while is_zen(s[i]) and s[i] not in "\u3010\u3011":
                i += 1
            str_list.append(s[st:i])
            atom_type = C.LA_T["VAL_STR"]
            opt = len(str_list) - 1
        elif c in "_$@" or ("a" <= c <= "z"):
            st = i
            while ("a" <= s[i] <= "z") or ("0" <= s[i] <= "9") or s[i] in "_$@":
                i += 1
            w = s[st:i]
            kw = KEYWORDS.get(w)
            if kw:
                atom_type = C.LA_T[kw]
            else:
                atom_type = C.LA_T["UNKNOWN"]
                opt = len(unknown_list)
                unknown_list.append(w)
        elif "0" <= c <= "9":
            v = 0
            if c == "0" and s[i + 1] == "b":
                i += 2
                while s[i] in "01":
                    v = to_i32(v * 2 + (ord(s[i]) - 48))
                    i += 1
            elif c == "0" and s[i + 1] == "x":
                i += 2
                while ("0" <= s[i] <= "9") or ("a" <= s[i] <= "f"):
                    v = to_i32(
                        v * 16
                        + (ord(s[i]) - 48 if "0" <= s[i] <= "9" else ord(s[i]) - 87)
                    )
                    i += 1
            else:
                while "0" <= s[i] <= "9":
                    v = to_i32(v * 10 + (ord(s[i]) - 48))
                    i += 1
            atom_type = C.LA_T["VAL_INT"]
            opt = to_i32(v)
        elif c == "'":
            ln = 2 if s[i + 1] == "\\" else 1
            if s[i + ln] == "\0" or s[i + ln + 1] != "'":
                if skip_invalid:
                    i += 1
                    while s[i] not in "'\n\0":
                        i += 2 if s[i] == "\\" else 1
                    if s[i] == "'":
                        i += 1
                    continue
                return err(line, "Unclosed single quote.")
            atom_type = C.LA_T["VAL_INT"]
            opt = to_i32(ord(s[i + ln]))
            i += 2 + ln
        elif c == '"':
            i += 1
            r = []
            while (ch := s[i]) != '"':
                if ch == "\\":
                    i += 1
                    ch = s[i]
                    if ch == "n":
                        ch = "\n"
                if ch == "\0":
                    if skip_invalid:
                        break
                    return err(line, "Unclosed double quote.")
                r.append(ch)
                i += 1
            str_list.append("".join(r))
            atom_type = C.LA_T["VAL_STR"]
            opt = len(str_list) - 1
            i += 1
        elif c == "#":
            i += 1
            st = i
            while s[i] == "_" or ("a" <= s[i] <= "z") or ("0" <= s[i] <= "9"):
                i += 1
            name = s[st:i]
            idx = label_map.get(name)
            if idx is None:
                idx = len(label_list)
                label_list.append({"name": name, "line": line})
                label_map[name] = idx
            if (
                name.startswith("z")
                and C.Z_LABEL_DIGITS[0] <= len(name) - 1 <= C.Z_LABEL_DIGITS[1]
                and all("0" <= ch <= "9" for ch in name[1:])
                and (z_index := int(name[1:])) < C.TNM_Z_LABEL_CNT
            ):
                atom_type = C.LA_T["Z_LABEL"]
                opt = z_index
                subopt = idx
            else:
                atom_type = C.LA_T["LABEL"]
                opt = idx
        else:
            for symbol, type_name in _LA_SYMBOLS.get(c, ()):
                if s.startswith(symbol, i):
                    atom_type = C.LA_T[type_name]
                    i += len(symbol)
                    break
            else:
                if skip_invalid:
                    i += 1
                    continue
                return err(line, "Invalid character: '" + c + "'")
        if c in "'\"":
            quoted_lines += s.count("\n", token_start, i)
        atom_list.append(
            {
                "id": len(atom_list),
                "line": line,
                "type": atom_type,
                "opt": opt,
                "subopt": subopt,
            }
        )
        if line != cur_line:
            atom_list[-1]["expanded_line"] = cur_line
        if sidecar:
            atom_span_list.append(token_span(token_start, i, cur_line))
        if read_flag_span_list is not None:
            read_flag_span_list.append(read_flag_spans(token_start, i))
    atom_list.append(
        {
            "id": len(atom_list),
            "line": source_line(i),
            "type": C.LA_T["EOF"],
            "opt": 0,
            "subopt": 0,
        }
    )
    if atom_list[-1]["line"] != cur_line:
        atom_list[-1]["expanded_line"] = cur_line
    if sidecar:
        eof_span = fallback_span(
            len(pcad.get("scn_text", "")), len(pcad.get("scn_text", "")), cur_line
        )
        atom_span_list.append(eof_span)
    str_list.append("dummy")
    lad = {
        "atom_list": atom_list,
        "str_list": str_list,
        "label_list": label_list,
        "unknown_list": unknown_list,
    }
    if sidecar:
        lad["atom_span_list"] = atom_span_list
    if read_flag_span_list is not None:
        lad["read_flag_span_list"] = read_flag_span_list
    return lad, None


def source_tokens(text, inc=False):
    if inc:
        from .IA import IncAnalyzer

        analyzer = IncAnalyzer(text, C.FM_GLOBAL, {}, {}, sidecar=True)
        if not analyzer.cc():
            return None
        text = analyzer.t.rstrip("\0")
        source_map = analyzer.source_map
    else:
        from .CA import CharacterAnalizer

        analyzer = CharacterAnalizer(sidecar=True)
        text = analyzer.analize_file_1(text)
        if not isinstance(text, str):
            return None
        source_map = analyzer.source_map_1
    lad, error = la_analize(
        {"scn_text": text, "scn_source_map": source_map}, skip_invalid=inc
    )
    return None if error else lad
