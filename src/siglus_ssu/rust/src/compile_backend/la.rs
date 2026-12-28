use super::ca::{MacroEnd, is_zen};
use super::codes::LexCodes;
use super::frontend_common::{SourcePoint, SourceSpan};
use std::collections::HashMap;

fn symbol_at(chars: &[char], pos: usize, codes: &LexCodes) -> Option<(i32, usize)> {
    Some(match chars[pos] {
        '>' => match chars.get(pos + 1) {
            Some('>') => match chars.get(pos + 2) {
                Some('>') => {
                    if chars.get(pos + 3) == Some(&'=') {
                        (codes.sr3_assign, 4)
                    } else {
                        (codes.sr3, 3)
                    }
                }
                Some('=') => (codes.sr_assign, 3),
                _ => (codes.sr, 2),
            },
            Some('=') => (codes.greater_equal, 2),
            _ => (codes.greater, 1),
        },
        '<' => match chars.get(pos + 1) {
            Some('<') => {
                if chars.get(pos + 2) == Some(&'=') {
                    (codes.sl_assign, 3)
                } else {
                    (codes.sl, 2)
                }
            }
            Some('=') => (codes.less_equal, 2),
            _ => (codes.less, 1),
        },
        '&' => match chars.get(pos + 1) {
            Some('=') => (codes.and_assign, 2),
            Some('&') => (codes.logical_and, 2),
            _ => (codes.and, 1),
        },
        '|' => match chars.get(pos + 1) {
            Some('=') => (codes.or_assign, 2),
            Some('|') => (codes.logical_or, 2),
            _ => (codes.or, 1),
        },
        '+' | '-' | '*' | '/' | '%' | '^' | '=' => {
            let assignment = chars.get(pos + 1) == Some(&'=');
            let kind = match (chars[pos], assignment) {
                ('+', true) => codes.plus_assign,
                ('+', false) => codes.plus,
                ('-', true) => codes.minus_assign,
                ('-', false) => codes.minus,
                ('*', true) => codes.multiple_assign,
                ('*', false) => codes.multiple,
                ('/', true) => codes.divide_assign,
                ('/', false) => codes.divide,
                ('%', true) => codes.percent_assign,
                ('%', false) => codes.percent,
                ('^', true) => codes.hat_assign,
                ('^', false) => codes.hat,
                ('=', true) => codes.equal,
                ('=', false) => codes.assign,
                _ => unreachable!(),
            };
            (kind, 1 + usize::from(assignment))
        }
        '!' if chars.get(pos + 1) == Some(&'=') => (codes.not_equal, 2),
        '~' => (codes.tilde, 1),
        '.' => (codes.dot, 1),
        ',' => (codes.comma, 1),
        ':' => (codes.colon, 1),
        '(' => (codes.open_paren, 1),
        ')' => (codes.close_paren, 1),
        '[' => (codes.open_bracket, 1),
        ']' => (codes.close_bracket, 1),
        '{' => (codes.open_brace, 1),
        '}' => (codes.close_brace, 1),
        _ => return None,
    })
}

#[derive(Debug, Clone)]
pub struct Atom {
    pub id: i32,
    pub line: usize,
    pub atom_type: i32,
    pub opt: i32,
    pub subopt: i32,
}

pub struct LabelDef {
    pub name: String,
    pub line: usize,
}

pub struct LexResult {
    pub atom_list: Vec<Atom>,
    pub expanded_lines: Vec<usize>,
    pub str_list: Vec<String>,
    pub label_list: Vec<LabelDef>,
    pub unknown_list: Vec<String>,
    pub atom_span_list: Vec<SourceSpan>,
    pub read_flag_span_list: Option<Vec<Vec<(usize, usize, usize)>>>,
}

pub struct LexError {
    pub line: usize,
    pub message: String,
}

fn to_i32(value: i64) -> i32 {
    value as u32 as i32
}

fn keyword_type(word: &str, codes: &LexCodes) -> Option<i32> {
    Some(match word {
        "command" => codes.command,
        "property" => codes.property,
        "goto" => codes.goto,
        "gosub" => codes.gosub,
        "gosubstr" => codes.gosubstr,
        "return" => codes.return_,
        "if" => codes.if_,
        "elseif" => codes.elseif,
        "else" => codes.else_,
        "for" => codes.for_,
        "while" => codes.while_,
        "continue" => codes.continue_,
        "break" => codes.break_,
        "switch" => codes.switch,
        "case" => codes.case,
        "default" => codes.default,
        _ => return None,
    })
}

fn line_starts(text: &[char]) -> Vec<usize> {
    let mut out = vec![0usize];
    for (index, ch) in text.iter().enumerate() {
        if *ch == '\n' {
            out.push(index + 1);
        }
    }
    out
}

fn fallback_span(starts: &[usize], start: usize, end: usize, line: usize) -> SourceSpan {
    let line_index = line.saturating_sub(1).min(starts.len().saturating_sub(1));
    let line_start = starts.get(line_index).copied().unwrap_or(0);
    SourceSpan {
        origin: 0,
        line: line_index + 1,
        start_char: start.saturating_sub(line_start),
        end_char: end.saturating_sub(line_start),
        source_id: 0,
    }
}

fn token_span(
    starts: &[usize],
    source_map: Option<&[Option<SourcePoint>]>,
    start: usize,
    end: usize,
    line: usize,
) -> SourceSpan {
    if let Some(source_map) = source_map
        && let Some(span) = SourceSpan::from_points(
            source_map
                .iter()
                .skip(start)
                .take(end.saturating_sub(start)),
        )
    {
        return span;
    }
    let mut span = fallback_span(starts, start, end, line);
    if source_map.is_some_and(|map| !map.is_empty()) {
        span.source_id = -1;
    }
    span
}

fn read_flag_spans(
    source_map: Option<&[Option<SourcePoint>]>,
    origins: &[(usize, usize, usize)],
    start: usize,
    end: usize,
) -> Vec<(usize, usize, usize)> {
    let mut ranges = source_map
        .unwrap_or_default()
        .iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .flatten()
        .filter_map(|point| {
            let (line, left, right) = if point.read_origin != 0 {
                *origins.get(point.read_origin as usize - 1)?
            } else if point.source_id == 0 {
                (
                    point.line as usize,
                    point.column as usize,
                    point.column as usize + 1,
                )
            } else {
                return None;
            };
            (line != 0).then_some((line.saturating_sub(1), left, right))
        })
        .collect::<Vec<_>>();
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize, usize)> = Vec::new();
    for (line, left, right) in ranges {
        if let Some(last) = merged.last_mut()
            && last.0 == line
            && left <= last.2
        {
            last.2 = last.2.max(right);
        } else {
            merged.push((line, left, right));
        }
    }
    merged
}

pub fn lex_scene_text<const WITH_SPANS: bool>(
    text: &str,
    codes: &LexCodes,
    mut macro_ends: Vec<MacroEnd>,
    source_map: Option<&[Option<SourcePoint>]>,
    read_origins: Option<&[(usize, usize, usize)]>,
    mut token_texts: Option<&mut Vec<(usize, String)>>,
) -> Result<LexResult, LexError> {
    let mut chars = Vec::with_capacity(text.chars().count() + 1);
    let mut start = 0;
    for end in &mut macro_ends {
        chars.extend(text[start..end.offset].chars());
        start = end.offset;
        end.offset = chars.len();
    }
    chars.extend(text[start..].chars());
    let original_len = chars.len();
    let starts = if WITH_SPANS {
        line_starts(&chars)
    } else {
        Vec::new()
    };
    chars.push('\0');
    let mut cur_line = 1usize;
    let mut quoted_lines = 0usize;
    let capacity = (original_len / 4).min(1 << 17);
    let mut atom_list = Vec::with_capacity(capacity);
    let mut mapped = !macro_ends.is_empty();
    let mut expanded_lines = Vec::with_capacity(if mapped { capacity } else { 0 });
    let mut ends = macro_ends.into_iter().peekable();
    let mut delta = 0;
    let mut source_line = |pos, line: usize| {
        while let Some(end) = ends.next_if(|end| end.offset <= pos) {
            delta = end.line_delta;
        }
        let source = line.saturating_add_signed(delta);
        ends.peek()
            .map_or(source, |end| source.min(end.source_line))
    };
    let mut str_list = Vec::new();
    let mut label_list = Vec::new();
    let mut label_map: HashMap<String, i32> = HashMap::new();
    let mut unknown_list = Vec::new();
    let mut unknown_names = HashMap::new();
    let mut word = String::new();
    let mut atom_span_list = Vec::with_capacity(if WITH_SPANS { capacity } else { 0 });
    let mut read_flag_span_list = read_origins.map(|_| Vec::new());
    let mut i = 0usize;

    while chars[i] != '\0' {
        loop {
            let ch = chars[i];
            if ch == '\0' {
                break;
            } else if ch == '\n' {
                cur_line += 1;
                i += 1;
            } else if ch == ' ' || ch == '\t' {
                i += 1;
            } else {
                break;
            }
        }
        if chars[i] == '\0' {
            break;
        }
        let mut opt = 0;
        let mut subopt = 0;
        let token_start = i;
        let line = source_line(i, cur_line + quoted_lines);
        let ch = chars[i];
        let atom_type = if ch == '【' {
            i += 1;
            codes.open_sumi
        } else if ch == '】' {
            i += 1;
            codes.close_sumi
        } else if is_zen(ch) {
            let start = i;
            while is_zen(chars[i]) && chars[i] != '【' && chars[i] != '】' {
                i += 1;
            }
            str_list.push(chars[start..i].iter().collect());
            opt = (str_list.len() - 1) as i32;
            codes.val_str
        } else if ch == '_' || ch == '$' || ch == '@' || ch.is_ascii_lowercase() {
            let start = i;
            while chars[i].is_ascii_lowercase()
                || chars[i].is_ascii_digit()
                || matches!(chars[i], '_' | '$' | '@')
            {
                i += 1;
            }
            word.clear();
            word.extend(&chars[start..i]);
            if let Some(kind) = keyword_type(&word, codes) {
                kind
            } else {
                opt = match unknown_names.get(word.as_str()) {
                    Some(index) => *index,
                    None => {
                        let index = unknown_list.len() as i32;
                        unknown_names.insert(word.clone(), index);
                        unknown_list.push(word.clone());
                        index
                    }
                };
                codes.unknown
            }
        } else if ch.is_ascii_digit() {
            let mut value = 0i64;
            if ch == '0' && chars.get(i + 1) == Some(&'b') {
                i += 2;
                while matches!(chars.get(i), Some('0' | '1')) {
                    value = to_i32(value * 2 + i64::from(chars[i] as u8 - b'0')) as i64;
                    i += 1;
                }
            } else if ch == '0' && chars.get(i + 1) == Some(&'x') {
                i += 2;
                while matches!(chars.get(i), Some('0'..='9' | 'a'..='f')) {
                    let digit = if chars[i].is_ascii_digit() {
                        i64::from(chars[i] as u8 - b'0')
                    } else {
                        i64::from(chars[i] as u8 - b'a' + 10)
                    };
                    value = to_i32(value * 16 + digit) as i64;
                    i += 1;
                }
            } else {
                while matches!(chars.get(i), Some('0'..='9')) {
                    value = to_i32(value * 10 + i64::from(chars[i] as u8 - b'0')) as i64;
                    i += 1;
                }
            }
            opt = to_i32(value);
            codes.val_int
        } else if ch == '\'' {
            let len = if chars[i + 1] == '\\' { 2 } else { 1 };
            if chars[i + len] == '\0' || chars[i + len + 1] != '\'' {
                return Err(LexError {
                    line,
                    message: "Unclosed single quote.".to_owned(),
                });
            }
            opt = to_i32(chars[i + len] as i64);
            i += 2 + len;
            codes.val_int
        } else if ch == '"' {
            i += 1;
            let mut value = String::new();
            while chars[i] != '"' {
                let mut part = chars[i];
                if part == '\\' {
                    i += 1;
                    part = if chars[i] == 'n' { '\n' } else { chars[i] };
                }
                if part == '\0' {
                    return Err(LexError {
                        line,
                        message: "Unclosed double quote.".to_owned(),
                    });
                }
                value.push(part);
                i += 1;
            }
            str_list.push(value);
            opt = (str_list.len() - 1) as i32;
            i += 1;
            codes.val_str
        } else if ch == '#' {
            i += 1;
            let start = i;
            while chars[i] == '_' || chars[i].is_ascii_lowercase() || chars[i].is_ascii_digit() {
                i += 1;
            }
            let name: String = chars[start..i].iter().collect();
            let (min_digits, max_digits) = codes.z_label_digits;
            let z_index = name
                .strip_prefix('z')
                .filter(|digits| (min_digits..=max_digits).contains(&digits.len()))
                .and_then(|digits| digits.parse::<usize>().ok())
                .filter(|index| *index < codes.z_label_count);
            let idx = *label_map.entry(name).or_insert_with_key(|key| {
                let idx = label_list.len() as i32;
                label_list.push(LabelDef {
                    name: if WITH_SPANS {
                        key.clone()
                    } else {
                        String::new()
                    },
                    line,
                });
                idx
            });
            if let Some(index) = z_index {
                opt = index as i32;
                subopt = idx;
                codes.z_label
            } else {
                opt = idx;
                codes.label
            }
        } else {
            let Some((kind, len)) = symbol_at(&chars, i, codes) else {
                return Err(LexError {
                    line,
                    message: format!("Invalid character: '{ch}'"),
                });
            };
            i += len;
            kind
        };
        if matches!(ch, '\'' | '"') {
            let lines = chars[token_start..i]
                .iter()
                .filter(|part| **part == '\n')
                .count();
            if lines > 0 && !mapped {
                expanded_lines.extend(atom_list.iter().map(|atom: &Atom| atom.line));
                mapped = true;
            }
            quoted_lines += lines;
        }
        if mapped {
            expanded_lines.push(cur_line);
        }
        atom_list.push(Atom {
            id: atom_list.len() as i32,
            line,
            atom_type,
            opt,
            subopt,
        });
        if WITH_SPANS {
            let span = token_span(&starts, source_map, token_start, i, cur_line);
            if let Some(texts) = &mut token_texts
                && span.source_id == 0
                && (atom_type == codes.val_str
                    || ch.is_ascii_lowercase()
                    || matches!(ch, '_' | '$' | '@' | '#'))
            {
                texts.push((atom_list.len() - 1, chars[token_start..i].iter().collect()));
            }
            atom_span_list.push(span);
        }
        if let Some(spans) = read_flag_span_list.as_mut() {
            spans.push(read_flag_spans(
                source_map,
                read_origins.unwrap(),
                token_start,
                i,
            ));
        }
    }
    if mapped {
        expanded_lines.push(cur_line);
    }
    atom_list.push(Atom {
        id: atom_list.len() as i32,
        line: source_line(i, cur_line + quoted_lines),
        atom_type: codes.eof,
        opt: 0,
        subopt: 0,
    });
    if WITH_SPANS {
        atom_span_list.push(fallback_span(&starts, original_len, original_len, cur_line));
    }
    str_list.push("dummy".to_string());
    Ok(LexResult {
        atom_list,
        expanded_lines,
        str_list,
        label_list,
        unknown_list,
        atom_span_list,
        read_flag_span_list,
    })
}
