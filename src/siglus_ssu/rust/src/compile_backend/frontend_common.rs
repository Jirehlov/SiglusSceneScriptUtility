#[derive(PartialEq)]
pub enum CaseMode {
    Lower,
    Upper,
}

#[derive(PartialEq)]
pub enum SingleQuoteMode {
    None,
    Char,
    String,
}

pub struct TextCommentOptions {
    pub case_mode: CaseMode,
    pub single_quote_mode: SingleQuoteMode,
    pub single_escape_chars: &'static str,
    pub double_escape_chars: &'static str,
    pub lowercase_double_quoted: bool,
    pub newline_single_message: &'static str,
    pub newline_double_message: &'static str,
    pub single_empty_message: &'static str,
    pub single_invalid_message: &'static str,
    pub unclosed_single_message: &'static str,
    pub unclosed_double_message: &'static str,
    pub unclosed_block_message: &'static str,
    pub allow_trailing_escape_eof: bool,
    pub normalize_line_endings: bool,
    pub with_map: bool,
}

impl Default for TextCommentOptions {
    fn default() -> Self {
        Self {
            case_mode: CaseMode::Lower,
            single_quote_mode: SingleQuoteMode::None,
            single_escape_chars: "",
            double_escape_chars: "",
            lowercase_double_quoted: false,
            newline_single_message: "",
            newline_double_message: "",
            single_empty_message: "",
            single_invalid_message: "",
            unclosed_single_message: "",
            unclosed_double_message: "",
            unclosed_block_message: "",
            allow_trailing_escape_eof: false,
            normalize_line_endings: false,
            with_map: false,
        }
    }
}

#[derive(Clone, Copy)]
pub struct SourcePoint {
    pub line: u32,
    pub column: u32,
    pub index: u32,
    pub source_id: u32,
    pub read_origin: u32,
}

#[derive(Clone, Default)]
pub struct SourceSpan {
    pub origin: u32,
    pub source_id: isize,
    pub line: usize,
    pub start_char: usize,
    pub end_char: usize,
}

impl SourceSpan {
    pub fn from_points<'a>(points: impl Iterator<Item = &'a Option<SourcePoint>>) -> Option<Self> {
        let mut points = points.flatten();
        let first = points.next()?;
        let mut left = first.column;
        let mut right = first.column;
        for point in points {
            if point.line != first.line || point.source_id != first.source_id {
                return None;
            }
            left = left.min(point.column);
            right = right.max(point.column);
        }
        Some(Self {
            origin: first.read_origin,
            source_id: first.source_id as isize,
            line: first.line as usize,
            start_char: left as usize,
            end_char: right as usize + 1,
        })
    }
}

#[derive(Default)]
pub struct LineMap {
    starts: Vec<(usize, usize)>,
}

impl LineMap {
    pub fn add(&mut self, line: usize, source_line: usize) {
        if self.starts.last().is_some_and(|start| start.0 == line) {
            self.starts.pop();
        }
        self.starts.push((line, source_line));
    }

    pub fn source_line(&self, line: usize) -> usize {
        let index = self.starts.partition_point(|start| start.0 <= line);
        let source_line = self.starts[..index]
            .last()
            .map_or(line, |(start, source)| source + line - start);
        self.starts
            .get(index)
            .map_or(source_line, |(_, next)| source_line.min(next - 1))
    }
}

pub struct TextCommentResult {
    pub text: String,
    pub source_map: Option<Vec<Option<SourcePoint>>>,
}

pub struct TextCommentError {
    pub line: usize,
    pub message: &'static str,
}

pub fn next_elseif_ifdef_state(state: i32, matched: bool) -> i32 {
    if state == 3 {
        return 3;
    }
    if state == 1 {
        return 3;
    }
    if matched { 1 } else { 2 }
}

pub fn next_else_ifdef_state(state: i32) -> i32 {
    if state == 3 {
        return 3;
    }
    if state == 1 {
        return 3;
    }
    1
}

pub fn scan_text_comments(
    text: &str,
    options: &TextCommentOptions,
) -> Result<TextCommentResult, TextCommentError> {
    let mut chars = text.chars().take_while(|ch| *ch != '\0').peekable();
    let mut out = String::with_capacity(text.len());
    let mut state = 0i32;
    let mut line = 1usize;
    let mut column = 0usize;
    let mut block_line = 1usize;
    if options.with_map && text.len() >= u32::MAX as usize {
        return Err(TextCommentError {
            line,
            message: "Source map too large.",
        });
    }
    let mut source_map = options
        .with_map
        .then(|| Vec::with_capacity(text.chars().count()));
    let mut i = 0usize;
    while let Some(mut ch) = chars.next() {
        if ch == '\r' && options.normalize_line_endings {
            if chars.peek() == Some(&'\n') {
                chars.next();
                i += 1;
                column += 1;
                ch = '\n';
            } else if !matches!(state, 1..=5) {
                ch = '\n';
            }
        }
        let mut out_ch = ch;
        let source_line = line;
        let source_column = column;
        if ch == '\n' {
            if options.single_quote_mode == SingleQuoteMode::String && matches!(state, 1 | 2) {
                return Err(TextCommentError {
                    line,
                    message: options.newline_single_message,
                });
            }
            if options.single_quote_mode == SingleQuoteMode::Char && matches!(state, 1..=3) {
                return Err(TextCommentError {
                    line,
                    message: options.newline_single_message,
                });
            }
            if matches!(state, 4 | 5) {
                return Err(TextCommentError {
                    line,
                    message: options.newline_double_message,
                });
            }
            if state == 6 {
                state = 0;
            }
            line += 1;
        } else if state == 1 {
            if options.single_quote_mode == SingleQuoteMode::String {
                if ch == '\'' {
                    state = 0;
                } else if ch == '\\' {
                    state = 2;
                }
            } else if ch == '\\' {
                state = 2;
            } else if ch == '\'' {
                return Err(TextCommentError {
                    line,
                    message: options.single_empty_message,
                });
            } else {
                state = 3;
            }
        } else if state == 2 {
            if options.single_escape_chars.contains(ch) {
                state = if options.single_quote_mode == SingleQuoteMode::String {
                    1
                } else {
                    3
                };
            } else {
                return Err(TextCommentError {
                    line,
                    message: "Invalid escape (\\). Use '\\\\' to write a backslash.",
                });
            }
        } else if state == 3 {
            if ch == '\'' {
                state = 0;
            } else {
                return Err(TextCommentError {
                    line,
                    message: options.single_invalid_message,
                });
            }
        } else if state == 4 {
            if ch == '\\' {
                state = 5;
            } else if ch == '"' {
                state = 0;
            } else if options.lowercase_double_quoted {
                out_ch = ch.to_ascii_lowercase();
            }
        } else if state == 5 {
            if options.double_escape_chars.contains(ch) {
                state = 4;
            } else {
                return Err(TextCommentError {
                    line,
                    message: "Invalid escape (\\). Use '\\\\' to write a backslash.",
                });
            }
        } else if state == 6 {
            i += 1;
            column += 1;
            continue;
        } else if state == 7 {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                state = 0;
                i += 2;
                column += 2;
                continue;
            }
            i += 1;
            column += 1;
            continue;
        } else if options.single_quote_mode != SingleQuoteMode::None && ch == '\'' {
            state = 1;
        } else if ch == '"' {
            state = 4;
        } else if ch == ';' {
            state = 6;
            i += 1;
            column += 1;
            continue;
        } else if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            state = 6;
            i += 2;
            column += 2;
            continue;
        } else if ch == '/' && chars.peek() == Some(&'*') {
            block_line = line;
            state = 7;
            i += 1;
            column += 1;
            continue;
        } else if options.case_mode == CaseMode::Lower {
            out_ch = ch.to_ascii_lowercase();
        } else if options.case_mode == CaseMode::Upper {
            out_ch = ch.to_ascii_uppercase();
        }
        if let Some(source_map) = source_map.as_mut() {
            source_map.push(Some(SourcePoint {
                line: source_line as u32,
                column: source_column as u32,
                index: i as u32,
                source_id: 0,
                read_origin: 0,
            }));
        }
        out.push(out_ch);
        i += 1;
        if ch == '\n' {
            column = 0;
        } else {
            column += 1;
        }
    }
    if options.single_quote_mode == SingleQuoteMode::String
        && (state == 1 || (state == 2 && !options.allow_trailing_escape_eof))
    {
        return Err(TextCommentError {
            line,
            message: options.unclosed_single_message,
        });
    }
    if options.single_quote_mode == SingleQuoteMode::Char && matches!(state, 1..=3) {
        return Err(TextCommentError {
            line,
            message: options.unclosed_single_message,
        });
    }
    if state == 4 || (state == 5 && !options.allow_trailing_escape_eof) {
        return Err(TextCommentError {
            line,
            message: options.unclosed_double_message,
        });
    }
    if state == 7 {
        return Err(TextCommentError {
            line: block_line,
            message: options.unclosed_block_message,
        });
    }
    Ok(TextCommentResult {
        text: out,
        source_map,
    })
}
