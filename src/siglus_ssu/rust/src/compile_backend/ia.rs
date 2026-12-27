use std::sync::Arc;

use super::ca::{
    MacroArgs, ReplaceKind, ReplaceTree, ReplaceUse, Replacement, ReplacementSource, SceneExpansion,
};
use super::codes::RuntimeCodes;
use super::form_table::{ArgInfo, ArgList, ElementInfo, FormTable, create_elm_code};
use super::frontend_common::{
    CaseMode, SingleQuoteMode, SourcePoint, SourceSpan, TextCommentOptions, next_else_ifdef_state,
    next_elseif_ifdef_state, scan_text_comments,
};
use std::collections::{HashMap, HashSet, VecDeque};

pub struct IncProperty {
    pub form: String,
    pub size: i32,
    pub name: String,
}

#[derive(Clone)]
pub struct CommandArg {
    pub id: i32,
    pub form: String,
    pub def_int: i32,
    pub def_exist: bool,
}

#[derive(Clone)]
pub struct IncCommand {
    pub id: i32,
    pub form: String,
    pub name: String,
    pub arg_list: Vec<CommandArg>,
    pub is_defined: bool,
}

#[derive(Clone, Default)]
pub struct CommandTable {
    pub entries: Vec<IncCommand>,
    indices: HashMap<String, usize>,
}

pub struct IaData {
    pub replace_tree: ReplaceTree,
    name_set: Arc<HashSet<String>>,
    global_name_set: Option<Arc<HashSet<String>>>,
    pub macro_defs: Arc<HashMap<String, &'static str>>,
    pub used_macros: HashSet<String>,
    global_macro_defs: Option<Arc<HashMap<String, &'static str>>>,
    pub property_cnt: i32,
    pub command_cnt: i32,
    pub inc_property_cnt: i32,
    pub inc_command_cnt: i32,
    pub property_list: Vec<Arc<IncProperty>>,
    pub commands: Arc<CommandTable>,
    global_commands: Option<Arc<CommandTable>>,
    pub form_table: FormTable,
    pub codes: Arc<RuntimeCodes>,
}

#[derive(Default)]
pub struct IaScratch {
    pub property_text: Vec<String>,
    pub property_lines: Vec<usize>,
    pub property_spans: Vec<SourceSpan>,
    pub property_source_maps: Vec<Vec<Option<SourcePoint>>>,
    pub command_text: Vec<String>,
    pub command_lines: Vec<usize>,
    pub command_spans: Vec<SourceSpan>,
    pub command_source_maps: Vec<Vec<Option<SourcePoint>>>,
}

pub struct IncDeclaration {
    pub source_id: isize,
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub start_char: usize,
    pub end_char: usize,
}

#[derive(Default)]
pub struct IncSidecar {
    pub directives: Vec<(&'static str, SourceSpan)>,
    pub decls: Vec<IncDeclaration>,
    pub replace_uses: Vec<ReplaceUse>,
}

pub struct IncAnalyzer<const TRACK_USAGE: bool = true> {
    text: VecDeque<char>,
    column_base: usize,
    pub parent_form: String,
    pub error_line: usize,
    pub error_str: String,
    ca: super::ca::CharacterAnalyzer<TRACK_USAGE>,
    sidecar: bool,
    pub source_id: usize,
    default_maps: Vec<Vec<Option<SourcePoint>>>,
    input_source_map: Vec<Option<SourcePoint>>,
    source_map: VecDeque<Option<SourcePoint>>,
    pub sidecar_data: IncSidecar,
    last_after_source_map: Vec<Option<SourcePoint>>,
}

impl IaData {
    pub fn new(form_table: FormTable, codes: Arc<RuntimeCodes>) -> Self {
        Self {
            replace_tree: ReplaceTree::default(),
            name_set: Arc::default(),
            global_name_set: None,
            macro_defs: Arc::default(),
            used_macros: HashSet::new(),
            global_macro_defs: None,
            property_cnt: 0,
            command_cnt: 0,
            inc_property_cnt: 0,
            inc_command_cnt: 0,
            property_list: Vec::new(),
            commands: Arc::default(),
            global_commands: None,
            form_table,
            codes,
        }
    }

    pub fn for_scene(&self) -> Self {
        Self {
            replace_tree: self.replace_tree.clone(),
            name_set: Arc::default(),
            global_name_set: Some(self.name_set.clone()),
            macro_defs: Arc::default(),
            used_macros: HashSet::new(),
            global_macro_defs: Some(self.macro_defs.clone()),
            property_cnt: self.property_cnt,
            command_cnt: self.command_cnt,
            inc_property_cnt: self.inc_property_cnt,
            inc_command_cnt: self.inc_command_cnt,
            property_list: Vec::new(),
            commands: Arc::default(),
            global_commands: Some(self.commands.clone()),
            form_table: self.form_table.clone(),
            codes: self.codes.clone(),
        }
    }

    pub fn add_command(&mut self, command: IncCommand) {
        let commands = Arc::make_mut(&mut self.commands);
        commands
            .indices
            .entry(command.name.clone())
            .or_insert(commands.entries.len());
        commands.entries.push(command);
    }

    pub fn find_command(&self, name: &str) -> Option<&IncCommand> {
        std::iter::once(self.commands.as_ref())
            .chain(self.global_commands.as_deref())
            .find_map(|table| table.indices.get(name).map(|&index| &table.entries[index]))
    }

    pub fn define_local_command(&mut self, id: i32) {
        let index = (id - self.inc_command_cnt) as usize;
        Arc::make_mut(&mut self.commands).entries[index].is_defined = true;
    }

    pub fn has_declared_name(&self, name: &str) -> bool {
        self.name_set.contains(name)
            || self
                .global_name_set
                .as_ref()
                .is_some_and(|names| names.contains(name))
    }

    pub fn add_declared_name(&mut self, name: String) {
        Arc::make_mut(&mut self.name_set).insert(name);
    }

    fn add_replacement<const TRACK_USAGE: bool>(&mut self, replacement: Replacement) {
        if TRACK_USAGE {
            Arc::make_mut(&mut self.macro_defs)
                .insert(replacement.name.clone(), replacement.decl_type);
        }
        self.replace_tree.add(replacement);
    }

    pub fn record_named_usage(&mut self, name: &str) {
        if !self.used_macros.contains(name)
            && (self.macro_defs.contains_key(name)
                || self
                    .global_macro_defs
                    .as_ref()
                    .is_some_and(|defs| defs.contains_key(name)))
        {
            self.used_macros.insert(name.to_owned());
        }
    }

    pub fn record_replacement_usage(&mut self, names: &HashSet<String>) {
        for name in names {
            self.record_named_usage(name);
        }
    }
}

impl IncAnalyzer {
    pub fn new_with_sidecar(
        text: &str,
        parent_form: impl Into<String>,
        source_map: Vec<Option<SourcePoint>>,
    ) -> Self {
        let mut analyzer = Self::new(text, parent_form);
        analyzer.sidecar = true;
        analyzer.input_source_map = source_map;
        analyzer
    }
}

impl<const TRACK_USAGE: bool> IncAnalyzer<TRACK_USAGE> {
    pub fn new(text: &str, parent_form: impl Into<String>) -> Self {
        Self {
            text: text.chars().collect(),
            column_base: 0,
            parent_form: parent_form.into(),
            error_line: 0,
            error_str: String::new(),
            ca: super::ca::CharacterAnalyzer::<TRACK_USAGE>::new_with_usage_tracking(false),
            sidecar: false,
            source_id: 0,
            default_maps: Vec::new(),
            input_source_map: Vec::new(),
            source_map: VecDeque::new(),
            sidecar_data: IncSidecar::default(),
            last_after_source_map: Vec::new(),
        }
    }

    fn err<T>(&mut self, line: usize, message: impl Into<String>) -> Result<T, ()> {
        if self.error_str.is_empty() {
            self.error_line = line;
            self.error_str = message.into();
        }
        Err(())
    }

    fn strip_comments(&mut self, codes: &RuntimeCodes) -> Result<(), ()> {
        let raw: String = self.text.iter().collect();
        let options = TextCommentOptions {
            case_mode: CaseMode::Lower,
            lowercase_double_quoted: codes.lowercase_inc_strings
                && self.parent_form == codes.forms.global.name.as_str(),
            single_quote_mode: SingleQuoteMode::String,
            single_escape_chars: "\"\\n",
            double_escape_chars: "\"\\n",
            newline_single_message: "Found newline inside single quotes.",
            newline_double_message: "Found newline inside double quotes.",
            unclosed_single_message: "Single quote is not closed.",
            unclosed_double_message: "Double quote is not closed.",
            unclosed_block_message: "Comment (/*) is not closed.",
            allow_trailing_escape_eof: true,
            with_map: self.sidecar,
            ..TextCommentOptions::default()
        };
        match scan_text_comments(&raw, &options) {
            Ok(result) => {
                self.text = result.text.chars().collect();
                self.column_base = 0;
                if self.sidecar {
                    let mut source_map = result.source_map.unwrap_or_default();
                    if !self.input_source_map.is_empty() {
                        source_map = source_map
                            .into_iter()
                            .map(|point| {
                                point.and_then(|point| {
                                    self.input_source_map
                                        .get(point.index as usize)
                                        .copied()
                                        .flatten()
                                })
                            })
                            .collect();
                    }
                    if self.input_source_map.is_empty() {
                        let source_id = u32::try_from(self.source_id).map_err(|_| ())?;
                        for point in source_map.iter_mut().flatten() {
                            point.source_id = source_id;
                        }
                    }
                    self.source_map = source_map.into();
                } else {
                    self.source_map.clear();
                }
                Ok(())
            }
            Err(err) => self.err(err.line, err.message),
        }
    }

    fn skip(&self, mut pos: usize, mut line: usize) -> (usize, usize, bool) {
        while pos < self.text.len() {
            match self.text[pos] {
                '\n' => {
                    pos += 1;
                    line += 1;
                }
                ' ' | '\t' => pos += 1,
                _ => return (pos, line, true),
            }
        }
        (pos, line, false)
    }

    fn match_directive(&mut self, pos: usize, needle: &'static str) -> bool {
        for (i, ch) in (pos..).zip(needle.chars()) {
            if self.text.get(i) != Some(&ch) {
                return false;
            }
        }
        if self.sidecar
            && self.source_id == 0
            && let Some(span) =
                SourceSpan::from_points(self.source_map.iter().skip(pos).take(needle.len()))
        {
            self.sidecar_data.directives.push((needle, span));
        }
        true
    }

    fn check_condition(&mut self, iad: &mut IaData, word: &str, start: usize, end: usize) -> bool {
        let matched = iad.has_declared_name(word);
        if matched
            && self.sidecar
            && self.source_id == 0
            && let Some(span) = SourceSpan::from_points(self.source_map.range(start..end))
        {
            self.sidecar_data.replace_uses.push(ReplaceUse::condition(
                &iad.replace_tree,
                word,
                span,
            ));
        }
        if TRACK_USAGE {
            iad.record_named_usage(word);
        }
        matched
    }

    fn word_ex(&self, pos: usize) -> Option<(usize, String)> {
        let ch = *self.text.get(pos)?;
        if !(ch == '_' || ch == '@' || ch.is_ascii_alphabetic() || super::ca::is_zen(ch)) {
            return None;
        }
        let start = pos;
        let mut i = pos + 1;
        while let Some(ch) = self.text.get(i).copied() {
            if ch == '_' || ch == '@' || ch.is_ascii_alphanumeric() || super::ca::is_zen(ch) {
                i += 1;
            } else {
                break;
            }
        }
        Some((i, self.text.range(start..i).collect()))
    }

    fn word(&self, pos: usize) -> Option<(usize, String)> {
        let ch = *self.text.get(pos)?;
        if !(ch == '_' || ch.is_ascii_alphabetic()) {
            return None;
        }
        let start = pos;
        let mut i = pos + 1;
        while let Some(ch) = self.text.get(i).copied() {
            if ch == '_' || ch.is_ascii_alphanumeric() {
                i += 1;
            } else {
                break;
            }
        }
        Some((i, self.text.range(start..i).collect()))
    }

    fn number(&self, mut pos: usize) -> Option<(usize, i32)> {
        if !self.text.get(pos)?.is_ascii_digit() {
            return None;
        }
        let mut value = 0i32;
        while let Some(ch) = self.text.get(pos).copied() {
            let Some(digit) = ch.to_digit(10) else {
                break;
            };
            value = value.wrapping_mul(10).wrapping_add(digit as i32);
            pos += 1;
        }
        Some((pos, value))
    }

    fn integer(&self, mut pos: usize) -> Option<(usize, i32)> {
        let sign = match self.text.get(pos) {
            Some('+') => {
                pos += 1;
                1
            }
            Some('-') => {
                pos += 1;
                -1
            }
            _ => 1,
        };
        let (pos, value) = self.number(pos)?;
        Some((pos, value.wrapping_mul(sign)))
    }

    fn skip_double_quoted(&self, mut pos: usize) -> Option<usize> {
        if self.text.get(pos) != Some(&'"') {
            return None;
        }
        pos += 1;
        loop {
            let ch = *self.text.get(pos)?;
            pos += 1;
            if ch == '"' {
                return Some(pos);
            }
            if ch == '\\' {
                self.text.get(pos)?;
                pos += 1;
            }
        }
    }

    fn parse_form(
        &mut self,
        pos: usize,
        error_line: usize,
        line: usize,
        iad: &IaData,
    ) -> Result<(String, usize, usize), ()> {
        let (i, line, _) = self.skip(pos, line);
        let Some((next, form)) = self.word(i) else {
            return self.err(error_line, "Invalid type.");
        };
        if iad.form_table.form_code_of(&form).is_none() {
            return self.err(error_line, "Invalid type.");
        }
        Ok((form, next, line))
    }

    fn property_name(&mut self, pos: usize, line: usize) -> Result<(String, usize, usize), ()> {
        let (mut i, line, ok) = self.skip(pos, line);
        if !ok {
            return self.err(line, "Property name is missing.");
        }
        let start = i;
        while i < self.text.len() && !" :\t\n".contains(self.text[i]) {
            i += 1;
        }
        if i == start {
            return self.err(line, "Property name is missing.");
        }
        Ok((self.text.range(start..i).collect(), i, line))
    }

    fn command_name(&mut self, pos: usize, line: usize) -> Result<(String, usize, usize), ()> {
        let (mut i, line, ok) = self.skip(pos, line);
        if !ok {
            return self.err(line, "Command name is missing.");
        }
        let start = i;
        while i < self.text.len() && !" (:\t\n".contains(self.text[i]) {
            i += 1;
        }
        if i == start {
            return self.err(line, "Command name is missing.");
        }
        Ok((self.text.range(start..i).collect(), i, line))
    }

    fn property_form(
        &mut self,
        pos: usize,
        line: usize,
        iad: &IaData,
    ) -> Result<(String, i32, usize, usize), ()> {
        let mut size = 0i32;
        let (mut i, mut line, _) = self.skip(pos, line);
        let form;
        if self.text.get(i) == Some(&':') {
            let colon_line = line;
            (form, i, line) = self.parse_form(i + 1, colon_line, line, iad)?;
            let skipped = self.skip(i, line);
            i = skipped.0;
            line = skipped.1;
            if self.text.get(i) == Some(&'[') {
                let bracket_line = line;
                let skipped = self.skip(i + 1, line);
                i = skipped.0;
                line = skipped.1;
                let Some((next, parsed_size)) = self.number(i) else {
                    return self.err(bracket_line, "Array index is not an integer.");
                };
                size = parsed_size;
                let skipped = self.skip(next, line);
                i = skipped.0;
                line = skipped.1;
                if self.text.get(i) != Some(&']') {
                    return self.err(bracket_line, "Array index is not closed with ].");
                }
                i += 1;
                if form != iad.codes.forms.intlist.name.as_str()
                    && form != iad.codes.forms.strlist.name.as_str()
                {
                    return self.err(bracket_line, "Only intlist or strlist can be arrays.");
                }
            }
        } else {
            form = iad.codes.forms.int.name.clone();
        }
        Ok((form, size, i, line))
    }

    fn declaration_form(
        &mut self,
        pos: usize,
        line: usize,
        iad: &IaData,
    ) -> Result<(String, usize, usize), ()> {
        let (i, line, _) = self.skip(pos, line);
        if self.text.get(i) == Some(&':') {
            return self.parse_form(i + 1, line, line, iad);
        }
        Ok((iad.codes.forms.int.name.clone(), i, line))
    }

    fn command_arg(
        &mut self,
        pos: usize,
        line: usize,
        iad: &IaData,
    ) -> Result<(CommandArg, usize, usize), ()> {
        let (form, mut i, mut line) = self.parse_form(pos, line, line, iad)?;
        let mut arg = CommandArg {
            id: 0,
            form,
            def_int: 0,
            def_exist: false,
        };
        let skipped = self.skip(i, line);
        i = skipped.0;
        line = skipped.1;
        if self.text.get(i) == Some(&'(') {
            let skipped = self.skip(i + 1, line);
            i = skipped.0;
            line = skipped.1;
            if arg.form == iad.codes.forms.int.name.as_str() {
                let Some((next, value)) = self.integer(i) else {
                    return self.err(line, "Invalid default argument for int type.");
                };
                i = next;
                arg.def_int = value;
                arg.def_exist = true;
            } else if arg.form == iad.codes.forms.str_.name.as_str() {
                let Some(next) = self.skip_double_quoted(i) else {
                    return self.err(line, "Invalid default argument for str type.");
                };
                i = next;
                arg.def_exist = true;
            }
            let skipped = self.skip(i, line);
            i = skipped.0;
            line = skipped.1;
            if self.text.get(i) != Some(&')') {
                return self.err(line, "Default argument is not closed with ).");
            }
            i += 1;
        }
        Ok((arg, i, line))
    }

    fn command_arg_list(
        &mut self,
        pos: usize,
        line: usize,
        iad: &IaData,
    ) -> Result<(Vec<CommandArg>, usize, usize), ()> {
        let original = (pos, line);
        let (mut i, mut line, ok) = self.skip(pos, line);
        if !ok || self.text.get(i) != Some(&'(') {
            return Ok((Vec::new(), original.0, original.1));
        }
        i += 1;
        let mut args = Vec::new();
        let mut has_default = false;
        loop {
            let (mut arg, next, next_line) = self.command_arg(i, line, iad).map_err(|_| {
                if self.error_str.is_empty() {
                    self.error_line = line;
                    self.error_str = "Failed to parse argument in list.".to_string();
                }
            })?;
            arg.id = args.len() as i32;
            i = next;
            line = next_line;
            if has_default && !arg.def_exist {
                return self.err(
                    line,
                    format!("Argument {} requires a default value.", args.len() + 1),
                );
            }
            has_default |= arg.def_exist;
            args.push(arg);
            let skipped = self.skip(i, line);
            i = skipped.0;
            line = skipped.1;
            if !skipped.2 {
                return self.err(line, "Argument list '(' is not closed.");
            }
            if self.text.get(i) != Some(&',') {
                break;
            }
            i += 1;
        }
        let skipped = self.skip(i, line);
        i = skipped.0;
        line = skipped.1;
        if !skipped.2 || self.text.get(i) != Some(&')') {
            return self.err(line, "Argument list '(' is not closed.");
        }
        Ok((args, i + 1, line))
    }

    fn name_until(
        &mut self,
        pos: usize,
        line: usize,
        stopset: &[char],
    ) -> Result<(String, usize, usize, usize, usize), ()> {
        let (mut i, line, ok) = self.skip(pos, line);
        if !ok {
            return self.err(line, "name missing");
        }
        let start = i;
        while i < self.text.len() && !stopset.contains(&self.text[i]) {
            i += 1;
        }
        if i == start {
            return self.err(line, "name missing");
        }
        Ok((self.text.range(start..i).collect(), i, line, start, i))
    }

    fn column(&self, offset: usize) -> usize {
        self.text
            .range(..offset)
            .rev()
            .position(|ch| *ch == '\n')
            .unwrap_or(self.column_base + offset)
    }

    fn span_from_offsets(&self, start: usize, end: usize, line: usize) -> SourceSpan {
        if self.sidecar
            && end > start
            && let Some(span) =
                SourceSpan::from_points(self.source_map.iter().skip(start).take(end - start))
        {
            return span;
        }
        let column = self.column(start);
        SourceSpan {
            origin: 0,
            source_id: -1,
            line,
            start_char: column,
            end_char: column + end - start,
        }
    }

    fn record_decl(&mut self, kind: &str, name: &str, line: usize, start: usize, end: usize) {
        if !self.sidecar {
            return;
        }
        let span = self.span_from_offsets(start, end, line);
        self.sidecar_data.decls.push(IncDeclaration {
            source_id: span.source_id,
            kind: kind.to_string(),
            name: name.to_string(),
            line: span.line,
            start_char: span.start_char,
            end_char: span.end_char,
        });
    }

    fn take_replacement_source(&mut self, kind: &str) -> Option<Arc<ReplacementSource>> {
        if !self.sidecar {
            return None;
        }
        Some(Arc::new(ReplacementSource {
            map: std::mem::take(&mut self.last_after_source_map),
            defaults: if kind == "macro" {
                std::mem::take(&mut self.default_maps)
            } else {
                Vec::new()
            },
            declaration: Some((kind.to_string(), self.source_id)),
        }))
    }

    fn decl_type(&mut self, pos: usize, line: usize) -> Result<(&'static str, usize, usize), ()> {
        let (i, line, ok) = self.skip(pos, line);
        if !ok {
            return self.err(line, "Invalid declaration. For labels, change '#' to '##'.");
        }
        for (prefix, kind) in [
            ("#replace", "replace"),
            ("#define_s", "define_s"),
            ("#define", "define"),
            ("#macro", "macro"),
            ("#property", "property"),
            ("#command", "command"),
            ("#expand", "expand"),
        ] {
            if self.match_directive(i, prefix) {
                return Ok((kind, i + prefix.len(), line));
            }
        }
        self.err(line, "Invalid declaration. For labels, change '#' to '##'.")
    }

    fn after(
        &mut self,
        mut pos: usize,
        mut line: usize,
        iad: &mut IaData,
    ) -> Result<(String, usize, usize), ()> {
        self.last_after_source_map.clear();
        let (i, line2, ok) = self.skip(pos, line);
        pos = i;
        line = line2;
        if !ok {
            return Ok((String::new(), pos, line));
        }
        let mut out = String::new();
        let mut out_source_map = Vec::new();
        let mut ifs = [0i32; 16];
        let mut depth = 0usize;
        let source_at = |source_map: &VecDeque<Option<SourcePoint>>, pos: usize| {
            source_map.get(pos).copied().flatten()
        };
        while pos < self.text.len() {
            if self.text[pos] == '#' && self.text.get(pos + 1) == Some(&'#') {
                if !matches!(ifs[depth], 2 | 3) {
                    out.push('#');
                    if self.sidecar {
                        out_source_map.push(source_at(&self.source_map, pos));
                    }
                }
                pos += 2;
                continue;
            }
            if self.match_directive(pos, "#ifdef") {
                pos += 6;
                let (next, line2, ok) = self.skip(pos, line);
                if !ok {
                    return self.err(line2, "Missing word after #ifdef.");
                }
                let Some((after_word, word)) = self.word_ex(next) else {
                    return self.err(line2, "Missing word after #ifdef.");
                };
                depth += 1;
                if depth >= ifs.len() {
                    return self.err(line2, "if depth overflow");
                }
                let matched = self.check_condition(iad, &word, next, after_word);
                ifs[depth] = if matched { 1 } else { 2 };
                pos = after_word;
                line = line2;
                continue;
            }
            if self.match_directive(pos, "#elseifdef") {
                pos += 10;
                if ifs[depth] <= 0 {
                    return self.err(line, "#elseifdef does not have a matching #if.");
                }
                let (next, line2, ok) = self.skip(pos, line);
                if !ok {
                    return self.err(line2, "Missing word after #elseifdef.");
                }
                let Some((after_word, word)) = self.word_ex(next) else {
                    return self.err(line2, "Missing word after #elseifdef.");
                };
                let matched = self.check_condition(iad, &word, next, after_word);
                ifs[depth] = next_elseif_ifdef_state(ifs[depth], matched);
                pos = after_word;
                line = line2;
                continue;
            }
            if self.match_directive(pos, "#else") {
                pos += 5;
                if ifs[depth] <= 0 {
                    return self.err(line, "#else does not have a matching #if.");
                }
                ifs[depth] = next_else_ifdef_state(ifs[depth]);
                continue;
            }
            if self.match_directive(pos, "#endif") {
                pos += 6;
                if ifs[depth] <= 0 {
                    return self.err(line, "#endif does not have a matching #if.");
                }
                depth = depth.saturating_sub(1);
                continue;
            }
            let ch = self.text[pos];
            if ch == '\n' {
                out.push(' ');
                if self.sidecar {
                    out_source_map.push(source_at(&self.source_map, pos));
                }
                line += 1;
                pos += 1;
                continue;
            }
            if matches!(ifs[depth], 2 | 3) {
                pos += 1;
                continue;
            }
            if ch == '#' {
                break;
            }
            out.push(ch);
            if self.sidecar {
                out_source_map.push(source_at(&self.source_map, pos));
            }
            pos += 1;
        }
        let trimmed_len = out.trim_end_matches([' ', '\t']).len();
        if trimmed_len == 0 {
            out_source_map.clear();
        } else {
            out_source_map.truncate(out_source_map.len().saturating_sub(out.len() - trimmed_len));
            out.truncate(trimmed_len);
        }
        self.last_after_source_map = out_source_map;
        Ok((out, pos, line))
    }

    fn prop_cmd_text(
        &mut self,
        pos: usize,
        line: usize,
        stopset: &[char],
    ) -> (String, usize, usize, usize, SourceSpan) {
        self.last_after_source_map.clear();
        let (i, mut line2, ok) = self.skip(pos, line);
        if !ok {
            return (String::new(), i, line2, line, SourceSpan::default());
        }
        let name_line = line2;
        let mut j = i;
        while j < self.text.len() && self.text[j] != '#' {
            if self.text[j] == '\n' {
                line2 += 1;
            }
            j += 1;
        }
        let span = if self.sidecar {
            let mut name_end = i;
            while name_end < self.text.len() && !stopset.contains(&self.text[name_end]) {
                name_end += 1;
            }
            self.last_after_source_map = self.source_map.range(i..j).copied().collect();
            self.span_from_offsets(i, name_end, name_line)
        } else {
            SourceSpan::default()
        };
        (self.text.range(i..j).collect(), j, line2, name_line, span)
    }

    fn macro_arg_list(
        &mut self,
        mut pos: usize,
        mut line: usize,
    ) -> Result<(MacroArgs, usize, usize), ()> {
        let mut args = MacroArgs::default();
        self.default_maps.clear();
        let (i, line2, ok) = self.skip(pos, line);
        pos = i;
        line = line2;
        if !ok {
            return self.err(line, "Failed to parse argument in list.");
        }
        if self.text.get(pos) != Some(&'(') {
            return Ok((args, pos, line));
        }
        pos += 1;
        loop {
            let (i, line2, ok) = self.skip(pos, line);
            pos = i;
            line = line2;
            if !ok {
                return self.err(line, "Argument list '(' is not closed.");
            }
            let start = pos;
            while pos < self.text.len() && !" \t\n,()\"'".contains(self.text[pos]) {
                pos += 1;
            }
            if pos == start {
                return self.err(line, "Could not find argument name in list.");
            }
            let reversed_name = self
                .text
                .range(start..pos)
                .rev()
                .copied()
                .collect::<Vec<_>>();
            let (i, line2, ok) = self.skip(pos, line);
            pos = i;
            line = line2;
            if !ok {
                return self.err(line, "Could not find closing ')' for argument list.");
            }
            let mut default_value = None;
            let mut default_map = Vec::new();
            if self.text.get(pos) == Some(&'(') {
                pos += 1;
                let default_start = pos;
                loop {
                    if pos >= self.text.len() || matches!(self.text[pos], '\t' | '\n') {
                        return self.err(
                            line,
                            "Invalid character found while parsing default argument value.",
                        );
                    }
                    if self.text[pos] == ')' {
                        default_value = Some(self.text.range(default_start..pos).collect());
                        if self.sidecar {
                            default_map =
                                self.source_map.range(default_start..pos).copied().collect();
                        }
                        pos += 1;
                        break;
                    }
                    pos += 1;
                }
            }
            if self.sidecar {
                self.default_maps.push(default_map);
            }
            args.push(&reversed_name, default_value);
            let (i, line2, ok) = self.skip(pos, line);
            pos = i;
            line = line2;
            if !ok {
                return self.err(line, "Argument list '(' is not closed.");
            }
            if self.text.get(pos) != Some(&',') {
                break;
            }
            pos += 1;
        }
        let (i, line2, ok) = self.skip(pos, line);
        pos = i;
        line = line2;
        if !ok || self.text.get(pos) != Some(&')') {
            return self.err(line, "Argument list '(' is not closed.");
        }
        Ok((args, pos + 1, line))
    }

    fn declare(
        &mut self,
        pos: usize,
        line: usize,
        iad: &mut IaData,
        scratch: &mut IaScratch,
    ) -> Result<(usize, usize), ()> {
        let declaration_start = pos;
        let (kind, mut i, mut line) = self.decl_type(pos, line)?;
        if matches!(kind, "replace" | "define" | "define_s") {
            let stopset: &[char] = if kind == "define_s" {
                &['\t', '\n']
            } else {
                &['\t', ' ', '\n']
            };
            let (name, next, line2, name_start, name_end) = self.name_until(i, line, stopset)?;
            i = next;
            line = line2;
            let (after, next, line2) = self.after(i, line, iad)?;
            if iad.has_declared_name(&name) {
                return self.err(line, format!("{name} is declared twice."));
            }
            iad.add_declared_name(name.clone());
            let record_kind = if kind == "replace" {
                "replace"
            } else {
                "define"
            };
            self.record_decl(record_kind, &name, line, name_start, name_end);
            iad.add_replacement::<TRACK_USAGE>(Replacement {
                kind: if kind == "replace" {
                    ReplaceKind::Replace
                } else {
                    ReplaceKind::Define
                },
                name,
                after,
                args: MacroArgs::default(),
                decl_type: if TRACK_USAGE { kind } else { "" },
                source: self.take_replacement_source(record_kind),
            });
            return Ok((next, line2));
        }
        if kind == "macro" {
            let (name, next, line2, name_start, name_end) =
                self.name_until(i, line, &[' ', '\t', '\n', '('])?;
            i = next;
            line = line2;
            let name_line = line;
            let (args, next, line2) = self.macro_arg_list(i, line)?;
            i = next;
            line = line2;
            let (after, next, line2) = self.after(i, line, iad)?;
            if !name.starts_with('@') {
                return self.err(name_line, "#macro name must start with '@'.");
            }
            if iad.has_declared_name(&name) {
                return self.err(name_line, format!("{name} is declared twice."));
            }
            iad.add_declared_name(name.clone());
            self.record_decl("macro", &name, line, name_start, name_end);
            iad.add_replacement::<TRACK_USAGE>(Replacement {
                kind: ReplaceKind::Macro,
                name,
                after,
                args,
                decl_type: if TRACK_USAGE { "macro" } else { "" },
                source: self.take_replacement_source("macro"),
            });
            return Ok((next, line2));
        }
        if kind == "property" {
            let (text, next, line2, name_line, span) =
                self.prop_cmd_text(i, line, &[' ', ':', '\t', '\n']);
            scratch.property_text.push(text);
            scratch.property_lines.push(name_line);
            if self.sidecar {
                scratch.property_spans.push(span);
                scratch
                    .property_source_maps
                    .push(std::mem::take(&mut self.last_after_source_map));
            }
            return Ok((next, line2));
        }
        if kind == "command" {
            let (text, next, line2, name_line, span) =
                self.prop_cmd_text(i, line, &[' ', '(', ':', '\t', '\n']);
            scratch.command_text.push(text);
            scratch.command_lines.push(name_line);
            if self.sidecar {
                scratch.command_spans.push(span);
                scratch
                    .command_source_maps
                    .push(std::mem::take(&mut self.last_after_source_map));
            }
            return Ok((next, line2));
        }
        let (after, next, line2) = self.after(i, line, iad)?;
        let source_map = std::mem::take(&mut self.last_after_source_map);
        let expanded = self.expand(&after, iad, &source_map, line)?;
        if self.sidecar {
            self.column_base = self.column(declaration_start);
            drop(self.source_map.drain(..next));
            for point in expanded.source_map.into_iter().rev() {
                self.source_map.push_front(point);
            }
        }
        drop(self.text.drain(..next));
        for ch in expanded.text.chars().rev() {
            self.text.push_front(ch);
        }
        Ok((0, line2))
    }

    fn expand(
        &mut self,
        text: &str,
        iad: &mut IaData,
        source_map: &[Option<SourcePoint>],
        line: usize,
    ) -> Result<SceneExpansion, ()> {
        let ca = &mut self.ca;
        if TRACK_USAGE {
            ca.used_replacements.clear();
        }
        let mut expanded = if self.sidecar {
            ca.analyze_scene_line_with_map(text, source_map, &iad.replace_tree)
        } else {
            ca.analyze_line(text, &iad.replace_tree)
                .map(|text| SceneExpansion {
                    text,
                    source_map: Vec::new(),
                    replace_uses: Vec::new(),
                })
        }
        .map_err(|_| {
            self.error_line = line;
            self.error_str = ca.error_str.clone();
        })?;
        if TRACK_USAGE {
            iad.record_replacement_usage(&ca.used_replacements);
        }
        self.sidecar_data
            .replace_uses
            .append(&mut expanded.replace_uses);
        Ok(expanded)
    }

    pub fn step1(&mut self, iad: &mut IaData, scratch: &mut IaScratch) -> Result<(), ()> {
        self.strip_comments(&iad.codes)?;
        let mut pos = 0usize;
        let mut line = 1usize;
        let mut loop_count = 0usize;
        let mut rest_min = self.text.len();
        loop {
            let (i, line2, ok) = self.skip(pos, line);
            if !ok {
                break;
            }
            let (next, next_line) = self.declare(i, line2, iad, scratch)?;
            pos = next;
            line = next_line;
            let rest = self.text.len().saturating_sub(pos);
            if rest >= rest_min {
                loop_count += 1;
                if loop_count > 10_000 {
                    return self.err(
                        line,
                        "Include expansion exceeded 10000 consecutive declarations without a new minimum remaining-text length; check for cyclic #expand directives.",
                    );
                }
            } else {
                rest_min = rest;
                loop_count = 0;
            }
        }
        Ok(())
    }

    pub fn step2(&mut self, iad: &mut IaData, scratch: &IaScratch) -> Result<(), ()> {
        let is_global = self.parent_form == iad.codes.forms.global.name.as_str();
        let allow_empty_property = is_global && iad.codes.allow_empty_global_property;
        for (index, (raw, source_line)) in scratch
            .property_text
            .iter()
            .zip(scratch.property_lines.iter().copied())
            .enumerate()
        {
            let source_map = scratch
                .property_source_maps
                .get(index)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let expanded = self.expand(raw, iad, source_map, source_line)?;
            self.text = expanded.text.chars().collect();
            let empty_property = allow_empty_property && raw.is_empty();
            let (name, pos, line) = if empty_property {
                ("\0".to_owned(), 0, source_line)
            } else {
                self.property_name(0, source_line)?
            };
            let (form, size, _pos, _line) = self.property_form(pos, line, iad)?;
            if iad.has_declared_name(&name) {
                return self.err(source_line, format!("{name} is declared twice."));
            }
            if form == iad.codes.forms.void.name.as_str() {
                return self.err(source_line, "Property of type void cannot be declared.");
            }
            iad.add_declared_name(name.clone());
            let id = iad.property_cnt;
            iad.property_cnt += 1;
            iad.property_list.push(Arc::new(IncProperty {
                form: form.clone(),
                size,
                name: name.clone(),
            }));
            if is_global {
                iad.inc_property_cnt += 1;
            }
            if empty_property {
                continue;
            }
            add_user_property_to_form_table(
                &mut iad.form_table,
                &self.parent_form,
                name.clone(),
                &form,
                create_elm_code(iad.codes.elm.owner_user_prop, 0, id),
            );
            if self.sidecar {
                let span = scratch
                    .property_spans
                    .get(index)
                    .cloned()
                    .unwrap_or_default();
                self.sidecar_data.decls.push(IncDeclaration {
                    source_id: span.source_id,
                    kind: "property".to_string(),
                    name,
                    line: if span.line == 0 {
                        source_line
                    } else {
                        span.line
                    },
                    start_char: span.start_char,
                    end_char: span.end_char,
                });
            }
        }
        for (index, (raw, source_line)) in scratch
            .command_text
            .iter()
            .zip(scratch.command_lines.iter().copied())
            .enumerate()
        {
            let source_map = scratch
                .command_source_maps
                .get(index)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let expanded = self.expand(raw, iad, source_map, source_line)?;
            self.text = expanded.text.chars().collect();
            let (name, pos, line) = self.command_name(0, source_line)?;
            let (args, pos, line) = self.command_arg_list(pos, line, iad)?;
            let (form, _pos, _line) = self.declaration_form(pos, line, iad)?;
            if iad.has_declared_name(&name) {
                return self.err(source_line, format!("{name} is declared twice."));
            }
            iad.add_declared_name(name.clone());
            let id = iad.command_cnt;
            iad.command_cnt += 1;
            let arg_info: Vec<ArgInfo> = args
                .iter()
                .map(|arg| ArgInfo {
                    id: arg.id,
                    name: String::new(),
                    form: iad
                        .form_table
                        .form_code_of(&arg.form)
                        .unwrap_or(iad.codes.forms.void.code),
                    def_int: arg.def_int,
                    def_exist: arg.def_exist,
                    preserve_int_reference: false,
                })
                .collect();
            iad.add_command(IncCommand {
                id,
                form: form.clone(),
                name: name.clone(),
                arg_list: args,
                is_defined: false,
            });
            iad.form_table.add(
                &self.parent_form,
                ElementInfo {
                    kind: super::form_table::ElementKind::Command,
                    code: create_elm_code(iad.codes.elm.owner_user_cmd, 0, id),
                    name: name.clone(),
                    form: iad.form_table.form_code_of(&form),
                    arg_lists: vec![(0, ArgList { arg_list: arg_info })],
                    named_args: None,
                    origin: "inc".to_string(),
                },
            );
            if self.parent_form == iad.codes.forms.global.name.as_str() {
                iad.inc_command_cnt += 1;
            }
            if self.sidecar {
                let span = scratch
                    .command_spans
                    .get(index)
                    .cloned()
                    .unwrap_or_default();
                self.sidecar_data.decls.push(IncDeclaration {
                    source_id: span.source_id,
                    kind: "command".to_string(),
                    name,
                    line: if span.line == 0 {
                        source_line
                    } else {
                        span.line
                    },
                    start_char: span.start_char,
                    end_char: span.end_char,
                });
            }
        }
        Ok(())
    }
}

pub fn add_user_property_to_form_table(
    form_table: &mut FormTable,
    parent_form: &str,
    name: String,
    form: &str,
    code: i32,
) {
    form_table.add(
        parent_form,
        ElementInfo {
            kind: super::form_table::ElementKind::Property,
            code,
            name,
            form: form_table.form_code_of(form),
            arg_lists: Vec::new(),
            named_args: None,
            origin: "inc".to_string(),
        },
    );
}
