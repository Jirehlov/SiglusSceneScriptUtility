use super::ast::{AstNode, AstPayload, Parameter};
use super::bs::compile_root;
use super::ca::{CharacterAnalyzer, ReplaceUse, SceneExpansion};
use super::codes::RuntimeCodes;
use super::config::{extract_item, parse_compile_constants};
use super::form_table::FormTable;
use super::ia::{IaData, IaScratch, IncAnalyzer, IncSidecar};
use super::la::{Atom, LexResult, lex_scene_text};
use super::ma::{SemanticAnalyzer, SourceBinding, SourceBindingKind};
use super::sa::SyntaxAnalyzer;
use pyo3::exceptions::{PyOverflowError, PyRuntimeError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedStr;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList};
use std::collections::{BTreeMap, HashMap, HashSet};

struct LspDefinition<'a> {
    name: String,
    path: &'a PyBackedStr,
    line: usize,
    kind: String,
    symbol_id: String,
    atom_id: i32,
    detail: String,
    scope: String,
    signature: String,
    start_char: isize,
    end_char: isize,
}

struct LspSymbol<'a> {
    symbol_id: String,
    path: &'a PyBackedStr,
    kind: &'static str,
    semantic_type: &'static str,
    name: String,
    definition: bool,
    renamable: bool,
}

struct LspOccurrence {
    symbol: usize,
    line: usize,
    start_char: usize,
    end_char: usize,
}

#[derive(Default)]
struct Occurrences<'a> {
    symbols: Vec<LspSymbol<'a>>,
    positions: Vec<LspOccurrence>,
    unmapped: Vec<String>,
}

struct SourceToken<'a> {
    text: &'a str,
    line: usize,
    start_char: usize,
    end_char: usize,
    source_id: isize,
}

#[pyclass]
pub struct NativeLspProject {
    base_ia: IaData,
    mwnd: Option<i32>,
    source_files: Vec<(PyBackedStr, Vec<String>)>,
}

fn build_inc_project(mut data: IaData, inc_docs: &Bound<'_, PyList>) -> Result<IaData, String> {
    let mut scratch_list = Vec::new();
    for (source_id, item) in inc_docs.iter().enumerate() {
        let item = item.cast::<PyDict>().map_err(|error| error.to_string())?;
        let path: PyBackedStr = extract_item(item, "path").map_err(|error| error.to_string())?;
        let text: String = extract_item(item, "text").map_err(|error| error.to_string())?;
        let mut analyzer =
            IncAnalyzer::new_with_sidecar(&text, data.codes.forms.global.name.as_str(), Vec::new());
        analyzer.source_id = source_id + 1;
        let mut scratch = IaScratch::default();
        analyzer
            .step1(&mut data, &mut scratch)
            .map_err(|_| format!("{path}:{}: {}", analyzer.error_line, analyzer.error_str))?;
        scratch_list.push((path, scratch));
    }
    for (path, scratch) in scratch_list {
        let mut analyzer = IncAnalyzer::<true>::new("", data.codes.forms.global.name.as_str());
        analyzer
            .step2(&mut data, &scratch)
            .map_err(|_| format!("{path}:{}: {}", analyzer.error_line, analyzer.error_str))?;
    }
    Ok(data)
}

pub fn lsp_build_project(
    py: Python<'_>,
    config: Bound<'_, PyAny>,
) -> PyResult<Py<NativeLspProject>> {
    let dict = config.cast_into::<PyDict>()?;
    let constants = parse_compile_constants(&extract_item(&dict, "constants")?)?;
    let inc_docs = extract_item::<Bound<'_, PyList>>(&dict, "inc_docs")?;
    let codes = RuntimeCodes::from_constants(&constants).map_err(PyRuntimeError::new_err)?;
    let forms = FormTable::from_constants(&constants).map_err(PyRuntimeError::new_err)?;
    let base_ia =
        build_inc_project(IaData::new(forms, codes), &inc_docs).map_err(PyRuntimeError::new_err)?;
    let source_files = inc_docs
        .iter()
        .map(|item| {
            let item = item.cast::<PyDict>()?;
            let text: String = extract_item(item, "text")?;
            let lines = text.split('\n').map(str::to_owned).collect();
            Ok((extract_item(item, "path")?, lines))
        })
        .collect::<PyResult<Vec<_>>>()?;
    Py::new(
        py,
        NativeLspProject {
            base_ia,
            mwnd: constants
                .form_id_of(&extract_item::<String>(&dict, "mwnd")?)
                .ok(),
            source_files,
        },
    )
}

fn record_to_py<'py>(py: Python<'py>, record: &LspDefinition<'_>) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("name", &record.name)?;
    dict.set_item("path", record.path)?;
    dict.set_item("line", record.line)?;
    dict.set_item("kind", &record.kind)?;
    dict.set_item("symbol_id", &record.symbol_id)?;
    dict.set_item("detail", &record.detail)?;
    dict.set_item("scope", &record.scope)?;
    dict.set_item("signature", &record.signature)?;
    dict.set_item("start_char", record.start_char)?;
    dict.set_item("end_char", record.end_char)?;
    Ok(dict)
}

fn token_matches_text(line: Option<&str>, token: &SourceToken<'_>) -> bool {
    let Some(line) = line else {
        return false;
    };
    if token.start_char >= token.end_char || token.end_char > line.len() {
        return false;
    }
    let prefix = &line.as_bytes()[..token.end_char];
    if prefix.is_ascii() {
        return prefix[token.start_char..].eq_ignore_ascii_case(token.text.as_bytes());
    }
    let width = token.end_char - token.start_char;
    token.text.chars().count() == width
        && line
            .chars()
            .skip(token.start_char)
            .take(width)
            .map(|ch| ch.to_ascii_lowercase())
            .eq(token.text.chars().map(|ch| ch.to_ascii_lowercase()))
}

fn token_span_from_atom<'a>(
    lex: &LexResult,
    atom: &Atom,
    name: &'a str,
) -> Option<SourceToken<'a>> {
    let span = lex.atom_span_list.get(atom.id.max(0) as usize)?;
    if span.end_char <= span.start_char || span.line == 0 {
        return None;
    }
    Some(SourceToken {
        text: name,
        line: span.line - 1,
        start_char: span.start_char,
        end_char: span.end_char,
        source_id: span.source_id,
    })
}

fn binding_symbol_id(
    path_identity: &str,
    kind: SourceBindingKind,
    name: &str,
    codes: &RuntimeCodes,
) -> String {
    match kind {
        SourceBindingKind::Command => format!("cmd:{}", name.to_ascii_lowercase()),
        SourceBindingKind::LocalCommand => {
            format!("cmdlocal:{path_identity}:{}", name.to_ascii_lowercase())
        }
        SourceBindingKind::Property => format!("gprop:{}", name.to_ascii_lowercase()),
        SourceBindingKind::LocalProperty => {
            format!("lproplocal:{path_identity}:{}", name.to_ascii_lowercase())
        }
        SourceBindingKind::CallProperty(id) => format!("cproplocal:{path_identity}:{id}"),
        SourceBindingKind::Element(form, code) => {
            format!(
                "element:{}:{code}",
                codes.form_names[form as usize].to_ascii_lowercase()
            )
        }
    }
}

fn macro_symbol_id(kind: &str, name: &str) -> String {
    format!("macro:{kind}:{}", name.to_ascii_lowercase())
}

fn local_macro_symbol_id(kind: &str, path_identity: &str, name: &str) -> String {
    format!(
        "macrolocal:{kind}:{path_identity}:{}",
        name.to_ascii_lowercase()
    )
}

fn label_symbol_id(path_identity: &str, name: &str) -> String {
    format!("label:{path_identity}:{}", name.to_ascii_lowercase())
}

fn format_arg_list(args: &[Parameter<'_>]) -> String {
    if args.is_empty() {
        return "()".to_string();
    }
    let parts: Vec<String> = args
        .iter()
        .enumerate()
        .map(|(index, parameter)| {
            let name = parameter.name;
            let form = parameter.form.name.as_str();
            if name.is_empty() {
                format!("arg{index}: {form}")
            } else {
                format!("{name}: {form}")
            }
        })
        .collect();
    format!("({})", parts.join(", "))
}

fn label_name(lex: &LexResult, index: usize) -> String {
    lex.label_list
        .get(index)
        .map(|label| format!("#{}", label.name))
        .unwrap_or_else(|| "#".to_string())
}

type CallEvent = (usize, Option<usize>, (usize, usize));

fn collect_definitions_node<'a>(
    node: &AstNode<'_>,
    lex: &LexResult,
    path: &'a PyBackedStr,
    ia_data: &IaData,
    mode: ScanMode,
    origins: &[(usize, usize, usize)],
) -> (Vec<LspDefinition<'a>>, Vec<CallEvent>) {
    let scene_scope = ia_data.codes.forms.scene.name.as_str();
    let mut document_symbols = Vec::new();
    let mut call_events = Vec::new();
    let mut scope_event = |atom: usize, index: Option<usize>| {
        let Some(span) = lex.atom_span_list.get(atom) else {
            return;
        };
        let (line, start, end) = if span.origin == 0 {
            if span.source_id != 0 || span.line == 0 {
                return;
            }
            (span.line, span.start_char, span.end_char)
        } else if let Some(&range) = origins.get(span.origin as usize - 1) {
            range
        } else {
            return;
        };
        call_events.push((
            atom,
            index,
            (line - 1, if index.is_none() { start } else { end }),
        ));
    };
    let mut pending = vec![(node, "")];
    let mut children = Vec::new();
    while let Some((node, current_command)) = pending.pop() {
        let mut child_command = current_command;
        match &node.payload {
            AstPayload::Label { index }
            | AstPayload::ZLabel {
                label_index: index, ..
            } => {
                let is_z = matches!(node.payload, AstPayload::ZLabel { .. });
                document_symbols.push(LspDefinition {
                    name: label_name(lex, *index),
                    path,
                    line: node.line.max(1),
                    kind: if is_z { "z_label" } else { "label" }.to_owned(),
                    symbol_id: String::new(),
                    atom_id: node.first_atom_id.unwrap_or(-1),
                    detail: if is_z { "z label" } else { "normal label" }.to_owned(),
                    scope: String::new(),
                    signature: String::new(),
                    start_char: -1,
                    end_char: -1,
                });
            }
            AstPayload::DefCommand {
                header,
                command_id,
                parameters,
                ..
            } if mode == ScanMode::Document
                || (mode == ScanMode::Index && *command_id < ia_data.inc_command_cnt) =>
            {
                let super::ast::CommandHeader {
                    name,
                    name_atom,
                    form,
                    body_braces,
                } = header.as_ref();
                let signature = format!("{}{} -> {}", name, format_arg_list(parameters), form.name);
                let record = LspDefinition {
                    name: (*name).to_owned(),
                    path,
                    line: name_atom.line.max(1),
                    kind: "command".to_string(),
                    symbol_id: String::new(),
                    atom_id: name_atom.id,
                    detail: format!("command {signature}"),
                    scope: scene_scope.to_owned(),
                    signature,
                    start_char: -1,
                    end_char: -1,
                };
                document_symbols.push(record);
                if mode == ScanMode::Document {
                    let (open, close) = *body_braces;
                    scope_event(close, None);
                    for parameter in parameters {
                        scope_event(open, Some(document_symbols.len()));
                        let record = LspDefinition {
                            name: parameter.name.to_owned(),
                            path,
                            line: parameter.name_atom.line.max(1),
                            kind: "property".to_string(),
                            symbol_id: String::new(),
                            atom_id: parameter.name_atom.id,
                            detail: format!("property {}: {}", parameter.name, parameter.form.name),
                            scope: format!("command {name}"),
                            signature: String::new(),
                            start_char: -1,
                            end_char: -1,
                        };
                        document_symbols.push(record);
                    }
                }
                child_command = name;
            }
            AstPayload::DefProperty {
                name,
                name_atom,
                form,
                ..
            } if mode == ScanMode::Document => {
                if let Some(atom) = node.first_atom_id {
                    scope_event(atom as usize, Some(document_symbols.len()));
                }
                let scope = if current_command.is_empty() {
                    scene_scope.to_owned()
                } else {
                    format!("command {current_command}")
                };
                let record = LspDefinition {
                    name: (*name).to_owned(),
                    path,
                    line: name_atom.line.max(1),
                    kind: "property".to_string(),
                    symbol_id: String::new(),
                    atom_id: name_atom.id,
                    detail: format!("property {name}: {}", form.name),
                    scope,
                    signature: String::new(),
                    start_char: -1,
                    end_char: -1,
                };
                document_symbols.push(record);
            }
            _ => {}
        }
        node.payload
            .visit_statement_children(|child| children.push((child, child_command)));
        pending.extend(children.drain(..).rev());
    }
    (document_symbols, call_events)
}

struct SourceFiles<'p, 's> {
    scene: (&'p PyBackedStr, &'s [&'s str]),
    includes: &'p [(PyBackedStr, Vec<String>)],
}

impl<'p: 's, 's> SourceFiles<'p, 's> {
    fn get(&self, source_id: isize, line: usize) -> Option<(&'p PyBackedStr, Option<&'s str>)> {
        match source_id {
            0 => Some((self.scene.0, self.scene.1.get(line).copied())),
            id if id > 0 => self
                .includes
                .get(id as usize - 1)
                .map(|(path, lines)| (path, lines.get(line).map(String::as_str))),
            _ => None,
        }
    }
}

struct CollectOccurrencesInput<'a, 'p> {
    project: &'p NativeLspProject,
    lex: &'a LexResult,
    source_files: &'a SourceFiles<'p, 'a>,
    path_identity: &'a str,
    bindings: &'a [Option<SourceBinding>],
    replace_uses: &'a [ReplaceUse],
    inc_replace_uses: &'a [ReplaceUse],
    document_symbols: &'a [LspDefinition<'p>],
}

fn collect_occurrences<'p>(input: CollectOccurrencesInput<'_, 'p>) -> Occurrences<'p> {
    let mut out = Occurrences::default();
    let mut binding_indices = HashMap::new();
    let mut append = |token: Option<SourceToken<'_>>,
                      binding: Option<(i32, SourceBinding)>,
                      symbol_id: &dyn Fn() -> String,
                      kind: &'static str,
                      semantic_type: &'static str,
                      declaration: bool,
                      renamable: bool| {
        let Some(token) = token else {
            out.unmapped.push(symbol_id());
            return;
        };
        let Some((path, line)) = input.source_files.get(token.source_id, token.line) else {
            out.unmapped.push(symbol_id());
            return;
        };
        if !token_matches_text(line, &token) {
            out.unmapped.push(symbol_id());
            return;
        }
        let mut add_symbol = || {
            let index = out.symbols.len();
            out.symbols.push(LspSymbol {
                symbol_id: symbol_id(),
                path,
                kind,
                semantic_type,
                name: token.text.to_owned(),
                definition: declaration,
                renamable,
            });
            index
        };
        let symbol = match binding {
            Some(key) => *binding_indices
                .entry((token.source_id, key))
                .or_insert_with(add_symbol),
            None => add_symbol(),
        };
        out.positions.push(LspOccurrence {
            symbol,
            line: token.line,
            start_char: token.start_char,
            end_char: token.end_char,
        });
    };
    let codes = &input.project.base_ia.codes;
    let mut declaration_positions = None;
    for atom in &input.lex.atom_list {
        if atom.atom_type == codes.la.unknown
            && let Some(&Some(binding)) = input.bindings.get(atom.id as usize)
        {
            let (kind, declaration, parameter) = binding;
            let name = &input.lex.unknown_list[atom.opt as usize];
            let (category, semantic_type) = match kind {
                SourceBindingKind::Element(..) => ("property", "element"),
                SourceBindingKind::Command | SourceBindingKind::LocalCommand => {
                    ("command", "function")
                }
                _ if parameter => ("property", "parameter"),
                _ => ("property", "variable"),
            };
            append(
                token_span_from_atom(input.lex, atom, name),
                Some((atom.opt, binding)),
                &|| binding_symbol_id(input.path_identity, kind, name, codes),
                category,
                semantic_type,
                declaration,
                !matches!(kind, SourceBindingKind::Element(..)),
            );
        } else if atom.atom_type == codes.la.label || atom.atom_type == codes.la.z_label {
            let name = label_name(
                input.lex,
                if atom.atom_type == codes.la.z_label {
                    atom.subopt
                } else {
                    atom.opt
                }
                .max(0) as usize,
            );
            let token = token_span_from_atom(input.lex, atom, &name);
            let symbol_id = label_symbol_id(input.path_identity, &name);
            let declaration = token.as_ref().is_some_and(|token| {
                let positions = declaration_positions.get_or_insert_with(|| {
                    input
                        .document_symbols
                        .iter()
                        .map(|record| (record.symbol_id.as_str(), record.line, record.start_char))
                        .collect::<HashSet<_>>()
                });
                positions.contains(&(
                    symbol_id.as_str(),
                    token.line + 1,
                    token.start_char as isize,
                ))
            });
            append(
                token,
                None,
                &|| symbol_id.clone(),
                "label",
                "variable",
                declaration,
                false,
            );
        }
    }
    for item in input.inc_replace_uses.iter().chain(input.replace_uses) {
        let (symbol_id, category, semantic, renamable) = match &item.macro_declaration {
            Some((kind, 0)) => (
                local_macro_symbol_id(kind, input.path_identity, &item.name),
                "macro",
                "macro",
                false,
            ),
            Some((kind, _)) => (macro_symbol_id(kind, &item.name), "macro", "macro", true),
            None => {
                let (binding, category, semantic) =
                    if input.project.base_ia.find_command(&item.name).is_some() {
                        (SourceBindingKind::Command, "command", "function")
                    } else {
                        (SourceBindingKind::Property, "property", "variable")
                    };
                (
                    binding_symbol_id(input.path_identity, binding, &item.name, codes),
                    category,
                    semantic,
                    true,
                )
            }
        };
        append(
            Some(SourceToken {
                text: &item.name,
                line: item.line - 1,
                start_char: item.start_char,
                end_char: item.end_char,
                source_id: item.source_id,
            }),
            None,
            &|| symbol_id.clone(),
            category,
            semantic,
            false,
            renamable,
        );
    }
    for record in input.document_symbols {
        if record.scope != "scene-local"
            || record.start_char < 0
            || record.end_char <= record.start_char
        {
            continue;
        }
        let (kind, semantic_type, renamable) = match record.kind.as_str() {
            "command" => ("command", "function", true),
            "property" => ("property", "variable", true),
            "macro" | "define" | "replace" => ("macro", "macro", false),
            _ => continue,
        };
        out.positions.push(LspOccurrence {
            symbol: out.symbols.len(),
            line: record.line - 1,
            start_char: record.start_char as usize,
            end_char: record.end_char as usize,
        });
        out.symbols.push(LspSymbol {
            symbol_id: record.symbol_id.clone(),
            path: record.path,
            kind,
            semantic_type,
            name: record.name.clone(),
            definition: true,
            renamable,
        });
    }
    let key = |item: &LspOccurrence| {
        let symbol = &out.symbols[item.symbol];
        (
            symbol.path.as_str(),
            item.line,
            item.start_char,
            item.end_char,
            symbol.symbol_id.as_str(),
        )
    };
    out.positions.sort_by_key(key);
    let mut previous = [None, None];
    out.positions.retain(|item| {
        let symbol = &out.symbols[item.symbol];
        if symbol.definition && symbol.kind == "macro" {
            return true;
        }
        let marker = key(item);
        previous[symbol.definition as usize].replace(marker) != Some(marker)
    });
    out
}

fn add_inline_inc_definitions<'a>(
    document_symbols: &mut Vec<LspDefinition<'a>>,
    sidecar: &IncSidecar,
    codes: &RuntimeCodes,
    source_files: &SourceFiles<'a, '_>,
    path_identity: &str,
) {
    for decl in &sidecar.decls {
        let Some((path, _)) = source_files.get(decl.source_id, decl.line.saturating_sub(1)) else {
            continue;
        };
        if decl.name.is_empty() {
            continue;
        }
        document_symbols.push(LspDefinition {
            name: decl.name.clone(),
            path,
            line: decl.line.max(1),
            kind: decl.kind.clone(),
            symbol_id: if matches!(decl.kind.as_str(), "macro" | "define" | "replace") {
                local_macro_symbol_id(&decl.kind, path_identity, &decl.name)
            } else {
                binding_symbol_id(
                    path_identity,
                    if decl.kind == "command" {
                        SourceBindingKind::LocalCommand
                    } else {
                        SourceBindingKind::LocalProperty
                    },
                    &decl.name,
                    codes,
                )
            },
            atom_id: -1,
            detail: String::new(),
            scope: "scene-local".to_string(),
            signature: String::new(),
            start_char: decl.start_char as isize,
            end_char: decl.end_char as isize,
        });
    }
}

fn string_kinds(root: &AstNode<'_>, project: &NativeLspProject, count: usize) -> Vec<&'static str> {
    let codes = &project.base_ia.codes;
    let mut kinds = vec!["string"; count];
    let mut pending = vec![(root, None)];
    while let Some((node, inherited)) = pending.pop() {
        match &node.payload {
            AstPayload::Text { string_index } => kinds[*string_index] = "dialogue",
            AstPayload::Name { string_index } => kinds[*string_index] = "speakerName",
            AstPayload::Literal { atom } => {
                if atom.atom_type == codes.la.val_str
                    && let Some(kind) = inherited
                {
                    kinds[atom.opt as usize] = kind;
                }
            }
            AstPayload::ElementExpression { elements, .. } => {
                for element in elements {
                    let kind = inherited.or_else(|| {
                        if element.element_type != codes.element_type.command
                            || (element.element_code >> 24) == codes.elm.owner_user_cmd
                            || (element.parent_form != codes.forms.global.code
                                && Some(element.parent_form) != project.mwnd)
                        {
                            return None;
                        }
                        match element.name? {
                            "print" => Some("dialogue"),
                            "set_namae" => Some("speakerName"),
                            _ => None,
                        }
                    });
                    pending.extend(element.args.args.iter().map(|arg| (&arg.value, kind)));
                    if let Some(index) = &element.array_index {
                        pending.push((index, inherited));
                    }
                }
            }
            _ => node
                .payload
                .visit_children(|child| pending.push((child, inherited))),
        }
    }
    kinds
}

type DocumentToken = (String, usize, usize, usize, &'static str);
#[pyclass(frozen)]
struct NativeLspTokens {
    tokens: Vec<DocumentToken>,
}

#[pymethods]
impl NativeLspTokens {
    fn source_token_at(
        &self,
        line: usize,
        character: usize,
    ) -> Option<(&str, usize, usize, &'static str)> {
        let index = self.tokens.partition_point(|token| token.1 < line);
        let mut boundary = None;
        for (text, row, start, end, kind) in &self.tokens[index..] {
            if *row != line {
                break;
            }
            if matches!(*kind, "string" | "dialogue" | "speakerName") {
                continue;
            }
            let token = (text.as_str(), *start, *end, *kind);
            if *start <= character && character < *end {
                return Some(token);
            }
            if character == *end {
                boundary = Some(token);
            }
        }
        boundary
    }

    fn semantic_tokens(
        &self,
        py: Python<'_>,
        text: &str,
        encoding: &str,
        types: HashMap<String, usize>,
        styles: Vec<Option<(usize, usize)>>,
        positions: &[u8],
    ) -> Vec<usize> {
        py.detach(|| {
            let mut strings = Vec::new();
            let mut keywords = Vec::new();
            for &(_, line, start, end, kind) in &self.tokens {
                match kind {
                    "string" | "dialogue" | "speakerName" => strings.push((line, start, end, kind)),
                    "keyword" | "type" => keywords.push((line, start, end, kind)),
                    _ => {}
                }
            }
            strings.sort_unstable();
            keywords.sort_by_key(|&(line, start, ..)| (line, start));
            let mut selected = BTreeMap::new();
            let mut add = |line, start, end, style| {
                if start >= end {
                    return;
                }
                if let Some((&(prev_line, _), &(prev_end, _))) =
                    selected.range(..(line, end)).next_back()
                    && prev_line == line
                    && prev_end > start
                {
                    return;
                }
                selected.insert((line, start), (end, style));
            };
            for (line, start, end, kind) in strings {
                if let Some(&id) = types.get(kind) {
                    add(line, start, end, (id, 0));
                }
            }
            for record in positions.as_chunks::<{ size_of::<[u32; 4]>() }>().0 {
                let (fields, _) = record.as_chunks::<4>();
                let field = |index: usize| u32::from_le_bytes(fields[index]) as usize;
                if let Some(&Some(style)) = styles.get(field(0)) {
                    add(field(1), field(2), field(3), style);
                }
            }
            for (line, start, end, kind) in keywords {
                if let Some(&id) = types.get(kind) {
                    add(line, start, end, (id, 0));
                }
            }
            let lines = text.split('\n').collect::<Vec<_>>();
            let mut data = Vec::with_capacity(5 * selected.len());
            let mut prev_line = 0;
            let mut prev_start = 0;
            let mut prev_end = 0;
            let mut prev_units = 0;
            let mut chars = "".chars();
            for ((line, start), (end, (id, modifiers))) in selected {
                let delta = line - prev_line;
                if delta != 0 || prev_end == 0 {
                    chars = lines.get(line).copied().unwrap_or("").chars();
                    prev_end = 0;
                    prev_units = 0;
                }
                let mut advance = |count| {
                    chars
                        .by_ref()
                        .take(count)
                        .map(|ch| match encoding {
                            "utf-8" => ch.len_utf8(),
                            "utf-16" => ch.len_utf16(),
                            _ => 1,
                        })
                        .sum::<usize>()
                };
                let column = prev_units + advance(start - prev_end);
                let width = advance(end - start);
                if width == 0 {
                    continue;
                }
                let offset = if delta == 0 {
                    column - prev_start
                } else {
                    column
                };
                data.extend_from_slice(&[delta, offset, width, id, modifiers]);
                prev_line = line;
                prev_start = column;
                prev_end = end;
                prev_units = column + width;
            }
            data
        })
    }
}

type ReadFlagSpans = Vec<Vec<(usize, usize, usize)>>;
type AnalysisError = (&'static str, usize, String, Option<String>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Index,
    Rename,
    Document,
}

#[derive(Default)]
struct ScannedScene<'a> {
    error: Option<AnalysisError>,
    document_symbols: Vec<LspDefinition<'a>>,
    call_events: Vec<CallEvent>,
    occurrences: Occurrences<'a>,
    read_flag_ranges: Option<ReadFlagSpans>,
    tokens: Vec<DocumentToken>,
}

fn scan_document<'a>(
    project: &'a NativeLspProject,
    path: &'a PyBackedStr,
    path_identity: &str,
    text: &str,
    mode: ScanMode,
    read_flags: bool,
) -> Option<ScannedScene<'a>> {
    if text.len() >= u32::MAX as usize {
        return None;
    }
    let document = mode == ScanMode::Document;
    let read_flags = document && read_flags;
    let mut ia_data = project.base_ia.for_scene();
    let mut ca = CharacterAnalyzer::<false>::new_with_usage_tracking(
        read_flags || !ia_data.replace_tree.is_empty(),
    );
    let Ok(mut file1) = ca.analyze_file_1(text) else {
        return Some(ScannedScene {
            error: Some(("CA", ca.error_line.max(1), ca.error_str, None)),
            ..ScannedScene::default()
        });
    };
    if !ca.sidecar && (file1.text.len() != text.len() || file1.has_directives()) {
        ca.sidecar = true;
        file1 = ca.analyze_file_1(text).ok()?;
    }
    let file2 = ca
        .analyze_file_2_with_stats::<false>(file1, &ia_data)
        .ok()?;
    let mut scene_sidecar = IncSidecar::default();
    if !file2.inc_text.is_empty() {
        let mut analyzer = IncAnalyzer::new_with_sidecar(
            &file2.inc_text,
            ia_data.codes.forms.scene.name.as_str(),
            file2.inc_source_map,
        );
        let mut scratch = IaScratch::default();
        if analyzer.step1(&mut ia_data, &mut scratch).is_err() {
            return None;
        }
        if analyzer.step2(&mut ia_data, &scratch).is_err() {
            return None;
        }
        scene_sidecar = analyzer.sidecar_data;
    }
    scene_sidecar.replace_uses.extend(file2.condition_uses);
    ca.expansion_origins = document.then(Vec::new);
    let scene = if ia_data.replace_tree.is_empty() {
        SceneExpansion {
            text: file2.scene_text,
            source_map: file2.scene_source_map,
            replace_uses: Vec::new(),
        }
    } else {
        let expanded = ca
            .analyze_scene_line_with_map(
                &file2.scene_text,
                &file2.scene_source_map,
                &ia_data.replace_tree,
            )
            .ok()?;
        drop((file2.scene_text, file2.scene_source_map));
        expanded
    };
    let origins = ca.expansion_origins.take();
    let mut token_texts = Vec::new();
    let mut lex = match lex_scene_text::<true>(
        &scene.text,
        &ia_data.codes.la,
        std::mem::take(&mut ca.macro_ends),
        ca.sidecar.then_some(scene.source_map.as_slice()),
        origins.as_deref().filter(|_| read_flags),
        document.then_some(&mut token_texts),
    ) {
        Ok(lex) => lex,
        Err(error) if ia_data.replace_tree.is_empty() && file2.directives.is_empty() => {
            return Some(ScannedScene {
                error: Some(("LA", error.line, error.message, None)),
                ..ScannedScene::default()
            });
        }
        Err(_) => return None,
    };
    drop((scene.text, scene.source_map, ca));
    let codes = ia_data.codes.clone();
    let mut syntax = SyntaxAnalyzer::new(&lex, &lex.unknown_list, &codes);
    let parsed = syntax.analyze(&mut ia_data);
    if document && !syntax.warnings.is_empty() {
        return None;
    }
    let mut error = None;
    let mut bindings = Vec::new();
    let mut read_flag_atoms = None;
    let root = match parsed {
        Err(root) => {
            let last = syntax.last?;
            error = Some(("SA", last.atom.line.max(1), last.kind, None));
            *root
        }
        Ok(root) => {
            let mut semantic =
                SemanticAnalyzer::new(&mut ia_data, &mut lex.str_list, &project.base_ia.codes);
            semantic.bindings = Some(vec![None; lex.atom_list.len()]);
            match semantic.analyze(root) {
                Err(root) => {
                    let last = semantic.last?;
                    error = Some(("MA", last.line.max(1), last.kind, last.qname));
                    *root
                }
                Ok(root) => {
                    bindings = semantic.bindings.take().unwrap();
                    let call_property_names = semantic.call_property_names;
                    if mode != ScanMode::Index {
                        read_flag_atoms = read_flags.then(Vec::new);
                        compile_root(
                            &root,
                            &ia_data,
                            Vec::new(),
                            lex.label_list.len(),
                            &lex.expanded_lines,
                            call_property_names,
                            read_flag_atoms.as_mut(),
                        )
                        .ok()?;
                    }
                    root
                }
            }
        }
    };
    let (mut document_symbols, call_events) = collect_definitions_node(
        &root,
        &lex,
        path,
        &ia_data,
        mode,
        origins.as_deref().unwrap_or_default(),
    );
    let source_lines = text.split('\n').collect::<Vec<_>>();
    let source_files = SourceFiles {
        scene: (path, &source_lines),
        includes: &project.source_files,
    };
    add_inline_inc_definitions(
        &mut document_symbols,
        &scene_sidecar,
        &codes,
        &source_files,
        path_identity,
    );
    for record in &mut document_symbols {
        if let Some(atom) = lex.atom_list.get(record.atom_id as usize)
            && let Some(token) = token_span_from_atom(&lex, atom, &record.name)
            && let Some((source_path, source_line)) = source_files.get(token.source_id, token.line)
            && token_matches_text(source_line, &token)
        {
            record.path = source_path;
            record.line = token.line + 1;
            record.start_char = token.start_char as isize;
            record.end_char = token.end_char as isize;
        }
        if let Some(&Some((kind, _, _))) = bindings.get(record.atom_id as usize) {
            record.symbol_id = binding_symbol_id(path_identity, kind, &record.name, &codes);
        } else if matches!(record.kind.as_str(), "label" | "z_label") {
            record.symbol_id = label_symbol_id(path_identity, &record.name);
        }
    }
    let mut tokens = Vec::with_capacity(token_texts.len());
    if document {
        for (name, span) in file2.directives.into_iter().chain(scene_sidecar.directives) {
            if span.source_id != 0 || span.line == 0 {
                continue;
            }
            let token = SourceToken {
                text: name,
                line: span.line - 1,
                start_char: span.start_char,
                end_char: span.end_char,
                source_id: span.source_id,
            };
            if token_matches_text(source_lines.get(token.line).copied(), &token) {
                tokens.push((
                    name.to_owned(),
                    token.line,
                    token.start_char,
                    token.end_char,
                    "directive",
                ));
            }
        }
        let kinds = error
            .is_none()
            .then(|| string_kinds(&root, project, lex.str_list.len()));
        for (index, text) in token_texts {
            let atom = &lex.atom_list[index];
            let Some(token) = token_span_from_atom(&lex, atom, &text) else {
                continue;
            };
            if !token_matches_text(source_lines.get(token.line).copied(), &token) {
                continue;
            }
            let kind = if atom.atom_type == codes.la.val_str {
                let Some(kinds) = &kinds else {
                    continue;
                };
                kinds[atom.opt as usize]
            } else if atom.atom_type == codes.la.label || atom.atom_type == codes.la.z_label {
                "label"
            } else if atom.atom_type != codes.la.unknown {
                "keyword"
            } else if codes.form_names.binary_search(&text).is_ok() {
                "type"
            } else {
                "ident"
            };
            let span = &lex.atom_span_list[index];
            tokens.push((text, span.line - 1, span.start_char, span.end_char, kind));
        }
        tokens.sort_by_key(|token| token.1);
    }
    let occurrences = collect_occurrences(CollectOccurrencesInput {
        project,
        lex: &lex,
        source_files: &source_files,
        path_identity,
        bindings: &bindings,
        replace_uses: &scene.replace_uses,
        inc_replace_uses: &scene_sidecar.replace_uses,
        document_symbols: if error.is_some() {
            &[]
        } else {
            &document_symbols
        },
    });
    let read_flag_ranges = read_flag_atoms.map(|atoms| {
        let spans = lex.read_flag_span_list.as_ref().unwrap();
        atoms
            .into_iter()
            .map(|id| spans.get(id as usize).cloned().unwrap_or_default())
            .collect::<Vec<_>>()
    });
    Some(ScannedScene {
        error,
        document_symbols,
        call_events,
        occurrences,
        read_flag_ranges,
        tokens,
    })
}

type OccurrenceGroup<'a> = (
    &'a str,
    &'a PyBackedStr,
    &'static str,
    &'static str,
    &'a str,
    bool,
    bool,
);

fn pack_occurrences<'a>(
    occurrences: &'a Occurrences<'_>,
) -> Option<(Vec<OccurrenceGroup<'a>>, Vec<u8>)> {
    let mut group_indices = HashMap::new();
    let mut groups = Vec::new();
    let mut positions = Vec::with_capacity(occurrences.positions.len() * size_of::<[u32; 4]>());
    let mut indices = vec![None; occurrences.symbols.len()];
    for position in &occurrences.positions {
        let index = *indices[position.symbol].get_or_insert_with(|| {
            let item = &occurrences.symbols[position.symbol];
            let key = (
                item.symbol_id.as_str(),
                item.path.as_str(),
                item.kind,
                item.semantic_type,
                item.name.as_str(),
                item.definition,
                item.renamable,
            );
            *group_indices.entry(key).or_insert_with(|| {
                let index = groups.len();
                groups.push((
                    item.symbol_id.as_str(),
                    item.path,
                    item.kind,
                    item.semantic_type,
                    item.name.as_str(),
                    item.definition,
                    item.renamable,
                ));
                index
            })
        });
        positions.extend_from_slice(&u32::try_from(index).ok()?.to_le_bytes());
        for coordinate in [position.line, position.start_char, position.end_char] {
            positions.extend_from_slice(&i32::try_from(coordinate).ok()?.to_le_bytes());
        }
    }
    Some((groups, positions))
}

pub fn lsp_scan_document(
    py: Python<'_>,
    project: PyRef<'_, NativeLspProject>,
    path: &PyBackedStr,
    path_identity: &str,
    text: &str,
    mode: &str,
    read_flags: bool,
) -> PyResult<Option<Py<PyDict>>> {
    let project = &*project;
    let mode = match mode {
        "index" => ScanMode::Index,
        "rename" => ScanMode::Rename,
        "document" => ScanMode::Document,
        _ => return Ok(None),
    };
    let Some(scene) =
        py.detach(|| scan_document(project, path, path_identity, text, mode, read_flags))
    else {
        return Ok(None);
    };
    let out = PyDict::new(py);
    if let Some(error) = &scene.error {
        out.set_item("error", error)?;
    }
    if mode == ScanMode::Document {
        let records = PyList::empty(py);
        for record in &scene.document_symbols {
            records.append(record_to_py(py, record)?)?;
        }
        out.set_item("document_symbols", records)?;
        out.set_item("call_events", scene.call_events)?;
        out.set_item(
            "native_tokens",
            NativeLspTokens {
                tokens: scene.tokens,
            },
        )?;
        if let Some(read_flag_ranges) = scene.read_flag_ranges {
            out.set_item("read_flag_ranges", read_flag_ranges)?;
        }
    }
    let records = PyList::empty(py);
    if scene.error.is_none() {
        for record in &scene.document_symbols {
            if record.symbol_id.starts_with("cmd:") {
                records.append(record_to_py(py, record)?)?;
            }
        }
    }
    out.set_item("commands", records)?;
    let (groups, positions) = py
        .detach(|| pack_occurrences(&scene.occurrences))
        .ok_or_else(|| PyOverflowError::new_err("LSP occurrence positions out of range"))?;
    out.set_item("occurrences", (groups, PyBytes::new(py, &positions)))?;
    out.set_item("unmapped_bindings", scene.occurrences.unmapped)?;
    Ok(Some(out.unbind()))
}
