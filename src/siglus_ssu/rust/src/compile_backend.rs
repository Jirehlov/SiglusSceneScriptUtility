use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict, PyList};
use std::collections::HashMap;
use std::sync::Arc;

mod ast;
mod bs;
mod ca;
mod codes;
mod config;
mod form_table;
mod frontend_common;
mod ia;
mod la;
mod lsp_scan;
mod ma;
mod pack;
mod project;
mod sa;
mod scene_dat;
mod source_angou;

pub(crate) use ca::is_zen as decompiler_is_zen;
pub(crate) use ia::IaData;
pub use lsp_scan::{NativeLspProject, lsp_build_project, lsp_scan_document};
pub use project::read_compile_sources;

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

thread_local! {
    static CALL_DEPTH: Cell<usize> = const { Cell::new(0) };
}

trait Job {
    fn poll(&mut self, context: &mut Context<'_>) -> Poll<()>;
}

struct FutureJob<F: Future> {
    future: Pin<Box<F>>,
    output: Rc<std::cell::RefCell<Option<F::Output>>>,
}

impl<F: Future> Job for FutureJob<F> {
    fn poll(&mut self, context: &mut Context<'_>) -> Poll<()> {
        match self.future.as_mut().poll(context) {
            Poll::Ready(output) => {
                *self.output.borrow_mut() = Some(output);
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Executor<'a> {
    pending: Rc<std::cell::RefCell<Vec<Box<dyn Job + 'a>>>>,
}

pub(crate) enum StepResult<T> {
    Ready(Option<T>),
    Pending(Rc<std::cell::RefCell<Option<T>>>),
}

impl<T: Unpin> Future for StepResult<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<T> {
        let output = match self.get_mut() {
            Self::Ready(value) => value.take(),
            Self::Pending(value) => value.borrow_mut().take(),
        };
        output.map_or(Poll::Pending, Poll::Ready)
    }
}

impl<'a> Executor<'a> {
    pub(crate) fn new() -> Self {
        Self {
            pending: Rc::new(std::cell::RefCell::new(Vec::new())),
        }
    }

    pub(crate) fn call<F>(&self, future: F) -> StepResult<F::Output>
    where
        F: Future + 'a,
        F::Output: Unpin + 'a,
    {
        let depth = CALL_DEPTH.with(Cell::get);
        if depth < 8 {
            struct Depth(usize);
            impl Drop for Depth {
                fn drop(&mut self) {
                    CALL_DEPTH.with(|depth| depth.set(self.0));
                }
            }
            CALL_DEPTH.with(|value| value.set(depth + 1));
            let _depth = Depth(depth);
            return StepResult::Ready(Some(self.clone().run(future)));
        }
        let output = Rc::new(std::cell::RefCell::new(None));
        self.pending.borrow_mut().push(Box::new(FutureJob {
            future: Box::pin(future),
            output: output.clone(),
        }));
        StepResult::Pending(output)
    }

    pub(crate) fn run<F>(self, future: F) -> F::Output
    where
        F: Future + 'a,
        F::Output: Unpin + 'a,
    {
        struct Pending<'a>(Rc<std::cell::RefCell<Vec<Box<dyn Job + 'a>>>>);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().clear();
            }
        }
        let mut result = std::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        if let Poll::Ready(output) = result.as_mut().poll(&mut context) {
            return output;
        }
        let _pending = Pending(self.pending.clone());
        let mut tasks: Vec<Box<dyn Job + 'a>> = Vec::new();
        loop {
            tasks.append(&mut self.pending.borrow_mut());
            let mut task = tasks.pop().expect("analysis task");
            if task.poll(&mut context).is_pending() {
                tasks.push(task);
            } else if tasks.is_empty()
                && let Poll::Ready(output) = result.as_mut().poll(&mut context)
            {
                return output;
            }
        }
    }
}

pub(crate) struct DecompileStringPool {
    pub(crate) strings: Vec<String>,
    pub(crate) carrier: Option<(usize, usize)>,
}

pub(crate) struct SourceFrontend {
    form_table: form_table::FormTable,
    codes: Arc<codes::RuntimeCodes>,
}

impl SourceFrontend {
    pub(crate) fn new(constants: Bound<'_, PyAny>) -> PyResult<Self> {
        let constants = config::parse_compile_constants(&constants)?;
        let codes = codes::RuntimeCodes::from_constants(&constants)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let form_table = form_table::FormTable::from_constants(&constants)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        Ok(Self { form_table, codes })
    }

    pub(crate) fn label_spans(&self, text: &str, references: bool) -> Vec<(usize, usize, String)> {
        if !text.contains("#l") {
            return Vec::new();
        }
        if references {
            if !text.contains("goto") && !text.contains("gosub") && !text.contains("return") {
                return Vec::new();
            }
            if let Some(reference) = decompile_goto_reference(text) {
                return vec![reference];
            }
        }
        let Ok(lex) =
            la::lex_scene_text::<true>(text, &self.codes.la, Vec::new(), None, None, None)
        else {
            return Vec::new();
        };
        let chars: Vec<char> = text.chars().collect();
        let mut starts = vec![0];
        starts.extend(
            chars
                .iter()
                .enumerate()
                .filter_map(|(index, ch)| (*ch == '\n').then_some(index + 1)),
        );
        let codes = &self.codes.la;
        let gosubs = [codes.gosub, codes.gosubstr];
        let jumps = [codes.goto, codes.gosub, codes.gosubstr];
        let mut matches = Vec::new();
        let mut parentheses = Vec::new();
        let mut previous = None;
        let mut after_arguments = false;
        for (index, atom) in lex.atom_list.iter().enumerate() {
            let token = atom.atom_type;
            let prev = previous.replace(token);
            let follows_arguments = std::mem::take(&mut after_arguments);
            if token == codes.open_paren {
                parentheses.push(prev.is_some_and(|token| gosubs.contains(&token)));
            } else if token == codes.close_paren {
                after_arguments = parentheses.pop().unwrap_or(false);
            }
            if token != codes.label {
                continue;
            }
            let returned = prev == Some(codes.open_paren)
                && index >= 2
                && lex.atom_list[index - 2].atom_type == codes.return_;
            let is_reference =
                follows_arguments || prev.is_some_and(|token| jumps.contains(&token)) || returned;
            if is_reference != references {
                continue;
            }
            let Some(span) = lex.atom_span_list.get(index) else {
                continue;
            };
            let Some(base) = span.line.checked_sub(1).and_then(|line| starts.get(line)) else {
                continue;
            };
            let start = base + span.start_char;
            let end = base + span.end_char;
            let Some(slice) = chars.get(start..end) else {
                continue;
            };
            let label: String = slice.iter().collect();
            if label.starts_with("#l") && label[2..].bytes().all(|byte| byte.is_ascii_digit()) {
                matches.push((start, end, label));
            }
        }
        matches
    }

    pub(crate) fn declarations<'a>(
        &self,
        texts: impl IntoIterator<Item = &'a str>,
    ) -> Result<IaData, String> {
        let mut data = IaData::new(self.form_table.clone(), self.codes.clone());
        let mut includes = Vec::new();
        for text in texts {
            let mut analyzer =
                ia::IncAnalyzer::<false>::new(text, self.codes.forms.global.name.as_str());
            let mut scratch = ia::IaScratch::default();
            analyzer
                .step1(&mut data, &mut scratch)
                .map_err(|_| analyzer.error_str.clone())?;
            includes.push((analyzer, scratch));
        }
        for (mut analyzer, scratch) in includes {
            analyzer
                .step2(&mut data, &scratch)
                .map_err(|_| analyzer.error_str.clone())?;
        }
        data.inc_property_cnt = data.property_cnt;
        data.inc_command_cnt = data.command_cnt;
        Ok(data)
    }

    pub(crate) fn string_pool(
        &self,
        declarations: &IaData,
        text: &str,
        command_carrier: bool,
    ) -> Result<DecompileStringPool, String> {
        analyze_scene::<true, _>(declarations, text, |scene| {
            let mut carrier = None;
            if command_carrier {
                let mut in_command = false;
                for atom in scene.atoms {
                    if atom.atom_type == self.codes.la.command {
                        in_command = true;
                    } else if in_command && atom.atom_type == self.codes.la.open_bracket {
                        carrier = Some(atom.id);
                    } else if in_command && atom.atom_type == self.codes.la.open_brace {
                        break;
                    }
                }
            } else {
                let mut pending = vec![scene.root];
                while let Some(node) = pending.pop() {
                    if let ast::AstPayload::ElementExpression { elements, .. } = &node.payload {
                        for element in elements {
                            if element.element_type == self.codes.element_type.property
                                && let Some(atom) = &element.name_atom
                                && carrier.is_none_or(|id| atom.id < id)
                            {
                                carrier = Some(atom.id);
                            }
                        }
                    }
                    node.payload.visit_children(|child| pending.push(child));
                }
            }
            DecompileStringPool {
                strings: scene.strings,
                carrier: carrier.and_then(|id| {
                    let span = scene.spans.get(id as usize)?;
                    Some((span.line, span.end_char))
                }),
            }
        })
    }
}

struct AnalyzedScene<'a, 'src> {
    root: &'a ast::AstNode<'src>,
    declarations: &'a IaData,
    strings: Vec<String>,
    atoms: &'a [la::Atom],
    spans: &'a [frontend_common::SourceSpan],
    unknowns: &'src [String],
    label_count: usize,
    expanded_lines: &'a [usize],
    call_property_names: Vec<String>,
}

impl AnalyzedScene<'_, '_> {
    fn build_dat(
        self,
        layout: &scene_dat::ScnHeaderLayout<'_>,
        string_xor_multiplier: u16,
    ) -> Result<Vec<u8>, String> {
        let mut scene = bs::compile_root(
            self.root,
            self.declarations,
            self.strings,
            self.label_count,
            self.expanded_lines,
            self.call_property_names,
            None,
        )
        .map_err(|error| format!("{} at line {}", error.code, error.line))?
        .scene;
        scene.str_sort_index = (0..scene.str_list.len()).collect();
        scene_dat::build_scn_dat(layout, &scene, string_xor_multiplier, false, |_| {})
    }
}

fn analyze_scene<const DECOMPILED: bool, T>(
    declarations: &IaData,
    text: &str,
    output: impl FnOnce(AnalyzedScene<'_, '_>) -> T,
) -> Result<T, String> {
    let codes = &declarations.codes;
    let mut data = declarations.for_scene();
    let mut ca = ca::CharacterAnalyzer::<false>::new_with_usage_tracking(DECOMPILED);
    let first = ca.analyze_file_1(text).map_err(|_| ca.error_str.clone())?;
    let second = ca
        .analyze_file_2_with_stats::<false>(first, &data)
        .map_err(|_| ca.error_str.clone())?;
    if !second.inc_text.is_empty() {
        let mut analyzer =
            ia::IncAnalyzer::<false>::new(&second.inc_text, codes.forms.scene.name.as_str());
        let mut scratch = ia::IaScratch::default();
        analyzer
            .step1(&mut data, &mut scratch)
            .map_err(|_| analyzer.error_str.clone())?;
        analyzer
            .step2(&mut data, &scratch)
            .map_err(|_| analyzer.error_str.clone())?;
    }
    let expanded = if DECOMPILED {
        second.scene_text
    } else {
        ca.analyze_line(&second.scene_text, &data.replace_tree)
            .map_err(|_| ca.error_str.clone())?
    };
    let mut lex = la::lex_scene_text::<DECOMPILED>(
        &expanded,
        &codes.la,
        ca.macro_ends,
        DECOMPILED.then_some(&second.scene_source_map),
        None,
        None,
    )
    .map_err(|error| format!("lexer line {}", error.line))?;
    let mut syntax = sa::SyntaxAnalyzer::new(&lex, &lex.unknown_list, codes);
    let root = syntax
        .analyze(&mut data)
        .map_err(|_| format!("{:?}", syntax.last))?;
    let mut semantic = ma::SemanticAnalyzer::new(&mut data, &mut lex.str_list, codes);
    let root = semantic
        .analyze(root)
        .map_err(|_| format!("{:?}", semantic.last))?;
    let call_property_names = semantic.call_property_names;
    Ok(output(AnalyzedScene {
        root: &root,
        declarations: &data,
        strings: lex.str_list,
        atoms: &lex.atom_list,
        spans: &lex.atom_span_list,
        unknowns: &lex.unknown_list,
        label_count: lex.label_list.len(),
        expanded_lines: &lex.expanded_lines,
        call_property_names,
    }))
}

#[pyclass(frozen, module = "siglus_ssu.native_accel")]
pub(crate) struct DialogueProject(pub(crate) IaData);

type DialogueAnalysis = (Option<Vec<String>>, Vec<i32>, Option<Vec<u8>>);

#[pymethods]
impl DialogueProject {
    fn analyze_dialogues(
        &self,
        py: Python<'_>,
        text: &str,
        header_fields: Vec<String>,
        header_size: usize,
        string_xor_multiplier: u16,
    ) -> PyResult<DialogueAnalysis> {
        crate::catch_native_panic(|| {
            py.detach(|| {
                analyze_scene::<false, _>(&self.0, text, |scene| {
                    let mut literal = !scene
                        .unknowns
                        .iter()
                        .any(|name| matches!(name.as_str(), "print" | "namae"))
                        && !(scene.unknowns.iter().any(|name| name == "add_namae")
                            && scene
                                .unknowns
                                .iter()
                                .any(|name| name == "set_auto_mode_moji_cnt"));
                    let mut texts = Vec::new();
                    let mut commands = Vec::new();
                    let mut pending = vec![scene.root];
                    while let Some(node) = pending.pop() {
                        match node.payload {
                            ast::AstPayload::Text { string_index } if literal => {
                                texts.push(scene.strings[string_index].clone());
                            }
                            ast::AstPayload::DefCommand { command_id, .. } => {
                                literal = false;
                                if command_id < self.0.inc_command_cnt {
                                    commands.push(command_id);
                                }
                            }
                            _ => {}
                        }
                        let start = pending.len();
                        node.payload
                            .visit_statement_children(|child| pending.push(child));
                        pending[start..].reverse();
                    }
                    if literal {
                        (Some(texts), commands, None)
                    } else {
                        let layout = scene_dat::ScnHeaderLayout {
                            fields: &header_fields,
                            header_size,
                        };
                        (
                            None,
                            commands,
                            scene.build_dat(&layout, string_xor_multiplier).ok(),
                        )
                    }
                })
            })
            .map_err(pyo3::exceptions::PyValueError::new_err)
        })
    }

    fn compile_scene(
        &self,
        py: Python<'_>,
        text: &str,
        header_fields: Vec<String>,
        header_size: usize,
        string_xor_multiplier: u16,
    ) -> PyResult<Vec<u8>> {
        crate::catch_native_panic(|| {
            py.detach(|| {
                let layout = scene_dat::ScnHeaderLayout {
                    fields: &header_fields,
                    header_size,
                };
                analyze_scene::<false, _>(&self.0, text, |scene| {
                    scene.build_dat(&layout, string_xor_multiplier)
                })?
            })
            .map_err(pyo3::exceptions::PyValueError::new_err)
        })
    }
}

fn decompile_goto_reference(text: &str) -> Option<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut position = 0;
    while bytes
        .get(position)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        position += 1;
    }
    if bytes.get(position) == Some(&b'#') {
        position += 1;
        if !matches!(bytes.get(position), Some(b'l' | b'z')) {
            return None;
        }
        position += 1;
        let start = position;
        while bytes.get(position).is_some_and(u8::is_ascii_digit) {
            position += 1;
        }
        if position == start || bytes.get(position) != Some(&b'\t') {
            return None;
        }
        position += 1;
    }
    if bytes.get(position..position + 4) != Some(b"goto") {
        return None;
    }
    position += 4;
    let whitespace = position;
    while bytes
        .get(position)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        position += 1;
    }
    if position == whitespace || bytes.get(position..position + 2) != Some(b"#l") {
        return None;
    }
    let start = position;
    position += 2;
    let digits = position;
    while bytes.get(position).is_some_and(u8::is_ascii_digit) {
        position += 1;
    }
    if position == digits {
        return None;
    }
    let end = position;
    while bytes
        .get(position)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        position += 1;
    }
    (position == bytes.len()).then(|| (start, end, text[start..end].to_owned()))
}

fn usize_map_to_dict<'py>(
    py: Python<'py>,
    map: &std::collections::BTreeMap<impl AsRef<str>, usize>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (key, value) in map {
        dict.set_item(key.as_ref(), *value)?;
    }
    Ok(dict)
}

fn top_scenes<'py>(
    py: Python<'py>,
    rows: &[project::TopCount],
    value_key: &str,
    include_entries: bool,
) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for row in rows {
        let dict = PyDict::new(py);
        dict.set_item("name", &row.name)?;
        dict.set_item(value_key, row.value)?;
        if include_entries {
            dict.set_item("entries", row.entries)?;
        }
        list.append(dict)?;
    }
    Ok(list)
}

fn set_extra_stats(
    py: Python<'_>,
    stats: &Bound<'_, PyDict>,
    result: &project::ProjectOutput,
) -> PyResult<()> {
    if let Some(macro_counts) = &result.macro_counts {
        let macro_dict = PyDict::new(py);
        for kind in ["replace", "define", "define_s", "macro"] {
            let bucket = macro_counts.buckets.get(kind).cloned().unwrap_or_default();
            let bucket_dict = PyDict::new(py);
            bucket_dict.set_item("total", bucket.total)?;
            bucket_dict.set_item("unused", bucket.unused)?;
            macro_dict.set_item(kind, bucket_dict)?;
        }
        stats.set_item("macro_counts", macro_dict)?;
    }
    if let Some(read_flags) = &result.read_flag_stats {
        stats.set_item("read_flags", read_flags.total)?;
        stats.set_item("read_flags_scenes", read_flags.scenes)?;
        let top = PyList::empty(py);
        for row in &read_flags.top_scenes {
            top.append((&row.name, row.value))?;
        }
        stats.set_item("top5_read_flags_scenes", top)?;
    }
    if let Some(source_stats) = &result.source_stats {
        let source = PyDict::new(py);
        for (key, values) in [
            ("preprocess", &source_stats.preprocess),
            ("inc", &source_stats.inc),
            ("directives", &source_stats.directives),
        ] {
            source.set_item(key, usize_map_to_dict(py, values)?)?;
        }
        let strings = usize_map_to_dict(py, &source_stats.strings)?;
        strings.set_item(
            "top_scenes",
            top_scenes(py, &source_stats.top_string_scenes, "utf16_units", true)?,
        )?;
        source.set_item("strings", strings)?;
        source.set_item(
            "statements",
            usize_map_to_dict(py, &source_stats.statements)?,
        )?;
        source.set_item("labels", usize_map_to_dict(py, &source_stats.labels)?)?;
        let expressions = usize_map_to_dict(py, &source_stats.expressions)?;
        for (key, values) in [
            ("assign_ops", &source_stats.assign_ops),
            ("unary_op_kinds", &source_stats.unary_op_kinds),
            ("binary_op_kinds", &source_stats.binary_op_kinds),
        ] {
            expressions.set_item(key, usize_map_to_dict(py, values)?)?;
        }
        source.set_item("expressions", expressions)?;
        stats.set_item("source_stats", source)?;
    }
    if let Some(binary_stats) = &result.binary_size_stats {
        let binary = PyDict::new(py);
        binary.set_item("dat_bytes", binary_stats.dat_bytes)?;
        binary.set_item("scn_bytes", binary_stats.scn_bytes)?;
        binary.set_item("lzss_bytes", binary_stats.lzss_bytes)?;
        if binary_stats.dat_bytes > 0 && binary_stats.lzss_mode {
            binary.set_item(
                "lzss_ratio",
                binary_stats.lzss_bytes as f64 / binary_stats.dat_bytes as f64,
            )?;
        } else {
            binary.set_item("lzss_ratio", py.None())?;
        }
        binary.set_item(
            "top_dat_scenes",
            top_scenes(py, &binary_stats.top_dat_scenes, "dat_bytes", false)?,
        )?;
        stats.set_item("binary_size_stats", binary)?;
    }
    Ok(())
}

fn stage_time_dict<'py>(py: Python<'py>, times: &[(String, f64)]) -> PyResult<Bound<'py, PyDict>> {
    let mut totals = HashMap::<&str, f64>::new();
    for (stage, elapsed) in times {
        *totals.entry(stage).or_default() += *elapsed;
    }
    let output = PyDict::new(py);
    for (stage, elapsed) in totals {
        output.set_item(stage, elapsed)?;
    }
    Ok(output)
}

pub fn compile_project(
    py: Python<'_>,
    config: Bound<'_, PyAny>,
    check: bool,
) -> PyResult<Py<PyDict>> {
    let parsed = config::parse_compile_config(config, check)?;
    let out = PyDict::new(py);
    out.set_item("handled", true)?;
    let inc_files = if parsed.options.gei {
        0
    } else {
        parsed.context.inc_list.len()
    };
    let sys = py.import("sys")?;
    let stdout = sys.getattr("stdout")?;
    let stderr = sys.getattr("stderr")?;
    let interactive = stdout.call_method0("isatty")?.is_truthy()?;
    let mut stream_output = |channel: &str, line: &str| -> Result<(), String> {
        let warning = channel == "stderr";
        let stream = if warning { &stderr } else { &stdout };
        stream
            .call_method1("write", (format!("{line}\n"),))
            .map_err(|error| error.to_string())?;
        if warning || interactive {
            stream
                .call_method0("flush")
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    };
    match project::compile_project_streaming(&parsed, check, &mut stream_output) {
        Ok(result) => {
            out.set_item("ok", true)?;
            let stats = PyDict::new(py);
            stats.set_item("inc_files", inc_files)?;
            stats.set_item("scene_files", result.scene_count)?;
            stats.set_item("compiled_scene_files", result.compiled_scene_count)?;
            stats.set_item("full_compile_stats", result.full_compile_stats)?;
            stats.set_item("stage_time", stage_time_dict(py, &result.stage_times)?)?;
            set_extra_stats(py, &stats, &result)?;
            if !result.shuffle_seeds.is_empty() {
                out.set_item("shuffle_seeds", result.shuffle_seeds)?;
            }
            if !result.original_source_sizes.is_empty() {
                out.set_item("original_source_sizes", result.original_source_sizes)?;
            }
            out.set_item("stats", stats)?;
            out.set_item("stderr", "")?;
        }
        Err(failure) => {
            out.set_item("ok", false)?;
            let stats = PyDict::new(py);
            if !failure.stage_times.is_empty() {
                stats.set_item("inc_files", inc_files)?;
                stats.set_item("scene_files", parsed.context.scn_list.len())?;
                stats.set_item("compiled_scene_files", parsed.cache.compiled_scene_files)?;
                stats.set_item("full_compile_stats", false)?;
            }
            stats.set_item("stage_time", stage_time_dict(py, &failure.stage_times)?)?;
            out.set_item("stats", stats)?;
            out.set_item("stderr", failure.stderr)?;
        }
    }
    Ok(out.unbind())
}
