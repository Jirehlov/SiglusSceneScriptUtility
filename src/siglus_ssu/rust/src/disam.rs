use crate::compile_backend::IaData;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyBytes, PyDict, PyFrozenSet, PyInt, PyList, PyString, PyTuple};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock, Weak};

type R = Result<V, Failure>;
type MapRef = Arc<OrderedMap>;

struct Failure(String);

impl From<PyErr> for Failure {
    fn from(error: PyErr) -> Self {
        Self(error.to_string())
    }
}

impl std::fmt::Debug for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Eq)]
struct Text {
    chars: Vec<u32>,
    has_line_feed: bool,
    has_hash: bool,
}

impl Text {
    fn new(chars: Vec<u32>) -> Self {
        let has_line_feed = chars.contains(&10);
        let has_hash = chars.contains(&35);
        Self {
            chars,
            has_line_feed,
            has_hash,
        }
    }
    fn shared(chars: Vec<u32>) -> Arc<Self> {
        if chars.len() == 1 && chars[0] < 256 {
            BYTE_CHARACTERS.with(|characters| characters[chars[0] as usize].clone())
        } else {
            Arc::new(Self::new(chars))
        }
    }
    fn eq_str(&self, text: &str) -> bool {
        self.chars.iter().copied().eq(text.chars().map(u32::from))
    }
    fn starts_with(&self, text: &str) -> bool {
        let mut chars = self.chars.iter().copied();
        text.chars()
            .all(|code| chars.next() == Some(u32::from(code)))
    }
}

impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        self.chars == other.chars
    }
}

impl Hash for Text {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.chars.hash(state);
    }
}

#[derive(PartialEq, Eq, Hash)]
enum Key {
    None,
    Int(i64),
    Text(Arc<Text>),
    Tuple(Vec<Key>),
}

struct OrderedMap {
    entries: Vec<(V, V)>,
    indices: HashMap<Key, usize>,
}

impl OrderedMap {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            indices: HashMap::new(),
        }
    }
    fn get(&self, key: &V) -> R {
        Ok(self
            .indices
            .get(&key.key()?)
            .map(|index| self.entries[*index].1.clone())
            .unwrap_or(V::None))
    }
    fn insert(&mut self, key: V, value: V) -> Result<(), Failure> {
        let hashed = key.key()?;
        if let Some(index) = self.indices.get(&hashed) {
            self.entries[*index].1 = value;
        } else {
            self.indices.insert(hashed, self.entries.len());
            self.entries.push((key, value));
        }
        Ok(())
    }
}

impl Drop for OrderedMap {
    fn drop(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let mut pending = Vec::with_capacity(self.entries.len() * 2);
        for (key, value) in self.entries.drain(..) {
            pending.push(key);
            pending.push(value);
        }
        drop_values(pending);
    }
}

struct ValueList {
    items: Vec<V>,
}

impl Drop for ValueList {
    fn drop(&mut self) {
        if !self.items.is_empty() {
            drop_values(std::mem::take(&mut self.items));
        }
    }
}

#[derive(Clone)]
enum V {
    Native(Arc<NativeObject>),
    None,
    Bool(bool),
    Int(i64),
    Str(Arc<Text>),
    Bytes(Arc<Vec<u8>>),
    List(Arc<ValueList>),
    Tuple(Arc<ValueList>),
    Dict(MapRef),
    Set(MapRef),
}

fn drop_values(mut pending: Vec<V>) {
    while let Some(value) = pending.pop() {
        match value {
            V::List(items) | V::Tuple(items) => {
                if let Some(mut items) = Arc::into_inner(items) {
                    pending.append(&mut items.items);
                }
            }
            V::Dict(map) | V::Set(map) => {
                if let Some(mut map) = Arc::into_inner(map) {
                    for (key, value) in map.entries.drain(..) {
                        pending.push(key);
                        pending.push(value);
                    }
                }
            }
            _ => (),
        }
    }
}

thread_local! { static BYTE_CHARACTERS:Vec<Arc<Text>>=(0..256).map(|code|Arc::new(Text::new(vec![code]))).collect(); }
thread_local! { static EMPTY_SOURCE:Arc<Text>=Arc::new(Text::new(Vec::new())); }

impl V {
    fn s(text: &str) -> Self {
        Self::Str(source(text))
    }

    fn text(chars: Vec<u32>) -> Self {
        Self::Str(Text::shared(chars))
    }

    fn list(items: Vec<V>) -> Self {
        Self::List(Arc::new(ValueList { items }))
    }
    fn tuple(items: Vec<V>) -> Self {
        Self::Tuple(Arc::new(ValueList { items }))
    }

    fn key(&self) -> Result<Key, Failure> {
        Ok(match self {
            Self::None => Key::None,
            Self::Int(value) => Key::Int(*value),
            Self::Bool(value) => Key::Int(i64::from(*value)),
            Self::Str(value) => Key::Text(value.clone()),
            Self::Tuple(items) => {
                Key::Tuple(items.items.iter().map(V::key).collect::<Result<_, _>>()?)
            }
            _ => return Err(Failure("unhashable native value".into())),
        })
    }
    fn int(&self) -> Result<i64, Failure> {
        match self {
            Self::Int(value) => Ok(*value),
            Self::Bool(value) => Ok(i64::from(*value)),
            _ => Err(Failure("native integer required".into())),
        }
    }
    fn map(&self) -> Result<&OrderedMap, Failure> {
        match self {
            Self::Dict(value) | Self::Set(value) => Ok(value),
            _ => Err(Failure("native mapping required".into())),
        }
    }
}

fn values(value: &V) -> Result<Vec<V>, Failure> {
    match value {
        V::List(value) | V::Tuple(value) => Ok(value.items.clone()),
        V::Dict(value) | V::Set(value) => {
            Ok(value.entries.iter().map(|(key, _)| key.clone()).collect())
        }
        _ => Err(Failure("native iterable required".into())),
    }
}

struct SourceCharacterClasses {
    whitespace: Vec<u32>,
    ascii_whitespace: [bool; 128],
    word_ranges: Vec<(u32, u32)>,
}
static SOURCE_CHARACTERS: OnceLock<SourceCharacterClasses> = OnceLock::new();

struct Runtime {
    native_tables: Arc<NativeTables>,
    literals: RefCell<HashMap<&'static str, V>>,
    frontend: Arc<crate::compile_backend::SourceFrontend>,
    memo: RefCell<ExpressionCache>,
    packs: RefCell<Vec<Arc<PackState>>>,
    label_cache: RefCell<LabelCache>,
}

struct Memo<T> {
    entries: HashMap<SourceText, T>,
    order: VecDeque<SourceText>,
}
impl<T: Clone> Memo<T> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }
    fn resolve(&mut self, text: &SourceText, limit: usize, create: impl FnOnce() -> T) -> T {
        if let Some(value) = self.entries.get(text) {
            return value.clone();
        }
        let value = create();
        if self.entries.len() >= limit
            && let Some(expired) = self.order.pop_front()
        {
            self.entries.remove(&expired);
        }
        self.order.push_back(text.clone());
        self.entries.insert(text.clone(), value.clone());
        value
    }
}
struct ExpressionCache {
    source: Memo<SourceText>,
    strip: Memo<SourceText>,
    compound: Memo<SourceText>,
    equality: Memo<Option<(SourceText, SourceText)>>,
}
impl ExpressionCache {
    fn new() -> Self {
        Self {
            source: Memo::new(),
            strip: Memo::new(),
            compound: Memo::new(),
            equality: Memo::new(),
        }
    }
}
impl Runtime {
    fn literal(&self, text: &'static str) -> V {
        if let Some(value) = self.literals.borrow().get(text) {
            return value.clone();
        }
        let value = V::s(text);
        self.literals.borrow_mut().insert(text, value.clone());
        value
    }
}
fn integer_literal(text: &SourceText) -> Option<i64> {
    let text = display_source(text).ok()?;
    let mut input = text.as_str();
    let negative = input.starts_with('-');
    if input.starts_with(['-', '+']) {
        input = &input[1..];
    }
    let base = if input.starts_with("0x") || input.starts_with("0X") {
        input = &input[2..];
        16
    } else if input.starts_with("0b") || input.starts_with("0B") {
        input = &input[2..];
        2
    } else if input.starts_with("0o") || input.starts_with("0O") {
        input = &input[2..];
        8
    } else {
        10
    };
    let n = i64::from_str_radix(&input.replace('_', ""), base).ok()?;
    Some(if negative { -n } else { n })
}

#[derive(Clone)]
struct LocalCommand {
    id: i64,
    name: SourceText,
}
#[derive(Default)]
struct CommandIndex {
    entries: Vec<(i64, LocalCommand)>,
    positions: HashMap<i64, usize>,
}
impl CommandIndex {
    fn insert(&mut self, offset: i64, command: LocalCommand) {
        if let Some(index) = self.positions.get(&offset) {
            self.entries[*index].1 = command;
        } else {
            self.positions.insert(offset, self.entries.len());
            self.entries.push((offset, command));
        }
    }
    fn get(&self, offset: i64) -> Option<&LocalCommand> {
        self.positions
            .get(&offset)
            .map(|index| &self.entries[*index].1)
    }
}
struct CommandDefinition {
    layout: Vec<i64>,
    returns: std::collections::HashSet<i64>,
    range: (i64, i64),
}
#[derive(Default)]
struct CommandCall {
    layout: Option<Vec<i64>>,
    returns: std::collections::HashSet<i64>,
    returns_value: bool,
}
#[derive(Default)]
struct SceneAnalysis {
    local: CommandIndex,
    returns: Vec<(i64, i64)>,
    definitions: HashMap<i64, CommandDefinition>,
    calls: HashMap<i64, CommandCall>,
}
struct ForLoop {
    jump: usize,
    guard: usize,
}
struct HintProperty {
    name: SourceText,
    form: i64,
    size: i64,
}
struct HintCommand {
    name: SourceText,
    ret_form: Option<i64>,
    returns_value: bool,
    layout: Option<Vec<i64>>,
}
#[derive(Default)]
struct DecompileHints {
    command_count: i64,
    commands: HashMap<i64, HintCommand>,
    property_count: i64,
    properties: HashMap<i64, HintProperty>,
    inc_lines: Vec<SourceText>,
    declarations: OnceLock<Result<IaData, String>>,
    analyses: HashMap<Key, Arc<SceneAnalysis>>,
}
struct DecompilerState {
    scene: Arc<DecompileScene>,
    hints: Arc<DecompileHints>,
    analysis: Arc<SceneAnalysis>,
    annotations: Arc<Annotations>,
    preserve_string_pool: bool,
    command_carrier_offset: Option<i64>,
    for_loops: HashMap<usize, ForLoop>,
    target_counts: std::cell::OnceCell<HashMap<i64, usize>>,
    label_lines: Vec<usize>,
    scene_inc_lines: Vec<SourceText>,
    suppressed: RefCell<HashSet<i64>>,
    placed: RefCell<HashSet<SceneLabel>>,
    for_headers: RefCell<HashSet<i64>>,
}
struct ReadCommand {
    jump: usize,
    end: usize,
    body_offset: i64,
    body_start: usize,
    trim_end: i64,
    terminal: bool,
    parameters: Vec<usize>,
    info: LocalCommand,
}

fn is_space(code: u32) -> bool {
    let classes = SOURCE_CHARACTERS.get().unwrap();
    if code < 128 {
        classes.ascii_whitespace[code as usize]
    } else {
        classes.whitespace.binary_search(&code).is_ok()
    }
}

#[pyclass(frozen, module = "siglus_ssu.native_accel")]
pub struct NativeValue {
    inner: V,
}

#[pymethods]
impl NativeValue {
    fn render_cache(&self, py: Python<'_>, maximum: usize) -> Option<(Self, usize)> {
        let V::Native(value) = &self.inner else {
            return None;
        };
        if let NativeObject::Rendered { source, .. } = value.as_ref() {
            let retained = match source {
                Ok(text) => text.capacity(),
                Err(err) => err.capacity(),
            };
            return (retained <= maximum).then(|| {
                (
                    Self {
                        inner: self.inner.clone(),
                    },
                    retained,
                )
            });
        }
        let NativeObject::Scene(scene) = value.as_ref() else {
            return None;
        };
        py.detach(|| {
            let text_bytes =
                |text: &SourceText| size_of::<Text>() + text.chars.capacity() * size_of::<u32>();
            let table_bytes = |table: &[SourceText]| {
                size_of_val(table) + table.iter().map(text_bytes).sum::<usize>()
            };
            if let Some(replay) = &scene.replay {
                let retained = replay.bytes.capacity()
                    + replay.commands.capacity() * std::mem::size_of::<(Option<i64>, bool)>()
                    + replay.text_values.capacity() * std::mem::size_of::<Option<i64>>()
                    + (scene.label_offsets.len() + scene.z_labels.len())
                        * std::mem::size_of::<i64>()
                    + std::mem::size_of::<DecompileScene>()
                    + table_bytes(&scene.strings)
                    + table_bytes(&replay.call_names);
                if retained > maximum {
                    return None;
                }
                let mut cached = scene.with_events(Vec::new(), false);
                cached.replay = Some(replay.clone());
                return Some((
                    Self {
                        inner: NativeObject::Scene(Arc::new(cached)).value(),
                    },
                    retained,
                ));
            }
            if scene.flow.is_empty() {
                return None;
            }
            let base = scene.events.len() * DECOMPILE_EVENT_CACHE_BYTES
                + scene.spans.capacity() * size_of::<ControlSpan>()
                + scene.labels.retained_bytes()
                + table_bytes(&scene.strings);
            if base > maximum {
                return None;
            }
            let arguments = |args: &[Argument]| -> usize {
                let mut pending = Vec::new();
                let mut iter = args.iter();
                let mut bytes = 0usize;
                loop {
                    if let Some(arg) = iter.next() {
                        bytes = bytes.saturating_add(std::mem::size_of::<Argument>());
                        if !arg.sub.is_empty() {
                            pending.push(iter);
                            iter = arg.sub.iter();
                        }
                    } else if let Some(parent) = pending.pop() {
                        iter = parent;
                    } else {
                        break;
                    }
                }
                bytes
            };
            let retained = base
                + scene
                    .events
                    .iter()
                    .map(|event| {
                        arguments(&event.args)
                            + event.named.len() * size_of::<i64>()
                            + event.name.as_ref().map_or(0, text_bytes)
                    })
                    .sum::<usize>();
            (retained <= maximum).then(|| {
                (
                    Self {
                        inner: self.inner.clone(),
                    },
                    retained,
                )
            })
        })
    }
}

fn from_py(value: &Bound<'_, PyAny>) -> PyResult<V> {
    if value.is_none() {
        return Ok(V::None);
    }
    if let Ok(value) = value.cast::<PyBool>() {
        return Ok(V::Bool(value.is_true()));
    }
    if let Ok(value) = value.cast::<PyString>() {
        if let Ok(text) = value.to_str() {
            return Ok(V::s(text));
        }
        let bytes = value.call_method1("encode", ("utf-32-le", "surrogatepass"))?;
        let bytes = bytes.cast::<PyBytes>()?.as_bytes();
        return Ok(V::text(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|part| u32::from_le_bytes(*part))
                .collect(),
        ));
    }
    if let Ok(value) = value.cast::<PyInt>() {
        return Ok(V::Int(value.extract::<i64>()?));
    }
    if let Ok(value) = value.cast::<PyBytes>() {
        return Ok(V::Bytes(Arc::new(value.as_bytes().to_vec())));
    }
    if let Ok(value) = value.cast::<PyDict>() {
        if let Some(trace) = value.get_item("trace")?
            && let Ok(trace) = trace.extract::<PyRef<NativeValue>>()
            && let V::Native(trace_value) = &trace.inner
            && let Some(context) = match trace_value.as_ref() {
                NativeObject::Scene(scene) => Some(&scene.context),
                NativeObject::Rendered { context, .. } => Some(context),
                _ => None,
            }
        {
            return native_record(vec![
                ("trace", trace.inner.clone()),
                ("pack_context", context.clone()),
                (
                    "dat_path",
                    match value.get_item("dat_path")? {
                        Some(value) => from_py(&value)?,
                        None => V::None,
                    },
                ),
            ])
            .map_err(|error| PyValueError::new_err(error.0));
        }

        let mut output = OrderedMap::new();
        for (key, value) in value.iter() {
            output
                .insert(from_py(&key)?, from_py(&value)?)
                .map_err(|error| PyValueError::new_err(error.0))?;
        }
        return Ok(V::Dict(Arc::new(output)));
    }
    if let Ok(value) = value.cast::<PyList>() {
        return Ok(V::list(
            value
                .iter()
                .map(|value| from_py(&value))
                .collect::<PyResult<_>>()?,
        ));
    }
    if let Ok(value) = value.cast::<PyTuple>() {
        return Ok(V::tuple(
            value
                .iter()
                .map(|value| from_py(&value))
                .collect::<PyResult<_>>()?,
        ));
    }
    if let Ok(value) = value.cast::<PyFrozenSet>() {
        let mut output = OrderedMap::new();
        for value in value.iter() {
            output
                .insert(from_py(&value)?, V::None)
                .map_err(|error| PyValueError::new_err(error.0))?;
        }
        return Ok(V::Set(Arc::new(output)));
    }
    if let Ok(value) = value.extract::<PyRef<'_, NativeValue>>() {
        return Ok(value.inner.clone());
    }
    Err(PyValueError::new_err("unsupported disassembly value"))
}

fn to_py(py: Python<'_>, value: &V) -> PyResult<Py<PyAny>> {
    enum Frame<'py> {
        List {
            items: Arc<ValueList>,
            index: usize,
            target: Bound<'py, PyList>,
        },
        Dict {
            items: MapRef,
            index: usize,
            key: Option<Py<PyAny>>,
            target: Bound<'py, PyDict>,
        },
    }
    let mut pending = Vec::new();
    let mut current = value.clone();
    'values: loop {
        let mut output = match current {
            V::None => py.None(),
            V::Bool(value) => value.into_pyobject(py)?.to_owned().unbind().into_any(),
            V::Int(value) => value.into_pyobject(py)?.unbind().into_any(),
            V::Bytes(bytes) => PyBytes::new(py, &bytes).unbind().into_any(),
            V::Str(value) => {
                if let Some(text) = value
                    .chars
                    .iter()
                    .map(|code| char::from_u32(*code))
                    .collect::<Option<String>>()
                {
                    PyString::new(py, &text).unbind().into_any()
                } else {
                    let bytes = value
                        .chars
                        .iter()
                        .flat_map(|code| code.to_le_bytes())
                        .collect::<Vec<_>>();
                    py.get_type::<PyString>()
                        .call1((PyBytes::new(py, &bytes), "utf-32-le", "surrogatepass"))?
                        .unbind()
                }
            }
            V::List(items) => {
                let target = PyList::empty(py);
                if let Some(first) = items.items.first() {
                    current = first.clone();
                    pending.push(Frame::List {
                        items,
                        index: 0,
                        target,
                    });
                    continue;
                }
                target.into_any().unbind()
            }
            V::Dict(items) => {
                let target = PyDict::new(py);
                let first = items.entries.first().map(|(key, _)| key.clone());
                if let Some(first) = first {
                    current = first;
                    pending.push(Frame::Dict {
                        items,
                        index: 0,
                        key: None,
                        target,
                    });
                    continue;
                }
                target.into_any().unbind()
            }
            _ => return Err(PyValueError::new_err("cannot export native value")),
        };
        loop {
            let Some(frame) = pending.last_mut() else {
                return Ok(output);
            };
            match frame {
                Frame::List {
                    items,
                    index,
                    target,
                } => {
                    target.append(output.bind(py))?;
                    *index += 1;
                    if let Some(next) = items.items.get(*index) {
                        current = next.clone();
                        continue 'values;
                    }
                }
                Frame::Dict {
                    items,
                    index,
                    key,
                    target,
                } => {
                    if let Some(key) = key.take() {
                        target.set_item(key.bind(py), output.bind(py))?;
                        *index += 1;
                        let next = items.entries.get(*index).map(|(key, _)| key.clone());
                        if let Some(next) = next {
                            current = next;
                            continue 'values;
                        }
                    } else {
                        *key = Some(output);
                        current = items.entries[*index].1.clone();
                        continue 'values;
                    }
                }
            }
            output = match pending.pop().unwrap() {
                Frame::List { target, .. } => target.into_any().unbind(),
                Frame::Dict { target, .. } => target.into_any().unbind(),
            };
        }
    }
}

fn declaration_form_source(rt: &Runtime, form: i64, size: Option<i64>) -> SourceText {
    if size.is_some() {
        if form == rt.native_tables.int_list {
            return rt.native_tables.int_list_name.clone();
        }
        if form == rt.native_tables.string_list {
            return rt.native_tables.string_list_name.clone();
        }
    }
    rt.native_tables
        .form_names
        .get(&form)
        .cloned()
        .unwrap_or_else(|| rt.native_tables.int_name.clone())
}
fn property_source(
    tables: &NativeTables,
    prefix: &SourceText,
    name: &SourceText,
    form: &SourceText,
    tail: &SourceText,
) -> SourceText {
    let head = source_concat(&[&prefix.chars, &[32], &name.chars]);
    if form == &tables.int_name && tail.chars.is_empty() {
        head
    } else {
        source_concat(&[&head.chars, &source(" : ").chars, &form.chars, &tail.chars])
    }
}
fn command_source(
    tables: &NativeTables,
    prefix: &SourceText,
    name: &SourceText,
    args: &SourceText,
    form: &SourceText,
) -> SourceText {
    let suffix = source(" : ");
    let mut parts: Vec<&[u32]> = vec![&prefix.chars, &[32], &name.chars];
    if !args.chars.is_empty() {
        parts.extend([&[40], args.chars.as_slice(), &[41]]);
    }
    if form != &tables.int_name {
        parts.extend([suffix.chars.as_slice(), form.chars.as_slice()]);
    }
    source_concat(&parts)
}
fn format_argument_layout(rt: &Runtime, layout: &[i64]) -> SourceText {
    let forms = layout
        .iter()
        .map(|&form| declaration_form_source(rt, form, None))
        .collect::<Vec<_>>();
    source_join(&forms, ", ")
}
fn wrap_source_block(
    head: SourceText,
    body: Vec<SourceLine>,
    inline: Option<Vec<SourceText>>,
) -> Vec<SourceLine> {
    if let Some(inline) = inline {
        return vec![SourceLine::new(
            source_concat(&[
                &head.chars,
                &[123],
                &source_join(&inline, "\t").chars,
                &[125],
            ]),
            None,
        )];
    }
    let mut out = vec![SourceLine::new(source_concat(&[&head.chars, &[123]]), None)];
    out.extend(body.into_iter().map(|line| line.indented(4)));
    out.push(SourceLine::new(source("}"), None));
    out
}

pub(crate) mod decompiler {
    use super::*;
    pub fn build_decompile_hints(
        py: Python<'_>,
        config: PyRef<'_, DisamConfig>,
        bundles: Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let Some(hints) = native_build_hints(&config, &bundles)
            .map_err(|error| PyValueError::new_err(error.0))?
        else {
            return Ok(py.None());
        };
        let output = PyDict::new(py);
        let lines = V::list(hints.inc_lines.iter().cloned().map(V::Str).collect());
        output.set_item("inc_lines", to_py(py, &lines)?)?;
        output.set_item(
            "_native",
            Py::new(
                py,
                NativeValue {
                    inner: NativeObject::Hints(hints).value(),
                },
            )?,
        )?;
        Ok(output.unbind().into_any())
    }

    pub fn decompile_source(
        py: Python<'_>,
        config: PyRef<'_, DisamConfig>,
        bundle: Bound<'_, PyAny>,
        hints: PyRef<'_, NativeValue>,
    ) -> PyResult<Py<PyAny>> {
        let V::Native(value) = &hints.inner else {
            return Err(PyValueError::new_err("native decompile hints required"));
        };
        let NativeObject::Hints(hints) = value.as_ref() else {
            return Err(PyValueError::new_err("native decompile hints required"));
        };
        if let Ok(trace) = bundle.get_item("trace")
            && let Ok(trace) = trace.extract::<PyRef<NativeValue>>()
            && let V::Native(value) = &trace.inner
            && let NativeObject::Rendered {
                source: rendered, ..
            } = value.as_ref()
        {
            let source = rendered
                .as_ref()
                .map_err(|error| PyValueError::new_err(error.clone()))?;
            return Ok(PyBytes::new(py, source.as_bytes()).unbind().into_any());
        }
        let bundle = from_py(&bundle)?;
        let hints = hints.clone();
        let config = &*config;
        let result = py
            .detach(move || {
                config.with_runtime(|rt| {
                    let instance = new_decompiler(rt, bundle, hints)?;
                    decompile_scene(rt, &instance)
                })
            })
            .map_err(|error| PyValueError::new_err(error.0))?;
        Ok(PyBytes::new(py, result.as_bytes()).unbind().into_any())
    }

    pub(super) fn scene_inc_block_lines(lines: &[SourceText]) -> Vec<SourceText> {
        if lines.is_empty() {
            return vec![];
        }
        let mut out = vec![source("#inc_start")];
        out.extend_from_slice(lines);
        out.push(source("#inc_end"));
        out
    }

    pub(super) fn inject_lines_into_blank_run(
        mut lines: Vec<SourceText>,
        block: Vec<SourceText>,
    ) -> Vec<SourceText> {
        if block.is_empty() {
            return lines;
        }
        let mut start = 0;
        while start < lines.len() {
            if !lines[start].chars.is_empty() {
                start += 1;
                continue;
            }
            let mut end = start;
            while end < lines.len() && lines[end].chars.is_empty() {
                end += 1;
            }
            if end - start >= block.len() {
                lines[start..start + block.len()].clone_from_slice(&block);
                return lines;
            }
            start = end;
        }
        let inline = source_join(&block, "\t");
        if let Some(first) = lines.first_mut() {
            *first = source_concat(&[&inline.chars, &[9], &first.chars]);
        } else {
            lines.push(inline);
        }
        lines
    }

    pub(super) fn support_inc_lines_from_hints(
        rt: &Runtime,
        hints: &DecompileHints,
    ) -> Result<Vec<SourceText>, Failure> {
        let mut lines = Vec::new();
        for id in 0..hints.property_count {
            let info = hints
                .properties
                .get(&id)
                .ok_or_else(|| Failure("missing global property definition".into()))?;
            if rt.native_tables.allow_empty_global_property
                && info.name.chars == [0]
                && info.form == rt.native_tables.int
                && info.size == 0
            {
                lines.push(source("#property"));
                continue;
            }
            let form = declaration_form_source(rt, info.form, Some(info.size));
            let name = if info.name.chars.is_empty() {
                source(&format!("$prop_{id}"))
            } else {
                info.name.clone()
            };
            let tail = if info.size > 0
                && (form == rt.native_tables.int_list_name
                    || form == rt.native_tables.string_list_name)
            {
                source(&format!("[{}]", info.size))
            } else {
                empty_source()
            };
            lines.push(property_source(
                &rt.native_tables,
                &source("#property"),
                &name,
                &form,
                &tail,
            ));
        }
        for id in 0..hints.command_count {
            let info = hints
                .commands
                .get(&id)
                .ok_or_else(|| Failure("missing global command definition".into()))?;
            let params = info
                .layout
                .as_ref()
                .map(|layout| format_argument_layout(rt, layout))
                .unwrap_or_else(empty_source);
            let form = declaration_form_source(
                rt,
                info.ret_form.unwrap_or(rt.native_tables.int),
                info.returns_value.then_some(0),
            );
            let name = if info.name.chars.is_empty() {
                source(&format!("__cmd_{id}"))
            } else {
                info.name.clone()
            };
            lines.push(command_source(
                &rt.native_tables,
                &source("#command"),
                &name,
                &params,
                &form,
            ));
        }
        Ok(lines)
    }

    pub(super) fn build_local_command_index(
        meta: &V,
        commands: &HashMap<i64, SourceText>,
    ) -> Result<CommandIndex, Failure> {
        let names = native_optional_values(&record_get(meta, "scn_cmd_names")?)?
            .iter()
            .map(source_text)
            .collect::<Result<Vec<_>, _>>()?;
        let mut by_offset = CommandIndex::default();
        for (id, offset) in values(&record_get(meta, "scn_cmd_list")?)?
            .iter()
            .enumerate()
        {
            if let Some(name) = names.get(id).filter(|name| !name.chars.is_empty()) {
                by_offset.insert(
                    offset.int()?,
                    LocalCommand {
                        id: -1,
                        name: name.clone(),
                    },
                );
            }
        }
        let mut out = CommandIndex::default();
        for pair in native_optional_values(&record_get(meta, "cmd_label_list")?)? {
            let pair = values(&pair)?;
            let id = pair[0].int()?;
            let offset = pair[1].int()?;
            let name = commands
                .get(&id)
                .cloned()
                .filter(|name| !name.chars.is_empty())
                .or_else(|| by_offset.get(offset).map(|info| info.name.clone()))
                .unwrap_or_else(|| source(&format!("__cmd_{id}")));
            out.insert(offset, LocalCommand { id, name });
        }
        for (offset, command) in by_offset.entries {
            if out.get(offset).is_none() {
                out.insert(offset, command);
            }
        }
        Ok(out)
    }

    pub(super) fn build_scene_inc_lines(
        rt: &Runtime,
        instance: &DecompilerState,
    ) -> Result<Vec<SourceText>, Failure> {
        let meta = &instance.scene.meta;
        let mut out = vec![];
        for (id, info) in values(&record_get(meta, "scn_prop_defs")?)?
            .iter()
            .enumerate()
        {
            let name = record_text(info, "name")?;
            let name = if name.chars.is_empty() {
                source(&format!("__prop_{id}"))
            } else {
                name
            };
            let size = record_get(info, "extra")?.int()?;
            let form = declaration_form_source(rt, record_get(info, "form")?.int()?, Some(size));
            let tail = if size > 0
                && (form == rt.native_tables.int_list_name
                    || form == rt.native_tables.string_list_name)
            {
                source(&format!("[{size}]"))
            } else {
                empty_source()
            };
            out.push(property_source(
                &rt.native_tables,
                &source("#property"),
                &name,
                &form,
                &tail,
            ));
        }
        let offsets = native_optional_values(&record_get(meta, "scn_cmd_list")?)?
            .iter()
            .map(V::int)
            .collect::<Result<Vec<_>, _>>()?;
        let mut declare = offsets.windows(2).any(|pair| pair[0] > pair[1]);
        let mut commands = Vec::new();
        for offset in offsets {
            let Some(command) = instance.analysis.local.get(offset) else {
                continue;
            };
            let Some(info) = instance.analysis.definitions.get(&command.id) else {
                continue;
            };
            let layout = instance
                .analysis
                .calls
                .get(&command.id)
                .and_then(|call| call.layout.as_ref())
                .unwrap_or(&info.layout);
            declare |= *layout != info.layout;
            commands.push((command, info, layout));
        }
        if declare {
            for (command, info, layout) in commands {
                let params = format_argument_layout(rt, layout);
                let form = pick_return_form(rt, instance, command.id, info.range);
                out.push(command_source(
                    &rt.native_tables,
                    &source("#command"),
                    &command.name,
                    &params,
                    &form,
                ));
            }
        }
        Ok(out)
    }

    pub(super) fn pick_return_form(
        rt: &Runtime,
        instance: &DecompilerState,
        id: i64,
        range: (i64, i64),
    ) -> SourceText {
        let hint = instance.hints.commands.get(&id);
        let calls = instance.analysis.calls.get(&id);
        let form = hint
            .and_then(|hint| hint.ret_form)
            .or_else(|| {
                calls.and_then(|calls| native_preferred_form(&calls.returns, &rt.native_tables))
            })
            .or_else(|| {
                let returns = &instance.analysis.returns;
                let left = returns.partition_point(|&(offset, _)| offset < range.0);
                let right = returns.partition_point(|&(offset, _)| offset < range.1);
                let forms = returns[left..right].iter().map(|&(_, form)| form).collect();
                native_preferred_form(&forms, &rt.native_tables)
            })
            .unwrap_or(rt.native_tables.int);
        let returns_value = hint.is_some_and(|hint| hint.returns_value)
            || calls.is_some_and(|calls| calls.returns_value);
        declaration_form_source(rt, form, returns_value.then_some(0))
    }

    pub(super) fn render_param(
        rt: &Runtime,
        instance: &DecompilerState,
        index: usize,
        id: i64,
    ) -> SourceText {
        let event = &instance.scene.events[index];
        let name = trim_source(&event.name.clone().unwrap_or_else(empty_source));
        let name = if name.chars.is_empty() {
            source(&format!("arg_{id}"))
        } else {
            name
        };
        let annotation = instance.annotations.declarations.get(&index);
        let size = annotation.and_then(|annotation| annotation.size);
        let size_expr = annotation
            .and_then(|annotation| annotation.size_expr.clone())
            .unwrap_or_else(empty_source);
        let form = declaration_form_source(
            rt,
            event.form.unwrap_or(0),
            size.or_else(|| (!size_expr.chars.is_empty()).then_some(0)),
        );
        let mut tail = empty_source();
        if form == rt.native_tables.int_list_name || form == rt.native_tables.string_list_name {
            let expr = native_expression_source(rt, &size_expr, false, false);
            let parsed = source_strip_parens(&expr);
            let value = integer_literal(&parsed);
            if !expr.chars.is_empty() && value != Some(0) {
                tail = source_concat(&[&[91], &expr.chars, &[93]]);
            } else if let Some(size) = size.filter(|size| *size != 0) {
                tail = source(&format!("[{size}]"));
            }
        }
        property_source(&rt.native_tables, &source("property"), &name, &form, &tail)
    }

    pub(super) fn decompile_scene(
        rt: &Runtime,
        instance: &DecompilerState,
    ) -> Result<String, Failure> {
        let parser = SourceParser::new(rt, instance);
        let eof = parser
            .scene
            .events
            .last()
            .and_then(|event| event.line)
            .unwrap_or(0);
        let executor = crate::compile_backend::Executor::new();
        let mut body =
            executor
                .clone()
                .run(parser.block(executor, 0, 1 << 30, ParserContext::default()))?;
        for line in &mut body {
            if line.text.has_hash || line.text.chars.is_empty() {
                line.apply_indent();
            }
        }
        for pass in [LinePass::RestoreLabels, LinePass::DedupeLabels] {
            body = native_line_postprocess(rt, instance, pass, body)?;
        }
        let standalone = standalone_label_targets(instance)?;
        let (lines, mut keep) = split_standalone_labels(rt, body, &standalone, true)?;
        body = native_late_line_pass(rt, instance, LateLinePass::SyntheticGaps, lines)?;
        let (lines, restored) = native_restore_empty_lines(rt, instance, body)?;
        body = lines;
        keep.extend(restored);
        keep.extend(preserved_scene_labels(instance)?);
        keep.extend(
            instance
                .placed
                .borrow()
                .iter()
                .filter(|label| !label.z)
                .map(|label| label.token()),
        );
        if !keep.is_empty() || !standalone.is_empty() || needs_label_rewrites(&body) {
            for pass in [
                LateLinePass::NormalizeClusters,
                LateLinePass::InlineAfterZ,
                LateLinePass::DropRedundantZ,
                LateLinePass::ExplicitLToZ,
                LateLinePass::ExistingHeads,
                LateLinePass::CollapseTrampolines,
            ] {
                body = native_late_line_pass(rt, instance, pass, body)?;
            }
            let (lines, restored) = split_standalone_labels(rt, body, &standalone, false)?;
            body = lines;
            keep.extend(restored);
            for pass in [LateLinePass::MoveReferenced, LateLinePass::DropAfterZ] {
                body = native_late_line_pass(rt, instance, pass, body)?;
            }
        }
        body = native_line_postprocess(rt, instance, LinePass::FilterLabels(&keep), body)?;
        if !matches!(
            instance.scene.events[..],
            [.., ref first, ref second, _]
                if first.op == Opcode::Nl && second.op == Opcode::Nl && first.line == second.line
        ) {
            body = native_line_postprocess(rt, instance, LinePass::TerminalLabel(eof), body)?;
        }
        for pass in [LinePass::MergeTargets, LinePass::EmptyPlaceholders] {
            body = native_line_postprocess(rt, instance, pass, body)?;
        }
        body = native_late_line_pass(rt, instance, LateLinePass::RestoreEof(eof), body)?;
        let lines = materialize_source_lines(body, eof);
        let block = scene_inc_block_lines(&instance.scene_inc_lines);
        let lines = inject_lines_into_blank_run(lines, block);
        let lines = rt.restore_string_pool(instance, lines)?;
        let mut text = String::with_capacity(lines.iter().map(|line| line.chars.len() + 2).sum());
        for (index, line) in lines.iter().enumerate() {
            if index != 0 {
                text.push_str("\r\n");
            }
            append_dump_text::<false>(&mut text, line)?;
        }
        if eof == lines.len() as i64 + 1 {
            text.push_str("\r\n");
        }
        Ok(text)
    }
}

pub(crate) mod dat {
    use super::*;
    pub fn complete_payload_trace(
        config: PyRef<'_, DisamConfig>,
        trace: PyRef<'_, NativeValue>,
        meta: Bound<'_, PyAny>,
        pack_context: Bound<'_, PyAny>,
        str_list: Bound<'_, PyAny>,
    ) -> PyResult<NativeValue> {
        let inner = config.with_runtime(|rt| -> R {
            let context = config.pack_context(&pack_context)?;
            let pack = rt.pack_state(&context)?;
            let commands = match record_get(&context, "payload_scene_name")? {
                V::None => pack.empty_commands.clone(),
                V::Str(name) => pack
                    .scene_commands
                    .get(&name)
                    .unwrap_or(&pack.empty_commands)
                    .clone(),
                _ => return Err(Failure("scene name must be text".into())),
            };
            let prefix = dat_payload_metadata_trace(rt, &from_py(&meta)?)?;
            let strings = from_py(&str_list)?;
            let strings = values(&strings)?;
            let mut string_pool = HashMap::new();
            for value in &strings {
                *string_pool.entry(source_text(value)?).or_default() += 1;
            }
            let V::Native(value) = &trace.inner else {
                return Err(Failure("native payload trace required".into()));
            };
            let NativeObject::Payload(value) = value.as_ref() else {
                return Err(Failure("native payload trace required".into()));
            };
            Ok(NativeObject::Payload(Arc::new(PayloadTrace {
                pack: Some(pack),
                commands,
                events: value.events.clone(),
                prefix,
                string_count: strings.len(),
                string_pool,
            }))
            .value())
        });
        Ok(NativeValue {
            inner: inner.map_err(|error| PyValueError::new_err(error.0))?,
        })
    }

    pub fn disassemble_scene_dat(
        py: Python<'_>,
        config: PyRef<'_, DisamConfig>,
        data: &[u8],
        fields: HashMap<String, usize>,
        context: Bound<'_, PyAny>,
        budget: Option<i64>,
        multiplier: u16,
    ) -> PyResult<(NativeValue, bool)> {
        let context = config.pack_context(&context)?;
        let config = &*config;
        py.detach(|| {
            let region = |offset: &str, count: &str, width: usize| -> Result<&[u8], Failure> {
                let start = fields.get(offset).copied().unwrap_or_default();
                let count = fields.get(count).copied().unwrap_or_default();
                let end = count
                    .checked_mul(width)
                    .and_then(|size| start.checked_add(size));
                end.and_then(|end| data.get(start..end))
                    .ok_or_else(|| Failure(format!("invalid DAT section: {offset}")))
            };
            let words = |offset, count| -> R {
                let words = region(offset, count, 4)?.as_chunks::<4>().0;
                Ok(V::list(
                    words
                        .iter()
                        .map(|part| V::Int(i64::from(i32::from_le_bytes(*part))))
                        .collect(),
                ))
            };
            let pairs = |offset: &str, count: &str| -> Result<Vec<(i64, i64)>, Failure> {
                let rows = region(offset, count, 8)?.as_chunks::<8>().0;
                Ok(rows
                    .iter()
                    .map(|row| {
                        (
                            i64::from(i32::from_le_bytes(row[..4].try_into().unwrap())),
                            i64::from(i32::from_le_bytes(row[4..].try_into().unwrap())),
                        )
                    })
                    .collect())
            };
            let names = |name: &str| -> Result<Vec<V>, Failure> {
                let start = fields
                    .get(&format!("{name}_list_ofs"))
                    .copied()
                    .unwrap_or_default();
                let pairs = pairs(
                    &format!("{name}_index_list_ofs"),
                    &format!("{name}_index_cnt"),
                )?;
                let out = pairs
                    .into_iter()
                    .filter_map(|(offset, count)| {
                        let offset = usize::try_from(offset).ok()?;
                        let count = usize::try_from(count).ok().filter(|count| *count != 0)?;
                        let first = start.checked_add(offset.checked_mul(2)?)?;
                        let last = first.checked_add(count.checked_mul(2)?)?;
                        let bytes = data.get(first..last)?;
                        let chars = char::decode_utf16(
                            bytes
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|part| u16::from_le_bytes(*part)),
                        )
                        .map(|value| value.unwrap_or(char::REPLACEMENT_CHARACTER))
                        .filter(|value| *value != '\0')
                        .map(u32::from)
                        .collect();
                        Some(V::text(chars))
                    })
                    .collect();
                Ok(out)
            };
            let str_ofs = fields.get("str_list_ofs").copied().unwrap_or_default();
            let strings = decode_payload_strings(
                data,
                pairs("str_index_list_ofs", "str_index_cnt")?,
                str_ofs as i64,
                data.len() as i64,
                multiplier,
            )
            .inner;
            let label_list = words("label_list_ofs", "label_cnt")?;
            let z_label_list = words("z_label_list_ofs", "z_label_cnt")?;
            let command_labels = V::list(
                pairs("cmd_label_list_ofs", "cmd_label_cnt")?
                    .into_iter()
                    .map(|(id, offset)| V::list(vec![V::Int(id), V::Int(offset)]))
                    .collect(),
            );
            let properties = names("scn_prop_name")?;
            let property_defs = V::list(
                pairs("scn_prop_list_ofs", "scn_prop_cnt")?
                    .into_iter()
                    .enumerate()
                    .map(|(index, (form, size))| {
                        native_record(vec![
                            ("code", V::Int(index as i64)),
                            ("form", V::Int(form)),
                            ("extra", V::Int(size)),
                            (
                                "name",
                                properties.get(index).cloned().unwrap_or_else(|| V::s("")),
                            ),
                        ])
                    })
                    .collect::<Result<Vec<_>, Failure>>()?,
            );
            let commands = V::list(names("scn_cmd_name")?);
            let meta = native_record(vec![
                ("scn_prop_defs", property_defs.clone()),
                ("scn_cmd_list", words("scn_cmd_list_ofs", "scn_cmd_cnt")?),
                ("scn_cmd_names", commands.clone()),
                ("cmd_label_list", command_labels.clone()),
                (
                    "read_flag_list",
                    words("read_flag_list_ofs", "read_flag_cnt")?,
                ),
            ])?;
            let parameters = native_record(vec![
                (
                    "scn",
                    V::Bytes(Arc::new(region("scn_ofs", "scn_size", 1)?.to_vec())),
                ),
                ("str_list", strings),
                ("label_list", label_list),
                ("z_label_list", z_label_list),
                ("cmd_label_list", command_labels),
                ("scn_prop_defs", property_defs),
                ("scn_cmd_names", commands),
                ("call_prop_names", V::list(names("call_prop_name")?)),
                ("pack_context", context),
                ("emit_text", V::Bool(false)),
                ("with_trace", V::Bool(true)),
                ("trace_profile", V::s("decompile")),
                ("annotation_budget", budget.map_or(V::None, V::Int)),
                ("decompile_meta", meta),
            ])?;
            let output = config.with_runtime(|rt| decode_scene(rt, &parameters))?;
            let inner = output
                .trace
                .ok_or_else(|| Failure("missing scene trace".into()))?;
            let complete = matches!(record_get(&output.status, "complete")?, V::Bool(true));
            Ok((NativeValue { inner }, complete))
        })
        .map_err(|error: Failure| PyValueError::new_err(error.0))
    }

    pub fn decode_payload_strings(
        data: &[u8],
        pairs: Vec<(i64, i64)>,
        blob_ofs: i64,
        blob_end: i64,
        multiplier: u16,
    ) -> NativeValue {
        let mut output = Vec::with_capacity(pairs.len());
        let Some(blob_ofs) = usize::try_from(blob_ofs)
            .ok()
            .filter(|offset| *offset <= data.len() && blob_end >= blob_ofs)
        else {
            return NativeValue {
                inner: V::list(output),
            };
        };
        let end = usize::try_from(blob_end)
            .unwrap_or(data.len())
            .min(data.len());
        for (index, (offset, length)) in pairs.into_iter().enumerate() {
            let bytes = usize::try_from(offset)
                .ok()
                .and_then(|offset| offset.checked_mul(2))
                .and_then(|offset| blob_ofs.checked_add(offset))
                .zip(
                    usize::try_from(length)
                        .ok()
                        .and_then(|length| length.checked_mul(2)),
                )
                .and_then(|(start, length)| {
                    start
                        .checked_add(length)
                        .filter(|last| *last <= end)
                        .and_then(|last| data.get(start..last))
                });
            let text = if let Some(bytes) = bytes {
                let key = (index as u16).wrapping_mul(multiplier);
                let units = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|part| u16::from_le_bytes(*part) ^ key);
                let chars = char::decode_utf16(units)
                    .map(|unit| match unit {
                        Ok(value) => value as u32,
                        Err(error) => error.unpaired_surrogate() as u32,
                    })
                    .collect();
                V::text(chars)
            } else {
                V::s("")
            };
            output.push(text);
        }
        NativeValue {
            inner: V::list(output),
        }
    }

    pub fn compare_payload_traces(
        left: PyRef<'_, NativeValue>,
        right: PyRef<'_, NativeValue>,
    ) -> PyResult<&'static str> {
        let (V::Native(left), V::Native(right)) = (&left.inner, &right.inner) else {
            return Err(PyValueError::new_err("native payload traces required"));
        };
        let (NativeObject::Payload(left), NativeObject::Payload(right)) =
            (left.as_ref(), right.as_ref())
        else {
            return Err(PyValueError::new_err("native payload traces required"));
        };
        let work = || -> Result<&'static str, Failure> {
            if left.equivalent(right, false)? {
                Ok("same")
            } else if left.equivalent(right, true)? {
                Ok("text_only")
            } else {
                Ok("real_diff")
            }
        };
        work().map_err(|error| PyValueError::new_err(error.0))
    }

    pub(super) fn dat_payload_metadata_trace(rt: &Runtime, meta: &V) -> Result<Vec<V>, Failure> {
        let names = record_get(meta, "raw_names")?;
        let mut out = vec![];
        let mut emit = |op: &str, fields: Vec<(&'static str, V)>| -> Result<(), Failure> {
            let mut fields = fields;
            fields.retain(|(_, value)| !matches!(value, V::None));
            fields.insert(0, ("op", V::s(op)));
            out.push(fast_record(rt, fields)?);
            Ok(())
        };
        for (op, key) in [
            ("meta_label", "label_list"),
            ("meta_z_label", "z_label_list"),
        ] {
            let mut offsets = native_optional_values(&record_get(meta, key)?)?
                .iter()
                .map(V::int)
                .collect::<Result<Vec<_>, _>>()?;
            if key == "z_label_list" {
                while offsets.last() == Some(&0) {
                    offsets.pop();
                }
            }
            emit(
                op,
                vec![(
                    "offsets",
                    V::list(offsets.into_iter().map(V::Int).collect()),
                )],
            )?;
        }
        for item in native_optional_values(&record_get(meta, "cmd_label_list")?)? {
            let pair = values(&item)?;
            emit(
                "meta_command_label",
                vec![
                    ("id", V::Int(pair[0].int()?)),
                    ("offset", V::Int(pair[1].int()?)),
                ],
            )?;
        }
        for (op, key) in [
            ("meta_scene_property_name_index", "scn_prop_name_index_list"),
            ("meta_scene_command_name_index", "scn_cmd_name_index_list"),
            ("meta_call_property_name_index", "call_prop_name_index_list"),
        ] {
            for (id, item) in native_optional_values(&record_get(meta, key)?)?
                .iter()
                .enumerate()
            {
                let pair = values(item)?;
                emit(
                    op,
                    vec![
                        ("id", V::Int(id as i64)),
                        ("offset", V::Int(pair[0].int()?)),
                        ("size", V::Int(pair[1].int()?)),
                    ],
                )?;
            }
        }
        let properties = native_optional_values(&record_get(meta, "scn_prop_list")?)?;
        let property_names = native_optional_values(&record_get(&names, "scn_prop_names")?)?;
        for id in 0..properties.len().max(property_names.len()) {
            let pair = properties.get(id).map(values).transpose()?;
            emit(
                "meta_scene_property",
                vec![
                    ("id", V::Int(id as i64)),
                    (
                        "form",
                        optional_int(pair.as_ref().map(|pair| pair[0].int()).transpose()?),
                    ),
                    (
                        "size",
                        optional_int(pair.as_ref().map(|pair| pair[1].int()).transpose()?),
                    ),
                    ("name", property_names.get(id).cloned().unwrap_or(V::None)),
                ],
            )?;
        }
        let commands = native_optional_values(&record_get(meta, "scn_cmd_list")?)?;
        let command_names = native_optional_values(&record_get(&names, "scn_cmd_names")?)?;
        for id in 0..commands.len().max(command_names.len()) {
            emit(
                "meta_scene_command",
                vec![
                    ("id", V::Int(id as i64)),
                    (
                        "offset",
                        optional_int(commands.get(id).map(V::int).transpose()?),
                    ),
                    ("name", command_names.get(id).cloned().unwrap_or(V::None)),
                ],
            )?;
        }
        for (id, name) in native_optional_values(&record_get(&names, "call_prop_names")?)?
            .into_iter()
            .enumerate()
        {
            emit(
                "meta_call_property",
                vec![("id", V::Int(id as i64)), ("name", name)],
            )?;
        }
        for (id, value) in native_optional_values(&record_get(meta, "read_flag_list")?)?
            .iter()
            .enumerate()
        {
            emit(
                "meta_read_flag",
                vec![("id", V::Int(id as i64)), ("value", V::Int(value.int()?))],
            )?;
        }
        Ok(out)
    }
}

impl Runtime {
    fn restore_string_pool(
        &self,
        instance: &DecompilerState,
        mut lines: Vec<SourceText>,
    ) -> Result<Vec<SourceText>, Failure> {
        if !instance.preserve_string_pool {
            return Ok(lines);
        }
        let declarations = instance.hints.declarations.get_or_init(|| {
            let lines = source_join(&instance.hints.inc_lines, "\n");
            let text = display_source(&lines).map_err(|error| error.0)?;
            self.frontend.declarations([text.as_str()])
        });
        let declarations = declarations
            .as_ref()
            .map_err(|error| Failure(format!("cannot restore string pool: {error}")))?;
        let source_text = display_source(&source_join(&lines, "\n"))?;
        let command_carrier = instance.command_carrier_offset.is_some();
        let pool = self
            .frontend
            .string_pool(declarations, &source_text, command_carrier)
            .map_err(|error| Failure(format!("cannot restore string pool: {error}")))?;
        let mut counts: HashMap<SourceText, i64> = HashMap::new();
        let mut order = vec![];
        for value in &instance.scene.strings {
            if !counts.contains_key(value) {
                order.push(value.clone());
            }
            *counts.entry(value.clone()).or_default() += 1;
        }
        for value in &pool.strings {
            if let Some(count) = counts.get_mut(&source(value)) {
                *count -= 1;
            }
        }
        let mut quoted = vec![];
        for value in order {
            for _ in 0..counts[&value].max(0) {
                quoted.push(source_quote(&value));
            }
        }
        if quoted.is_empty() {
            return Ok(lines);
        }
        let (line, column) = pool
            .carrier
            .ok_or_else(|| Failure("cannot locate string pool carrier".into()))?;
        let index = line
            .checked_sub(1)
            .ok_or_else(|| Failure("invalid string pool carrier line".into()))?;
        let original = &lines
            .get(index)
            .ok_or_else(|| Failure("invalid string pool carrier line".into()))?
            .chars;
        if command_carrier {
            if original.get(column..column + 2) != Some(&[48, 93]) {
                return Err(Failure("invalid string pool carrier".into()));
            }
            let carrier = source_join(&quoted, " + ");
            lines[index] =
                source_concat(&[&original[..column], &carrier.chars, &original[column + 1..]]);
        } else {
            let (left, right) = original
                .split_at_checked(column)
                .ok_or_else(|| Failure("invalid string pool carrier".into()))?;
            let carrier = source_join(&quoted, ", ");
            lines[index] = source_concat(&[left, &[40], &carrier.chars, &[41], right]);
        }
        Ok(lines)
    }
}

struct CachedContextField {
    original: Py<PyAny>,
    converted: V,
}

#[pyclass(frozen, module = "siglus_ssu.native_accel")]
pub struct DisamConfig {
    context_fields: Mutex<HashMap<&'static str, Vec<CachedContextField>>>,
    native_tables: Arc<NativeTables>,
    frontend: Arc<crate::compile_backend::SourceFrontend>,
    workers: Mutex<Vec<Runtime>>,
}

impl DisamConfig {
    fn context_field(&self, name: &'static str, value: &Bound<'_, PyAny>) -> PyResult<V> {
        let mut fields = self.context_fields.lock().unwrap();
        let entries = fields.entry(name).or_default();
        if let Some(cached) = entries
            .iter()
            .find(|cached| cached.original.bind(value.py()).is(value))
        {
            return Ok(cached.converted.clone());
        }
        let mut equivalent = None;
        for cached in entries.iter() {
            if cached.original.bind(value.py()).eq(value)? {
                equivalent = Some(cached.converted.clone());
                break;
            }
        }
        let converted = match equivalent {
            Some(converted) => converted,
            None => from_py(value)?,
        };
        if entries.len() == 2 {
            entries.remove(0);
        }
        entries.push(CachedContextField {
            original: value.clone().unbind(),
            converted: converted.clone(),
        });
        Ok(converted)
    }
    fn pack_context(&self, value: &Bound<'_, PyAny>) -> PyResult<V> {
        let Ok(mapping) = value.cast::<PyDict>() else {
            return from_py(value);
        };
        let mut output = OrderedMap::new();
        for (key, value) in mapping.iter() {
            let name = key
                .cast::<PyString>()
                .ok()
                .and_then(|key| match key.to_str().ok()? {
                    "scene_names" => Some("scene_names"),
                    "inc_property_defs" => Some("inc_property_defs"),
                    "inc_command_defs" => Some("inc_command_defs"),
                    _ => None,
                });
            let converted = if let Some(name) = name {
                self.context_field(name, &value)?
            } else {
                from_py(&value)?
            };
            output
                .insert(from_py(&key)?, converted)
                .map_err(|error| PyValueError::new_err(error.0))?;
        }
        Ok(V::Dict(Arc::new(output)))
    }
    fn with_runtime<T>(&self, work: impl FnOnce(&Runtime) -> T) -> T {
        let worker = self.workers.lock().unwrap().pop();
        let worker = worker.unwrap_or_else(|| Runtime {
            native_tables: self.native_tables.clone(),
            literals: RefCell::new(HashMap::new()),
            frontend: self.frontend.clone(),
            memo: RefCell::new(ExpressionCache::new()),
            packs: RefCell::new(Vec::new()),
            label_cache: RefCell::new(LabelCache {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        });
        let output = work(&worker);
        self.workers.lock().unwrap().push(worker);
        output
    }
}

#[pymethods]
impl DisamConfig {
    fn dialogue_project(
        &self,
        py: Python<'_>,
        includes: Vec<pyo3::pybacked::PyBackedStr>,
    ) -> PyResult<crate::compile_backend::DialogueProject> {
        crate::catch_native_panic(|| {
            py.detach(|| {
                self.frontend
                    .declarations(includes.iter().map(|text| &**text))
            })
            .map(crate::compile_backend::DialogueProject)
            .map_err(PyValueError::new_err)
        })
    }
}

pub fn disam_config(config: Bound<'_, PyDict>) -> PyResult<DisamConfig> {
    let constants = from_py(
        &config
            .get_item("constants")?
            .ok_or_else(|| PyValueError::new_err("missing disassembly constants"))?,
    )?;
    let tables = config
        .get_item("tables")?
        .ok_or_else(|| PyValueError::new_err("missing expression tables"))?;
    let compiler = config
        .get_item("compiler")?
        .ok_or_else(|| PyValueError::new_err("missing compiler constants"))?;
    let native_tables = Arc::new(
        NativeTables::new(&constants, &tables).map_err(|error| PyValueError::new_err(error.0))?,
    );
    let (mut whitespace, mut word_ranges): (Vec<u32>, Vec<(u32, u32)>) = config
        .get_item("source_character_classes")?
        .ok_or_else(|| PyValueError::new_err("missing source character classes"))?
        .extract()?;
    let frontend = Arc::new(crate::compile_backend::SourceFrontend::new(compiler)?);
    SOURCE_CHARACTERS.get_or_init(|| {
        whitespace.sort_unstable();
        word_ranges.sort_unstable();
        SourceCharacterClasses {
            ascii_whitespace: std::array::from_fn(|i| {
                whitespace.binary_search(&(i as u32)).is_ok()
            }),
            whitespace,
            word_ranges,
        }
    });
    let config = DisamConfig {
        context_fields: Mutex::new(HashMap::new()),
        native_tables,
        frontend,
        workers: Mutex::new(Vec::new()),
    };
    Ok(config)
}

pub fn disassemble_scn_bytes(
    py: Python<'_>,
    config: PyRef<'_, DisamConfig>,
    parameters: Bound<'_, PyDict>,
) -> PyResult<Py<PyDict>> {
    let mut input = OrderedMap::new();
    for (key, value) in parameters.iter() {
        let name = key
            .cast::<PyString>()
            .ok()
            .and_then(|key| key.to_str().ok());
        let converted = match name {
            Some("pack_context") => config.pack_context(&value)?,
            Some("koe_filter") => config.context_field("koe_filter", &value)?,
            _ => from_py(&value)?,
        };
        input
            .insert(from_py(&key)?, converted)
            .map_err(|error| PyValueError::new_err(error.0))?;
    }
    let mapping = V::Dict(Arc::new(input));
    let config = &*config;
    let output = py
        .detach(move || config.with_runtime(|rt| decode_scene(rt, &mapping)))
        .map_err(|error| PyValueError::new_err(error.0))?;
    {
        let lines = PyBytes::new(py, output.lines.as_bytes())
            .unbind()
            .into_any();
        let result = if let Some(trace) = output.trace {
            let trace = if matches!(trace, V::Native(_)) {
                Py::new(py, NativeValue { inner: trace })?.into_any()
            } else {
                to_py(py, &trace)?
            };
            PyTuple::new(py, [lines, trace])?.unbind().into_any()
        } else {
            lines
        };
        let dictionary = PyDict::new(py);
        dictionary.set_item("result", result)?;
        dictionary.set_item("status", to_py(py, &output.status)?)?;
        Ok(dictionary.unbind())
    }
}

macro_rules! define_opcodes {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq)]
        enum Opcode {
            $($variant,)+
            Unknown(u8),
        }

        impl Opcode {
            const KNOWN: &'static [Self] = &[$(Self::$variant,)+];

            fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                    Self::Unknown(_) => "",
                }
            }
        }
    };
}

define_opcodes! {
    None => "CD_NONE",
    Nl => "CD_NL",
    Push => "CD_PUSH",
    Pop => "CD_POP",
    Copy => "CD_COPY",
    Property => "CD_PROPERTY",
    CopyElm => "CD_COPY_ELM",
    DecProp => "CD_DEC_PROP",
    ElmPoint => "CD_ELM_POINT",
    Arg => "CD_ARG",
    Goto => "CD_GOTO",
    GotoTrue => "CD_GOTO_TRUE",
    GotoFalse => "CD_GOTO_FALSE",
    Gosub => "CD_GOSUB",
    GosubStr => "CD_GOSUBSTR",
    Return => "CD_RETURN",
    Eof => "CD_EOF",
    Assign => "CD_ASSIGN",
    Operate1 => "CD_OPERATE_1",
    Operate2 => "CD_OPERATE_2",
    Command => "CD_COMMAND",
    Text => "CD_TEXT",
    Name => "CD_NAME",
    SelStart => "CD_SEL_BLOCK_START",
    SelEnd => "CD_SEL_BLOCK_END",
}

type SourceText = Arc<Text>;
fn source_text(value: &V) -> Result<SourceText, Failure> {
    match value {
        V::Str(text) => Ok(text.clone()),
        V::None => Ok(empty_source()),
        _ => Err(Failure("native text required".into())),
    }
}
fn source(text: &str) -> SourceText {
    match text.as_bytes() {
        [] => empty_source(),
        [byte] if byte.is_ascii() => {
            BYTE_CHARACTERS.with(|characters| characters[*byte as usize].clone())
        }
        _ => Text::shared(text.chars().map(u32::from).collect()),
    }
}

fn empty_source() -> SourceText {
    EMPTY_SOURCE.with(Arc::clone)
}

fn source_concat(parts: &[&[u32]]) -> SourceText {
    let mut chars = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        chars.extend_from_slice(part);
    }
    Arc::new(Text::new(chars))
}
fn source_quote(text: &SourceText) -> SourceText {
    let mut chars = Vec::with_capacity(text.chars.len() + 2);
    chars.push(34);
    let mut pos = 0;
    while pos < text.chars.len() {
        let code = text.chars[pos];
        pos += 1;
        match code {
            34 | 92 => {
                chars.push(92);
                chars.push(code);
            }
            13 => chars.extend_from_slice(&[92, 114]),
            10 => chars.extend_from_slice(&[92, 110]),
            _ => chars.push(code),
        }
    }
    chars.push(34);
    Arc::new(Text::new(chars))
}
fn source_join(parts: &[SourceText], separator: &str) -> SourceText {
    let sep = source(separator);
    let capacity = parts.iter().map(|part| part.chars.len()).sum::<usize>()
        + sep.chars.len() * parts.len().saturating_sub(1);
    let mut chars = Vec::with_capacity(capacity);
    for (idx, part) in parts.iter().enumerate() {
        if idx != 0 {
            chars.extend_from_slice(&sep.chars);
        }
        chars.extend_from_slice(&part.chars);
    }
    Arc::new(Text::new(chars))
}
thread_local! {static RECORD_KEYS:RefCell<HashMap<String,V>>=RefCell::new(HashMap::new());}
fn record_get(record: &V, name: &str) -> R {
    let key = RECORD_KEYS.with(|keys| {
        if let Some(key) = keys.borrow().get(name) {
            return key.clone();
        }
        let key = V::s(name);
        keys.borrow_mut().insert(name.to_owned(), key.clone());
        key
    });
    let mapping = match record {
        V::Dict(map) => map,
        _ => return Err(Failure("native record required".into())),
    };
    mapping.get(&key)
}

fn record_int(record: &V, name: &str) -> Option<i64> {
    record_get(record, name)
        .ok()
        .and_then(|value| value.int().ok())
}
fn record_text(record: &V, name: &str) -> Result<SourceText, Failure> {
    source_text(&record_get(record, name)?)
}
fn native_record(fields: Vec<(&str, V)>) -> R {
    let mut value = OrderedMap::new();
    for (key, item) in fields {
        value.insert(V::s(key), item)?;
    }
    Ok(V::Dict(Arc::new(value)))
}
fn optional_int(value: Option<i64>) -> V {
    value.map(V::Int).unwrap_or(V::None)
}
fn optional_text(value: Option<SourceText>) -> V {
    value.map(V::Str).unwrap_or(V::None)
}

struct Argument {
    form: i64,
    sub: Vec<Argument>,
}

impl Clone for Argument {
    fn clone(&self) -> Self {
        let mut output = Self {
            form: self.form,
            sub: Vec::new(),
        };
        if self.sub.is_empty() {
            return output;
        }
        let mut pending = vec![(self, &mut output)];
        while let Some((source, target)) = pending.pop() {
            target.sub = source
                .sub
                .iter()
                .map(|arg| Self {
                    form: arg.form,
                    sub: Vec::new(),
                })
                .collect();
            pending.extend(source.sub.iter().zip(target.sub.iter_mut()));
        }
        output
    }
}

impl Drop for Argument {
    fn drop(&mut self) {
        if self.sub.is_empty() {
            return;
        }
        let mut pending = std::mem::take(&mut self.sub);
        while let Some(mut arg) = pending.pop() {
            pending.append(&mut arg.sub);
        }
    }
}

impl PartialEq for Argument {
    fn eq(&self, other: &Self) -> bool {
        if self.sub.is_empty() {
            return self.form == other.form && other.sub.is_empty();
        }
        let mut pending = vec![(self, other)];
        while let Some((left, right)) = pending.pop() {
            if left.form != right.form || left.sub.len() != right.sub.len() {
                return false;
            }
            pending.extend(left.sub.iter().zip(&right.sub));
        }
        true
    }
}

impl Eq for Argument {}

impl Hash for Argument {
    fn hash<H: Hasher>(&self, state: &mut H) {
        if self.sub.is_empty() {
            self.form.hash(state);
            0usize.hash(state);
            return;
        }
        let mut pending = vec![self];
        while let Some(arg) = pending.pop() {
            arg.form.hash(state);
            arg.sub.len().hash(state);
            pending.extend(arg.sub.iter().rev());
        }
    }
}

struct ArgumentSpec {
    form: Option<i64>,
    variadic: bool,
    id: i64,
    name: SourceText,
    int_reference: bool,
}
struct Element {
    kind: i64,
    parent_code: Option<i64>,
    name: SourceText,
    qualified: SourceText,
    ret: Option<i64>,
    arguments: HashMap<i64, Vec<ArgumentSpec>>,
}
impl Element {
    fn parse(
        value: &Bound<'_, PyAny>,
        forms: &HashMap<SourceText, i64>,
        variadic: &[SourceText],
        reference_names: &HashSet<(SourceText, SourceText, SourceText)>,
    ) -> PyResult<Self> {
        let parent = source(value.get_item("parent")?.cast::<PyString>()?.to_str()?);
        let name = source(value.get_item("name")?.cast::<PyString>()?.to_str()?);
        let mapping = value.get_item("arg_map")?.cast_into::<PyDict>()?;
        let mut arguments = HashMap::with_capacity(mapping.len());
        for (id, entry) in mapping.iter() {
            let args = entry.get_item("arg_list")?.cast_into::<PyList>()?;
            let mut specs = Vec::with_capacity(args.len());
            for arg in args.iter() {
                let form = source(arg.get_item("form")?.cast::<PyString>()?.to_str()?);
                let arg = arg.cast::<PyDict>()?;
                let arg_name = match arg.get_item("name")? {
                    Some(text) => source(text.cast::<PyString>()?.to_str()?),
                    None => empty_source(),
                };
                specs.push(ArgumentSpec {
                    form: forms.get(&form).copied(),
                    variadic: variadic.contains(&form),
                    id: arg
                        .get_item("id")?
                        .map(|id| id.extract())
                        .transpose()?
                        .unwrap_or(0),
                    int_reference: reference_names.contains(&(
                        parent.clone(),
                        name.clone(),
                        arg_name.clone(),
                    )),
                    name: arg_name,
                });
            }
            arguments.insert(id.extract()?, specs);
        }
        Ok(Self {
            kind: value.get_item("type")?.extract()?,
            parent_code: value.get_item("parent_code")?.extract()?,
            name,
            qualified: source(value.get_item("q")?.cast::<PyString>()?.to_str()?),
            ret: value.get_item("ret")?.extract().ok(),
            arguments,
        })
    }
    fn dynamic(
        kind: i64,
        parent_code: i64,
        name: SourceText,
        qualified: SourceText,
        ret: Option<i64>,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind,
            parent_code: Some(parent_code),
            name,
            qualified,
            ret,
            arguments: HashMap::new(),
        })
    }
}

struct NativeTables {
    form_names: HashMap<i64, SourceText>,
    coded_forms: HashMap<i64, (SourceText, String)>,
    allow_empty_global_property: bool,
    early_bytecode: bool,
    int_name: SourceText,
    int_list_name: SourceText,
    string_list_name: SourceText,
    list_name: SourceText,
    global: i64,
    call: i64,
    void: i64,
    int: i64,
    string: i64,
    label: i64,
    list: i64,
    int_list: i64,
    string_list: i64,
    int_ref: i64,
    string_ref: i64,
    args: i64,
    args_ref: i64,
    scalar: [i64; 3],
    receiver: std::collections::HashSet<i64>,
    reference_values: HashMap<i64, i64>,
    unary: HashMap<i64, SourceText>,
    binary: HashMap<i64, SourceText>,
    unary_int: std::collections::HashSet<i64>,
    string_compare: std::collections::HashSet<i64>,
    plus: i64,
    multiply: i64,
    array: i64,
    array_returns: HashMap<i64, i64>,
    message_block: i64,
    property_kind: i64,
    command_kind: i64,
    property_owner: i64,
    command_owner: i64,
    call_owner: i64,
    elements: HashMap<(i64, i64), Vec<Arc<Element>>>,
    read_flag_commands: std::collections::HashSet<(i64, i64)>,
    opcodes: [Opcode; 256],
}
impl NativeTables {
    fn new(constants: &V, tables: &Bound<'_, PyAny>) -> Result<Self, Failure> {
        let raw_forms = record_get(constants, "_FORM_CODE")?;
        let forms: HashMap<_, _> = raw_forms
            .map()?
            .entries
            .iter()
            .map(|(key, value)| Ok((source_text(key)?, value.int()?)))
            .collect::<Result<_, Failure>>()?;
        let form = |name: &str| -> Result<i64, Failure> {
            let name = record_text(constants, name)?;
            forms
                .get(&name)
                .copied()
                .ok_or_else(|| Failure("missing native form".into()))
        };
        let code = |name: &str| record_get(constants, name)?.int();
        let int = form("FM_INT")?;
        let string = form("FM_STR")?;
        let label = form("FM_LABEL")?;
        let int_list = form("FM_INTLIST")?;
        let string_list = form("FM_STRLIST")?;
        let int_ref = form("FM_INTREF")?;
        let string_ref = form("FM_STRREF")?;
        let text_map = |name: &str| -> PyResult<HashMap<i64, SourceText>> {
            tables
                .getattr(name)?
                .cast::<PyDict>()?
                .iter()
                .map(|(code, text)| {
                    Ok((code.extract()?, source(text.cast::<PyString>()?.to_str()?)))
                })
                .collect()
        };
        let variadic = [
            record_text(constants, "FM___ARGS")?,
            record_text(constants, "FM___ARGSREF")?,
        ];
        let mut reference_names = std::collections::HashSet::new();
        for entry in values(&record_get(constants, "NAMED_INT_REFERENCE_ARGUMENTS")?)? {
            let parts = values(&entry)?;
            if parts.len() == 3 {
                reference_names.insert((
                    source_text(&parts[0])?,
                    source_text(&parts[1])?,
                    source_text(&parts[2])?,
                ));
            }
        }
        let raw_elements = tables
            .getattr("elements")?
            .cast_into::<PyDict>()
            .map_err(PyErr::from)?;
        let mut elements = HashMap::with_capacity(raw_elements.len());
        let parse = |item: &Bound<'_, PyAny>| {
            Element::parse(item, &forms, &variadic, &reference_names).map(Arc::new)
        };
        for (key, value) in raw_elements.iter() {
            let mut alternatives = Vec::new();
            if let Some(items) = value
                .cast::<PyDict>()
                .map_err(PyErr::from)?
                .get_item("alts")?
            {
                for item in items.try_iter()? {
                    alternatives.push(parse(&item?)?);
                }
            }
            if alternatives.is_empty() {
                alternatives.push(parse(&value)?);
            }
            elements.insert(key.extract()?, alternatives);
        }
        let mut opcodes = std::array::from_fn(|index| Opcode::Unknown(index as u8));
        for &op in Opcode::KNOWN {
            opcodes[code(op.name())? as usize] = op;
        }
        let mut read_flag_commands = std::collections::HashSet::new();
        for entry in values(&record_get(constants, "READ_FLAG_COMMAND_CODES")?)? {
            let entry = values(&entry)?;
            read_flag_commands.insert((entry[0].int()?, entry[1].int()?));
        }
        let array_returns = tables.getattr("array_return_forms")?.extract()?;
        let form_names = text_map("form_names")?;
        let coded_forms = form_names
            .iter()
            .map(|(code, name)| {
                let text = format!("{}({code})", display_source(name)?);
                Ok((*code, (source(&text), text)))
            })
            .collect::<Result<HashMap<_, _>, Failure>>()?;
        Ok(Self {
            early_bytecode: matches!(record_get(constants, "EARLY_BYTECODE")?, V::Bool(true)),
            allow_empty_global_property: matches!(
                record_get(constants, "ALLOW_EMPTY_GLOBAL_PROPERTY")?,
                V::Bool(true)
            ),
            int_name: record_text(constants, "FM_INT")?,
            int_list_name: record_text(constants, "FM_INTLIST")?,
            string_list_name: record_text(constants, "FM_STRLIST")?,
            list_name: record_text(constants, "FM_LIST")?,
            global: form("FM_GLOBAL")?,
            call: form("FM_CALL")?,
            void: form("FM_VOID")?,
            int,
            string,
            label,
            list: form("FM_LIST")?,
            int_list,
            string_list,
            int_ref,
            string_ref,
            args: form("FM___ARGS")?,
            args_ref: form("FM___ARGSREF")?,
            scalar: [int, string, label],
            receiver: tables.getattr("receiver_forms")?.extract()?,
            reference_values: [
                (int_ref, int),
                (string_ref, string),
                (form("FM_INTLISTREF")?, int_list),
                (form("FM_STRLISTREF")?, string_list),
            ]
            .into_iter()
            .collect(),
            unary: text_map("unary_text")?,
            binary: text_map("binary_text")?,
            unary_int: tables.getattr("unary_int_ops")?.extract()?,
            string_compare: tables.getattr("string_cmp_ops")?.extract()?,
            plus: code("OP_PLUS")?,
            multiply: code("OP_MULTIPLE")?,
            array: code("ELM_ARRAY")?,
            array_returns,
            message_block: code("ELM_GLOBAL_MSG_BLOCK")?,
            property_kind: code("ET_PROPERTY")?,
            command_kind: code("ET_COMMAND")?,
            property_owner: code("ELM_OWNER_USER_PROP")?,
            command_owner: code("ELM_OWNER_USER_CMD")?,
            call_owner: code("ELM_OWNER_CALL_PROP")?,
            elements,
            read_flag_commands,
            form_names,
            coded_forms,
            opcodes,
        })
    }
    fn format_form(&self, form: Option<i64>, with_code: bool) -> SourceText {
        let Some(form) = form else {
            return source("<?>");
        };
        if with_code {
            self.coded_forms
                .get(&form)
                .map(|(text, _)| text.clone())
                .unwrap_or_else(|| source(&format!("form({form})")))
        } else {
            self.form_names.get(&form).unwrap_or(&self.int_name).clone()
        }
    }
    fn receiver_value(&self, form: Option<i64>) -> Option<i64> {
        form.and_then(|form| {
            self.reference_values
                .get(&form)
                .copied()
                .or_else(|| self.scalar.contains(&form).then_some(form))
        })
    }
}

struct CallScope {
    ranges: Vec<(i64, i64)>,
    range_cursor: usize,
    slots: Vec<Arc<Element>>,
    declarations: Vec<Argument>,
    command_ends: Vec<i64>,
    version: u64,
}
impl CallScope {
    fn advance(&mut self, offset: i64) {
        while self.command_ends.last().is_some_and(|end| offset >= *end) {
            self.command_ends.pop();
            self.slots.clear();
            self.declarations.clear();
            self.version += 1;
        }
        let end = self
            .ranges
            .get(self.range_cursor)
            .copied()
            .filter(|(start, _)| *start == offset)
            .map(|(_, end)| {
                self.range_cursor += 1;
                end
            });
        if let Some(end) = end {
            self.command_ends.push(end);
            self.declarations.clear();
            self.version += 1;
        }
    }

    fn declare(&mut self, tables: &NativeTables, form: i64, name: SourceText) {
        let qualified = if name.chars.is_empty() {
            source(&format!("$slot_{}", self.slots.len()))
        } else {
            name.clone()
        };
        self.slots.push(Element::dynamic(
            tables.property_kind,
            tables.call,
            name,
            qualified,
            Some(form),
        ));
        self.declarations.push(Argument { form, sub: vec![] });
        self.version += 1;
    }
}
type ScopeRef = Rc<RefCell<CallScope>>;

struct ResolverProperty {
    code: i64,
    form: Option<i64>,
    name: SourceText,
}
fn resolver_properties(
    definitions: &V,
    field: &str,
    offset: i64,
) -> Result<Vec<ResolverProperty>, Failure> {
    native_optional_values(definitions)?
        .iter()
        .enumerate()
        .map(|(id, info)| {
            Ok(ResolverProperty {
                code: offset + record_int(info, field).unwrap_or(id as i64),
                form: record_int(info, "form"),
                name: record_text(info, "name")?,
            })
        })
        .collect()
}
fn property_elements(
    tables: &NativeTables,
    definitions: Vec<ResolverProperty>,
) -> HashMap<i64, Arc<Element>> {
    definitions
        .into_iter()
        .map(|info| {
            let qualified = if info.name.chars.is_empty() {
                source(&format!("$prop_{}", info.code))
            } else {
                info.name.clone()
            };
            (
                info.code,
                Element::dynamic(
                    tables.property_kind,
                    tables.global,
                    info.name,
                    qualified,
                    info.form,
                ),
            )
        })
        .collect()
}
struct PackState {
    keys: [V; 3],
    counts: (i64, i64),
    properties: Arc<HashMap<i64, Arc<Element>>>,
    commands: Arc<HashMap<i64, SourceText>>,
    metadata: Vec<V>,
    empty_commands: Arc<Vec<V>>,
    scene_commands: HashMap<SourceText, Arc<Vec<V>>>,
    matches: Mutex<Option<(Weak<PackState>, bool)>>,
}
impl Runtime {
    fn pack_state(&self, context: &V) -> Result<Arc<PackState>, Failure> {
        let keys = [
            record_get(context, "inc_property_defs")?,
            record_get(context, "inc_command_defs")?,
            record_get(context, "scene_names")?,
        ];
        let counts = (
            record_int(context, "inc_property_cnt").unwrap_or(0),
            record_int(context, "inc_command_cnt").unwrap_or(0),
        );
        for pack in self.packs.borrow().iter() {
            if pack.counts == counts
                && pack.keys.iter().zip(&keys).all(|(a, b)| match (a, b) {
                    (V::List(a), V::List(b)) => Arc::ptr_eq(a, b),
                    (V::None, V::None) => true,
                    _ => false,
                })
            {
                return Ok(pack.clone());
            }
        }
        let mut metadata = vec![fast_record(
            self,
            vec![
                ("op", V::s("meta_pack_property_count")),
                ("value", V::Int(counts.0)),
            ],
        )?];
        for item in native_optional_values(&keys[0])? {
            let mut fields = vec![("op", V::s("meta_pack_property"))];
            for key in ["id", "form", "size", "name"] {
                fields.push((key, record_get(&item, key)?));
            }
            fields.retain(|(_, value)| !matches!(value, V::None));
            metadata.push(fast_record(self, fields)?);
        }
        metadata.push(fast_record(
            self,
            vec![
                ("op", V::s("meta_pack_command_count")),
                ("value", V::Int(counts.1)),
            ],
        )?);
        let names = native_optional_values(&keys[2])?;
        let mut commands = HashMap::new();
        let mut grouped: HashMap<SourceText, Vec<V>> = HashMap::new();
        for (index, item) in native_optional_values(&keys[1])?.into_iter().enumerate() {
            commands.insert(
                record_int(&item, "id").unwrap_or(index as i64),
                record_text(&item, "name")?,
            );
            let scene_no = record_get(&item, "scn_no")?.int()?;
            let scene = usize::try_from(scene_no)
                .ok()
                .and_then(|id| names.get(id))
                .cloned()
                .unwrap_or(V::None);
            let mut fields = vec![
                ("op", V::s("meta_pack_command")),
                ("id", record_get(&item, "id")?),
                ("name", record_get(&item, "name")?),
                (
                    "scene_no",
                    if matches!(scene, V::None) {
                        V::Int(scene_no)
                    } else {
                        V::None
                    },
                ),
                ("scene", scene.clone()),
                ("offset", record_get(&item, "offset")?),
            ];
            fields.retain(|(_, value)| !matches!(value, V::None));
            let row = fast_record(self, fields)?;
            if let V::Str(name) = scene {
                grouped.entry(name).or_default().push(row);
            } else {
                metadata.push(row);
            }
        }
        let scene_commands = grouped
            .into_iter()
            .map(|(name, rows)| (name, Arc::new(rows)))
            .collect();
        let properties =
            property_elements(&self.native_tables, resolver_properties(&keys[0], "id", 0)?);
        let pack = Arc::new(PackState {
            keys,
            counts,
            properties: Arc::new(properties),
            commands: Arc::new(commands),
            metadata,
            empty_commands: Arc::new(vec![]),
            scene_commands,
            matches: Mutex::new(None),
        });
        let mut packs = self.packs.borrow_mut();
        if packs.len() == 2 {
            packs.remove(0);
        }
        packs.push(pack.clone());
        Ok(pack)
    }
}
struct ResolverInput {
    properties: Vec<ResolverProperty>,
    commands: HashMap<i64, SourceText>,
    global_properties: Option<Arc<HashMap<i64, Arc<Element>>>>,
    global_commands: Option<Arc<HashMap<i64, SourceText>>>,
}
struct ElementResolver {
    tables: Arc<NativeTables>,
    scope: ScopeRef,
    properties: HashMap<i64, Arc<Element>>,
    commands: HashMap<i64, SourceText>,
    global_properties: Option<Arc<HashMap<i64, Arc<Element>>>>,
    global_commands: Option<Arc<HashMap<i64, SourceText>>>,
}
impl ElementResolver {
    fn new(rt: &Runtime, scope: ScopeRef, input: ResolverInput) -> Self {
        let tables = rt.native_tables.clone();
        let properties = property_elements(&tables, input.properties);
        Self {
            tables,
            scope,
            properties,
            commands: input.commands,
            global_properties: input.global_properties,
            global_commands: input.global_commands,
        }
    }
    fn variants(&self, parent: i64, code: i64) -> impl DoubleEndedIterator<Item = Arc<Element>> {
        let system = self.tables.elements.get(&(parent, code));
        let user = if system.is_some() {
            None
        } else {
            let unsigned = code as u32;
            let owner = i64::from((unsigned >> 24) & 0xff);
            let index = i64::from(unsigned & 0xffff);
            if owner == self.tables.call_owner
                && (parent == self.tables.call
                    || self.tables.early_bytecode && parent == self.tables.global)
            {
                self.scope.borrow().slots.get(index as usize).cloned()
            } else if parent == self.tables.global && owner == self.tables.property_owner {
                self.properties
                    .get(&index)
                    .or_else(|| self.global_properties.as_ref()?.get(&index))
                    .cloned()
            } else if parent == self.tables.global && owner == self.tables.command_owner {
                let name = self
                    .commands
                    .get(&index)
                    .or_else(|| self.global_commands.as_ref()?.get(&index))
                    .cloned()
                    .unwrap_or_else(empty_source);
                let qualified = if name.chars.is_empty() {
                    source(&format!("__cmd_{index}"))
                } else {
                    name.clone()
                };
                Some(Element::dynamic(
                    self.tables.command_kind,
                    self.tables.global,
                    name,
                    qualified,
                    None,
                ))
            } else {
                None
            }
        };
        system
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .cloned()
            .chain(user)
    }
}

struct ItemFormatter {
    tables: Arc<NativeTables>,
    strings: Vec<SourceText>,
    with_code: bool,
}
impl ItemFormatter {
    fn item(&self, item: &StackValue, expect: Option<i64>) -> ExpressionText {
        if let Some(expr) = &item.expr
            && expr.len() != 0
        {
            return expr.clone();
        }
        if expect == Some(self.tables.label) {
            return item
                .value
                .map(|value| source(&format!("L{value}")))
                .unwrap_or_else(|| source("label(?)"))
                .into();
        }
        if item.form == Some(self.tables.string) {
            return item
                .value
                .and_then(|value| {
                    usize::try_from(value)
                        .ok()
                        .and_then(|index| self.strings.get(index))
                })
                .map(source_quote)
                .unwrap_or_else(|| {
                    item.value
                        .map(|value| source(&format!("$str[{value}]")))
                        .unwrap_or_else(|| source("\"\""))
                })
                .into();
        }
        if item.form == Some(self.tables.int) || item.form == Some(self.tables.label) {
            let value = item.value.unwrap_or(0);
            if (0..=9).contains(&value) {
                return BYTE_CHARACTERS
                    .with(|chars| chars[value as usize + 48].clone())
                    .into();
            }
            if value < 0 {
                return source(&format!("0x{:08x}", value as u32)).into();
            }
            return source(&value.to_string()).into();
        }
        self.tables.format_form(item.form, self.with_code).into()
    }
}

#[derive(Clone)]
enum ExpressionText {
    Flat(SourceText),
    Joined(Arc<ExpressionParts>),
}
struct ExpressionParts {
    parts: Vec<ExpressionText>,
    length: usize,
}
impl Drop for ExpressionParts {
    fn drop(&mut self) {
        let mut pending = std::mem::take(&mut self.parts);
        while let Some(part) = pending.pop() {
            if let ExpressionText::Joined(part) = part
                && let Some(mut part) = Arc::into_inner(part)
            {
                pending.append(&mut part.parts);
            }
        }
    }
}
impl From<SourceText> for ExpressionText {
    fn from(text: SourceText) -> Self {
        Self::Flat(text)
    }
}
impl ExpressionText {
    fn len(&self) -> usize {
        match self {
            Self::Flat(text) => text.chars.len(),
            Self::Joined(parts) => parts.length,
        }
    }
    fn source(&self) -> SourceText {
        if let Self::Flat(text) = self {
            return text.clone();
        }
        let mut chars = Vec::with_capacity(self.len());
        let mut pending = vec![self];
        while let Some(part) = pending.pop() {
            match part {
                Self::Flat(text) => chars.extend_from_slice(&text.chars),
                Self::Joined(parts) => pending.extend(parts.parts.iter().rev()),
            }
        }
        Text::shared(chars)
    }
    const FLAT_LIMIT: usize = 128;
    fn flat_chars(&self) -> &[u32] {
        match self {
            Self::Flat(text) => &text.chars,
            Self::Joined(_) => unreachable!(),
        }
    }
    fn join(parts: impl AsRef<[Self]> + Into<Vec<Self>>) -> Self {
        let items = parts.as_ref();
        if let [part] = items {
            return part.clone();
        }
        let length = items.iter().map(Self::len).sum();
        if length <= Self::FLAT_LIMIT {
            let mut chars = Vec::with_capacity(length);
            for part in items {
                chars.extend_from_slice(part.flat_chars());
            }
            Self::Flat(Text::shared(chars))
        } else {
            Self::Joined(Arc::new(ExpressionParts {
                parts: parts.into(),
                length,
            }))
        }
    }
    fn delimited(name: Option<Self>, open: SourceText, values: &[Self], close: SourceText) -> Self {
        let length = name.as_ref().map_or(0, Self::len)
            + open.chars.len()
            + close.chars.len()
            + values.len().saturating_sub(1) * 2
            + values.iter().map(Self::len).sum::<usize>();
        if length <= Self::FLAT_LIMIT {
            let mut chars = Vec::with_capacity(length);
            if let Some(name) = name {
                chars.extend_from_slice(name.flat_chars());
            }
            chars.extend_from_slice(&open.chars);
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    chars.extend_from_slice(&[44, 32]);
                }
                chars.extend_from_slice(value.flat_chars());
            }
            chars.extend_from_slice(&close.chars);
            return Self::Flat(Text::shared(chars));
        }
        let mut parts = Vec::with_capacity(3 + values.len() * 2);
        parts.extend(name);
        parts.push(open.into());
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                parts.push(source(", ").into());
            }
            parts.push(value.clone());
        }
        parts.push(close.into());
        Self::Joined(Arc::new(ExpressionParts { parts, length }))
    }
}

#[derive(Clone)]
struct StackValue {
    form: Option<i64>,
    value: Option<i64>,
    receiver: bool,
    expr: Option<ExpressionText>,
}
struct ResolvedPath {
    ret: Option<i64>,
    code: Option<i64>,
    info: Option<Arc<Element>>,
    path: Vec<Option<Arc<Element>>>,
    start: usize,
    end: usize,
}
struct CommandPlan {
    resolved: Option<Rc<ResolvedPath>>,
    start: Option<usize>,
    direct: Option<ExpressionText>,
}
impl CommandPlan {
    fn info(&self) -> Option<&Arc<Element>> {
        self.resolved.as_ref()?.info.as_ref()
    }
}

struct LiteralCall<'a> {
    bytes: &'a [u8],
    operands: Arc<Operands>,
    code: i64,
    expression: Option<ExpressionText>,
}

#[derive(Default)]
struct LiteralCalls<'a> {
    entries: HashMap<&'a [u8], LiteralCall<'a>>,
    version: u64,
    pending: Option<(usize, usize)>,
}

impl<'a> LiteralCalls<'a> {
    const PREFIX: usize = 24;

    fn begin(
        &mut self,
        bytes: &'a [u8],
        offset: usize,
        state: &ExpressionState,
    ) -> Option<&LiteralCall<'a>> {
        let version = state.resolver.scope.borrow().version;
        if self.version != version {
            self.entries.clear();
            self.version = version;
        }
        self.pending = Some((offset, state.stack.len()));
        let tail = &bytes[offset..];
        let call = self.entries.get(tail.get(..Self::PREFIX)?)?;
        tail.starts_with(call.bytes).then_some(call)
    }

    fn remember(
        &mut self,
        bytes: &'a [u8],
        event: &Instruction,
        command: &CommandPlan,
        annotation: &Annotation,
        tables: &NativeTables,
    ) {
        let Some((start, base)) = self.pending.take() else {
            return;
        };
        let slice = &bytes[start..];
        if command.start == Some(base)
            && event.read_flag.is_none()
            && let Some(code) = event.element_code()
            && let Some(operands) = &event.operands
            && let Some(prefix) = slice.get(..Self::PREFIX)
            && self.entries.len() < 256
            && event.args.iter().all(|a| tables.scalar.contains(&a.form))
        {
            self.entries.entry(prefix).or_insert_with(|| LiteralCall {
                bytes: slice,
                operands: operands.clone(),
                code,
                expression: annotation.expr.clone(),
            });
        }
    }
}

struct DirectCommand {
    operands: Arc<Operands>,
    path: Rc<ResolvedPath>,
    source: ExpressionText,
}

#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct CommandKey {
    ret: i64,
    arg_id: i64,
    forms: Vec<i64>,
    named: Vec<i64>,
    stack: Vec<(Option<i64>, Option<i64>, bool)>,
    points: Vec<usize>,
}

struct Instruction {
    op: Opcode,
    operator: u8,
    offset: i64,
    line: Option<i64>,
    form: Option<i64>,
    value: Option<i64>,
    operands: Option<Arc<Operands>>,
}

#[derive(Clone, Default)]
struct Operands {
    arg_id: i64,
    args: Vec<Argument>,
    named: Vec<i64>,
    ret: i64,
    name: Option<SourceText>,
    read_flag: Option<i64>,
}
impl std::ops::Deref for Instruction {
    type Target = Operands;

    fn deref(&self) -> &Operands {
        static EMPTY: std::sync::LazyLock<Operands> = std::sync::LazyLock::new(Operands::default);
        self.operands.as_deref().unwrap_or_else(|| &EMPTY)
    }
}

impl Instruction {
    fn new(op: Opcode, offset: i64, line: Option<i64>) -> Self {
        Self {
            op,
            operator: 0,
            offset,
            line,
            form: None,
            value: None,
            operands: None,
        }
    }

    fn operands_mut(&mut self) -> &mut Operands {
        Arc::make_mut(self.operands.get_or_insert_with(Arc::default))
    }

    fn right_form(&self) -> Option<i64> {
        match self.op {
            Opcode::Assign | Opcode::Operate2 => self.value,
            _ => None,
        }
    }

    fn string_value<'a>(&self, strings: &'a [SourceText]) -> Option<&'a SourceText> {
        strings.get(usize::try_from(self.value?).ok()?)
    }

    fn jump_label(&self) -> Option<i64> {
        match self.op {
            Opcode::Goto
            | Opcode::GotoTrue
            | Opcode::GotoFalse
            | Opcode::Gosub
            | Opcode::GosubStr => self.value,
            _ => None,
        }
    }

    fn target(&self, labels: &[i64]) -> Option<i64> {
        labels
            .get(usize::try_from(self.jump_label()?).ok()?)
            .copied()
    }

    fn element_code(&self) -> Option<i64> {
        if self.op == Opcode::Command {
            self.value
        } else {
            None
        }
    }
}

#[derive(Default)]
struct Annotation {
    expr: Option<ExpressionText>,
    condition: Option<SourceText>,
    size_expr: Option<SourceText>,
    arguments: Vec<ExpressionText>,
    size: Option<i64>,
}

#[derive(Default)]
struct Annotations {
    expressions: Vec<Option<ExpressionText>>,
    declarations: HashMap<usize, Annotation>,
}

impl Annotations {
    fn push(&mut self, entry: Annotation) {
        if entry.size.is_some() || entry.size_expr.is_some() {
            self.declarations.insert(self.expressions.len(), entry);
            self.expressions.push(None);
        } else {
            self.expressions.push(
                entry
                    .expr
                    .or_else(|| entry.condition.map(ExpressionText::Flat)),
            );
        }
    }
    fn source(&self, index: usize) -> SourceText {
        self.expressions[index]
            .as_ref()
            .map(ExpressionText::source)
            .unwrap_or_else(empty_source)
    }
}

struct StackCursor {
    end: usize,
    points: usize,
}
struct ExpressionState {
    tables: Arc<NativeTables>,
    resolver: ElementResolver,
    formatter: ItemFormatter,
    stack: Vec<StackValue>,
    points: Vec<usize>,
    render: bool,
    result_receivers: bool,
    qualified_root: bool,
    gosub_labels: Option<(Vec<i64>, Vec<i64>)>,
    command_fallback: bool,
    cache: HashMap<CommandKey, Option<Rc<ResolvedPath>>>,
    direct: Vec<Option<DirectCommand>>,
    lookup: CommandKey,
    cache_version: u64,
    command_args: Vec<ExpressionText>,
}
impl ExpressionState {
    fn scalar_expression(&self, index: usize, form: i64) -> ExpressionText {
        self.stack
            .get(index)
            .map(|item| self.formatter.item(item, Some(form)))
            .unwrap_or_else(|| source("<?>").into())
    }
    fn push(
        &mut self,
        form: Option<i64>,
        value: Option<i64>,
        receiver: Option<bool>,
        expr: Option<ExpressionText>,
    ) {
        self.stack.push(StackValue {
            form,
            value,
            receiver: receiver
                .unwrap_or_else(|| form.is_some_and(|form| self.tables.receiver.contains(&form))),
            expr,
        });
        if self.stack.last().unwrap().receiver {
            self.points.push(self.stack.len() - 1);
        }
    }
    fn drop_tail(&mut self, start: usize) {
        self.stack.truncate(start);
        while self.points.last().is_some_and(|point| *point >= start) {
            self.points.pop();
        }
    }
    fn pop(&mut self) {
        if self.stack.pop().is_none() {
            return;
        }
        while self
            .points
            .last()
            .is_some_and(|point| *point >= self.stack.len())
        {
            self.points.pop();
        }
    }
    fn consume_element(&mut self) {
        if let Some(start) = self.points.last().copied() {
            self.drop_tail(start);
        } else {
            self.pop();
        }
    }
    fn consume_argument(&mut self, arg: &Argument) {
        if arg.form == self.tables.list {
            let mut cursor = StackCursor {
                end: self.stack.len(),
                points: self.points.len(),
            };
            self.consume_cursor(arg, &mut cursor);
            self.stack.truncate(cursor.end);
            self.points.truncate(cursor.points);
        } else if self.tables.scalar.contains(&arg.form) {
            self.pop();
        } else {
            self.consume_element();
        }
    }
    fn collapse(&mut self, start: usize, form: Option<i64>, expr: Option<ExpressionText>) {
        self.drop_tail(start);
        if form.is_none() {
            self.push(None, None, Some(false), expr);
        } else if form != Some(self.tables.void) {
            self.push(form, None, None, expr);
        }
    }
    fn int_value(&self, item: &StackValue) -> Option<i64> {
        if item.form == Some(self.tables.int) {
            item.value
        } else {
            None
        }
    }
    fn argument_matches(&self, spec: &ArgumentSpec, actual: &Argument) -> bool {
        spec.form.is_none_or(|form| {
            form == actual.form
                || (form == self.tables.int
                    && actual.form == self.tables.int_ref
                    && spec.int_reference)
        })
    }
    fn signature_matches(&self, info: &Element, event: &Instruction) -> bool {
        if info.arguments.is_empty() {
            return true;
        }
        let Some(positional) = event.args.len().checked_sub(event.named.len()) else {
            return false;
        };
        let Some(args) = info
            .arguments
            .get(&event.arg_id)
            .filter(|_| event.arg_id != -1)
        else {
            return false;
        };
        let fixed = args
            .iter()
            .position(|arg| arg.variadic)
            .unwrap_or(args.len());
        if positional < fixed || (fixed == args.len() && positional != fixed) {
            return false;
        }
        if args[..fixed]
            .iter()
            .zip(&event.args[..fixed])
            .any(|(spec, actual)| !self.argument_matches(spec, actual))
        {
            return false;
        }
        let named = info.arguments.get(&-1);
        for (index, id) in event.named.iter().rev().enumerate() {
            let Some(spec) = named.and_then(|args| args.iter().rev().find(|arg| arg.id == *id))
            else {
                return false;
            };
            if !self.argument_matches(spec, &event.args[positional + index]) {
                return false;
            }
        }
        true
    }
    fn scan_path(
        &self,
        items: &[StackValue],
        index: usize,
        parent: i64,
        command: Option<&Instruction>,
    ) -> Option<ResolvedPath> {
        enum Step {
            Scan(usize, i64),
            Choose(usize, i64, Arc<Element>),
        }
        let mut pending = vec![Step::Scan(index, parent)];
        let mut path = vec![None; items.len()];
        let mut path_end = 0;
        while let Some(step) = pending.pop() {
            match step {
                Step::Scan(mut index, mut parent) => {
                    while index < items.len() {
                        let item = &items[index];
                        let Some(code) = self.int_value(item) else {
                            if !item.receiver {
                                break;
                            }
                            let Some(form) = item.form else {
                                break;
                            };
                            parent = form;
                            if command.is_none() && index == items.len() - 1 {
                                return Some(ResolvedPath {
                                    ret: self.tables.receiver_value(Some(parent)),
                                    code: None,
                                    info: None,
                                    path,
                                    start: 0,
                                    end: items.len(),
                                });
                            }
                            index += 1;
                            continue;
                        };
                        if code == self.tables.array {
                            let Some(ret) = self.tables.array_returns.get(&parent).copied() else {
                                break;
                            };
                            if index + 1 >= items.len()
                                || items[index + 1].form != Some(self.tables.int)
                            {
                                break;
                            }
                            if command.is_none() && index + 1 == items.len() - 1 {
                                return Some(ResolvedPath {
                                    ret: Some(ret),
                                    code: None,
                                    info: None,
                                    path,
                                    start: 0,
                                    end: items.len(),
                                });
                            }
                            parent = ret;
                            index += 2;
                            continue;
                        }
                        for info in self.resolver.variants(parent, code).rev() {
                            pending.push(Step::Choose(index, code, info));
                        }
                        break;
                    }
                }
                Step::Choose(index, code, info) => {
                    if index < path_end {
                        path[index..path_end].fill(None);
                    }
                    path_end = index + 1;
                    if info.kind == self.tables.property_kind {
                        path[index] = Some(info.clone());
                        if command.is_none() && index == items.len() - 1 {
                            return Some(ResolvedPath {
                                ret: info.ret,
                                code: None,
                                info: None,
                                path,
                                start: 0,
                                end: items.len(),
                            });
                        }
                        if let Some(ret) = info.ret {
                            pending.push(Step::Scan(index + 1, ret));
                        }
                    } else if info.kind == self.tables.command_kind
                        && index == items.len() - 1
                        && let Some(command) = command
                    {
                        if info.ret.is_some_and(|ret| ret != command.ret) {
                            continue;
                        }
                        if self.signature_matches(&info, command) {
                            path[index] = Some(info.clone());
                            return Some(ResolvedPath {
                                ret: None,
                                code: Some(code),
                                info: Some(info),
                                path,
                                start: 0,
                                end: items.len(),
                            });
                        }
                    }
                }
            }
        }
        None
    }
    fn resolve(&self, end: usize, command: Option<&Instruction>) -> Option<Rc<ResolvedPath>> {
        for start in self.points.iter().rev().copied() {
            if start >= end {
                continue;
            }
            if let Some(mut path) =
                self.scan_path(&self.stack[start..end], 0, self.tables.global, command)
            {
                path.start = start;
                path.end = end;
                return Some(Rc::new(path));
            }
        }
        None
    }

    fn prepare(&mut self, event: &Instruction) -> CommandPlan {
        let (end, point_count) = if event
            .args
            .iter()
            .all(|arg| self.tables.scalar.contains(&arg.form))
        {
            (
                self.stack.len().saturating_sub(event.args.len()),
                self.points.len(),
            )
        } else {
            let mut cursor = StackCursor {
                end: self.stack.len(),
                points: self.points.len(),
            };
            for arg in event.args.iter().rev() {
                self.consume_cursor(arg, &mut cursor);
            }
            (cursor.end, cursor.points)
        };
        let version = self.resolver.scope.borrow().version;
        if self.cache_version != version {
            self.cache.clear();
            self.direct.clear();
            self.cache_version = version;
        }
        if self.render
            && !self.qualified_root
            && let Some(index) = end.checked_sub(1)
            && let Some(code) = self.int_value(&self.stack[index])
            && let Some(operands) = &event.operands
            && self.points.iter().rev().find(|&&point| point < end) == Some(&index)
        {
            const DIRECT_SLOTS: usize = 256;
            let slot = code as usize % DIRECT_SLOTS;
            if let Some(Some(entry)) = self.direct.get(slot)
                && entry.path.code == Some(code)
                && Arc::ptr_eq(&entry.operands, operands)
            {
                return CommandPlan {
                    start: Some(index),
                    resolved: Some(entry.path.clone()),
                    direct: Some(entry.source.clone()),
                };
            }
            if let Some(path) =
                self.scan_path(&self.stack[index..end], 0, self.tables.global, Some(event))
                && path.code == Some(code)
                && let Some(name) = self.render_path(&self.stack[index..end], &path)
                && name.len() != 0
            {
                let source = if event.args.is_empty() {
                    ExpressionText::delimited(Some(name), source("("), &[], source(")"))
                } else {
                    name
                };
                let path = Rc::new(path);
                if self.direct.is_empty() {
                    self.direct.resize_with(DIRECT_SLOTS, || None);
                }
                self.direct[slot] = Some(DirectCommand {
                    operands: operands.clone(),
                    path: path.clone(),
                    source: source.clone(),
                });
                return CommandPlan {
                    start: Some(index),
                    resolved: Some(path),
                    direct: Some(source),
                };
            }
        }
        let cacheable =
            end <= 16 && point_count <= 16 && event.args.len() <= 16 && event.named.len() <= 16;
        let resolved = if cacheable {
            let int = self.tables.int;
            let key = &mut self.lookup;
            key.ret = event.ret;
            key.arg_id = event.arg_id;
            key.forms.clear();
            key.forms.extend(event.args.iter().map(|arg| arg.form));
            key.named.clone_from(&event.named);
            key.stack.clear();
            key.stack.extend(self.stack[..end].iter().map(|item| {
                let value = item.value.filter(|_| item.form == Some(int));
                (item.form, value, item.receiver)
            }));
            key.points.clear();
            key.points
                .extend(self.points.iter().copied().take_while(|point| *point < end));
            if let Some(cached) = self.cache.get(&self.lookup) {
                cached.clone()
            } else {
                let found = self.resolve(end, Some(event));
                if self.cache.len() >= 256 {
                    self.cache.clear();
                }
                self.cache.insert(self.lookup.clone(), found.clone());
                found
            }
        } else {
            self.resolve(end, Some(event))
        };
        let start = resolved
            .as_ref()
            .map(|path| path.start)
            .or_else(|| self.points.last().copied());
        CommandPlan {
            resolved,
            start,
            direct: None,
        }
    }

    fn render_path(&self, items: &[StackValue], path: &ResolvedPath) -> Option<ExpressionText> {
        let mut parent = self.tables.global;
        let mut index = 0;
        let mut parts = Vec::new();
        while index < items.len() {
            let item = &items[index];
            let code = self.int_value(item);
            if code.is_none() {
                parent = item.form?;
                let base = self.formatter.item(item, None);
                parts.clear();
                if base.len() != 0 {
                    parts.push(base);
                }
                index += 1;
            } else if code == Some(self.tables.array) {
                parent = *self.tables.array_returns.get(&parent)?;
                let arg = self.formatter.item(items.get(index + 1)?, None);
                parts.extend([source("[").into(), arg, source("]").into()]);
                index += 2;
            } else {
                let info = path.path.get(index)?.as_ref()?;
                let name = trim_source(&info.name);
                let name = if name.chars.is_empty() {
                    let name = trim_source(&info.qualified);
                    let start = name
                        .chars
                        .iter()
                        .rposition(|code| *code == 46)
                        .map(|index| index + 1)
                        .unwrap_or(0);
                    Arc::new(Text::new(name.chars[start..].to_vec()))
                } else {
                    name
                };
                if items.len() == 1 && !self.qualified_root && !name.chars.is_empty() {
                    return Some(name.into());
                }
                let skip_root = !self.qualified_root
                    && index == 0
                    && items.len() > 1
                    && parent == self.tables.global
                    && info.ret == Some(self.tables.call);
                if !parts.is_empty() {
                    if !name.chars.is_empty() {
                        parts.extend([source(".").into(), name.into()]);
                    }
                } else if !skip_root {
                    let base = if !name.chars.is_empty() && !self.qualified_root {
                        name
                    } else {
                        info.qualified.clone()
                    };
                    if !base.chars.is_empty() {
                        parts.push(base.into());
                    }
                }
                parent = info.ret.unwrap_or(self.tables.global);
                index += 1;
            }
        }
        Some(if parts.is_empty() {
            source(if path.info.is_some() {
                "<?command>"
            } else {
                "<?property>"
            })
            .into()
        } else {
            ExpressionText::join(parts)
        })
    }
    fn peek_expressions(&self, args: &[Argument], values: &mut Vec<ExpressionText>) {
        let mut cursor = StackCursor {
            end: self.stack.len(),
            points: self.points.len(),
        };
        values.reserve(args.len());
        for arg in args.iter().rev() {
            values.push(self.expression_cursor(arg, &mut cursor));
        }
        values.reverse();
    }

    fn peek_expression(&self, form: i64) -> ExpressionText {
        if self.tables.scalar.contains(&form) {
            self.scalar_expression(self.stack.len().wrapping_sub(1), form)
        } else {
            self.expression_cursor(
                &Argument { form, sub: vec![] },
                &mut StackCursor {
                    end: self.stack.len(),
                    points: self.points.len(),
                },
            )
        }
    }

    fn peek_values(&self, args: &[Argument]) -> Vec<V> {
        let mut cursor = StackCursor {
            end: self.stack.len(),
            points: self.points.len(),
        };
        let mut values = Vec::with_capacity(args.len());
        for arg in args.iter().rev() {
            values.push(self.value_cursor(arg, &mut cursor));
        }
        values.reverse();
        values
    }

    fn clip_cursor(&self, cursor: &mut StackCursor) {
        while cursor.points > 0 && self.points[cursor.points - 1] >= cursor.end {
            cursor.points -= 1;
        }
    }
    fn scalar_cursor<'s>(&'s self, cursor: &mut StackCursor) -> Option<&'s StackValue> {
        if cursor.end == 0 {
            return None;
        }
        cursor.end -= 1;
        self.clip_cursor(cursor);
        self.stack.get(cursor.end)
    }
    fn element_cursor(&self, cursor: &mut StackCursor) -> (usize, usize) {
        let end = cursor.end;
        if cursor.points > 0 {
            let start = self.points[cursor.points - 1];
            cursor.end = start;
            self.clip_cursor(cursor);
            (start, end)
        } else {
            self.scalar_cursor(cursor);
            (cursor.end, end)
        }
    }
    fn assignment_target(&self, form: i64, roots: &[i64]) -> Option<&[StackValue]> {
        if form != self.tables.int && form != self.tables.string {
            return None;
        }
        let mut cursor = StackCursor {
            end: self.stack.len(),
            points: self.points.len(),
        };
        if self.scalar_cursor(&mut cursor)?.form != Some(form) || cursor.points == 0 {
            return None;
        }
        let (start, end) = self.element_cursor(&mut cursor);
        let target = &self.stack[start..end];
        if (2..=32).contains(&target.len())
            && roots.contains(&self.int_value(&target[0])?)
            && target.iter().all(|item| item.form == Some(self.tables.int))
        {
            Some(target)
        } else {
            None
        }
    }

    fn consume_cursor(&self, arg: &Argument, cursor: &mut StackCursor) {
        if arg.form != self.tables.list {
            if self.tables.scalar.contains(&arg.form) {
                self.scalar_cursor(cursor);
            } else {
                self.element_cursor(cursor);
            }
            return;
        }
        let mut pending = vec![arg];
        while let Some(arg) = pending.pop() {
            if arg.form == self.tables.list {
                pending.extend(arg.sub.iter());
            } else if self.tables.scalar.contains(&arg.form) {
                self.scalar_cursor(cursor);
            } else {
                self.element_cursor(cursor);
            }
        }
    }
    fn expression_cursor(&self, arg: &Argument, cursor: &mut StackCursor) -> ExpressionText {
        if arg.form != self.tables.list {
            return if self.tables.scalar.contains(&arg.form) {
                self.scalar_cursor(cursor)
                    .map(|item| self.formatter.item(item, Some(arg.form)))
                    .unwrap_or_else(|| source("<?>").into())
            } else {
                self.element_expression_cursor(cursor)
            };
        }
        let mut pending = vec![(arg, false)];
        let mut values = Vec::new();
        while let Some((arg, visited)) = pending.pop() {
            if arg.form == self.tables.list {
                if visited {
                    let mut parts = values.split_off(values.len() - arg.sub.len());
                    parts.reverse();
                    values.push(ExpressionText::delimited(
                        None,
                        source("["),
                        &parts,
                        source("]"),
                    ));
                } else {
                    pending.push((arg, true));
                    pending.extend(arg.sub.iter().map(|arg| (arg, false)));
                }
            } else if self.tables.scalar.contains(&arg.form) {
                values.push(
                    self.scalar_cursor(cursor)
                        .map(|item| self.formatter.item(item, Some(arg.form)))
                        .unwrap_or_else(|| source("<?>").into()),
                );
            } else {
                values.push(self.element_expression_cursor(cursor));
            }
        }
        values.pop().unwrap()
    }

    fn element_expression_cursor(&self, cursor: &mut StackCursor) -> ExpressionText {
        let (start, end) = self.element_cursor(cursor);
        let items = &self.stack[start..end];
        let resolved = self.scan_path(items, 0, self.tables.global, None);
        resolved
            .as_ref()
            .and_then(|path| self.render_path(items, path))
            .or_else(|| items.last().map(|item| self.formatter.item(item, None)))
            .unwrap_or_else(|| source("<?>").into())
    }

    fn scalar_value_cursor(&self, arg: &Argument, cursor: &mut StackCursor) -> V {
        if !self.tables.scalar.contains(&arg.form) {
            self.element_cursor(cursor);
            return V::None;
        }
        self.scalar_cursor(cursor)
            .and_then(|item| item.value)
            .map(|value| {
                if arg.form == self.tables.string {
                    value
                        .try_into()
                        .ok()
                        .and_then(|index: usize| self.formatter.strings.get(index))
                        .cloned()
                        .map(V::Str)
                        .unwrap_or(V::None)
                } else {
                    V::Int(value)
                }
            })
            .unwrap_or(V::None)
    }

    fn value_cursor(&self, arg: &Argument, cursor: &mut StackCursor) -> V {
        if arg.form != self.tables.list {
            return self.scalar_value_cursor(arg, cursor);
        }
        let mut pending = vec![(arg, false)];
        let mut values = Vec::new();
        while let Some((arg, visited)) = pending.pop() {
            if arg.form == self.tables.list {
                if visited {
                    let mut parts = values.split_off(values.len() - arg.sub.len());
                    parts.reverse();
                    values.push(V::list(parts));
                } else {
                    pending.push((arg, true));
                    pending.extend(arg.sub.iter().map(|arg| (arg, false)));
                }
            } else {
                values.push(self.scalar_value_cursor(arg, cursor));
            }
        }
        values.pop().unwrap()
    }

    #[inline]
    fn step(
        &mut self,
        event: &Instruction,
        command: Option<&CommandPlan>,
    ) -> Result<Annotation, Failure> {
        match event.op {
            Opcode::Push => self.push(event.form, event.value, Some(false), None),
            Opcode::ElmPoint => self.points.push(self.stack.len()),
            Opcode::Nl => (),
            Opcode::Text | Opcode::Name => self.pop(),
            _ => return self.step_expression(event, command),
        }
        Ok(Annotation::default())
    }
    fn step_expression(
        &mut self,
        event: &Instruction,
        command: Option<&CommandPlan>,
    ) -> Result<Annotation, Failure> {
        let mut out = Annotation::default();
        match event.op {
            Opcode::Pop => {
                if event
                    .form
                    .is_some_and(|form| self.tables.scalar.contains(&form))
                {
                    if self.render {
                        out.expr = Some(self.scalar_expression(
                            self.stack.len().wrapping_sub(1),
                            event.form.unwrap(),
                        ));
                    }
                    self.pop();
                }
            }
            Opcode::Copy => {
                if let Some(item) = self.stack.last() {
                    let have = item.form;
                    let form = event.form;
                    if (form == Some(self.tables.string) && have == form)
                        || (form.is_some_and(|form| {
                            form == self.tables.int || form == self.tables.label
                        }) && have.is_some_and(|form| {
                            form == self.tables.int || form == self.tables.label
                        }))
                    {
                        self.stack.push(item.clone());
                    }
                }
            }
            Opcode::Property => {
                let resolved = self.resolve(self.stack.len(), None);
                let start = resolved
                    .as_ref()
                    .map(|path| path.start)
                    .or_else(|| self.points.last().copied());
                if let Some(start) = start {
                    let expr = if self.render {
                        resolved
                            .as_ref()
                            .and_then(|path| self.render_path(&self.stack[start..], path))
                    } else {
                        None
                    };
                    let form = resolved.as_ref().and_then(|path| path.ret).or_else(|| {
                        self.stack
                            .get(start)
                            .and_then(|item| self.tables.receiver_value(item.form))
                    });
                    out.expr = expr.clone();
                    self.collapse(start, form, expr);
                } else {
                    self.pop();
                }
            }
            Opcode::CopyElm => {
                if let Some(start) = self
                    .points
                    .last()
                    .copied()
                    .filter(|start| *start < self.stack.len())
                {
                    let next = self.stack.len();
                    self.stack.extend_from_within(start..);
                    self.points.push(next);
                }
            }
            Opcode::Arg => {
                let args = self.resolver.scope.borrow().declarations.clone();
                for arg in args.iter().rev() {
                    self.consume_argument(arg);
                }
            }
            Opcode::DecProp => {
                let form = event
                    .form
                    .ok_or_else(|| Failure("missing declaration form".into()))?;
                if !self.stack.is_empty()
                    && (form == self.tables.int_list || form == self.tables.string_list)
                {
                    out.size = self.stack.last().and_then(|item| self.int_value(item));
                    if self.render {
                        out.size_expr = Some(self.peek_expression(self.tables.int).source());
                    }
                    self.pop();
                }
                self.resolver.scope.borrow_mut().declare(
                    &self.tables,
                    form,
                    event.name.clone().unwrap_or_else(empty_source),
                );
            }
            Opcode::GotoTrue | Opcode::GotoFalse => {
                if self.render && !self.stack.is_empty() {
                    out.condition = Some(self.peek_expression(self.tables.int).source());
                }
                self.pop();
            }
            Opcode::Gosub | Opcode::GosubStr | Opcode::Return => {
                if self.render {
                    self.peek_expressions(&event.args, &mut out.arguments);
                }
                if event.op == Opcode::Return {
                    out.expr = out.arguments.first().cloned();
                } else if self.render
                    && let Some((labels, z_labels)) = &self.gosub_labels
                {
                    let keyword = if event.op == Opcode::Gosub {
                        "gosub"
                    } else {
                        "gosubstr"
                    };
                    let target = event.target(labels);
                    let label = z_labels
                        .iter()
                        .position(|offset| target == Some(*offset))
                        .filter(|index| {
                            *index == 0 || z_labels[*index..].iter().any(|offset| *offset != 0)
                        })
                        .map_or(
                            SceneLabel {
                                z: false,
                                id: event.jump_label().unwrap_or(0),
                            },
                            |index| SceneLabel {
                                z: true,
                                id: index as i64,
                            },
                        )
                        .token();
                    out.expr = Some(if out.arguments.is_empty() {
                        source_concat(&[&source(keyword).chars, &[32], &label.chars]).into()
                    } else {
                        ExpressionText::delimited(
                            None,
                            source(&format!("{keyword}(")),
                            &out.arguments,
                            source_concat(&[&[41, 32], &label.chars]),
                        )
                    });
                }
                for arg in event.args.iter().rev() {
                    self.consume_argument(arg);
                }
                if event.op == Opcode::Return {
                    self.stack.clear();
                    self.points.clear();
                } else {
                    self.push(
                        Some(if event.op == Opcode::Gosub {
                            self.tables.int
                        } else {
                            self.tables.string
                        }),
                        None,
                        (!self.result_receivers).then_some(false),
                        out.expr.clone(),
                    );
                }
            }
            Opcode::Assign => {
                if self.render {
                    let mut cursor = StackCursor {
                        end: self.stack.len(),
                        points: self.points.len(),
                    };
                    let right = self.expression_cursor(
                        &Argument {
                            form: event.right_form().unwrap_or(self.tables.int),
                            sub: vec![],
                        },
                        &mut cursor,
                    );
                    let left = self.element_expression_cursor(&mut cursor);
                    out.expr = Some(ExpressionText::join([left, source(" = ").into(), right]));
                }
                if let Some(start) = self.points.last().copied() {
                    self.drop_tail(start);
                } else {
                    self.pop();
                }
            }
            Opcode::Operate1 => {
                let form = event.form.unwrap_or(self.tables.int);
                let operator = i64::from(event.operator);
                let rhs = if self.render {
                    Some(self.peek_expression(form))
                } else {
                    None
                };
                out.expr = rhs.clone();
                self.pop();
                if form == self.tables.int && self.tables.unary_int.contains(&operator) {
                    let expr = rhs.as_ref().and_then(|rhs| {
                        self.tables.unary.get(&operator).map(|op| {
                            if rhs.len() + op.chars.len() + 2 <= ExpressionText::FLAT_LIMIT {
                                return source_concat(&[&[40], &op.chars, rhs.flat_chars(), &[41]])
                                    .into();
                            }
                            ExpressionText::join([
                                source("(").into(),
                                op.clone().into(),
                                rhs.clone(),
                                source(")").into(),
                            ])
                        })
                    });
                    self.push(
                        Some(self.tables.int),
                        None,
                        (!self.result_receivers).then_some(false),
                        expr,
                    );
                }
            }
            Opcode::Operate2 => {
                let left = event.form.unwrap_or(self.tables.int);
                let right = event.right_form().unwrap_or(self.tables.int);
                let operator = i64::from(event.operator);
                let expr = if self.render {
                    let args = if self.tables.scalar.contains(&left)
                        && self.tables.scalar.contains(&right)
                    {
                        [
                            self.scalar_expression(self.stack.len().wrapping_sub(2), left),
                            self.scalar_expression(self.stack.len().wrapping_sub(1), right),
                        ]
                    } else {
                        let mut cursor = StackCursor {
                            end: self.stack.len(),
                            points: self.points.len(),
                        };
                        let right = self.expression_cursor(
                            &Argument {
                                form: right,
                                sub: vec![],
                            },
                            &mut cursor,
                        );
                        let left = self.expression_cursor(
                            &Argument {
                                form: left,
                                sub: vec![],
                            },
                            &mut cursor,
                        );
                        [left, right]
                    };
                    self.tables.binary.get(&operator).map(|op| {
                        let [left, right] = args;
                        if left.len() + right.len() + op.chars.len() + 4
                            <= ExpressionText::FLAT_LIMIT
                        {
                            return source_concat(&[
                                &[40],
                                left.flat_chars(),
                                &[32],
                                &op.chars,
                                &[32],
                                right.flat_chars(),
                                &[41],
                            ])
                            .into();
                        }
                        ExpressionText::join([
                            source("(").into(),
                            left,
                            source(" ").into(),
                            op.clone().into(),
                            source(" ").into(),
                            right,
                            source(")").into(),
                        ])
                    })
                } else {
                    None
                };
                out.expr = expr.clone();
                self.pop();
                self.pop();
                let form = if left == self.tables.int && right == self.tables.int {
                    Some(self.tables.int)
                } else if left == self.tables.string
                    && ((right == self.tables.int && operator == self.tables.multiply)
                        || (right == self.tables.string && operator == self.tables.plus))
                {
                    Some(self.tables.string)
                } else if left == self.tables.string
                    && right == self.tables.string
                    && self.tables.string_compare.contains(&operator)
                {
                    Some(self.tables.int)
                } else {
                    None
                };
                if let Some(form) = form {
                    self.push(
                        Some(form),
                        None,
                        (!self.result_receivers).then_some(false),
                        expr,
                    );
                }
            }
            Opcode::Command => {
                let prepared;
                let command = if let Some(command) = command {
                    command
                } else {
                    prepared = self.prepare(event);
                    &prepared
                };
                let mut expr = None;
                if let Some(direct) = command.direct.as_ref().filter(|_| event.args.is_empty()) {
                    out.expr = Some(direct.clone());
                    expr = out.expr.clone();
                } else if self.render {
                    let mut args = std::mem::take(&mut self.command_args);
                    self.peek_expressions(&event.args, &mut args);
                    let mut info = command.info().cloned();
                    let mut name = command.direct.clone().or_else(|| {
                        command.resolved.as_ref().and_then(|path| {
                            self.render_path(&self.stack[path.start..path.end], path)
                        })
                    });
                    if self.command_fallback
                        && name.as_ref().is_none_or(|name| name.len() == 0)
                        && let Some(code) = event.element_code()
                        && let Some(fallback) = self
                            .resolver
                            .variants(self.tables.global, code)
                            .next()
                            .filter(|info| info.kind == self.tables.command_kind)
                    {
                        let fallback_name = if fallback.name.chars.is_empty() {
                            fallback.qualified.clone()
                        } else {
                            fallback.name.clone()
                        };
                        name = Some(fallback_name.into());
                        info = Some(fallback);
                    }
                    if let Some(name) = name.filter(|name| name.len() != 0) {
                        if let Some(info) = &info
                            && let Some(named) = info.arguments.get(&-1)
                            && let Some(start) = args.len().checked_sub(event.named.len())
                        {
                            for (index, id) in event.named.iter().rev().enumerate() {
                                if let Some(spec) = named
                                    .iter()
                                    .rev()
                                    .find(|spec| spec.id == *id)
                                    .filter(|spec| !spec.name.chars.is_empty())
                                {
                                    args[start + index] = ExpressionText::join([
                                        spec.name.clone().into(),
                                        source("=").into(),
                                        args[start + index].clone(),
                                    ]);
                                }
                            }
                        }
                        expr = Some(ExpressionText::delimited(
                            Some(name),
                            source("("),
                            &args,
                            source(")"),
                        ));
                        out.expr = expr.clone();
                    }
                    args.clear();
                    self.command_args = args;
                }
                if let Some(start) = command.start {
                    self.collapse(start, Some(event.ret), expr);
                } else {
                    for arg in event.args.iter().rev() {
                        self.consume_argument(arg);
                    }
                    self.consume_element();
                    if event.ret != self.tables.void {
                        self.push(Some(event.ret), None, None, expr);
                    }
                }
            }
            _ => (),
        }
        Ok(out)
    }
}
fn trim_source_chars(chars: &[u32]) -> &[u32] {
    let start = chars
        .iter()
        .position(|code| !is_space(*code))
        .unwrap_or(chars.len());
    let end = chars[start..]
        .iter()
        .rposition(|code| !is_space(*code))
        .map(|index| start + index + 1)
        .unwrap_or(start);
    &chars[start..end]
}
fn trim_source_slice(text: &SourceText, start: usize, end: usize) -> SourceText {
    let chars = trim_source_chars(&text.chars[start..end]);
    if chars.len() == text.chars.len() {
        text.clone()
    } else {
        Arc::new(Text::new(chars.to_vec()))
    }
}
fn trim_source(text: &SourceText) -> SourceText {
    trim_source_slice(text, 0, text.chars.len())
}

enum NativeObject {
    Payload(Arc<PayloadTrace>),
    Scene(Arc<DecompileScene>),
    Rendered {
        context: V,
        analysis: Arc<SceneAnalysis>,
        source: Result<String, String>,
    },
    Hints(Arc<DecompileHints>),
}

impl NativeObject {
    fn value(self) -> V {
        V::Native(Arc::new(self))
    }
}

fn native_optional_values(value: &V) -> Result<Vec<V>, Failure> {
    if matches!(value, V::None) {
        Ok(vec![])
    } else {
        values(value)
    }
}

struct Bytecode<'a> {
    bytes: &'a [u8],
    position: usize,
    command_cache: Option<HashMap<&'a [u8], Arc<Operands>>>,
}
impl<'a> Bytecode<'a> {
    fn byte(&mut self) -> Option<u8> {
        let value = *self.bytes.get(self.position)?;
        self.position += 1;
        Some(value)
    }
    fn integer(&mut self) -> Option<i64> {
        let end = self.position.checked_add(4)?;
        let bytes = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(i64::from(i32::from_le_bytes(bytes.try_into().ok()?)))
    }
    #[inline]
    fn instruction(
        &mut self,
        tables: &NativeTables,
        call_names: &[SourceText],
        line: &mut Option<i64>,
    ) -> Option<Instruction> {
        let offset = self.position;
        let op = tables.opcodes[self.byte()? as usize];
        let mut event = Instruction::new(op, offset as i64, *line);
        match op {
            Opcode::Nl => {
                let value = self.integer()?;
                *line = Some(value);
                event.line = *line;
                event.value = Some(value);
            }
            Opcode::Push => {
                event.form = Some(self.integer()?);
                event.value = Some(self.integer()?);
            }
            Opcode::Pop | Opcode::Copy => event.form = Some(self.integer()?),
            Opcode::DecProp => {
                event.form = Some(self.integer()?);
                let id = self.integer()?;
                event.value = Some(id);
                event.operands_mut().name = Some(
                    usize::try_from(id)
                        .ok()
                        .and_then(|id| call_names.get(id))
                        .cloned()
                        .unwrap_or_else(empty_source),
                );
            }
            Opcode::Goto | Opcode::GotoTrue | Opcode::GotoFalse => {
                event.value = Some(self.integer()?)
            }
            Opcode::Gosub | Opcode::GosubStr => {
                event.value = Some(self.integer()?);
                event.operands_mut().args = self.arguments(tables.list)?;
            }
            Opcode::Return => event.operands_mut().args = self.arguments(tables.list)?,
            Opcode::Assign => {
                event.form = Some(self.integer()?);
                event.value = Some(self.integer()?);
                if !tables.early_bytecode {
                    event.operands_mut().arg_id = self.integer()?;
                }
            }
            Opcode::Operate1 => {
                event.form = Some(self.integer()?);
                event.operator = self.byte()?;
            }
            Opcode::Operate2 => {
                event.form = Some(self.integer()?);
                event.value = Some(self.integer()?);
                event.operator = self.byte()?;
            }
            Opcode::Text => event.operands_mut().read_flag = Some(self.integer()?),
            Opcode::Command => event.operands = Some(self.command(tables)?),
            _ => (),
        }
        Some(event)
    }
    fn command_key(&self, early_bytecode: bool) -> Option<&'a [u8]> {
        self.command_cache.as_ref()?;
        let bytes = &self.bytes[self.position..];
        let count_at = |offset: usize| {
            let count = u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?);
            (count <= 16).then_some(count as usize)
        };
        let args = count_at(4)?;
        if early_bytecode {
            return bytes.get(..12 + args * 4);
        }
        let named = count_at(8 + args * 4)?;
        bytes.get(..16 + (args + named) * 4)
    }
    fn command(&mut self, tables: &NativeTables) -> Option<Arc<Operands>> {
        let start = self.position;
        let key = self.command_key(tables.early_bytecode);
        if let Some(key) = key
            && let Some(operands) = self.command_cache.as_ref()?.get(key)
        {
            self.position += key.len();
            return Some(operands.clone());
        }
        let arg_id = self.integer()?;
        let args = self.arguments(tables.list)?;
        let count = if tables.early_bytecode {
            0
        } else {
            self.argument_count()?
        };
        let mut named = Vec::with_capacity(count);
        for _ in 0..count {
            named.push(self.integer()?);
        }
        let operands = Arc::new(Operands {
            arg_id,
            args,
            named,
            ret: self.integer()?,
            ..Operands::default()
        });
        if let Some(key) = key
            && start + key.len() == self.position
            && let Some(cache) = &mut self.command_cache
            && cache.len() < 256
        {
            cache.insert(key, operands.clone());
        }
        Some(operands)
    }
    fn argument_count(&mut self) -> Option<usize> {
        let count = usize::try_from(self.integer()?).ok()?;
        (count <= (self.bytes.len() - self.position) / 4).then_some(count)
    }

    fn arguments(&mut self, list: i64) -> Option<Vec<Argument>> {
        let mut count = self.argument_count()?;
        let mut args = Vec::with_capacity(count);
        let mut frames: Vec<(usize, Vec<Argument>)> = Vec::new();
        loop {
            while args.len() < count {
                let form = self.integer()?;
                args.push(Argument {
                    form,
                    sub: Vec::new(),
                });
                if form == list {
                    let nested_count = self.argument_count()?;
                    frames.push((count, args));
                    count = nested_count;
                    args = Vec::with_capacity(count);
                }
            }
            args.reverse();
            let Some((parent_count, mut parent)) = frames.pop() else {
                return Some(args);
            };
            parent.last_mut().unwrap().sub = args;
            count = parent_count;
            args = parent;
        }
    }
}

struct TraceMode {
    payload: bool,
    koe: bool,
}
fn fast_record(rt: &Runtime, fields: Vec<(&'static str, V)>) -> R {
    let mut mapping = OrderedMap {
        entries: Vec::with_capacity(fields.len()),
        indices: HashMap::with_capacity(fields.len()),
    };
    for (key, value) in fields {
        mapping.insert(rt.literal(key), value)?;
    }
    Ok(V::Dict(Arc::new(mapping)))
}
fn argument_values(tables: &NativeTables, args: &[Argument]) -> Result<V, Failure> {
    let mut frames = vec![(args, 0, Vec::new())];
    loop {
        let (args, index, values) = frames.last_mut().unwrap();
        if *index == args.len() {
            let (_, _, values) = frames.pop().unwrap();
            let value = V::list(values);
            if let Some((args, index, values)) = frames.last_mut() {
                values.push(native_record(vec![
                    ("form", V::Int(args[*index - 1].form)),
                    ("sub", value),
                ])?);
            } else {
                return Ok(value);
            }
        } else {
            let arg = &args[*index];
            *index += 1;
            if arg.form == tables.list {
                frames.push((&arg.sub, 0, Vec::new()));
            } else {
                values.push(native_record(vec![("form", V::Int(arg.form))])?);
            }
        }
    }
}
fn koe_command(event: &Instruction, command: &CommandPlan, values: Vec<V>) -> R {
    let info = command.info();
    let positional = event.args.len() as i64 - event.named.len() as i64;
    let mut named = OrderedMap::new();
    if let Ok(start) = usize::try_from(positional)
        && let Some(specs) = info.and_then(|info| info.arguments.get(&-1))
    {
        for (index, id) in event.named.iter().rev().enumerate() {
            if let Some(spec) = specs
                .iter()
                .rev()
                .find(|spec| spec.id == *id)
                .filter(|spec| !spec.name.chars.is_empty())
            {
                named.insert(V::Str(spec.name.clone()), values[start + index].clone())?;
            }
        }
    }
    Ok(V::list(vec![
        V::Int(event.offset),
        optional_text(
            info.map(|info| info.qualified.clone())
                .filter(|name| !name.chars.is_empty()),
        ),
        optional_int(event.element_code()),
        V::Int(positional),
        V::list(values),
        if named.entries.is_empty() {
            V::None
        } else {
            V::Dict(Arc::new(named))
        },
    ]))
}
fn trace_instruction(rt: &Runtime, event: &Instruction, command: Option<&CommandPlan>) -> R {
    let opcode = match event.op {
        Opcode::Unknown(code) => source(&format!("OP_{code:02X}")),
        op => source(op.name()),
    };
    let mut fields = vec![("op", V::Str(opcode)), ("ofs", V::Int(event.offset))];
    if let Some(flag) = event.read_flag {
        fields.push(("read_flag", V::Int(flag)));
    }
    match event.op {
        Opcode::Push => fields.extend([
            ("form", optional_int(event.form)),
            ("value", optional_int(event.value)),
        ]),
        Opcode::Pop | Opcode::Copy => fields.push(("form", optional_int(event.form))),
        Opcode::DecProp => fields.extend([
            ("form", optional_int(event.form)),
            (
                "name",
                V::Str(event.name.clone().unwrap_or_else(empty_source)),
            ),
        ]),
        Opcode::Gosub | Opcode::GosubStr | Opcode::Return => fields.push((
            "arg_layout",
            argument_values(&rt.native_tables, &event.args)?,
        )),
        Opcode::Assign => fields.push(("right_form", optional_int(event.right_form()))),
        Opcode::Operate1 => fields.extend([
            ("form", optional_int(event.form)),
            ("opr", V::Int(i64::from(event.operator))),
        ]),
        Opcode::Operate2 => fields.extend([
            ("left_form", optional_int(event.form)),
            ("right_form", optional_int(event.right_form())),
            ("opr", V::Int(i64::from(event.operator))),
        ]),
        Opcode::Command => fields.extend([
            (
                "arg_layout",
                argument_values(&rt.native_tables, &event.args)?,
            ),
            (
                "named_ids",
                V::list(event.named.iter().copied().map(V::Int).collect()),
            ),
            ("ret_form", V::Int(event.ret)),
            ("arg_list_id", V::Int(event.arg_id)),
        ]),
        _ => (),
    }
    if event.op == Opcode::Command {
        let info = command.and_then(CommandPlan::info);
        fields.push((
            "_call_name",
            optional_text(
                info.map(|info| info.qualified.clone())
                    .filter(|name| !name.chars.is_empty()),
            ),
        ));
    }
    fast_record(rt, fields)
}
fn display_source(value: &SourceText) -> Result<String, Failure> {
    value
        .chars
        .iter()
        .map(|code| {
            char::from_u32(*code)
                .ok_or_else(|| Failure("surrogate cannot be used as UTF-8 source".into()))
        })
        .collect()
}

fn append_dump_text<const ESCAPE: bool>(out: &mut String, text: &Text) -> Result<(), Failure> {
    for &code in &text.chars {
        let ch = char::from_u32(code)
            .ok_or_else(|| Failure("surrogate cannot be used as UTF-8 source".into()))?;
        if ESCAPE {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                _ => out.push(ch),
            }
        } else if ch == '\n' {
            out.push_str("\r\n");
        } else {
            out.push(ch);
        }
    }
    Ok(())
}

fn append_dump_form(out: &mut String, tables: &NativeTables, form: Option<i64>) {
    if let Some(form) = form {
        if let Some((_, text)) = tables.coded_forms.get(&form) {
            out.push_str(text);
        } else {
            write!(out, "form({form})").unwrap();
        }
    } else {
        out.push_str("<?>");
    }
}

fn append_dump_arguments(
    out: &mut String,
    tables: &NativeTables,
    args: &[Argument],
) -> Result<(), Failure> {
    let mut iter = args.iter();
    let mut parents = Vec::new();
    let mut separate = false;
    loop {
        if let Some(arg) = iter.next() {
            if separate {
                out.push_str(", ");
            }
            if arg.form == tables.list {
                append_dump_text::<false>(out, &tables.list_name)?;
                out.push('[');
                parents.push(iter);
                iter = arg.sub.iter();
                separate = false;
            } else {
                append_dump_form(out, tables, Some(arg.form));
                separate = true;
            }
        } else if let Some(parent) = parents.pop() {
            out.push(']');
            iter = parent;
            separate = true;
        } else {
            return Ok(());
        }
    }
}

fn append_dump_annotation(
    out: &mut String,
    name: &str,
    value: Option<&Text>,
) -> Result<(), Failure> {
    if let Some(value) = value.filter(|text| !text.chars.is_empty()) {
        write!(out, " ; {name}=").unwrap();
        append_dump_text::<false>(out, value)?;
    }
    Ok(())
}
fn dump_instruction(
    out: &mut String,
    tables: &NativeTables,
    event: &Instruction,
    strings: &[SourceText],
    labels: &[i64],
    annotation: &Annotation,
    command: Option<&CommandPlan>,
) -> Result<(), Failure> {
    write!(out, "{:08X}: ", event.offset).unwrap();
    match event.op {
        Opcode::Unknown(code) => write!(out, "OP_{code:02X}").unwrap(),
        op => out.push_str(op.name()),
    }
    match event.op {
        Opcode::Nl => write!(out, " {}", event.value.unwrap_or(0)).unwrap(),
        Opcode::Push => {
            out.push(' ');
            append_dump_form(out, tables, event.form);
            write!(out, ", {}", event.value.unwrap_or(0)).unwrap();
            if event.form == Some(tables.string)
                && let Some(value) = event.string_value(strings)
            {
                out.push_str(" ; \"");
                append_dump_text::<true>(out, value)?;
                out.push('"');
            }
        }
        Opcode::Pop | Opcode::Copy => {
            out.push(' ');
            append_dump_form(out, tables, event.form);
        }
        Opcode::Property
        | Opcode::CopyElm
        | Opcode::ElmPoint
        | Opcode::Arg
        | Opcode::SelStart
        | Opcode::SelEnd => append_dump_annotation(
            out,
            "expr",
            annotation
                .expr
                .as_ref()
                .map(ExpressionText::source)
                .as_deref(),
        )?,
        Opcode::DecProp => {
            out.push(' ');
            append_dump_form(out, tables, event.form);
            write!(out, ", {}", event.value.unwrap_or(0)).unwrap();
            if let Some(size) = annotation.size {
                write!(out, " size={size}").unwrap();
            }
            if let Some(name) = event.name.as_ref().filter(|name| !name.chars.is_empty()) {
                out.push_str(" name=");
                append_dump_text::<false>(out, name)?;
            }
            append_dump_annotation(out, "expr", annotation.size_expr.as_deref())?;
        }
        Opcode::Goto | Opcode::GotoTrue | Opcode::GotoFalse => {
            write!(out, " L{}", event.jump_label().unwrap_or(0)).unwrap();
            if let Some(target) = event.target(labels) {
                write!(out, " -> {:08X}", target as u32).unwrap();
            }
            append_dump_annotation(out, "cond", annotation.condition.as_deref())?;
        }
        Opcode::Gosub | Opcode::GosubStr => {
            let id = event.jump_label().unwrap_or(0);
            write!(out, " L{id} argc={} forms=[", event.args.len()).unwrap();
            append_dump_arguments(out, tables, &event.args)?;
            out.push(']');
            if let Some(target) = event.target(labels) {
                write!(out, " -> {:08X}", target as u32).unwrap();
            }
            let keyword = if event.op == Opcode::Gosub {
                "gosub"
            } else {
                "gosubstr"
            };
            write!(out, " ; expr={keyword} L{id}").unwrap();
            if !annotation.arguments.is_empty() {
                out.push('(');
                for (index, value) in annotation.arguments.iter().enumerate() {
                    if index != 0 {
                        out.push_str(", ");
                    }
                    append_dump_text::<false>(out, &value.source())?;
                }
                out.push(')');
            }
        }
        Opcode::Return => {
            write!(out, " argc={} forms=[", event.args.len()).unwrap();
            append_dump_arguments(out, tables, &event.args)?;
            out.push_str("] ; expr=return");
            if let Some(value) = annotation.arguments.first() {
                out.push_str(" (");
                append_dump_text::<false>(out, &value.source())?;
                out.push(')');
            }
        }
        Opcode::Assign => {
            out.push_str(" l=");
            append_dump_form(out, tables, event.form);
            out.push_str(" r=");
            append_dump_form(out, tables, event.right_form());
            write!(out, " al_id={}", event.arg_id).unwrap();
            append_dump_annotation(
                out,
                "expr",
                annotation
                    .expr
                    .as_ref()
                    .map(ExpressionText::source)
                    .as_deref(),
            )?;
        }
        Opcode::Operate1 => {
            out.push(' ');
            append_dump_form(out, tables, event.form);
            write!(out, " op={}", event.operator).unwrap();
        }
        Opcode::Operate2 => {
            out.push(' ');
            append_dump_form(out, tables, event.form);
            out.push_str(", ");
            append_dump_form(out, tables, event.right_form());
            write!(out, " op={}", event.operator).unwrap();
        }
        Opcode::Text | Opcode::Name => {
            let text = event.string_value(strings);
            if event.op == Opcode::Text {
                write!(out, " read_flag={}", event.read_flag.unwrap_or(0)).unwrap();
                if let Some(text) = text {
                    out.push_str(" ; \"");
                    append_dump_text::<true>(out, text)?;
                    out.push('"');
                }
            } else if let Some(text) = text {
                out.push_str(" \"");
                append_dump_text::<true>(out, text)?;
                out.push('"');
            }
        }
        Opcode::Command => {
            write!(
                out,
                " arg_list={} argc={} args=[",
                event.arg_id,
                event.args.len()
            )
            .unwrap();
            append_dump_arguments(out, tables, &event.args)?;
            write!(
                out,
                "] named={} named_ids={:?} ret=",
                event.named.len(),
                event.named,
            )
            .unwrap();
            append_dump_form(out, tables, Some(event.ret));
            if let Some(flag) = event.read_flag {
                write!(out, " read_flag={flag}").unwrap();
            }
            if let Some(code) = event.element_code() {
                if code < 0 {
                    out.push_str(" ec=-");
                } else {
                    write!(out, " ec=0x{code:08X}").unwrap();
                }
            }
            if let Some(name) = command
                .and_then(CommandPlan::info)
                .map(|info| &info.qualified)
                .filter(|name| !name.chars.is_empty())
            {
                out.push(' ');
                append_dump_text::<false>(out, name)?;
            }
            append_dump_annotation(
                out,
                "expr",
                annotation
                    .expr
                    .as_ref()
                    .map(ExpressionText::source)
                    .as_deref(),
            )?;
        }
        _ => (),
    }
    out.push_str("\r\n");
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum InstructionBoundary {
    Unseen,
    Label,
    Decoded,
}

struct DisassembledScene {
    lines: String,
    trace: Option<V>,
    status: V,
}
fn decode_scene(rt: &Runtime, parameters: &V) -> Result<DisassembledScene, Failure> {
    let scn = record_get(parameters, "scn")?;
    let V::Bytes(scn) = scn else {
        return Err(Failure("native bytecode required".into()));
    };
    let strings_value = record_get(parameters, "str_list")?;
    let strings = values(&strings_value)?
        .iter()
        .map(source_text)
        .collect::<Result<Vec<_>, _>>()?;
    let labels_value = record_get(parameters, "label_list")?;
    let labels = values(&labels_value)?
        .iter()
        .map(V::int)
        .collect::<Result<Vec<_>, _>>()?;
    let z_labels = values(&record_get(parameters, "z_label_list")?)?
        .iter()
        .map(V::int)
        .collect::<Result<Vec<_>, _>>()?;
    let command_labels = native_optional_values(&record_get(parameters, "cmd_label_list")?)?;
    let properties = record_get(parameters, "scn_prop_defs")?;
    let commands = native_optional_values(&record_get(parameters, "scn_cmd_names")?)?;
    let call_names = native_optional_values(&record_get(parameters, "call_prop_names")?)?
        .iter()
        .map(source_text)
        .collect::<Result<Vec<_>, _>>()?;
    let context = record_get(parameters, "pack_context")?;
    let context = if matches!(context, V::None) {
        V::Dict(Arc::new(OrderedMap::new()))
    } else {
        context
    };
    let with_trace = matches!(record_get(parameters, "with_trace")?, V::Bool(true));
    let emit_text = matches!(record_get(parameters, "emit_text")?, V::Bool(true));
    let profile = record_get(parameters, "trace_profile")?;
    let profile = if let V::Str(profile) = profile {
        Some(profile)
    } else {
        None
    };
    let mode = TraceMode {
        payload: profile
            .as_ref()
            .is_some_and(|value| value.eq_str("payload")),
        koe: profile.as_ref().is_some_and(|value| value.eq_str("koe")),
    };
    let literal_dialogues = with_trace
        && !emit_text
        && profile
            .as_ref()
            .is_some_and(|value| value.eq_str("literal_dialogues"));
    let string_count = if literal_dialogues {
        record_int(parameters, "string_count")
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(|| Failure("missing string count".into()))?
    } else {
        strings.len()
    };
    let koe_filter =
        native_optional_values(&record_get(parameters, "koe_filter").unwrap_or(V::None))?;
    let koe_ignore = native_optional_values(koe_filter.first().unwrap_or(&V::None))?
        .iter()
        .map(source_text)
        .collect::<Result<std::collections::HashSet<_>, _>>()?;
    let mut koe_stack = [false; 256];
    if let Some(V::Bytes(opcodes)) = koe_filter.get(1) {
        for &code in opcodes.iter() {
            koe_stack[code as usize] = true;
        }
    }
    let koe_assignment_roots = native_optional_values(koe_filter.get(2).unwrap_or(&V::None))?
        .iter()
        .map(V::int)
        .collect::<Result<Vec<_>, _>>()?;
    let mut ranges = OrderedMap::new();
    let scope = Rc::new(RefCell::new(CallScope {
        ranges: vec![],
        range_cursor: 0,
        slots: vec![],
        declarations: vec![],
        command_ends: vec![],
        version: 0,
    }));
    let global_property_count = record_int(&context, "inc_property_cnt").unwrap_or(0).max(0);
    let global_command_count = record_int(&context, "inc_command_cnt").unwrap_or(0).max(0);
    let mut command_starts = HashSet::with_capacity(command_labels.len());
    let mut defines_global_command = false;
    for entry in &command_labels {
        let pair = values(entry)?;
        let [id, start, ..] = pair.as_slice() else {
            return Err(Failure("missing command label".into()));
        };
        command_starts.insert(start.int()?);
        defines_global_command |= id.int()? < global_command_count;
    }
    let pack = rt.pack_state(&context)?;
    let resolver_props = resolver_properties(&properties, "code", global_property_count)?;
    let mut resolver_commands = HashMap::new();
    for (id, name) in commands.iter().enumerate() {
        let id = global_command_count + id as i64;
        if pack
            .commands
            .get(&id)
            .is_none_or(|name| name.chars.is_empty())
        {
            resolver_commands.insert(id, source_text(name)?);
        }
    }
    let resolver = ElementResolver::new(
        rt,
        scope.clone(),
        ResolverInput {
            properties: resolver_props,
            commands: resolver_commands,
            global_properties: Some(pack.properties.clone()),
            global_commands: Some(pack.commands.clone()),
        },
    );
    let decompile = with_trace
        && profile
            .as_ref()
            .is_some_and(|value| value.eq_str("decompile"));
    let decompile_style = decompile && !emit_text;
    let annotation_budget =
        record_int(parameters, "annotation_budget").map(|budget| budget.max(0) as usize);
    let has_commands = !command_starts.is_empty() || !commands.is_empty();
    let render_early = decompile_style
        && !defines_global_command
        && annotation_budget.is_some_and(|budget| scn.len() <= budget / 8);
    let cache_literal_calls = render_early && !has_commands;
    let annotate = decompile_style && (annotation_budget.is_none() || render_early);
    let mut replay = (decompile_style
        && (!render_early || has_commands)
        && annotation_budget.is_some_and(|budget| scn.len() <= budget))
    .then(|| SceneReplay {
        bytes: scn.clone(),
        commands: Vec::new(),
        text_values: Vec::new(),
        call_names: Vec::new(),
        event_count: 0,
    });
    let hints_only = replay.is_some() && !has_commands;
    let annotation_commands = if annotate {
        resolver.commands.clone()
    } else {
        HashMap::new()
    };
    let formatter = ItemFormatter {
        tables: rt.native_tables.clone(),
        strings: if emit_text || annotate || (with_trace && mode.koe) {
            strings.clone()
        } else {
            Vec::new()
        },
        with_code: !decompile_style,
    };
    let mut state = ExpressionState {
        tables: rt.native_tables.clone(),
        resolver,
        formatter,
        stack: vec![],
        points: vec![],
        render: emit_text || annotate,
        result_receivers: decompile_style,
        qualified_root: !decompile_style,
        gosub_labels: decompile_style.then(|| (labels.clone(), z_labels.clone())),
        command_fallback: decompile_style,
        cache: HashMap::new(),
        direct: Vec::new(),
        lookup: CommandKey::default(),
        cache_version: u64::MAX,
        command_args: Vec::new(),
    };
    let mut labels_at: HashMap<i64, Vec<SourceText>> = HashMap::new();
    if emit_text {
        for (prefix, offsets) in [("L", &labels), ("Z", &z_labels)] {
            for (index, offset) in offsets.iter().enumerate() {
                labels_at
                    .entry(*offset)
                    .or_default()
                    .push(source(&format!("{prefix}{index}")));
            }
        }
    }
    let mut reader = Bytecode {
        bytes: &scn,
        position: 0,
        command_cache: decompile.then(HashMap::new),
    };
    let mut current_line = None;
    let mut complete = false;
    let mut instruction_starts = vec![InstructionBoundary::Unseen; scn.len()];
    if render_early {
        for &offset in labels.iter().chain(&z_labels).chain(&command_starts) {
            if let Ok(index) = usize::try_from(offset)
                && let Some(slot) = instruction_starts.get_mut(index)
            {
                *slot = InstructionBoundary::Label;
            }
        }
    }
    let mut stack_run = None;
    let mut literals = LiteralCalls::default();
    let mut jumps = Vec::new();
    let event_capacity = if decompile && !hints_only {
        (scn.len() / if render_early { 15 } else { 7 }).min(1 << 17)
    } else {
        0
    };
    let mut scene_annotations = Annotations {
        expressions: Vec::with_capacity(if annotate { event_capacity } else { 0 }),
        ..Annotations::default()
    };
    let mut scene_events = Vec::with_capacity(event_capacity);
    let mut trace = vec![];
    let mut previous_string = None;
    let mut koe_offsets = Vec::new();
    let mut koe_opcodes = Vec::new();
    let mut koe_effects = Vec::new();
    let mut koe_assignments = Vec::new();
    let mut payload_events = vec![];
    let mut rendered = String::with_capacity(if emit_text { scn.len() } else { 0 });
    let capture_text = emit_text || with_trace && (decompile || mode.payload);
    while reader.position < scn.len() {
        let offset = reader.position;
        let at_label = instruction_starts[offset] == InstructionBoundary::Label;
        instruction_starts[offset] = InstructionBoundary::Decoded;
        if !command_starts.is_empty() {
            scope.borrow_mut().advance(offset as i64);
        }
        if emit_text && let Some(labels) = labels_at.get(&(offset as i64)) {
            write!(rendered, "{offset:08X}: <").unwrap();
            for (index, label) in labels.iter().enumerate() {
                if index != 0 {
                    rendered.push(',');
                }
                append_dump_text::<false>(&mut rendered, label)?;
            }
            rendered.push_str(">\r\n");
        }
        let Some(mut event) = reader.instruction(&rt.native_tables, &call_names, &mut current_line)
        else {
            if emit_text {
                let op = rt.native_tables.opcodes[scn[offset] as usize];
                write!(rendered, "{offset:08X}: {} <truncated>\r\n", op.name()).unwrap();
            }
            break;
        };
        let op = event.op;
        if op == Opcode::Push
            && event.form == Some(rt.native_tables.string)
            && event
                .value
                .is_none_or(|id| usize::try_from(id).ok().is_none_or(|id| id >= string_count))
        {
            if emit_text {
                write!(rendered, "{offset:08X}: {} ", op.name()).unwrap();
                append_dump_form(&mut rendered, &rt.native_tables, event.form);
                write!(
                    rendered,
                    ", {} <invalid string index>\r\n",
                    event.value.unwrap_or(0)
                )
                .unwrap();
            }
            break;
        }
        if let Some(replay) = &mut replay {
            replay.event_count += 1;
        }
        if render_early {
            let stack_op = match op {
                Opcode::Push => !has_commands || event.form != Some(rt.native_tables.string),
                Opcode::ElmPoint | Opcode::Property | Opcode::Operate1 => true,
                Opcode::Operate2 => scn.get(reader.position).is_none_or(|&byte| {
                    rt.native_tables.opcodes[byte as usize] != Opcode::GotoTrue
                }),
                _ => false,
            };
            if let Some((start, line)) = stack_run.take() {
                let can_fold = stack_op
                    || matches!(
                        op,
                        Opcode::Command | Opcode::Text | Opcode::Name | Opcode::Assign
                    );
                if at_label || !can_fold {
                    scene_events.push(Instruction::new(Opcode::ElmPoint, start, line));
                    scene_annotations.expressions.push(None);
                } else {
                    event.offset = start;
                }
            }
            if cache_literal_calls && op == Opcode::ElmPoint {
                if let Some(call) = literals.begin(&scn, offset, &state)
                    && !instruction_starts[offset + 1..offset + call.bytes.len()]
                        .contains(&InstructionBoundary::Label)
                {
                    let mut command = Instruction::new(Opcode::Command, event.offset, event.line);
                    command.operands = Some(call.operands.clone());
                    command.value = Some(call.code);
                    state.collapse(
                        state.stack.len(),
                        Some(command.ret),
                        call.expression.clone(),
                    );
                    scene_events.push(command);
                    scene_annotations.expressions.push(call.expression.clone());
                    reader.position = offset + call.bytes.len();
                    literals.pending = None;
                    continue;
                }
            } else if !matches!(op, Opcode::Push | Opcode::Command) {
                literals.pending = None;
            }
            if stack_op {
                state.step(&event, None)?;
                stack_run = Some((event.offset, event.line));
                continue;
            }
            if op == Opcode::Nl {
                scene_events.push(event);
                scene_annotations.expressions.push(None);
                continue;
            }
        }
        if let Some(label) = event.jump_label() {
            jumps.push(label);
            if op == Opcode::Goto
                && command_starts.contains(&(reader.position as i64))
                && let Some(target) = event.target(&labels).filter(|target| {
                    (reader.position as i64) < *target && *target <= scn.len() as i64
                })
            {
                ranges.insert(V::Int(reader.position as i64), V::Int(target))?;
                scope
                    .borrow_mut()
                    .ranges
                    .push((reader.position as i64, target));
            }
        }
        if capture_text && matches!(op, Opcode::Text | Opcode::Name) {
            event.value = state
                .stack
                .last()
                .filter(|item| item.form == Some(rt.native_tables.string))
                .and_then(|item| item.value);
        }
        let command = if op == Opcode::Command {
            Some(state.prepare(&event))
        } else {
            None
        };
        if let Some(command) = &command {
            event.value = command.resolved.as_ref().and_then(|path| path.code);
            if command
                .info()
                .and_then(|info| info.parent_code)
                .zip(event.element_code())
                .is_some_and(|pair| rt.native_tables.read_flag_commands.contains(&pair))
            {
                let flag = reader.integer();
                if flag.is_none() {
                    if emit_text {
                        write!(rendered, "{offset:08X}: {} <truncated>\r\n", op.name()).unwrap();
                    }
                    break;
                }
                event.operands_mut().read_flag = flag;
            }
        }
        if literal_dialogues {
            if op == Opcode::Text {
                let Some(index) = previous_string else {
                    break;
                };
                trace.push(V::Int(index));
            } else if let Some(info) = command.as_ref().and_then(|call| call.info())
                && (info.qualified.eq_str("global.print") || info.qualified.eq_str("mwnd.print"))
            {
                let Some(index) = previous_string.filter(|_| {
                    matches!(event.args.as_slice(), [arg] if arg.form == rt.native_tables.string)
                        && event.named.is_empty()
                }) else {
                    break;
                };
                trace.push(V::Int(index));
            }
            previous_string = event
                .value
                .filter(|_| op == Opcode::Push && event.form == Some(rt.native_tables.string));
        }
        if with_trace && mode.koe {
            let code = scn[offset];
            if !koe_stack[code as usize] {
                koe_effects.extend_from_slice(&(koe_opcodes.len() as u32).to_ne_bytes());
                koe_effects.extend_from_slice(&event.line.unwrap_or(i64::MIN).to_ne_bytes());
            }
            koe_offsets.extend_from_slice(&(offset as u32).to_ne_bytes());
            koe_opcodes.push(code);
            if op == Opcode::Assign
                && let Some(target) = event
                    .right_form()
                    .and_then(|form| state.assignment_target(form, &koe_assignment_roots))
            {
                koe_assignments.push(V::list(vec![
                    V::Int(event.offset),
                    V::list(
                        target
                            .iter()
                            .map(|item| optional_int(state.int_value(item)))
                            .collect(),
                    ),
                ]));
            }
            if let Some(command) = &command
                && command
                    .info()
                    .is_none_or(|info| !koe_ignore.contains(&info.qualified))
            {
                trace.push(koe_command(
                    &event,
                    command,
                    state.peek_values(&event.args),
                )?);
            }
        }
        let annotation = state.step(&event, command.as_ref())?;
        if cache_literal_calls && let Some(plan) = &command {
            literals.remember(
                &scn[..reader.position],
                &event,
                plan,
                &annotation,
                &rt.native_tables,
            );
        }
        if emit_text {
            dump_instruction(
                &mut rendered,
                &rt.native_tables,
                &event,
                &strings,
                &labels,
                &annotation,
                command.as_ref(),
            )?;
        }
        if with_trace {
            if mode.payload {
                payload_events.push(PayloadEvent::from_instruction(
                    event,
                    annotation.size,
                    &strings,
                    &rt.native_tables,
                ));
            } else if decompile {
                if let Some(replay) = &mut replay {
                    match op {
                        Opcode::Command => replay
                            .commands
                            .push((event.element_code(), event.read_flag.is_some())),
                        Opcode::Text | Opcode::Name => replay.text_values.push(event.value),
                        _ => (),
                    }
                }
                if annotate {
                    scene_annotations.push(annotation);
                }
                if !hints_only
                    || op == Opcode::Return
                    || event.element_code().is_some_and(|code| {
                        i64::from(code as u32 >> 24) == rt.native_tables.command_owner
                    })
                {
                    scene_events.push(event);
                }
            } else if !mode.koe && !literal_dialogues {
                trace.push(trace_instruction(rt, &event, command.as_ref())?);
            }
        }
        if op == Opcode::Eof {
            complete = reader.position == scn.len();
            break;
        }
        if matches!(op, Opcode::Unknown(_)) {
            break;
        }
    }
    if complete {
        if emit_text {
            jumps.sort_unstable();
            jumps.dedup();
        }
        for id in jumps {
            let target = usize::try_from(id)
                .ok()
                .and_then(|id| labels.get(id))
                .copied();
            if target.is_none_or(|target| {
                usize::try_from(target).ok().is_none_or(|target| {
                    instruction_starts.get(target) != Some(&InstructionBoundary::Decoded)
                })
            }) {
                if emit_text {
                    let target = target
                        .map(|target| target.to_string())
                        .unwrap_or_else(|| "None".into());
                    write!(rendered, "L{id}: <invalid jump target {target}>\r\n").unwrap();
                }
                complete = false;
            }
        }
    }
    let ranges = V::Dict(Arc::new(ranges));
    let mut status_fields = vec![
        ("complete", V::Bool(complete)),
        ("command_ranges", ranges.clone()),
    ];
    if literal_dialogues {
        status_fields.push(("literal_dialogues", V::Bool(true)));
    }
    let status = fast_record(rt, status_fields)?;
    let trace = if !with_trace {
        None
    } else {
        Some(if mode.payload {
            NativeObject::Payload(Arc::new(PayloadTrace {
                pack: None,
                commands: Arc::new(vec![]),
                events: Arc::new(payload_events),
                prefix: vec![],
                string_count: 0,
                string_pool: HashMap::new(),
            }))
            .value()
        } else if decompile {
            let meta = record_get(parameters, "decompile_meta")?;
            if matches!(meta, V::None) {
                return Err(Failure("missing scene metadata".into()));
            }
            let mut scene = DecompileScene::from_events(DecodedScene {
                meta,
                prepare_output: annotate
                    || (emit_text
                        && annotation_budget.is_none_or(|budget| {
                            scene_events.len() <= budget / DECOMPILE_EVENT_CACHE_BYTES
                        })),
                tables: rt.native_tables.clone(),
                scene_annotations,
                annotation_commands,
                pack,
                strings,
                context,
                command_ranges: ranges,
                events: scene_events,
                label_offsets: labels,
                z_labels,
                replay: replay.filter(|_| complete).map(|mut replay| {
                    replay.call_names = call_names;
                    Arc::new(replay)
                }),
            });
            scene.analysis = if complete
                && annotation_budget.is_some()
                && validate_decompile_strings(&scene).is_ok()
            {
                Some(Arc::new(analyze_decompile_scene(
                    &rt.native_tables,
                    &scene,
                )?))
            } else {
                None
            };
            let scene = Arc::new(scene);
            if render_early
                && let Some(analysis) = &scene.analysis
                && scene.annotations_match(&analysis.local)
            {
                let hints = DecompileHints {
                    command_count: scene.pack.counts.1,
                    property_count: scene.pack.counts.0,
                    ..DecompileHints::default()
                };
                let instance =
                    make_decompiler(rt, scene.clone(), Arc::new(hints), analysis.clone());
                if instance
                    .as_ref()
                    .is_ok_and(|instance| instance.preserve_string_pool)
                {
                    NativeObject::Scene(scene).value()
                } else {
                    let source = instance
                        .and_then(|instance| decompiler::decompile_scene(rt, &instance))
                        .map_err(|error| error.0);
                    NativeObject::Rendered {
                        context: scene.context.clone(),
                        analysis: analysis.clone(),
                        source,
                    }
                    .value()
                }
            } else {
                NativeObject::Scene(scene).value()
            }
        } else if mode.koe {
            V::list(vec![
                V::Bytes(Arc::new(koe_offsets)),
                V::Bytes(Arc::new(koe_opcodes)),
                V::Bytes(Arc::new(koe_effects)),
                V::list(trace),
                V::list(koe_assignments),
            ])
        } else {
            V::list(trace)
        })
    };
    Ok(DisassembledScene {
        lines: rendered,
        trace,
        status,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SceneLabel {
    z: bool,
    id: i64,
}
impl SceneLabel {
    fn token(self) -> SourceText {
        if self.z {
            return source(&format!("#z{:02}", self.id));
        }
        let token = || source(&format!("#l{}", self.id));
        if !(0..4096).contains(&self.id) {
            return token();
        }
        thread_local! { static TOKENS: RefCell<Vec<Option<SourceText>>> = const { RefCell::new(Vec::new()) }; }
        TOKENS.with_borrow_mut(|tokens| {
            let index = self.id as usize;
            if index >= tokens.len() {
                tokens.resize(index + 1, None);
            }
            tokens[index].get_or_insert_with(token).clone()
        })
    }
}
const DECOMPILE_EVENT_CACHE_BYTES: usize =
    size_of::<Instruction>() + size_of::<Operands>() + size_of::<[usize; 8]>();

struct SceneReplay {
    bytes: Arc<Vec<u8>>,
    commands: Vec<(Option<i64>, bool)>,
    text_values: Vec<Option<i64>>,
    call_names: Vec<SourceText>,
    event_count: usize,
}

struct DecodedScene {
    meta: V,
    replay: Option<Arc<SceneReplay>>,
    prepare_output: bool,
    tables: Arc<NativeTables>,
    scene_annotations: Annotations,
    annotation_commands: HashMap<i64, SourceText>,
    pack: Arc<PackState>,
    strings: Vec<SourceText>,
    context: V,
    command_ranges: V,
    events: Vec<Instruction>,
    label_offsets: Vec<i64>,
    z_labels: Vec<i64>,
}
#[derive(Default)]
struct EventLabels {
    indices: Vec<u32>,
    entries: Vec<(usize, std::ops::Range<usize>)>,
    values: Vec<SceneLabel>,
    ordinary: Vec<usize>,
}

impl EventLabels {
    fn new(offsets: &[i64], ordinary: &[i64], z_labels: &[i64]) -> Self {
        let mut slots = vec![0u32; offsets.len()];
        let mut entries: Vec<(usize, std::ops::Range<usize>)> =
            Vec::with_capacity(ordinary.len().min(offsets.len()));
        let mut positions = Vec::with_capacity(ordinary.len() + z_labels.len());
        let mut previous = None;
        for &offset in ordinary.iter().chain(z_labels) {
            let index = match previous {
                Some((key, index)) if key == offset => index,
                _ => offsets.binary_search(&offset).unwrap_or(usize::MAX),
            };
            previous = Some((offset, index));
            positions.push(index);
            if let Some(slot) = slots.get_mut(index) {
                if *slot == 0 {
                    entries.push((index, 0..0));
                    *slot = entries.len() as u32;
                }
                entries[*slot as usize - 1].1.end += 1;
            }
        }
        let mut count = 0;
        for (_, range) in &mut entries {
            let start = count;
            count += range.end;
            *range = start..start;
        }
        let mut values = vec![SceneLabel { z: false, id: 0 }; count];
        for (i, &index) in positions.iter().enumerate() {
            if let Some(&slot) = slots.get(index) {
                let range = &mut entries[slot as usize - 1].1;
                let z = i >= ordinary.len();
                let id = if z { i - ordinary.len() } else { i };
                values[range.end] = SceneLabel { z, id: id as i64 };
                range.end += 1;
            }
        }
        positions.truncate(ordinary.len());
        Self {
            indices: slots,
            entries,
            values,
            ordinary: positions,
        }
    }

    fn target_index(&self, event: &Instruction) -> Option<usize> {
        self.ordinary_index(event.jump_label()?)
    }

    fn ordinary_index(&self, id: i64) -> Option<usize> {
        let label = usize::try_from(id).ok()?;
        self.ordinary
            .get(label)
            .copied()
            .filter(|i| *i != usize::MAX)
    }

    fn iter(&self) -> impl Iterator<Item = (usize, &[SceneLabel])> {
        self.entries
            .iter()
            .map(|(index, range)| (*index, &self.values[range.clone()]))
    }

    fn get(&self, index: usize) -> Option<&[SceneLabel]> {
        let slot = *self.indices.get(index)?;
        Some(if slot == 0 {
            &[]
        } else {
            &self.values[self.entries[slot as usize - 1].1.clone()]
        })
    }

    fn retained_bytes(&self) -> usize {
        self.indices.capacity() * size_of::<u32>()
            + self.entries.capacity() * size_of::<(usize, std::ops::Range<usize>)>()
            + self.values.capacity() * size_of::<SceneLabel>()
            + self.ordinary.capacity() * size_of::<usize>()
    }
}

impl std::ops::Index<usize> for EventLabels {
    type Output = [SceneLabel];

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).expect("scene event index out of bounds")
    }
}

#[derive(Clone, Copy)]
struct ControlSpan {
    newline: usize,
    next_false: usize,
    next_true: usize,
    next_line_offset: i64,
}

struct DecompileScene {
    replay: Option<Arc<SceneReplay>>,
    tables: Arc<NativeTables>,
    annotation_commands: HashMap<i64, SourceText>,
    pack: Arc<PackState>,
    strings: Vec<SourceText>,
    context: V,
    command_ranges: V,
    meta: V,
    analysis: Option<Arc<SceneAnalysis>>,
    events: Arc<Vec<Instruction>>,
    labels: EventLabels,
    offsets: Vec<i64>,
    flow: Vec<usize>,
    spans: Vec<ControlSpan>,
    label_offsets: Vec<i64>,
    z_labels: Vec<i64>,
    active_z: usize,
    annotations: Arc<Annotations>,
}
impl DecompileScene {
    fn from_events(input: DecodedScene) -> Self {
        let DecodedScene {
            meta,
            replay,
            prepare_output,
            tables,
            scene_annotations,
            annotation_commands,
            pack,
            strings,
            context,
            command_ranges,
            events,
            label_offsets,
            z_labels,
        } = input;
        let events = Arc::new(events);
        let offsets = events.iter().map(|event| event.offset).collect::<Vec<_>>();
        let labels = if prepare_output {
            EventLabels::new(&offsets, &label_offsets, &z_labels)
        } else {
            EventLabels::default()
        };
        let annotations = Arc::new(scene_annotations);
        let mut flow = Vec::new();
        let mut spans = Vec::new();
        let mut active_z = 0;
        if prepare_output {
            flow.resize(events.len(), 0);
            let mut span = ControlSpan {
                newline: events.len(),
                next_false: events.len(),
                next_true: events.len(),
                next_line_offset: i64::MAX,
            };
            spans.reserve(events.len() / 4 + 1);
            spans.push(span);
            for (index, event) in events.iter().enumerate().rev() {
                match event.op {
                    Opcode::Nl => {
                        if let Some(next_event) = events.get(span.newline)
                            && next_event.line != event.line
                        {
                            span.next_line_offset = next_event.offset;
                        }
                        span.newline = index;
                        spans.push(span);
                    }
                    Opcode::GotoFalse => {
                        span.next_false = index;
                        spans.push(span);
                    }
                    Opcode::GotoTrue => {
                        span.next_true = index;
                        spans.push(span);
                    }
                    _ => (),
                }
                flow[index] = spans.len() - 1;
            }
            active_z = z_labels
                .iter()
                .enumerate()
                .rfind(|(index, offset)| *index == 0 || **offset != 0)
                .map(|(index, _)| index + 1)
                .unwrap_or(0);
        }
        Self {
            replay,
            tables,
            annotation_commands,
            pack,
            strings,
            context,
            command_ranges,
            meta,
            analysis: None,
            events,
            labels,
            offsets,
            flow,
            spans,
            label_offsets,
            z_labels,
            active_z,
            annotations,
        }
    }
    fn with_events(&self, events: Vec<Instruction>, prepare_output: bool) -> Self {
        let mut scene = Self::from_events(DecodedScene {
            meta: self.meta.clone(),
            replay: None,
            prepare_output,
            tables: self.tables.clone(),
            scene_annotations: Annotations::default(),
            annotation_commands: HashMap::new(),
            pack: self.pack.clone(),
            strings: self.strings.clone(),
            context: self.context.clone(),
            command_ranges: self.command_ranges.clone(),
            events,
            label_offsets: self.label_offsets.clone(),
            z_labels: self.z_labels.clone(),
        });
        scene.analysis = self.analysis.clone();
        scene
    }
    fn restore_events(&self, replay: &SceneReplay) -> Result<Vec<Instruction>, Failure> {
        let invalid = || Failure("inconsistent cached instructions".into());
        let mut reader = Bytecode {
            bytes: &replay.bytes,
            position: 0,
            command_cache: Some(HashMap::new()),
        };
        let mut line = None;
        let mut commands = replay.commands.iter();
        let mut text_values = replay.text_values.iter();
        let mut events = Vec::with_capacity(replay.event_count);
        while reader.position < reader.bytes.len() {
            let mut event = reader
                .instruction(&self.tables, &replay.call_names, &mut line)
                .ok_or_else(invalid)?;
            match event.op {
                Opcode::Command => {
                    let &(code, has_read_flag) = commands.next().ok_or_else(invalid)?;
                    event.value = code;
                    if has_read_flag {
                        event.operands_mut().read_flag =
                            Some(reader.integer().ok_or_else(invalid)?);
                    }
                }
                Opcode::Text | Opcode::Name => {
                    event.value = *text_values.next().ok_or_else(invalid)?;
                }
                _ => (),
            }
            events.push(event);
        }
        if events.len() != replay.event_count
            || commands.next().is_some()
            || text_values.next().is_some()
        {
            return Err(invalid());
        }
        Ok(events)
    }
    fn has_unused_strings(&self) -> bool {
        let mut used = vec![false; self.strings.len()];
        for event in self.events.iter() {
            if event.op == Opcode::Push
                && event.form == Some(self.tables.string)
                && let Some(index) = event.value.and_then(|id| usize::try_from(id).ok())
                && let Some(slot) = used.get_mut(index)
            {
                *slot = true;
            }
        }
        let mut unused = self
            .strings
            .iter()
            .zip(used)
            .filter_map(|(text, used)| (!used).then_some(text));
        unused
            .next()
            .is_some_and(|text| *text != source("dummy") || unused.next().is_some())
    }

    fn annotations_match(&self, local: &CommandIndex) -> bool {
        self.annotations.expressions.len() == self.events.len()
            && local.entries.iter().all(|(_, info)| {
                info.id < 0
                    || self
                        .annotation_commands
                        .get(&info.id)
                        .or_else(|| self.pack.commands.get(&info.id))
                        .is_some_and(|name| *name == info.name)
            })
    }

    fn event_index(&self, offset: i64) -> Option<usize> {
        self.offsets.binary_search(&offset).ok()
    }
    fn end(&self, offset: i64) -> usize {
        self.offsets.partition_point(|value| *value < offset)
    }
    fn skip_selection(&self, index: usize, end: i64) -> usize {
        if self
            .events
            .get(index)
            .is_some_and(|event| event.offset < end && event.op == Opcode::SelStart)
        {
            index + 1
        } else {
            index
        }
    }
    fn span(&self, index: usize) -> Option<&ControlSpan> {
        self.flow.get(index).map(|&slot| &self.spans[slot])
    }
    fn scan(&self, index: usize, end: i64, branch: Opcode) -> Option<usize> {
        let span = self.span(index)?;
        let hit = if branch == Opcode::GotoTrue {
            span.next_true
        } else {
            span.next_false
        };
        (hit < span.newline && self.events[hit].offset < end).then_some(hit)
    }
    fn trim(&self, mut start: usize, mut end: usize) -> (usize, usize) {
        while end > start && self.events[end - 1].op == Opcode::SelEnd {
            end -= 1;
        }
        while start < end && self.events[start].op == Opcode::SelStart {
            start += 1;
        }
        (start, end)
    }
    fn active_labels(
        &self,
        instance: &DecompilerState,
        index: usize,
    ) -> Result<Vec<SceneLabel>, Failure> {
        let labels = self
            .labels
            .get(index)
            .ok_or_else(|| Failure("scene event index out of bounds".into()))?;
        if labels.is_empty() {
            return Ok(Vec::new());
        }
        let placed = instance.placed.borrow();
        Ok(labels
            .iter()
            .copied()
            .filter(|label| {
                !placed.contains(label)
                    && (!label.z
                        || usize::try_from(label.id)
                            .ok()
                            .and_then(|index| self.z_labels.get(index))
                            .is_some_and(|offset| *offset != 0))
            })
            .collect())
    }
}
fn validate_decompile_strings(scene: &DecompileScene) -> Result<(), Failure> {
    for (index, text) in scene.strings.iter().enumerate() {
        for &code in &text.chars {
            if matches!(code, 0 | 13 | 26) {
                return Err(Failure(format!(
                    "cannot decompile string {index}: U+{code:04X} cannot be represented in SS source"
                )));
            }
        }
    }
    Ok(())
}

fn new_decompiler(
    rt: &Runtime,
    bundle: V,
    hints: Arc<DecompileHints>,
) -> Result<DecompilerState, Failure> {
    let trace = decompile_trace(&bundle)?;
    let NativeObject::Scene(scene) = trace.as_ref() else {
        return Err(Failure("native decompile trace required".into()));
    };
    let scene = match scene.replay.as_ref() {
        Some(replay) => Arc::new(scene.with_events(scene.restore_events(replay)?, true)),
        None => scene.clone(),
    };
    if scene.analysis.is_none() {
        validate_decompile_strings(&scene)?;
    }
    let key = record_get(&bundle, "dat_path")?.key()?;
    let analysis = match scene.analysis.as_ref().or_else(|| hints.analyses.get(&key)) {
        Some(cached) => cached.clone(),
        None => Arc::new(analyze_decompile_scene(&rt.native_tables, &scene)?),
    };
    make_decompiler(rt, scene, hints, analysis)
}

fn decompile_trace(bundle: &V) -> Result<Arc<NativeObject>, Failure> {
    let V::Native(trace) = record_get(bundle, "trace")? else {
        return Err(Failure("native decompile trace required".into()));
    };
    Ok(trace)
}

fn make_decompiler(
    rt: &Runtime,
    scene: Arc<DecompileScene>,
    hints: Arc<DecompileHints>,
    analysis: Arc<SceneAnalysis>,
) -> Result<DecompilerState, Failure> {
    let preserve_string_pool = scene.has_unused_strings();
    let command_carrier_offset = if preserve_string_pool {
        analysis.local.positions.keys().copied().min()
    } else {
        None
    };
    let mut instance = DecompilerState {
        scene: scene.clone(),
        hints,
        analysis,
        annotations: scene.annotations.clone(),
        preserve_string_pool,
        command_carrier_offset,
        for_loops: HashMap::new(),
        target_counts: std::cell::OnceCell::new(),
        label_lines: Vec::new(),
        scene_inc_lines: vec![],
        suppressed: RefCell::default(),
        placed: RefCell::default(),
        for_headers: RefCell::default(),
    };
    if !scene.annotations_match(&instance.analysis.local) {
        let local_names = instance
            .analysis
            .local
            .entries
            .iter()
            .filter(|(_, info)| info.id >= 0)
            .map(|(_, info)| (info.id, info.name.clone()))
            .collect();
        instance.annotations = Arc::new(native_annotate_scene(rt, &instance, local_names)?);
    }
    let mut initializers = Vec::new();
    for (index, event) in scene.events.iter().enumerate() {
        if event.op == Opcode::Nl {
            if (index > 0 && scene.events[index - 1].op == Opcode::Nl)
                || scene.events.get(index + 1).is_some_and(|next| {
                    matches!(
                        next.op,
                        Opcode::Nl | Opcode::Goto | Opcode::Return | Opcode::Eof
                    )
                })
            {
                instance.label_lines.push(index);
            }
            let first = scene.skip_selection(index + 1, 1 << 30);
            if scene.events.get(first).is_some_and(|e| e.op == Opcode::Nl)
                && scene.labels[first].is_empty()
            {
                initializers.push(index);
            }
            continue;
        }
        if event.op != Opcode::Goto {
            continue;
        }
        let (Some(condition), Some(label)) =
            (event.target(&scene.label_offsets), event.jump_label())
        else {
            continue;
        };
        let Some(cond_index) = scene.labels.target_index(event) else {
            continue;
        };
        let Some(next) = scene.events.get(index + 1) else {
            continue;
        };
        if condition < next.offset {
            continue;
        }
        let Some(guard) = scene.scan(cond_index, 1 << 30, Opcode::GotoFalse) else {
            continue;
        };
        if scene.events[guard].jump_label() != Some(label + 2) {
            continue;
        }
        let Some(end) = scene.labels.target_index(&scene.events[guard]) else {
            continue;
        };
        if end <= guard
            || scene.events[end - 1].op != Opcode::Goto
            || scene.events[end - 1].target(&scene.label_offsets) != Some(next.offset)
            || scene.events[end - 1].jump_label() != Some(label + 1)
        {
            continue;
        }
        let mut start = index.saturating_sub(1);
        if scene.events[start].op == Opcode::SelStart {
            start = start.saturating_sub(1);
        }
        if scene.events[start].op != Opcode::Nl || !scene.labels[index].is_empty() {
            let Some(header) = initializers.pop() else {
                continue;
            };
            start = header;
        }
        instance
            .for_loops
            .insert(start, ForLoop { jump: index, guard });
    }
    instance.scene_inc_lines = decompiler::build_scene_inc_lines(rt, &instance)?;
    Ok(instance)
}

fn native_annotate_scene(
    rt: &Runtime,
    instance: &DecompilerState,
    mut commands: HashMap<i64, SourceText>,
) -> Result<Annotations, Failure> {
    let scene = instance.scene.clone();
    let scope = Rc::new(RefCell::new(CallScope {
        ranges: {
            let ranges = scene.command_ranges.clone();
            let mut ranges = ranges
                .map()?
                .entries
                .iter()
                .map(|(start, end)| Ok((start.int()?, end.int()?)))
                .collect::<Result<Vec<_>, Failure>>()?;
            ranges.sort_unstable();
            ranges
        },
        range_cursor: 0,
        slots: vec![],
        declarations: vec![],
        command_ends: vec![],
        version: 0,
    }));
    let meta = &instance.scene.meta;
    let pack = &scene.pack;
    let properties = resolver_properties(
        &record_get(meta, "scn_prop_defs")?,
        "code",
        instance.hints.property_count,
    )?;
    commands.retain(|id, _| {
        pack.commands
            .get(id)
            .is_none_or(|name| name.chars.is_empty())
    });
    let resolver = ElementResolver::new(
        rt,
        scope.clone(),
        ResolverInput {
            properties,
            commands,
            global_properties: Some(pack.properties.clone()),
            global_commands: Some(pack.commands.clone()),
        },
    );
    let formatter = ItemFormatter {
        tables: rt.native_tables.clone(),
        strings: scene.strings.clone(),
        with_code: false,
    };
    let mut state = ExpressionState {
        tables: rt.native_tables.clone(),
        resolver,
        formatter,
        stack: vec![],
        points: vec![],
        render: true,
        result_receivers: true,
        qualified_root: false,
        gosub_labels: Some((scene.label_offsets.clone(), scene.z_labels.clone())),
        command_fallback: true,
        cache: HashMap::new(),
        direct: Vec::new(),
        lookup: CommandKey::default(),
        cache_version: u64::MAX,
        command_args: Vec::new(),
    };
    let mut annotations = Annotations {
        expressions: Vec::with_capacity(scene.events.len()),
        ..Annotations::default()
    };
    let has_ranges = !scope.borrow().ranges.is_empty();
    for event in scene.events.iter() {
        if has_ranges {
            scope.borrow_mut().advance(event.offset);
        }
        annotations.push(state.step(event, None)?);
    }
    Ok(annotations)
}

type RestoredLines = (Vec<SourceLine>, std::collections::HashSet<SourceText>);
#[derive(Clone)]
struct SourceLine {
    text: SourceText,
    target: Option<i64>,
    indent: usize,
}

impl SourceLine {
    fn new(text: SourceText, target: Option<i64>) -> Self {
        Self {
            text,
            target,
            indent: 0,
        }
    }

    fn indented(mut self, spaces: usize) -> Self {
        self.indent += spaces;
        self
    }

    fn apply_indent(&mut self) {
        let indent = std::mem::take(&mut self.indent);
        if indent != 0 && !self.text.chars.is_empty() {
            let mut chars = Vec::with_capacity(indent + self.text.chars.len());
            chars.resize(indent, 32);
            chars.extend_from_slice(&self.text.chars);
            self.text = Arc::new(Text::new(chars));
        }
    }
}

fn materialize_source_lines(lines: Vec<SourceLine>, eof: i64) -> Vec<SourceText> {
    let mut out: Vec<SourceText> = vec![];
    let mut current = 1i64;
    for line in lines {
        if line.target == Some(current - 1) && out.last().is_some_and(|line| !line.chars.is_empty())
        {
            let previous = out.pop().unwrap();
            let previous = trim_source_right(&previous);
            let next = trim_source_left(&line.text);
            out.push(if line.text.chars.is_empty() {
                previous
            } else {
                source_concat(&[&previous.chars, &[9], &next.chars])
            });
            continue;
        }
        if eof > 0
            && current > eof
            && line.target < Some(current)
            && trim_source_chars(&line.text.chars) == [125]
            && let Some(previous) = out.last_mut().filter(|line| !line.chars.is_empty())
        {
            append_source_text(previous, &[125]);
            continue;
        }
        if let Some(target) = line.target.filter(|target| *target > current) {
            out.resize(out.len() + (target - current) as usize, empty_source());
            current = target;
        }
        out.push(line.text);
        current += 1;
    }
    out
}

fn trim_source_left(text: &SourceText) -> SourceText {
    let start = text
        .chars
        .iter()
        .position(|code| !is_space(*code))
        .unwrap_or(text.chars.len());
    if start == 0 {
        text.clone()
    } else {
        Arc::new(Text::new(text.chars[start..].to_vec()))
    }
}
fn trim_source_right(text: &SourceText) -> SourceText {
    let end = text
        .chars
        .iter()
        .rposition(|code| !is_space(*code))
        .map(|index| index + 1)
        .unwrap_or(0);
    if end == text.chars.len() {
        text.clone()
    } else {
        Arc::new(Text::new(text.chars[..end].to_vec()))
    }
}

fn preserved_scene_labels(
    instance: &DecompilerState,
) -> Result<std::collections::HashSet<SourceText>, Failure> {
    let scene = &instance.scene;
    let mut labels = std::collections::HashSet::new();
    for index in instance.label_lines.iter().copied().flat_map(|index| {
        let next = index + 1;
        std::iter::once(index).chain(
            scene
                .events
                .get(next)
                .filter(|event| matches!(event.op, Opcode::Goto | Opcode::Return))
                .map(|_| next),
        )
    }) {
        let event = &scene.events[index];
        if matches!(event.op, Opcode::Goto | Opcode::Return) {
            labels.extend(
                scene
                    .active_labels(instance, index)?
                    .into_iter()
                    .filter(|label| !label.z),
            );
        }
        if event.op != Opcode::Nl {
            continue;
        }
        let current = &scene.labels[index];
        if current.is_empty() || current.iter().any(|label| label.z) || event.line.unwrap_or(0) <= 0
        {
            continue;
        }
        if current.len() == 1
            && index > 0
            && scene.events[index - 1].op == Opcode::Nl
            && scene.events[index - 1].line == event.line
        {
            labels.insert(current[0]);
            continue;
        }
        if scene
            .events
            .get(index + 1)
            .is_none_or(|next| next.op != Opcode::Nl || next.line <= event.line)
            || !scene.labels[index + 1].is_empty()
            || instance.for_loops.contains_key(&index)
        {
            continue;
        }
        labels.extend(current.iter().copied());
    }
    let mut out = std::collections::HashSet::new();
    for label in labels {
        out.insert(label.token());
    }
    Ok(out)
}

fn native_read_command(
    scene: &DecompileScene,
    commands: &CommandIndex,
    start: usize,
    end: i64,
) -> Result<Option<ReadCommand>, Failure> {
    let jump = scene.skip_selection(start + 1, end);
    if scene
        .events
        .get(jump)
        .is_none_or(|event| event.op != Opcode::Goto)
    {
        return Ok(None);
    }
    let body = jump + 1;
    let body_offset = scene
        .events
        .get(body)
        .ok_or_else(|| Failure("command body missing".into()))?
        .offset;
    let Some(info) = commands.get(body_offset).cloned() else {
        return Ok(None);
    };
    let target = scene.events[jump]
        .target(&scene.label_offsets)
        .ok_or_else(|| Failure("command target missing".into()))?;
    let end = scene
        .event_index(target)
        .ok_or_else(|| Failure("command end missing".into()))?;
    if end <= body {
        return Ok(None);
    }
    let mut index = body;
    let mut parameters = Vec::new();
    while index < end {
        match scene.events[index].op {
            Opcode::Arg => break,
            Opcode::DecProp => parameters.push(index),
            Opcode::Push
            | Opcode::ElmPoint
            | Opcode::Property
            | Opcode::Operate1
            | Opcode::Operate2
            | Opcode::Command
            | Opcode::Gosub
            | Opcode::GosubStr => {}
            _ => return Ok(None),
        }
        index += 1;
    }
    if index >= end {
        return Ok(None);
    }
    let body_start = index + 1;
    let terminal = end > body_start
        && scene.events[end - 1].op == Opcode::Return
        && scene.events[end - 1].args.is_empty();
    Ok(Some(ReadCommand {
        jump,
        end,
        body_offset,
        body_start,
        trim_end: if terminal {
            scene.events[end - 1].offset
        } else {
            scene.events[end].offset
        },
        terminal,
        parameters,
        info,
    }))
}

fn attach_source_labels(
    labels: &[SceneLabel],
    mut lines: Vec<SourceLine>,
    target: Option<i64>,
) -> Vec<SourceLine> {
    if let Some(first) = lines.first_mut() {
        first.target = first.target.or(target);
    }
    if labels.is_empty() {
        return lines;
    }
    let has_z = labels.iter().any(|label| label.z);
    let mut labels = labels.iter().filter(|label| !has_z || label.z);
    if let Some(first) = lines.first_mut()
        && target.is_some()
        && first.target == target
    {
        let last = labels.next_back().unwrap();
        first.apply_indent();
        first.text = source_concat(&[&last.token().chars, &[9], &first.text.chars]);
    }
    let mut out = Vec::new();
    for label in labels {
        let line = if !lines.is_empty() || out.is_empty() {
            target
        } else {
            None
        };
        out.push(SourceLine::new(label.token(), line));
    }
    if out.is_empty() {
        return lines;
    }
    out.extend(lines);
    out
}
struct LabelReference {
    start: usize,
    end: usize,
    label: SourceText,
}
struct LabelCache {
    entries: HashMap<SourceText, Arc<Vec<LabelReference>>>,
    order: VecDeque<SourceText>,
}
fn text_contains(text: &SourceText, needle: &[u32]) -> bool {
    text.chars.windows(needle.len()).any(|part| part == needle)
}
fn label_references(
    rt: &Runtime,
    text: &SourceText,
) -> Result<Option<Arc<Vec<LabelReference>>>, Failure> {
    if !text.has_hash {
        return Ok(None);
    }
    let mut tail = text.chars.as_slice();
    while matches!(tail.first(), Some(9 | 32)) {
        tail = &tail[1..];
    }
    if !tail.get(1..).is_some_and(|rest| rest.contains(&35)) || !text_contains(text, &[35, 108]) {
        return Ok(None);
    }
    if let Some(found) = rt.label_cache.borrow().entries.get(text) {
        return Ok(Some(found.clone()));
    }
    let refs = Arc::new(
        rt.frontend
            .label_spans(&display_source(text)?, true)
            .into_iter()
            .map(|(start, end, label)| LabelReference {
                start,
                end,
                label: source(&label),
            })
            .collect::<Vec<_>>(),
    );
    let mut cache = rt.label_cache.borrow_mut();
    if cache.entries.len() >= 8192
        && let Some(old) = cache.order.pop_front()
    {
        cache.entries.remove(&old);
    }
    cache.order.push_back(text.clone());
    cache.entries.insert(text.clone(), refs.clone());
    Ok(Some(refs))
}
fn line_references(
    rt: &Runtime,
    lines: &[SourceLine],
) -> Result<std::collections::HashSet<SourceText>, Failure> {
    let mut out = std::collections::HashSet::new();
    for line in lines {
        if let Some(refs) = label_references(rt, &line.text)? {
            out.extend(refs.iter().map(|reference| reference.label.clone()));
        }
    }
    Ok(out)
}
#[derive(Clone, Copy)]
struct LabelDefinition {
    indent: usize,
    label_end: usize,
    label: SceneLabel,
    tail: Option<usize>,
}
fn label_definition(text: &SourceText) -> Option<LabelDefinition> {
    if !text.has_hash {
        return None;
    }
    label_definition_chars(&text.chars, text.has_line_feed)
}
fn label_definition_chars(chars: &[u32], has_line_feed: bool) -> Option<LabelDefinition> {
    let mut position = 0;
    while chars.get(position).is_some_and(|code| is_space(*code)) {
        position += 1;
    }
    let indent = position;
    if chars.get(position) != Some(&35) {
        return None;
    }
    position += 1;
    let z = match chars.get(position) {
        Some(122) => true,
        Some(108) => false,
        _ => return None,
    };
    position += 1;
    let start = position;
    let mut id = 0i64;
    while let Some(code @ 48..=57) = chars.get(position) {
        id = id.checked_mul(10)?.checked_add(i64::from(*code) - 48)?;
        position += 1;
    }
    if start == position {
        return None;
    }
    let label_end = position;
    let tail = if position == chars.len() {
        None
    } else if chars[position] == 9 {
        Some(position + 1)
    } else {
        return None;
    };
    if has_line_feed && tail.is_some_and(|start| chars[start..].contains(&10)) {
        return None;
    }
    Some(LabelDefinition {
        indent,
        label_end,
        label: SceneLabel { z, id },
        tail,
    })
}
fn definition_token(text: &SourceText, label: LabelDefinition) -> SourceText {
    source_slice(text, label.indent, label.label_end)
}
fn definition_tail(text: &SourceText, label: LabelDefinition) -> SourceText {
    Arc::new(Text::new(
        label
            .tail
            .map(|start| text.chars[start..].to_vec())
            .unwrap_or_default(),
    ))
}
fn definition_has_tail(text: &SourceText, label: LabelDefinition) -> bool {
    label.tail.is_some_and(|start| start < text.chars.len())
}
fn definition_without_label(text: &SourceText, label: LabelDefinition) -> SourceText {
    source_concat(&[
        &text.chars[..label.indent],
        label.tail.map(|start| &text.chars[start..]).unwrap_or(&[]),
    ])
}
fn insertion_targets(lines: &[SourceLine]) -> Vec<Option<i64>> {
    let mut greatest = None;
    lines
        .iter()
        .map(|line| {
            if let Some(target) = line.target {
                greatest = Some(greatest.map(|old: i64| old.max(target)).unwrap_or(target));
            }
            greatest
        })
        .collect()
}
struct LineInsertions {
    targets: Vec<Option<i64>>,
    greatest: Option<i64>,
    additions: BTreeMap<(usize, Option<i64>, bool), Vec<SourceLine>>,
}
impl LineInsertions {
    fn new(lines: &[SourceLine]) -> Self {
        let targets = insertion_targets(lines);
        let greatest = targets.last().copied().flatten();
        Self {
            targets,
            greatest,
            additions: BTreeMap::new(),
        }
    }
    fn add(&mut self, text: SourceText, target: Option<i64>) {
        let (position, effective, appended) = if let Some(target) = target {
            self.greatest = self.greatest.max(Some(target));
            (
                self.targets
                    .partition_point(|old| old.is_none_or(|old| old < target)),
                Some(target),
                false,
            )
        } else {
            (self.targets.len(), self.greatest, true)
        };
        self.additions
            .entry((position, effective, appended))
            .or_default()
            .push(SourceLine::new(text, target));
    }
    fn finish(self, lines: Vec<SourceLine>) -> Vec<SourceLine> {
        let mut output =
            Vec::with_capacity(lines.len() + self.additions.values().map(Vec::len).sum::<usize>());
        let mut lines = lines.into_iter().enumerate().peekable();
        for ((position, _, appended), mut additions) in self.additions {
            while lines.peek().is_some_and(|(index, _)| *index < position) {
                output.push(lines.next().unwrap().1);
            }
            if !appended {
                additions.reverse();
            }
            output.extend(additions);
        }
        output.extend(lines.map(|(_, line)| line));
        output
    }
}
fn goto_source(scene: &DecompileScene, index: usize) -> Result<SourceText, Failure> {
    let event = &scene.events[index];
    let target = event
        .target(&scene.label_offsets)
        .ok_or_else(|| Failure("scene target missing".into()))?;
    let position = scene
        .event_index(target)
        .ok_or_else(|| Failure("scene target missing".into()))?;
    let label = scene.labels[position]
        .iter()
        .copied()
        .find(|label| label.z && label.id < scene.active_z as i64)
        .unwrap_or(SceneLabel {
            z: false,
            id: event.jump_label().unwrap_or(0),
        });
    Ok(source_concat(&[
        &source("goto ").chars,
        &label.token().chars,
    ]))
}

enum LinePass<'a> {
    EmptyPlaceholders,
    FilterLabels(&'a std::collections::HashSet<SourceText>),
    TerminalLabel(i64),
    DedupeLabels,
    RestoreLabels,
    MergeTargets,
}
enum LateLinePass {
    RestoreEof(i64),
    SyntheticGaps,
    DropRedundantZ,
    NormalizeClusters,
    InlineAfterZ,
    ExplicitLToZ,
    ExistingHeads,
    CollapseTrampolines,
    MoveReferenced,
    DropAfterZ,
}
fn standalone_label_targets(instance: &DecompilerState) -> Result<HashMap<Vec<u32>, i64>, Failure> {
    let scene = &instance.scene;
    let mut out = HashMap::new();
    for previous_index in instance.label_lines.iter().copied() {
        let index = previous_index + 1;
        let previous = &scene.events[previous_index];
        let Some(event) = scene.events.get(index) else {
            continue;
        };
        if !matches!(event.op, Opcode::Nl | Opcode::Goto | Opcode::Return) {
            continue;
        }
        let labels = &scene.labels[index];
        if labels.is_empty() || labels.iter().any(|label| label.z) {
            continue;
        }
        let previous_line = previous.line.unwrap_or(0);
        let line = event.line.unwrap_or(0);
        let target = if event.op == Opcode::Nl {
            if previous_line <= 0 || line <= previous_line {
                continue;
            }
            let previous_labels = scene.active_labels(instance, previous_index)?;
            if !previous_labels.is_empty()
                && !(previous_index > 0
                    && scene.events[previous_index - 1].op == Opcode::Nl
                    && scene.events[previous_index - 1].line == previous.line
                    && previous_labels.iter().any(|label| label.z))
            {
                continue;
            }
            previous_line
        } else {
            if previous_line <= 0 || line != previous_line {
                continue;
            }
            line
        };
        for label in labels {
            out.entry(label.token().chars.clone()).or_insert(target);
        }
    }
    Ok(out)
}

fn native_line_postprocess(
    rt: &Runtime,
    instance: &DecompilerState,
    pass: LinePass<'_>,
    mut lines: Vec<SourceLine>,
) -> Result<Vec<SourceLine>, Failure> {
    match pass {
        LinePass::EmptyPlaceholders => {
            lines.dedup_by(|line, previous| {
                line.text.chars.is_empty()
                    && line.target.is_some()
                    && previous.target == line.target
            });
        }
        LinePass::FilterLabels(keep) => {
            let references = line_references(rt, &lines)?;
            let retained: HashSet<&[u32]> = keep
                .iter()
                .chain(&references)
                .map(|token| token.chars.as_slice())
                .collect();
            lines.retain_mut(|line| {
                if let Some(label) = label_definition(&line.text)
                    && !label.label.z
                    && !retained.contains(&line.text.chars[label.indent..label.label_end])
                {
                    let Some(start) = label.tail.filter(|start| *start < line.text.chars.len())
                    else {
                        return false;
                    };
                    if let Some(text) = Arc::get_mut(&mut line.text) {
                        text.chars.drain(label.indent..start);
                        text.has_hash = text.chars.contains(&35);
                    } else {
                        line.text = definition_without_label(&line.text, label);
                    }
                }
                true
            });
        }
        LinePass::TerminalLabel(eof) => {
            let Some(last) = lines.iter().rposition(|line| line.target.is_some()) else {
                return Ok(lines);
            };
            let line = &lines[last];
            if line.target != Some(eof) {
                return Ok(lines);
            }
            let Some(label) = label_definition(&line.text)
                .filter(|label| !label.label.z && !definition_has_tail(&line.text, *label))
            else {
                return Ok(lines);
            };
            let token = definition_token(&line.text, label);
            for line in &lines {
                if label_references(rt, &line.text)?
                    .is_some_and(|refs| refs.iter().any(|reference| reference.label == token))
                {
                    return Ok(lines);
                }
            }
            lines.remove(last);
        }
        LinePass::DedupeLabels => {
            let mut best: HashMap<&[u32], ((bool, bool), usize)> =
                HashMap::with_capacity(lines.len().min(instance.scene.label_offsets.len()));
            let mut dropped = std::collections::HashSet::new();
            for (index, line) in lines.iter().enumerate() {
                if let Some(label) = label_definition(&line.text).filter(|label| !label.label.z) {
                    let key = &line.text.chars[label.indent..label.label_end];
                    let score = (
                        definition_has_tail(&line.text, label),
                        line.target.is_some(),
                    );
                    if let Some((previous, previous_index)) = best.get(key) {
                        if score > *previous {
                            dropped.insert(*previous_index);
                            best.insert(key, (score, index));
                        } else {
                            dropped.insert(index);
                        }
                    } else {
                        best.insert(key, (score, index));
                    }
                }
            }
            if dropped.is_empty() {
                return Ok(lines);
            }
            lines = lines
                .into_iter()
                .enumerate()
                .filter_map(|(index, line)| (!dropped.contains(&index)).then_some(line))
                .collect();
        }
        LinePass::RestoreLabels => {
            let references = line_references(rt, &lines)?;
            if references.is_empty() {
                return Ok(lines);
            }
            let scene = &instance.scene;
            let mut definitions: HashSet<_> = instance
                .placed
                .borrow()
                .iter()
                .filter(|label| !label.z)
                .map(|label| label.token())
                .collect();
            for line in &lines {
                if let Some(label) = label_definition(&line.text).filter(|label| !label.label.z) {
                    definitions.insert(definition_token(&line.text, label));
                }
                if line.text.has_hash
                    && (text_contains(&line.text, &[9, 35, 108])
                        || text_contains(&line.text, &[35, 108])
                            && text_contains(&line.text, &[102, 111, 114, 40]))
                {
                    definitions.extend(
                        rt.frontend
                            .label_spans(&display_source(&line.text)?, false)
                            .into_iter()
                            .map(|(_, _, label)| source(&label)),
                    );
                }
            }
            let mut pending = references
                .difference(&definitions)
                .cloned()
                .collect::<std::collections::HashSet<_>>();
            if pending.is_empty() {
                return Ok(lines);
            }
            let mut insertions = LineInsertions::new(&lines);
            loop {
                let mut missing = pending.drain().collect::<Vec<_>>();
                missing.sort_by_key(|label| {
                    let mut id = 0i64;
                    for digit in label.chars.iter().skip(2) {
                        id = id.saturating_mul(10).saturating_add(i64::from(*digit) - 48);
                    }
                    id
                });
                for label in missing {
                    let Some(index) = label_definition(&label)
                        .map(|definition| definition.label)
                        .filter(|target| !target.z && target.token() == label)
                        .and_then(|target| scene.labels.ordinary_index(target.id))
                    else {
                        continue;
                    };
                    let event = &scene.events[index];
                    let text = if event.op == Opcode::Goto {
                        let jump = goto_source(scene, index)?;
                        source_concat(&[&label.chars, &[9], &jump.chars])
                    } else {
                        label.clone()
                    };
                    insertions.add(text.clone(), event.line);
                    definitions.insert(label);
                    if let Some(refs) = label_references(rt, &text)? {
                        pending.extend(refs.iter().map(|reference| reference.label.clone()));
                    }
                }
                pending.retain(|label| !definitions.contains(label));
                if pending.is_empty() {
                    break;
                }
            }
            lines = insertions.finish(lines);
        }
        LinePass::MergeTargets => {
            let mut next_target = None;
            let mut remaining = lines.into_iter();
            let mut out: Vec<SourceLine> = Vec::with_capacity(remaining.len());
            let mut body_normalized = false;
            while let Some(mut line) = remaining.next() {
                if line.target.is_some() {
                    next_target = None;
                }
                let stripped = trim_source_chars(&line.text.chars);
                if (stripped.starts_with(&[125, 101, 108, 115, 101, 105, 102, 40])
                    || stripped.starts_with(&[125, 101, 108, 115, 101, 123]))
                    && let Some(previous) = out.last_mut().filter(|previous| {
                        !previous.text.chars.is_empty()
                            && previous.target.is_some()
                            && line.target < previous.target
                    })
                {
                    append_source_text(&mut previous.text, stripped);
                    continue;
                }
                if stripped == [125]
                    && let Some(previous) = out.last_mut()
                {
                    let label = label_definition(&previous.text);
                    if !previous.text.chars.is_empty()
                        && previous.target.is_some()
                        && next_target
                            .get_or_insert_with(|| {
                                remaining.as_slice().iter().find_map(|line| line.target)
                            })
                            .is_some_and(|next| next >= previous.target.unwrap())
                        && line.target <= previous.target
                    {
                        if let Some(label) = label {
                            if label
                                .tail
                                .is_some_and(|start| previous.text.chars[start..].contains(&123))
                            {
                                append_source_text(&mut previous.text, &[125]);
                                continue;
                            }
                        } else {
                            append_source_text(&mut previous.text, &[125]);
                            continue;
                        }
                    }
                }
                if !line.text.chars.is_empty()
                    && line.target.is_some()
                    && let Some(previous) = out
                        .last_mut()
                        .filter(|previous| previous.target == line.target)
                {
                    if body_normalized {
                        if !stripped.is_empty() {
                            let text = Arc::make_mut(&mut previous.text);
                            text.chars.push(9);
                            text.chars.extend_from_slice(stripped);
                            text.has_line_feed |= stripped.contains(&10);
                            text.has_hash |= stripped.contains(&35);
                        }
                        continue;
                    }
                    let previous_label = label_definition(&previous.text);
                    let current_label = label_definition(&line.text);
                    if !previous.text.chars.is_empty()
                        && let Some(label) = previous_label
                        && current_label.is_none()
                    {
                        let body_start = label.tail.unwrap_or(previous.text.chars.len());
                        if merge_source_body(
                            &mut previous.text,
                            label.label_end,
                            body_start,
                            true,
                            stripped,
                        ) {
                            body_normalized = true;
                            continue;
                        }
                    }
                    if !previous.text.chars.is_empty() {
                        let indent = previous
                            .text
                            .chars
                            .iter()
                            .position(|code| !is_space(*code))
                            .unwrap_or(previous.text.chars.len());
                        merge_source_body(&mut previous.text, indent, indent, false, stripped);
                        let text = &previous.text;
                        body_normalized = text.chars.last().is_some_and(|code| !is_space(*code))
                            && label_definition(text).is_none_or(|label| {
                                label.tail.is_none_or(|start| {
                                    text.chars.get(start).is_none_or(|code| !is_space(*code))
                                })
                            });
                        continue;
                    }
                }
                line.apply_indent();
                out.push(line);
                body_normalized = false;
            }
            lines = out;
        }
    }
    Ok(lines)
}

fn append_source_text(text: &mut SourceText, suffix: &[u32]) {
    let end = text
        .chars
        .iter()
        .rposition(|code| !is_space(*code))
        .map_or(0, |index| index + 1);
    let has_line_feed = (text.has_line_feed
        && (end == text.chars.len() || text.chars[..end].contains(&10)))
        || suffix.contains(&10);
    let text = Arc::make_mut(text);
    text.chars.truncate(end);
    text.chars.extend_from_slice(suffix);
    text.has_line_feed = has_line_feed;
    text.has_hash |= suffix.contains(&35);
}

fn merge_source_body(
    text: &mut SourceText,
    prefix: usize,
    start: usize,
    label: bool,
    right: &[u32],
) -> bool {
    let left_start = text.chars[start..]
        .iter()
        .position(|code| !is_space(*code))
        .map_or(text.chars.len(), |index| start + index);
    let left_end = text.chars[left_start..]
        .iter()
        .rposition(|code| !is_space(*code))
        .map_or(left_start, |index| left_start + index + 1);
    let has_left = left_start < left_end;
    let has_body = has_left || !right.is_empty();
    if label && !has_body {
        return false;
    }
    let has_line_feed = (text.has_line_feed
        && (text.chars[..prefix].contains(&10) || text.chars[left_start..left_end].contains(&10)))
        || right.contains(&10);
    let has_hash = (text.has_hash
        && (text.chars[..prefix].contains(&35) || text.chars[left_start..left_end].contains(&35)))
        || right.contains(&35);
    let text = Arc::make_mut(text);
    let target = prefix + usize::from(label);
    if has_left && left_start != target {
        text.chars.copy_within(left_start..left_end, target);
    }
    let end = target + left_end - left_start;
    text.chars.truncate(end);
    text.chars.resize(end, 9);
    if label {
        text.chars[prefix] = 9;
    }
    if has_left && !right.is_empty() {
        text.chars.push(9);
    }
    text.chars.extend_from_slice(right);
    text.has_line_feed = has_line_feed;
    text.has_hash = has_hash;
    true
}

fn rewrite_source_references(
    rt: &Runtime,
    text: &SourceText,
    mapping: &HashMap<SourceText, SourceText>,
) -> Result<SourceText, Failure> {
    if mapping.is_empty() {
        return Ok(text.clone());
    }
    let Some(references) = label_references(rt, text)? else {
        return Ok(text.clone());
    };
    let mut end = 0;
    let mut chars = vec![];
    let mut changed = false;
    for reference in references.iter() {
        if let Some(replacement) = mapping
            .get(&reference.label)
            .filter(|replacement| **replacement != reference.label)
        {
            chars.extend_from_slice(&text.chars[end..reference.start]);
            chars.extend_from_slice(&replacement.chars);
            end = reference.end;
            changed = true;
        }
    }
    if !changed {
        return Ok(text.clone());
    }
    chars.extend_from_slice(&text.chars[end..]);
    Ok(Arc::new(Text::new(chars)))
}
fn next_source_statement(lines: &[SourceLine], index: usize) -> Option<usize> {
    (index..lines.len()).find(|index| lines[*index].text.chars.iter().any(|code| !is_space(*code)))
}
fn previous_source_statement(lines: &[SourceLine], index: usize) -> Option<usize> {
    (0..index)
        .rev()
        .find(|index| lines[*index].text.chars.iter().any(|code| !is_space(*code)))
}
fn source_label_offset(scene: &DecompileScene, label: &SourceText) -> Option<i64> {
    let (offsets, start) = if label.chars.starts_with(&[35, 108]) {
        (&scene.label_offsets, 2)
    } else if label.chars.starts_with(&[35, 122]) {
        (&scene.z_labels, 2)
    } else if label.starts_with("#__gap_l") {
        (&scene.label_offsets, 8)
    } else {
        return None;
    };
    let mut id = 0usize;
    if start >= label.chars.len() {
        return None;
    }
    for digit in &label.chars[start..] {
        if !matches!(digit, 48..=57) {
            return None;
        }
        id = id.checked_mul(10)?.checked_add((*digit - 48) as usize)?;
    }
    offsets.get(id).copied()
}
fn synthetic_definition(text: &SourceText) -> Option<(usize, usize, Option<usize>)> {
    let chars = &text.chars;
    let mut index = 0;
    while chars.get(index).is_some_and(|code| is_space(*code)) {
        index += 1;
    }
    let indent = index;
    let first = [35, 95, 95, 103, 97, 112, 95, 108];
    let second = [35, 95, 95, 99, 100, 110, 108, 95, 103, 97, 112, 95];
    if chars[index..].starts_with(&first) {
        index += first.len();
    } else if chars[index..].starts_with(&second) {
        index += second.len();
    } else {
        return None;
    }
    let start = index;
    while chars.get(index).is_some_and(|code| matches!(code, 48..=57)) {
        index += 1;
    }
    if index == start {
        return None;
    }
    let end = index;
    let tail = if index == chars.len() {
        None
    } else if chars[index] == 9 {
        Some(index + 1)
    } else {
        return None;
    };
    Some((indent, end, tail))
}
fn plain_goto_label(chars: &[u32]) -> Option<SourceText> {
    let chars = trim_source_chars(chars);
    if !chars.starts_with(&[103, 111, 116, 111]) {
        return None;
    }
    let mut index = 4;
    let whitespace = index;
    while chars.get(index).is_some_and(|code| is_space(*code)) {
        index += 1;
    }
    if whitespace == index || chars.get(index..index + 2) != Some(&[35, 108]) {
        return None;
    }
    let start = index;
    index += 2;
    let digits = index;
    while chars.get(index).is_some_and(|code| matches!(code, 48..=57)) {
        index += 1;
    }
    if index == digits || index != chars.len() {
        return None;
    }
    Some(Arc::new(Text::new(chars[start..index].to_vec())))
}
fn split_standalone_labels(
    rt: &Runtime,
    lines: Vec<SourceLine>,
    standalone: &HashMap<Vec<u32>, i64>,
    unreferenced: bool,
) -> Result<RestoredLines, Failure> {
    if standalone.is_empty() {
        return Ok((lines, HashSet::new()));
    }
    let references = if unreferenced {
        line_references(rt, &lines)?
    } else {
        std::collections::HashSet::new()
    };
    let mut emitted = std::collections::HashSet::new();
    let mut keep = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(lines.len());
    for mut line in lines {
        if let Some(label) = label_definition(&line.text).filter(|label| !label.label.z)
            && let Some(&target) = standalone.get(&line.text.chars[label.indent..label.label_end])
        {
            let token = definition_token(&line.text, label);
            let earlier = line.target.is_some_and(|line| target < line);
            if !definition_has_tail(&line.text, label) {
                if unreferenced && earlier {
                    line.target = Some(target);
                    keep.insert(token);
                }
            } else if (unreferenced && !references.contains(&token)) || (!unreferenced && earlier) {
                if emitted.insert(token.clone()) {
                    out.push(SourceLine::new(
                        Arc::new(Text::new(line.text.chars[..label.label_end].to_vec())),
                        Some(target),
                    ));
                    keep.insert(token);
                }
                line.text = definition_without_label(&line.text, label);
            }
        }
        out.push(line);
    }
    Ok((out, keep))
}

fn needs_label_rewrites(lines: &[SourceLine]) -> bool {
    let mut z_targets = HashSet::new();
    for line in lines.iter().filter(|line| line.text.has_hash) {
        let Some(label) = label_definition(&line.text) else {
            return true;
        };
        if line.text.chars[label.label_end..].contains(&35) {
            return true;
        }
        if label.label.z
            && !definition_has_tail(&line.text, label)
            && let Some(target) = line.target
        {
            z_targets.insert(target);
        }
    }
    !z_targets.is_empty()
        && lines.iter().any(|line| {
            line.text.has_hash
                && line
                    .target
                    .is_some_and(|target| z_targets.contains(&target))
                && label_definition(&line.text)
                    .is_some_and(|label| !label.label.z && !definition_has_tail(&line.text, label))
        })
}

fn native_late_line_pass(
    rt: &Runtime,
    instance: &DecompilerState,
    pass: LateLinePass,
    mut lines: Vec<SourceLine>,
) -> Result<Vec<SourceLine>, Failure> {
    let scene = &instance.scene;
    if matches!(
        pass,
        LateLinePass::NormalizeClusters
            | LateLinePass::InlineAfterZ
            | LateLinePass::MoveReferenced
            | LateLinePass::DropAfterZ
    ) && !lines.iter().any(|line| {
        label_definition(&line.text)
            .is_some_and(|label| label.label.z && !definition_has_tail(&line.text, label))
    }) {
        return Ok(lines);
    }
    match pass {
        LateLinePass::RestoreEof(eof) => {
            let target = eof - 1;
            if target > 0 {
                let mut current = 1;
                for line in &lines {
                    if let Some(target) = line.target.filter(|target| *target > current) {
                        current = target;
                    }
                    current += 1;
                }
                if current - 1 < target {
                    lines.push(SourceLine::new(empty_source(), Some(target)));
                }
            }
        }

        LateLinePass::SyntheticGaps => {
            let mut specs: Vec<(SourceText, i64)> = vec![];
            let mut label_specs = HashMap::new();
            let mut mapping = HashMap::new();
            let mut seen = std::collections::HashSet::new();
            for index in instance
                .label_lines
                .iter()
                .copied()
                .filter(|index| *index > 0)
            {
                let previous = &scene.events[index - 1];
                let event = &scene.events[index];
                let labels = &scene.labels[index];
                if previous.op != Opcode::Nl
                    || labels.is_empty()
                    || labels.iter().any(|label| label.z)
                    || scene.labels[index - 1].iter().any(|label| label.z)
                {
                    continue;
                }
                let previous = previous.line.unwrap_or(0);
                let current = event.line.unwrap_or(0);
                if previous <= 0 || current <= previous {
                    continue;
                }
                let name = source(&format!("#__gap_l{}", labels[0].id));
                if !seen.insert((previous, current, name.clone())) {
                    continue;
                }
                let spec = specs.len();
                specs.push((name.clone(), previous));
                for label in labels {
                    let label = label.token();
                    label_specs.insert(label.chars.clone(), spec);
                    mapping.insert(label, name.clone());
                }
            }
            if specs.is_empty() {
                return Ok(lines);
            }
            let mut emitted = std::collections::HashSet::new();
            let mut out = Vec::with_capacity(lines.len());
            for line in lines {
                if !line.text.has_hash {
                    out.push(line);
                    continue;
                }
                if let Some(label) = label_definition(&line.text)
                    && let Some(index) =
                        label_specs.get(&line.text.chars[label.indent..label.label_end])
                {
                    let (name, target) = &specs[*index];
                    if emitted.insert(name.clone()) {
                        out.push(SourceLine::new(
                            source_concat(&[&line.text.chars[..label.indent], &name.chars]),
                            Some(*target),
                        ));
                    }
                    if definition_has_tail(&line.text, label) {
                        let tail = rewrite_source_references(
                            rt,
                            &definition_tail(&line.text, label),
                            &mapping,
                        )?;
                        out.push(SourceLine::new(
                            source_concat(&[&line.text.chars[..label.indent], &tail.chars]),
                            line.target,
                        ));
                    }
                    continue;
                }
                out.push(SourceLine::new(
                    rewrite_source_references(rt, &line.text, &mapping)?,
                    line.target,
                ));
            }
            lines = out;
        }
        LateLinePass::DropRedundantZ => {
            let mut inherited = std::collections::HashSet::new();
            for (index, labels) in scene.labels.iter() {
                let event = &scene.events[index];
                let Some(line) = event.line.filter(|line| *line > 0) else {
                    continue;
                };
                if event.offset != 0 && labels.iter().any(|label| label.z) {
                    inherited.extend(
                        labels
                            .iter()
                            .filter(|label| !label.z)
                            .map(|label| (line, label.id)),
                    );
                }
            }
            if inherited.is_empty() {
                return Ok(lines);
            }
            let references = line_references(rt, &lines)?;
            let mut out = Vec::with_capacity(lines.len());
            for (index, line) in lines.iter().enumerate() {
                if let Some(label) = label_definition(&line.text).filter(|label| !label.label.z)
                    && let Some(target) = line
                        .target
                        .filter(|target| inherited.contains(&(*target, label.label.id)))
                {
                    let token = definition_token(&line.text, label);
                    if definition_has_tail(&line.text, label) && !references.contains(&token) {
                        out.push(SourceLine::new(
                            definition_without_label(&line.text, label),
                            line.target,
                        ));
                        continue;
                    }
                    if !definition_has_tail(&line.text, label)
                        && let Some(next) = lines
                            .get(index + 1)
                            .filter(|next| next.target == Some(target))
                    {
                        let next_label = label_definition(&next.text);
                        if next_label.is_none() && !references.contains(&token) {
                            continue;
                        }
                        if next_label.is_some_and(|label| {
                            label.label.z && !definition_has_tail(&next.text, label)
                        }) {
                            continue;
                        }
                    }
                }
                out.push(line.clone());
            }
            lines = out;
        }
        LateLinePass::NormalizeClusters => {
            let references = line_references(rt, &lines)?;
            for index in 0..lines.len() {
                let line = &lines[index];
                if let Some(label) = label_definition(&line.text)
                    .filter(|label| !label.label.z && !definition_has_tail(&line.text, *label))
                {
                    let token = definition_token(&line.text, label);
                    if !references.contains(&token)
                        && let Some(next) = next_source_statement(&lines, index + 1)
                        && line.target.is_some()
                        && lines[next].target == line.target
                        && label_definition(&lines[next].text).is_some_and(|label| {
                            label.label.z && !definition_has_tail(&lines[next].text, label)
                        })
                        && let Some(offset) = source_label_offset(scene, &token)
                        && offset > 0
                        && let Some(event_idx) = scene.event_index(offset)
                        && scene.labels[event_idx].iter().any(|label| label.z)
                    {
                        lines[index] = lines[next].clone();
                        lines[next] = SourceLine::new(empty_source(), lines[next].target);
                    }
                }
            }
            let kept = lines;
            let mut out = vec![];
            for (index, line) in kept.iter().enumerate() {
                if let Some(label) = label_definition(&line.text).filter(|label| {
                    !label.label.z
                        && definition_has_tail(&line.text, *label)
                        && !references.contains(&definition_token(&line.text, *label))
                }) && let Some(previous) = previous_source_statement(&kept, index)
                    && line.target.is_some()
                    && kept[previous].target == line.target
                    && label_definition(&kept[previous].text).is_some_and(|z| {
                        z.label.z
                            && !definition_has_tail(&kept[previous].text, z)
                            && source_label_offset(scene, &definition_token(&line.text, label))
                                == source_label_offset(
                                    scene,
                                    &definition_token(&kept[previous].text, z),
                                )
                    })
                {
                    out.push(SourceLine::new(
                        definition_without_label(&line.text, label),
                        line.target,
                    ));
                    continue;
                }
                out.push(line.clone());
            }
            lines = out;
        }
        LateLinePass::InlineAfterZ => {
            let references = line_references(rt, &lines)?;
            let mut mapping = HashMap::new();
            let mut rewrites = HashMap::new();
            for (index, line) in lines.iter().enumerate() {
                let Some(z) = label_definition(&line.text)
                    .filter(|label| label.label.z && !definition_has_tail(&line.text, *label))
                else {
                    continue;
                };
                let Some(next) = next_source_statement(&lines, index + 1) else {
                    continue;
                };
                let Some(label) = label_definition(&lines[next].text).filter(|label| {
                    !label.label.z && definition_has_tail(&lines[next].text, *label)
                }) else {
                    continue;
                };
                let z_token = definition_token(&line.text, z);
                let l_token = definition_token(&lines[next].text, label);
                let same_offset = source_label_offset(scene, &z_token).is_some_and(|offset| {
                    offset > 0 && Some(offset) == source_label_offset(scene, &l_token)
                });
                if !same_offset {
                    continue;
                }
                if references.contains(&l_token) {
                    mapping.insert(l_token, z_token);
                }
                rewrites.insert(next, definition_without_label(&lines[next].text, label));
            }
            if rewrites.is_empty() && mapping.is_empty() {
                return Ok(lines);
            }
            for (index, line) in lines.iter_mut().enumerate() {
                if let Some(text) = rewrites.remove(&index) {
                    line.text = text;
                }
                line.text = rewrite_source_references(rt, &line.text, &mapping)?;
            }
        }
        LateLinePass::ExplicitLToZ => {
            let references = line_references(rt, &lines)?;
            let mut z_by_offset: HashMap<i64, Vec<SourceText>> = HashMap::new();
            let mut targets = HashMap::new();
            for line in &lines {
                if let Some(label) = label_definition(&line.text).filter(|label| label.label.z) {
                    let token = definition_token(&line.text, label);
                    if let Some(offset) =
                        source_label_offset(scene, &token).filter(|offset| *offset > 0)
                    {
                        z_by_offset.entry(offset).or_default().push(token.clone());
                        targets.insert(token, line.target);
                    }
                }
            }
            if z_by_offset.is_empty() {
                return Ok(lines);
            }
            let mut aliases = HashMap::new();
            for line in &lines {
                if let Some(label) = label_definition(&line.text).filter(|label| !label.label.z)
                    && let Ok(id) = usize::try_from(label.label.id)
                    && let Some(offset) = scene.label_offsets.get(id).filter(|offset| **offset > 0)
                    && let Some(z) = z_by_offset.get(offset).filter(|labels| labels.len() == 1)
                {
                    let token = definition_token(&line.text, label);
                    if definition_has_tail(&line.text, label) || references.contains(&token) {
                        aliases.insert(token, z[0].clone());
                    }
                }
            }
            let headers = instance.for_headers.borrow();
            if aliases.is_empty() {
                return Ok(lines);
            }
            let mut out = vec![];
            for mut line in lines {
                let label = label_definition(&line.text);
                let alias =
                    label.and_then(|label| aliases.get(&definition_token(&line.text, label)));
                if let (Some(label), Some(alias)) = (label, alias) {
                    let tail = rewrite_source_references(
                        rt,
                        &definition_tail(&line.text, label),
                        &aliases,
                    )?;
                    if !tail.chars.is_empty() {
                        line.text = source_concat(&[&line.text.chars[..label.indent], &tail.chars]);
                        out.push(line);
                    } else if line.target != targets.get(alias).copied().flatten()
                        && !source_label_offset(scene, &definition_token(&line.text, label))
                            .is_some_and(|offset| headers.contains(&offset))
                    {
                        line.text =
                            Arc::new(Text::new(line.text.chars[..label.label_end].to_vec()));
                        out.push(line);
                    }
                    continue;
                }
                line.text = rewrite_source_references(rt, &line.text, &aliases)?;
                out.push(line);
            }
            lines = out;
        }
        LateLinePass::ExistingHeads => {
            let references = line_references(rt, &lines)?;
            if references.is_empty() {
                return Ok(lines);
            }
            let mut heads = HashMap::new();
            for line in &lines {
                let token = label_definition(&line.text)
                    .map(|label| definition_token(&line.text, label))
                    .or_else(|| {
                        synthetic_definition(&line.text).map(|(start, end, _)| {
                            Arc::new(Text::new(line.text.chars[start..end].to_vec()))
                        })
                    });
                if let Some(token) = token
                    && let Some(offset) =
                        source_label_offset(scene, &token).filter(|offset| *offset > 0)
                {
                    heads.entry(offset).or_insert(token);
                }
            }
            let mut mapping = HashMap::new();
            for reference in references {
                if let Some(head) = source_label_offset(scene, &reference)
                    .filter(|offset| *offset > 0)
                    .and_then(|offset| heads.get(&offset))
                    .filter(|head| **head != reference)
                {
                    mapping.insert(reference, head.clone());
                }
            }
            if mapping.is_empty() {
                return Ok(lines);
            }
            for line in &mut lines {
                line.text = rewrite_source_references(rt, &line.text, &mapping)?;
            }
        }
        LateLinePass::CollapseTrampolines => {
            let mut counts = HashMap::new();
            for line in &lines {
                if let Some(refs) = label_references(rt, &line.text)? {
                    for reference in refs.iter() {
                        *counts.entry(reference.label.clone()).or_insert(0usize) += 1;
                    }
                }
            }
            if counts.is_empty() {
                return Ok(lines);
            }
            let mut out = Vec::with_capacity(lines.len());
            let mut index = 0;
            while index < lines.len() {
                let line = &lines[index];
                if let Some(label) = label_definition(&line.text)
                    .filter(|label| !label.label.z && line.target.is_some())
                    && let Some(alias) = plain_goto_label(
                        &line.text.chars[label.tail.unwrap_or(line.text.chars.len())..],
                    )
                    && let Some(next) = next_source_statement(&lines, index + 1)
                    && lines[next].target == line.target
                    && label_definition(&lines[next].text)
                        .is_some_and(|label| definition_token(&lines[next].text, label) == alias)
                {
                    let mut end = next;
                    let mut tail = None;
                    while end < lines.len() {
                        let Some(cluster) = label_definition(&lines[end].text)
                            .filter(|_| lines[end].target == line.target)
                        else {
                            break;
                        };
                        if tail.is_none() && definition_has_tail(&lines[end].text, cluster) {
                            tail = Some(definition_tail(&lines[end].text, cluster));
                        }
                        end += 1;
                    }
                    if let Some(tail) = tail.filter(|_| counts.get(&alias) == Some(&1)) {
                        out.push(SourceLine::new(
                            source_concat(&[
                                &line.text.chars[..label.label_end],
                                &[9],
                                &tail.chars,
                            ]),
                            line.target,
                        ));
                        index = end;
                        continue;
                    }
                }
                out.push(line.clone());
                index += 1;
            }
            lines = out;
        }
        LateLinePass::MoveReferenced | LateLinePass::DropAfterZ => {
            let references = line_references(rt, &lines)?;
            let mut out = vec![];
            let mut index = 0;
            while index < lines.len() {
                let line = &lines[index];
                if label_definition(&line.text)
                    .is_some_and(|label| label.label.z && !definition_has_tail(&line.text, label))
                    && let Some(mid) = next_source_statement(&lines, index + 1)
                    && let Some(mid_label) = label_definition(&lines[mid].text).filter(|label| {
                        !label.label.z
                            && !definition_has_tail(&lines[mid].text, *label)
                            && !references.contains(&definition_token(&lines[mid].text, *label))
                    })
                    && let Some(next) = next_source_statement(&lines, mid + 1)
                    && let Some(next_label) = label_definition(&lines[next].text).filter(|label| {
                        !label.label.z && definition_has_tail(&lines[next].text, *label)
                    })
                {
                    let moved = definition_token(&lines[next].text, next_label);
                    if matches!(pass, LateLinePass::MoveReferenced)
                        && references.contains(&moved)
                        && lines[mid].target.is_some()
                        && lines[next].target.is_some()
                        && lines[mid].target < lines[next].target
                    {
                        out.push(line.clone());
                        out.push(SourceLine::new(
                            source_concat(&[
                                &lines[mid].text.chars[..mid_label.indent],
                                &moved.chars,
                            ]),
                            lines[mid].target,
                        ));
                        out.push(SourceLine::new(
                            definition_without_label(&lines[next].text, next_label),
                            lines[next].target,
                        ));
                        index = next + 1;
                        continue;
                    }
                    if matches!(pass, LateLinePass::DropAfterZ)
                        && line.target.is_some()
                        && lines[mid].target == line.target
                        && lines[next].target.is_some()
                        && lines[next].target > lines[mid].target
                    {
                        out.push(line.clone());
                        index = mid + 1;
                        continue;
                    }
                }
                out.push(line.clone());
                index += 1;
            }
            lines = out;
        }
    }
    Ok(lines)
}

#[derive(PartialEq)]
enum PayloadData {
    Empty,
    Number(i64),
    Push(i64, Option<i64>, Option<SourceText>),
    Declare {
        form: i64,
        id: i64,
        size: Option<i64>,
        name: SourceText,
    },
    Jump(i64),
    Gosub(i64, Vec<Argument>),
    Return(Vec<Argument>),
    Assign(i64, i64, i64),
    Unary(i64, i64),
    Binary(i64, i64, i64),
    Text(Option<i64>, Option<SourceText>),
    Name(Option<SourceText>),
    Command {
        arguments: Vec<Argument>,
        arg_id: i64,
        named: Vec<i64>,
        ret: i64,
        element: Option<i64>,
        read_flag: Option<i64>,
    },
}
struct PayloadEvent {
    opcode: Opcode,
    line: Option<i64>,
    data: PayloadData,
}
struct PayloadTrace {
    pack: Option<Arc<PackState>>,
    commands: Arc<Vec<V>>,
    events: Arc<Vec<PayloadEvent>>,
    prefix: Vec<V>,
    string_count: usize,
    string_pool: HashMap<SourceText, usize>,
}
impl PayloadEvent {
    fn from_instruction(
        mut event: Instruction,
        size: Option<i64>,
        strings: &[SourceText],
        tables: &NativeTables,
    ) -> Self {
        let text = || event.string_value(strings).cloned();
        let data = match event.op {
            Opcode::Nl => PayloadData::Number(event.value.unwrap_or(0)),
            Opcode::Push => PayloadData::Push(
                event.form.unwrap_or(0),
                event.value,
                if event.form == Some(tables.string) {
                    text()
                } else {
                    None
                },
            ),
            Opcode::Pop | Opcode::Copy => PayloadData::Number(event.form.unwrap_or(0)),
            Opcode::DecProp => PayloadData::Declare {
                form: event.form.unwrap_or(0),
                id: event.value.unwrap_or(0),
                size,
                name: event
                    .operands_mut()
                    .name
                    .take()
                    .unwrap_or_else(empty_source),
            },
            Opcode::Goto | Opcode::GotoTrue | Opcode::GotoFalse => {
                PayloadData::Jump(event.jump_label().unwrap_or(0))
            }
            Opcode::Gosub | Opcode::GosubStr => PayloadData::Gosub(
                event.jump_label().unwrap_or(0),
                std::mem::take(&mut event.operands_mut().args),
            ),
            Opcode::Return => PayloadData::Return(std::mem::take(&mut event.operands_mut().args)),
            Opcode::Assign => PayloadData::Assign(
                event.form.unwrap_or(0),
                event.right_form().unwrap_or(0),
                event.arg_id,
            ),
            Opcode::Operate1 => {
                PayloadData::Unary(event.form.unwrap_or(0), i64::from(event.operator))
            }
            Opcode::Operate2 => PayloadData::Binary(
                event.form.unwrap_or(0),
                event.right_form().unwrap_or(0),
                i64::from(event.operator),
            ),
            Opcode::Text => PayloadData::Text(event.read_flag, text()),
            Opcode::Name => PayloadData::Name(text()),
            Opcode::Command => PayloadData::Command {
                arguments: std::mem::take(&mut event.operands_mut().args),
                arg_id: event.arg_id,
                named: std::mem::take(&mut event.operands_mut().named),
                ret: event.ret,
                element: event.element_code(),
                read_flag: event.read_flag,
            },
            _ => PayloadData::Empty,
        };
        Self {
            opcode: event.op,
            line: event.line,
            data,
        }
    }
}

impl PayloadData {
    fn equivalent(&self, other: &Self, omit_text: bool) -> bool {
        match (self, other) {
            (Self::Push(a_form, a_value, a_text), Self::Push(b_form, b_value, b_text)) => {
                a_form == b_form
                    && (omit_text || a_text == b_text)
                    && match (a_text, b_text) {
                        (Some(_), Some(_)) => true,
                        (None, None) => a_value == b_value,
                        (Some(_), None) => b_value.is_none(),
                        (None, Some(_)) => a_value.is_none(),
                    }
            }
            (Self::Text(a_flag, a_text), Self::Text(b_flag, b_text)) => {
                a_flag == b_flag && (omit_text || a_text == b_text)
            }
            (Self::Name(a_text), Self::Name(b_text)) => omit_text || a_text == b_text,
            _ => self == other,
        }
    }
}

fn payload_metadata_equal<'a>(
    pairs: impl IntoIterator<Item = (&'a V, &'a V)>,
    omit_text: bool,
) -> Result<bool, Failure> {
    for (left, right) in pairs {
        let left = left.map()?;
        let right = right.map()?;
        let count = |map: &OrderedMap| {
            map.entries
                .iter()
                .filter(|(key, _)| !omit_text || !matches!(key, V::Str(key) if key.eq_str("text")))
                .count()
        };
        if count(left) != count(right) {
            return Ok(false);
        }
        for (key, value) in &left.entries {
            if omit_text && matches!(key, V::Str(key) if key.eq_str("text")) {
                continue;
            }
            let other = right.get(key)?;
            let equal = match (value, &other) {
                (V::Int(a), V::Int(b)) => a == b,
                (V::Str(a), V::Str(b)) => a == b,
                (V::List(a), V::List(b)) => {
                    a.items.len() == b.items.len()
                        && a.items
                            .iter()
                            .zip(&b.items)
                            .all(|(a, b)| matches!((a, b), (V::Int(a), V::Int(b)) if a == b))
                }
                _ => false,
            };
            if !equal {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
impl PayloadTrace {
    fn equivalent(&self, other: &Self, omit_text: bool) -> Result<bool, Failure> {
        if self.prefix.len() != other.prefix.len()
            || self.events.len() != other.events.len()
            || self.commands.len() != other.commands.len()
            || self.string_count != other.string_count
            || (!omit_text && self.string_pool != other.string_pool)
        {
            return Ok(false);
        }
        if !payload_metadata_equal(
            self.prefix
                .iter()
                .zip(&other.prefix)
                .chain(self.commands.iter().zip(other.commands.iter())),
            omit_text,
        )? {
            return Ok(false);
        }
        match (&self.pack, &other.pack) {
            (Some(left), Some(right)) if !Arc::ptr_eq(left, right) => {
                let cached = left
                    .matches
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|(previous, equal)| {
                        previous
                            .upgrade()
                            .filter(|previous| Arc::ptr_eq(previous, right))
                            .map(|_| *equal)
                    });
                let equal = if let Some(equal) = cached {
                    equal
                } else {
                    let equal = left.metadata.len() == right.metadata.len()
                        && payload_metadata_equal(
                            left.metadata.iter().zip(&right.metadata),
                            false,
                        )?;
                    *left.matches.lock().unwrap() = Some((Arc::downgrade(right), equal));
                    equal
                };
                if !equal {
                    return Ok(false);
                }
            }
            (Some(_), None) | (None, Some(_)) => return Ok(false),
            _ => (),
        }
        Ok(self
            .events
            .iter()
            .zip(other.events.iter())
            .all(|(left, right)| {
                left.opcode == right.opcode
                    && left.line == right.line
                    && left.data.equivalent(&right.data, omit_text)
            }))
    }
}

#[derive(Clone, Copy, Default)]
struct ParserContext {
    break_offset: Option<i64>,
    continue_offset: Option<i64>,
}

fn native_expression_source(
    rt: &Runtime,
    expression: &SourceText,
    compound: bool,
    condition: bool,
) -> SourceText {
    let mut cache = rt.memo.borrow_mut();
    let expression = if expression
        .chars
        .iter()
        .any(|code| matches!(code, 76 | 90 | 92 | 10 | 13))
    {
        cache
            .source
            .resolve(expression, 65536, || source_expression(expression))
    } else {
        expression.clone()
    };
    let expression = if compound {
        cache
            .compound
            .resolve(&expression, 131072, || source_compound(&expression))
    } else {
        expression
    };
    if condition {
        cache
            .strip
            .resolve(&expression, 65536, || source_strip_parens(&expression))
    } else {
        expression
    }
}

fn native_render_goto(
    scene: &DecompileScene,
    index: usize,
    context: Option<ParserContext>,
) -> Result<SourceText, Failure> {
    let target = scene.events[index].target(&scene.label_offsets);
    if let Some(context) = context {
        if target == context.continue_offset {
            return Ok(source("continue"));
        }
        if target == context.break_offset {
            return Ok(source("break"));
        }
    }
    goto_source(scene, index)
}
fn native_meaningful_op(op: Opcode) -> bool {
    !matches!(
        op,
        Opcode::ElmPoint
            | Opcode::Push
            | Opcode::Property
            | Opcode::Copy
            | Opcode::CopyElm
            | Opcode::Operate1
            | Opcode::Operate2
            | Opcode::Arg
            | Opcode::SelStart
            | Opcode::SelEnd
            | Opcode::Eof
    )
}
macro_rules! source_token {
    ($text:literal) => {{
        thread_local! { static TOKEN: SourceText = source($text); }
        TOKEN.with(Arc::clone)
    }};
}

fn native_render_line(
    rt: &Runtime,
    instance: &DecompilerState,
    scene: &DecompileScene,
    start: usize,
    end: usize,
    context: ParserContext,
) -> Result<SourceText, Failure> {
    let annotations = &instance.annotations;
    let expression = |index: usize, compound: bool, condition: bool| {
        let expr = annotations.source(index);
        native_expression_source(rt, &expr, compound, condition)
    };
    let mut sequence = (start..end)
        .rev()
        .filter(|index| scene.events[*index].op != Opcode::Eof);
    if let (Some(tail), Some(previous)) = (sequence.next(), sequence.next())
        && scene.events[tail].op == Opcode::Goto
        && scene.events.get(tail + 1).map(|event| event.offset)
            == scene.events[tail].target(&scene.label_offsets)
        && scene.events[previous].op == Opcode::Pop
    {
        let expr = expression(previous, false, false);
        if !expr.chars.is_empty()
            && (start..previous).all(|index| {
                matches!(
                    scene.events[index].op,
                    Opcode::ElmPoint
                        | Opcode::Push
                        | Opcode::Property
                        | Opcode::Copy
                        | Opcode::CopyElm
                        | Opcode::Operate1
                        | Opcode::Operate2
                        | Opcode::Arg
                        | Opcode::SelStart
                        | Opcode::SelEnd
                        | Opcode::Command
                        | Opcode::Gosub
                        | Opcode::GosubStr
                        | Opcode::Eof
                )
            })
        {
            return Ok(source_concat(&[
                &source_token!("switch(").chars,
                &expr.chars,
                &source_token!("){}").chars,
            ]));
        }
    }
    let mut assign_compound = None;
    let mut last = None;
    let mut parts = Vec::new();
    let mut saw_command = false;
    for index in start..end {
        let event = &scene.events[index];
        let part = match event.op {
            Opcode::Text => event
                .string_value(&scene.strings)
                .map(source_quote)
                .unwrap_or_else(|| source("\"\"")),
            Opcode::Name => {
                let name = event
                    .string_value(&scene.strings)
                    .cloned()
                    .unwrap_or_else(empty_source);
                let text = if name_needs_quotes(&name) {
                    source_quote(&name)
                } else {
                    name
                };
                source_concat(&[&[0x3010], &text.chars, &[0x3011]])
            }
            Opcode::DecProp => decompiler::render_param(rt, instance, index, -1),
            Opcode::Assign => expression(
                index,
                *assign_compound.get_or_insert_with(|| {
                    (start..end).any(|index| scene.events[index].op == Opcode::CopyElm)
                }),
                false,
            ),
            Opcode::Return => {
                let expr = expression(index, false, false);
                if !expr.chars.is_empty() {
                    source_concat(&[&source_token!("return(").chars, &expr.chars, &[41]])
                } else if last.is_none() {
                    source_token!("return")
                } else {
                    continue;
                }
            }
            Opcode::Goto => {
                if scene.events.get(index + 1).map(|event| event.offset)
                    != event.target(&scene.label_offsets)
                {
                    native_render_goto(scene, index, Some(context))?
                } else {
                    continue;
                }
            }
            Opcode::GotoTrue | Opcode::GotoFalse => {
                let condition = expression(index, false, true);
                let target = native_render_goto(scene, index, None)?;
                if event.op == Opcode::GotoTrue {
                    source_concat(&[
                        &source_token!("if(").chars,
                        &condition.chars,
                        &source_token!("){").chars,
                        &target.chars,
                        &[125],
                    ])
                } else {
                    source_concat(&[
                        &source_token!("if((").chars,
                        &condition.chars,
                        &source_token!(")==0){").chars,
                        &target.chars,
                        &[125],
                    ])
                }
            }
            Opcode::Pop => {
                let mut part = expression(index, false, false);
                if !part.chars.is_empty() && !saw_command {
                    part = empty_source();
                }
                if part.chars.is_empty()
                    && let Some(previous) = (start..index)
                        .rev()
                        .find(|index| scene.events[*index].op != Opcode::Property)
                    && matches!(
                        scene.events[previous].op,
                        Opcode::Command | Opcode::Gosub | Opcode::GosubStr
                    )
                {
                    part = expression(previous, false, false);
                }
                part
            }
            Opcode::Command => {
                saw_command = true;
                if event.element_code() == Some(rt.native_tables.message_block)
                    || event.ret != rt.native_tables.void
                {
                    continue;
                }
                let next =
                    (index + 1..end).find(|index| native_meaningful_op(scene.events[*index].op));
                if next.is_some_and(|next| scene.events[next].op == Opcode::Pop) {
                    continue;
                }
                expression(index, false, false)
            }
            _ => continue,
        };
        if !part.chars.is_empty()
            && last.as_ref() != Some(&part)
            && let Some(previous) = last.replace(part)
        {
            parts.push(previous);
        }
    }
    if parts.is_empty() {
        return Ok(last.unwrap_or_else(empty_source));
    }
    parts.extend(last);
    Ok(source_join(&parts, "\t"))
}

struct LabelRows {
    lines: Vec<Option<SourceLine>>,
    definitions: Vec<Option<LabelDefinition>>,
    tokens: Vec<Option<SourceText>>,
    targets: HashMap<i64, Vec<usize>>,
    labels: HashMap<SourceText, Vec<usize>>,
}
impl LabelRows {
    fn new(
        lines: Vec<SourceLine>,
        wanted: &HashSet<i64>,
        references: &HashSet<SourceText>,
    ) -> Self {
        let mut targets: HashMap<i64, Vec<usize>> = HashMap::new();
        let mut labels: HashMap<SourceText, Vec<usize>> = HashMap::new();
        let references: HashSet<&[u32]> = references.iter().map(|v| v.chars.as_slice()).collect();
        let mut definitions = Vec::with_capacity(lines.len());
        let mut tokens = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            let target = line.target.filter(|target| wanted.contains(target));
            if let Some(target) = target {
                targets.entry(target).or_default().push(index);
            }
            let definition = if target.is_some() || !references.is_empty() {
                label_definition(&line.text)
            } else {
                None
            };
            let token = definition.and_then(|d| {
                if references.contains(&line.text.chars[d.indent..d.label_end]) {
                    let name = definition_token(&line.text, d);
                    labels.entry(name.clone()).or_default().push(index);
                    Some(name)
                } else {
                    target.map(|_| definition_token(&line.text, d))
                }
            });
            definitions.push(definition);
            tokens.push(token);
        }
        Self {
            lines: lines.into_iter().map(Some).collect(),
            definitions,
            tokens,
            targets,
            labels,
        }
    }
    fn replace(&mut self, index: usize, text: SourceText) {
        let definition = label_definition(&text);
        let token = definition.map(|definition| definition_token(&text, definition));
        if token != self.tokens[index]
            && let Some(token) = &token
        {
            self.labels.entry(token.clone()).or_default().push(index);
        }
        self.definitions[index] = definition;
        self.tokens[index] = token;
        self.lines[index].as_mut().unwrap().text = text;
    }
    fn find_label(
        &self,
        token: &SourceText,
        bare: bool,
        excluded_target: Option<i64>,
    ) -> Option<usize> {
        self.labels
            .get(token)?
            .iter()
            .copied()
            .filter(|index| {
                let Some(line) = &self.lines[*index] else {
                    return false;
                };
                let Some(definition) = self.definitions[*index] else {
                    return false;
                };
                self.tokens[*index].as_ref() == Some(token)
                    && definition_has_tail(&line.text, definition) != bare
                    && (excluded_target.is_none() || line.target != excluded_target)
            })
            .min()
    }
}
fn native_restore_empty_lines(
    rt: &Runtime,
    instance: &DecompilerState,
    lines: Vec<SourceLine>,
) -> Result<RestoredLines, Failure> {
    let scene = &instance.scene;
    let mut candidates = Vec::new();
    for index in instance.label_lines.iter().copied() {
        if scene.events[index].line.is_some_and(|line| line > 0)
            && let Some(next) = scene.events.get(index + 1)
            && (next.op == Opcode::Nl
                || next.op == Opcode::Eof && !scene.active_labels(instance, index)?.is_empty())
        {
            candidates.push(index);
        }
    }
    if candidates.is_empty() {
        return Ok((lines, HashSet::new()));
    }
    let wanted = candidates
        .iter()
        .filter_map(|&index| scene.events[index].line)
        .collect::<HashSet<_>>();
    if !candidates
        .iter()
        .any(|&index| scene.labels[index].iter().any(|label| label.z))
    {
        let mut unseen = wanted.clone();
        for line in &lines {
            if let Some(target) = line.target {
                unseen.remove(&target);
                if unseen.is_empty() {
                    return Ok((lines, HashSet::new()));
                }
            }
        }
    }
    let references = line_references(rt, &lines)?;
    let statements = lines
        .iter()
        .filter_map(|line| {
            let target = line.target.filter(|target| wanted.contains(target))?;
            let chars = trim_source_chars(&line.text.chars);
            (!chars.is_empty()
                && label_definition_chars(chars, line.text.has_line_feed)
                    .is_none_or(|label| label.tail.is_some_and(|start| start < chars.len())))
            .then_some(target)
        })
        .collect::<std::collections::HashSet<_>>();
    let mut rows = LabelRows::new(lines, &wanted, &references);
    let mut seen = rows
        .targets
        .keys()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    let mut keep = std::collections::HashSet::new();
    let mut gaps: Vec<(i64, Vec<SourceText>)> = vec![];
    for index in candidates {
        let event = &scene.events[index];
        let next = &scene.events[index + 1];
        let target = event.line.unwrap();
        let labels = &scene.labels[index];
        let mut l_labels = labels
            .iter()
            .filter(|label| !label.z)
            .map(|label| label.token())
            .collect::<Vec<_>>();
        let has_z = labels.iter().any(|label| label.z);
        if has_z && next.op == Opcode::Nl {
            let next_labels = scene.labels[index + 1]
                .iter()
                .filter(|label| !label.z)
                .map(|label| label.token())
                .filter(|label| references.contains(label))
                .collect::<std::collections::HashSet<_>>();
            if !next_labels.is_empty() {
                for position in rows.targets.get(&target).cloned().unwrap_or_default() {
                    let Some(line) = rows.lines[position].as_ref() else {
                        continue;
                    };
                    let Some(definition) = rows.definitions[position] else {
                        continue;
                    };
                    let token = rows.tokens[position].as_ref().unwrap();
                    if definition_has_tail(&line.text, definition)
                        || !l_labels.contains(token)
                        || references.contains(token)
                    {
                        continue;
                    }
                    let next_position = next_labels
                        .iter()
                        .filter_map(|label| rows.find_label(label, true, Some(target)))
                        .min();
                    if let Some(next_position) = next_position {
                        let name = rows.tokens[next_position].as_ref().unwrap().clone();
                        let text =
                            source_concat(&[&line.text.chars[..definition.indent], &name.chars]);
                        rows.replace(position, text);
                        rows.lines[next_position] = None;
                        keep.insert(name);
                    }
                    break;
                }
            }
        }
        if seen.contains(&target) {
            if has_z
                && l_labels.len() == 1
                && (references.contains(&l_labels[0]) || !statements.contains(&target))
            {
                for position in rows.targets.get(&target).cloned().unwrap_or_default() {
                    let Some(line) = &rows.lines[position] else {
                        continue;
                    };
                    let text = trim_source(&line.text);
                    if text == l_labels[0] {
                        keep.insert(l_labels[0].clone());
                        break;
                    }
                    if !text.chars.is_empty() {
                        continue;
                    }
                    rows.replace(position, l_labels[0].clone());
                    keep.insert(l_labels[0].clone());
                    break;
                }
            }
            continue;
        }
        seen.insert(target);
        if l_labels.is_empty() && next.op == Opcode::Nl {
            for label in scene.labels[index + 1].iter().filter(|label| !label.z) {
                let token = label.token();
                if !references.contains(&token) {
                    continue;
                }
                if let Some(position) = rows.find_label(&token, false, None) {
                    let line = rows.lines[position].as_ref().unwrap();
                    let definition = rows.definitions[position].unwrap();
                    let text = definition_without_label(&line.text, definition);
                    rows.replace(position, text);
                    l_labels.push(token);
                    break;
                }
            }
        }
        gaps.push((target, l_labels));
    }
    let mut lines = rows.lines.into_iter().flatten().collect::<Vec<_>>();
    if !gaps.is_empty() {
        let mut used = lines
            .iter()
            .filter(|line| line.text.starts_with("#__cdnl_gap_"))
            .map(|line| line.text.clone())
            .collect::<std::collections::HashSet<_>>();
        let mut sequence = 0usize;
        let mut insertions = LineInsertions::new(&lines);
        for (target, labels) in gaps {
            let name = if labels.len() == 1 {
                let label = labels[0].clone();
                keep.insert(label.clone());
                label
            } else {
                loop {
                    let label = source(&format!("#__cdnl_gap_{sequence:04}"));
                    sequence += 1;
                    if used.insert(label.clone()) {
                        break label;
                    }
                }
            };
            insertions.add(name, Some(target));
        }
        lines = insertions.finish(lines);
    }
    Ok((lines, keep))
}

fn analyze_decompile_scene(
    tables: &NativeTables,
    scene: &DecompileScene,
) -> Result<SceneAnalysis, Failure> {
    let local = decompiler::build_local_command_index(&scene.meta, &scene.pack.commands)?;
    let mut returns = Vec::new();
    let mut calls: HashMap<i64, CommandCall> = HashMap::new();
    for (index, event) in scene.events.iter().enumerate() {
        if event.op == Opcode::Return
            && let Some(arg) = event.args.first()
        {
            returns.push((event.offset, arg.form));
        }
        if let Some(code) = event.element_code()
            && i64::from(code as u32 >> 24) == tables.command_owner
        {
            let id = i64::from(code as u32 & 0xffff);
            let info = calls.entry(id).or_default();
            let forms = event.args.iter().map(|arg| arg.form);
            match &mut info.layout {
                None => info.layout = Some(forms.collect()),
                Some(layout) if layout.iter().copied().eq(forms.clone()) => {}
                Some(_) if id < scene.pack.counts.1 => {
                    choose_argument_layout(
                        &mut info.layout,
                        &forms.collect::<Vec<_>>(),
                        tables.int,
                    );
                }
                Some(layout) => merge_local_args(layout, forms.collect(), tables),
            }
            info.returns.insert(event.ret);
            info.returns_value |= scene
                .events
                .get(index + 1)
                .is_some_and(|next| next.op == Opcode::Pop);
        }
    }
    let mut definitions = HashMap::new();
    if !local.entries.is_empty() {
        let mut index = 0;
        while index < scene.events.len() {
            if scene.events[index].op != Opcode::Nl {
                index += 1;
                continue;
            }
            let Some(parsed) = native_read_command(scene, &local, index, 1 << 30)? else {
                index += 1;
                continue;
            };
            if parsed.info.id >= 0 {
                let left = returns.partition_point(|&(offset, _)| offset < parsed.body_offset);
                let right = returns.partition_point(|&(offset, _)| offset < parsed.trim_end);
                let forms = returns[left..right].iter().map(|&(_, form)| form).collect();
                let layout = parsed
                    .parameters
                    .iter()
                    .map(|&index| scene.events[index].form.unwrap_or(0))
                    .collect();
                definitions.insert(
                    parsed.info.id,
                    CommandDefinition {
                        layout,
                        returns: forms,
                        range: (parsed.body_offset, parsed.trim_end),
                    },
                );
            }
            index = parsed.body_start;
        }
    }
    Ok(SceneAnalysis {
        local,
        returns,
        definitions,
        calls,
    })
}

#[derive(Default)]
struct CommandHints {
    layout: Option<Vec<i64>>,
    returns_value: bool,
    calls: std::collections::HashSet<i64>,
    definitions: std::collections::HashSet<i64>,
}

fn choose_argument_layout(current: &mut Option<Vec<i64>>, incoming: &[i64], int_form: i64) {
    let specificity = |layout: &[i64]| {
        (
            layout.len(),
            layout.iter().filter(|&&f| f != int_form).count(),
        )
    };
    if current
        .as_ref()
        .is_none_or(|old| specificity(incoming) >= specificity(old))
    {
        *current = Some(incoming.to_vec());
    }
}

fn merge_local_args(layout: &mut Vec<i64>, incoming: Vec<i64>, tables: &NativeTables) {
    let prefix = layout
        .iter()
        .zip(&incoming)
        .take_while(|(a, b)| a == b)
        .count();
    let refs = [tables.int_ref, tables.string_ref, tables.args_ref];
    let by_ref = layout[prefix..]
        .iter()
        .chain(&incoming[prefix..])
        .any(|form| refs.contains(form));
    layout.truncate(prefix);
    layout.push(if by_ref { tables.args_ref } else { tables.args });
}

fn native_preferred_form(
    forms: &std::collections::HashSet<i64>,
    tables: &NativeTables,
) -> Option<i64> {
    if forms.len() > 1 {
        for form in [tables.string, tables.int, tables.void] {
            if forms.contains(&form) {
                return Some(form);
            }
        }
    }
    forms.iter().min().copied()
}

fn name_needs_quotes(name: &SourceText) -> bool {
    name.chars.is_empty()
        || name.chars.iter().any(|code| {
            matches!(*code, 0x3010 | 0x3011)
                || char::from_u32(*code)
                    .is_none_or(|ch| !crate::compile_backend::decompiler_is_zen(ch))
        })
}

fn native_build_hints(
    config: &DisamConfig,
    bundles: &Bound<'_, PyAny>,
) -> Result<Option<Arc<DecompileHints>>, Failure> {
    let mut seed = None;
    let mut slots: std::collections::BTreeMap<i64, CommandHints> =
        std::collections::BTreeMap::new();
    let mut analyses = HashMap::new();
    for bundle in bundles.try_iter()? {
        let bundle = from_py(&bundle?)?;
        if seed.is_none() {
            let context = record_get(&bundle, "pack_context")?;
            let commands = record_get(&context, "inc_command_cnt")?.int()?;
            let properties = record_get(&context, "inc_property_cnt")?.int()?;
            let mut command_defs = HashMap::new();
            for info in native_optional_values(&record_get(&context, "inc_command_defs")?)? {
                command_defs.insert(
                    record_get(&info, "id")?.int()?,
                    HintCommand {
                        name: record_text(&info, "name")?,
                        ret_form: None,
                        returns_value: false,
                        layout: None,
                    },
                );
            }
            let mut property_defs = HashMap::new();
            for info in native_optional_values(&record_get(&context, "inc_property_defs")?)? {
                property_defs.insert(
                    record_get(&info, "id")?.int()?,
                    HintProperty {
                        name: record_text(&info, "name")?,
                        form: record_get(&info, "form")?.int()?,
                        size: record_get(&info, "size")?.int()?,
                    },
                );
            }
            if commands < 0
                || properties < 0
                || command_defs.len() as i64 != commands
                || property_defs.len() as i64 != properties
            {
                return Err(Failure("incomplete PCK declaration metadata".into()));
            }
            seed = Some(Arc::new(DecompileHints {
                command_count: commands,
                commands: command_defs,
                property_count: properties,
                properties: property_defs,
                ..DecompileHints::default()
            }));
        }
        let seed_value = seed.as_ref().unwrap();
        let global_count = seed_value.command_count;
        let key = record_get(&bundle, "dat_path")?.key()?;
        let trace = decompile_trace(&bundle)?;
        let analysis = match trace.as_ref() {
            NativeObject::Rendered { analysis, .. } => analysis.clone(),
            NativeObject::Scene(scene) => match &scene.analysis {
                Some(analysis) => analysis.clone(),
                None => bundles.py().detach(|| {
                    validate_decompile_strings(scene)?;
                    analyze_decompile_scene(&config.native_tables, scene).map(Arc::new)
                })?,
            },
            _ => return Err(Failure("native decompile trace required".into())),
        };
        for (id, info) in &analysis.calls {
            if *id >= global_count {
                continue;
            }
            let slot = slots.entry(*id).or_default();
            if let Some(layout) = &info.layout {
                choose_argument_layout(&mut slot.layout, layout, config.native_tables.int);
            }
            slot.calls.extend(info.returns.iter().copied());
            slot.returns_value |= info.returns_value;
        }
        for (id, info) in &analysis.definitions {
            if *id >= global_count {
                continue;
            }
            let slot = slots.entry(*id).or_default();
            choose_argument_layout(&mut slot.layout, &info.layout, config.native_tables.int);
            slot.definitions.extend(info.returns.iter().copied());
        }
        analyses.insert(key, analysis);
    }
    let Some(mut hints) = seed else {
        return Ok(None);
    };
    let state = Arc::get_mut(&mut hints)
        .ok_or_else(|| Failure("shared decompile hints during construction".into()))?;
    for (id, slot) in slots {
        let info = state
            .commands
            .get_mut(&id)
            .ok_or_else(|| Failure("missing global command definition".into()))?;
        info.ret_form = Some(
            native_preferred_form(&slot.calls, &config.native_tables)
                .or_else(|| native_preferred_form(&slot.definitions, &config.native_tables))
                .unwrap_or(config.native_tables.int),
        );
        info.returns_value = slot.returns_value;
        info.layout = slot.layout;
    }
    state.inc_lines = bundles
        .py()
        .detach(|| config.with_runtime(|rt| decompiler::support_inc_lines_from_hints(rt, state)))?;
    state.analyses = analyses;
    Ok(Some(hints))
}

struct SourceParser<'a> {
    rt: &'a Runtime,
    instance: &'a DecompilerState,
    scene: Arc<DecompileScene>,
}

type GuardedBody = (usize, Vec<SourceLine>, Option<Vec<SourceText>>);
type SourceStatement = (Vec<SourceLine>, usize);
type ParsedBody = (Vec<SourceLine>, Option<Vec<SourceText>>, bool);
struct IfClause {
    tail: Option<usize>,
    condition: Option<SourceText>,
    body: Vec<SourceLine>,
    inline: Option<Vec<SourceText>>,
    line: Option<i64>,
    same_line: bool,
}
impl<'a> SourceParser<'a> {
    fn new(rt: &'a Runtime, instance: &'a DecompilerState) -> Self {
        Self {
            rt,
            scene: instance.scene.clone(),
            instance,
        }
    }
    fn suppress(&self, offset: i64) {
        if !self.instance.for_loops.is_empty() {
            self.instance.suppressed.borrow_mut().insert(offset);
        }
    }

    fn end_labels(&self, index: usize) -> Result<Vec<SourceLine>, Failure> {
        let labels = self.scene.active_labels(self.instance, index)?;
        Ok(attach_source_labels(
            &labels,
            vec![],
            self.scene.events[index].line,
        ))
    }

    fn trailing_labels(&self, start: usize, end: usize, jump: usize) -> Vec<SceneLabel> {
        let labels = &self.scene.labels[end];
        let mut placed = self.instance.placed.borrow_mut();
        if end <= start
            || self.scene.events[end - 1].op != Opcode::Nl
            || labels.iter().any(|label| placed.contains(label))
        {
            return Vec::new();
        }
        let limit = self.scene.events[jump].jump_label().unwrap_or(0);
        let ordinary = labels
            .iter()
            .copied()
            .find(|label| !label.z && label.id < limit);
        let mut out = labels
            .iter()
            .copied()
            .filter(|label| label.z)
            .collect::<Vec<_>>();
        placed.extend(out.iter().copied().chain(ordinary));
        if out.is_empty() {
            out.extend(ordinary);
        }
        out
    }

    fn with_event(&self, index: usize, lines: Vec<SourceLine>) -> Result<Vec<SourceLine>, Failure> {
        let event = &self.scene.events[index];
        let labels = &self.scene.labels[index];
        if labels.is_empty()
            || (self.instance.placed.borrow().is_empty() && !labels.iter().any(|label| label.z))
        {
            return Ok(attach_source_labels(labels, lines, event.line));
        }
        let mut labels = self.scene.active_labels(self.instance, index)?;
        let mut out = vec![];
        if index > 0
            && self.scene.events[index - 1].op == Opcode::Nl
            && event.op == Opcode::Nl
            && self.scene.events[index - 1].line.unwrap_or(0) > 0
            && event.line > self.scene.events[index - 1].line
        {
            let z = labels
                .iter()
                .copied()
                .filter(|label| label.z)
                .collect::<Vec<_>>();
            if !z.is_empty() {
                out.extend(attach_source_labels(
                    &z,
                    vec![],
                    self.scene.events[index - 1].line,
                ));
                if self
                    .scene
                    .events
                    .get(index + 1)
                    .is_some_and(|next| next.op == Opcode::Nl && next.line == event.line)
                {
                    labels.clear();
                } else {
                    labels.retain(|label| !label.z);
                    if !lines.is_empty() {
                        labels.retain(|label| !z.iter().any(|z| z.id == label.id));
                    }
                }
            }
        }
        let lines = attach_source_labels(&labels, lines, event.line);
        if out.is_empty() {
            return Ok(lines);
        }
        out.extend(lines);
        Ok(out)
    }
    async fn block<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<Vec<SourceLine>, Failure> {
        let stop = self.scene.end(end);
        let mut index = start;
        let mut lines = vec![];
        while index < stop {
            let event = &self.scene.events[index];
            let statement = if event.op == Opcode::Nl {
                self.structured_statement(executor.clone(), index, end, stop, context)
                    .await?
            } else {
                Some(self.raw(index, context)?)
            };
            let Some((next_lines, next)) = statement else {
                let first = index + 1;
                let next = self
                    .scene
                    .span(first)
                    .map_or(stop, |span| span.newline)
                    .min(stop);
                let (first, last) = self.scene.trim(first, next);
                let mut rendered = vec![];
                if first < last {
                    let text = native_render_line(
                        self.rt,
                        self.instance,
                        &self.scene,
                        first,
                        last,
                        context,
                    )?;
                    if !text.chars.is_empty() {
                        rendered = self.split_wrapped_calls(text, first, last)?;
                    }
                }
                if self.scene.labels[index].is_empty() {
                    lines.extend(rendered);
                } else {
                    lines.extend(self.with_event(index, rendered)?);
                }
                index = next;
                continue;
            };
            if next <= index {
                break;
            }
            lines.extend(next_lines);
            index = next;
        }
        Ok(lines)
    }
    fn wrapped_line(&self, index: usize) -> Result<Option<i64>, Failure> {
        let event = &self.scene.events[index];
        let Some(flag) = event.read_flag.filter(|_| event.op == Opcode::Command) else {
            return Ok(None);
        };
        let (V::List(lines) | V::Tuple(lines)) = record_get(&self.scene.meta, "read_flag_list")?
        else {
            return Ok(None);
        };
        usize::try_from(flag)
            .ok()
            .and_then(|flag| lines.items.get(flag))
            .map(V::int)
            .transpose()
    }

    fn split_wrapped_calls(
        &self,
        text: SourceText,
        start: usize,
        end: usize,
    ) -> Result<Vec<SourceLine>, Failure> {
        let mut current = self.scene.events[start].line;
        let mut calls = Vec::new();
        for index in start..end {
            if let Some(line) = self.wrapped_line(index)? {
                calls.push((index, Some(line)));
            }
        }
        if calls.iter().all(|(_, line)| *line <= current) {
            return Ok(vec![SourceLine::new(text, current)]);
        }
        let mut lines = Vec::new();
        let mut position = 0;
        let mut search = 0;
        for (index, line) in calls {
            let call = self.expression(index, false);
            if call.chars.is_empty() {
                continue;
            }
            let Some(found) = find_source_call(&text.chars, &call.chars, search) else {
                continue;
            };
            search = found + 1;
            let name = source_depths(&call.chars)
                .filter(|(index, depth)| *depth == 0 && call.chars[*index] == 46)
                .last()
                .map_or(found, |(index, _)| found + index + 1);
            if name > position && line > current {
                lines.push(SourceLine::new(
                    trim_source_right(&source_slice(&text, position, name)),
                    current,
                ));
                position = name;
                current = line;
            }
        }
        lines.push(SourceLine::new(
            source_slice(&text, position, text.chars.len()),
            current,
        ));
        Ok(lines)
    }

    fn expression(&self, index: usize, condition: bool) -> SourceText {
        let expression = self.instance.annotations.source(index);
        native_expression_source(self.rt, &expression, false, condition)
    }

    fn raw(&self, index: usize, context: ParserContext) -> Result<SourceStatement, Failure> {
        let event = &self.scene.events[index];
        let text = match event.op {
            Opcode::Goto => native_render_goto(&self.scene, index, Some(context))?,
            Opcode::GotoTrue | Opcode::GotoFalse => {
                let expression = self.expression(index, true);
                let target = native_render_goto(&self.scene, index, None)?;
                if event.op == Opcode::GotoTrue {
                    source_concat(&[
                        &source_token!("if(").chars,
                        &expression.chars,
                        &source_token!("){").chars,
                        &target.chars,
                        &[125],
                    ])
                } else {
                    source_concat(&[
                        &source_token!("if((").chars,
                        &expression.chars,
                        &source_token!(")==0){").chars,
                        &target.chars,
                        &[125],
                    ])
                }
            }
            Opcode::Return => {
                let expression = self.expression(index, false);
                if expression.chars.is_empty() {
                    source_token!("return")
                } else {
                    source_concat(&[&source_token!("return(").chars, &expression.chars, &[41]])
                }
            }
            Opcode::DecProp => decompiler::render_param(self.rt, self.instance, index, -1),
            _ => empty_source(),
        };
        Ok((
            self.with_event(
                index,
                if text.chars.is_empty() {
                    vec![]
                } else {
                    vec![SourceLine::new(text, None)]
                },
            )?,
            index + 1,
        ))
    }

    async fn body<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
        line: Option<i64>,
    ) -> Result<ParsedBody, Failure> {
        let body = self.block(executor.clone(), start, end, context).await?;
        let same = body
            .iter()
            .all(|item| item.target.is_none() || item.target == line)
            && self.scene.span(start).is_some_and(|span| {
                self.scene
                    .events
                    .get(span.newline)
                    .is_some_and(|event| event.offset < end && event.line == line)
                    && span.next_line_offset >= end
            });
        let inline = if same {
            let mut texts = Vec::with_capacity(body.len());
            for line in &body {
                let text = trim_source(&line.text);
                if text.chars.is_empty() {
                    continue;
                }
                if !Self::can_inline(&text) {
                    return Ok((body, None, same));
                }
                texts.push(text);
            }
            Some(texts)
        } else {
            None
        };
        Ok((body, inline, same))
    }

    fn tail_goto(&self, index: usize, target: Option<i64>) -> Option<usize> {
        let tail = index.checked_sub(1)?;
        let event = self.scene.events.get(tail)?;
        (event.op == Opcode::Goto
            && target.is_none_or(|target| event.target(&self.scene.label_offsets) == Some(target)))
        .then_some(tail)
    }
    async fn guarded_body<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        guard: usize,
        exit: i64,
        continue_offset: i64,
        line: Option<i64>,
    ) -> Result<Option<GuardedBody>, Failure> {
        let out = self
            .scene
            .event_index(exit)
            .ok_or_else(|| Failure("loop end missing".into()))?;
        if out <= guard {
            return Ok(None);
        }
        let Some(tail) = self.tail_goto(out, Some(continue_offset)) else {
            return Ok(None);
        };
        let context = ParserContext {
            continue_offset: Some(continue_offset),
            break_offset: Some(exit),
        };
        let (body, mut inline, _) = self
            .body(
                executor.clone(),
                guard + 1,
                self.scene.events[tail].offset,
                context,
                line,
            )
            .await?;
        if !self.scene.active_labels(self.instance, tail)?.is_empty() {
            inline = None;
        }
        Ok(Some((out, body, inline)))
    }

    async fn match_command<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<Option<SourceStatement>, Failure> {
        let Some(parsed) =
            native_read_command(&self.scene, &self.instance.analysis.local, start, end)?
        else {
            return Ok(None);
        };
        let finish = parsed.end;
        let mut body = self
            .block(
                executor.clone(),
                parsed.body_start,
                parsed.trim_end,
                context,
            )
            .await?;
        let mut form = decompiler::pick_return_form(
            self.rt,
            self.instance,
            parsed.info.id,
            (parsed.body_offset, parsed.trim_end),
        );
        if parsed.terminal {
            let tail = finish - 1;
            let labels = self.scene.active_labels(self.instance, tail)?;
            let references = line_references(self.rt, &body)?;
            let referenced = labels
                .iter()
                .any(|label| !label.z && references.contains(&label.token()));
            if referenced || (finish > 1 && self.scene.events[finish - 2].op == Opcode::Nl) {
                body.extend(attach_source_labels(
                    &labels,
                    vec![],
                    self.scene.events[tail].line,
                ));
            }
        }
        self.suppress(
            self.scene.events[parsed.jump]
                .target(&self.scene.label_offsets)
                .filter(|target| *target != 0)
                .unwrap_or(-1),
        );
        let params = parsed
            .parameters
            .into_iter()
            .enumerate()
            .map(|(id, index)| decompiler::render_param(self.rt, self.instance, index, id as i64))
            .collect::<Vec<_>>();
        if self.instance.command_carrier_offset == Some(parsed.body_offset) {
            form = source_concat(&[&form.chars, &source_token!("[0]").chars]);
        }
        let head = command_source(
            &self.rt.native_tables,
            &source_token!("command"),
            &parsed.info.name,
            &source_join(&params, ", "),
            &form,
        );
        let mut out = wrap_source_block(head, body, None);
        if parsed.terminal {
            out.last_mut().unwrap().target = self.scene.events[finish - 1].line;
        }
        Ok(Some((self.with_event(start, out)?, finish)))
    }

    async fn match_while<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<Option<SourceStatement>, Failure> {
        let first = self.scene.skip_selection(start + 1, end);
        if self.scene.events[first].op == Opcode::Nl {
            return Ok(None);
        }
        let Some(guard) = self.scene.scan(first, end, Opcode::GotoFalse) else {
            return Ok(None);
        };
        let exit = self.scene.events[guard]
            .target(&self.scene.label_offsets)
            .ok_or_else(|| Failure("loop target missing".into()))?;
        let loop_offset = self.scene.events[first].offset;
        let Some((out_index, body, inline)) = self
            .guarded_body(
                executor.clone(),
                guard,
                exit,
                loop_offset,
                self.scene.events[start].line,
            )
            .await?
        else {
            return Ok(None);
        };
        self.suppress(loop_offset);
        self.suppress(exit);
        let head = source_concat(&[
            &source_token!("while(").chars,
            &self.expression(guard, true).chars,
            &[41],
        ]);
        let multiline = inline.is_none();
        let mut out = wrap_source_block(head, body, inline);
        if multiline {
            out.splice(
                out.len() - 1..,
                self.with_event(out_index - 1, vec![SourceLine::new(source("}"), None)])?,
            );
        }
        let (out, next) = self.append_trampolines(out, out_index, end, context)?;
        Ok(Some((self.with_event(start, out)?, next)))
    }
    async fn parse_for<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
        candidate: &'s ForLoop,
    ) -> Result<SourceStatement, Failure> {
        let ForLoop { jump, guard } = *candidate;
        let events = &self.scene.events;
        let loop_offset = events[jump + 1].offset;
        let condition_index = self
            .scene
            .labels
            .target_index(&events[jump])
            .ok_or_else(|| Failure("for condition missing".into()))?;
        let condition = events[condition_index].offset;
        let exit = events[guard]
            .target(&self.scene.label_offsets)
            .ok_or_else(|| Failure("loop end missing".into()))?;
        if exit > end {
            return Err(Failure("for loop crosses block boundary".into()));
        }
        let loop_context = ParserContext {
            continue_offset: Some(loop_offset),
            break_offset: Some(exit),
        };
        for offset in [loop_offset, condition, exit] {
            self.suppress(offset);
        }
        self.instance
            .for_headers
            .borrow_mut()
            .insert(events[start].offset);
        let first = self.scene.skip_selection(start + 1, end);
        let mut init = self
            .block(executor.clone(), first, events[jump].offset, loop_context)
            .await?;
        let mut update = self
            .block(executor.clone(), jump + 1, condition, loop_context)
            .await?;
        for (lines, start, end) in [
            (&mut init, first, jump),
            (&mut update, jump + 1, condition_index),
        ] {
            let labels = self.trailing_labels(start, end, jump);
            lines.extend(attach_source_labels(&labels, vec![], events[end - 1].line));
        }
        let mut target = events[start].line;
        let mut header = vec![];
        let mut head = Vec::new();
        let condition = source_concat(&[
            &source_token!(", ").chars,
            &self.expression(guard, true).chars,
            &source_token!(", ").chars,
        ]);
        for (prefix, lines) in [(source("for("), init), (condition, update)] {
            head.extend_from_slice(&prefix.chars);
            let mut parts = vec![];
            for line in lines {
                let mut text = trim_source(&line.text);
                if let Some(label) = label_definition(&text)
                    && !label.label.z
                    && events[jump]
                        .jump_label()
                        .is_some_and(|id| label.label.id >= id)
                    && self
                        .scene
                        .label_offsets
                        .get(label.label.id as usize)
                        .is_some_and(|offset| self.instance.suppressed.borrow().contains(offset))
                {
                    text = definition_tail(&text, label);
                }
                if text.chars.is_empty() {
                    continue;
                }
                if line.target.is_some() && line.target != target {
                    head.extend_from_slice(&source_join(&parts, "\t").chars);
                    if head.last() == Some(&32) {
                        head.pop();
                    }
                    header.push(SourceLine::new(
                        Arc::new(Text::new(std::mem::take(&mut head))),
                        target,
                    ));
                    parts.clear();
                    target = line.target;
                }
                parts.push(text);
            }
            head.extend_from_slice(&source_join(&parts, "\t").chars);
        }
        head.push(41);
        let (out_index, body, inline) = self
            .guarded_body(executor.clone(), guard, exit, loop_offset, target)
            .await?
            .ok_or_else(|| Failure("for loop tail missing".into()))?;
        let multiline = inline.is_none();
        let mut out = wrap_source_block(Arc::new(Text::new(head)), body, inline);
        if multiline {
            out.splice(
                out.len() - 1..,
                self.with_event(out_index - 1, vec![SourceLine::new(source("}"), None)])?,
            );
        }
        out[0].target = target;
        header.extend(out);
        let (out, next) = self.append_trampolines(header, out_index, end, context)?;
        Ok((self.with_event(start, out)?, next))
    }

    async fn match_switch<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<Option<SourceStatement>, Failure> {
        struct Case {
            value: Option<SourceText>,
            body: Vec<SourceLine>,
            line: Option<i64>,
            sort_line: Option<i64>,
            order: usize,
        }
        let first = self.scene.skip_selection(start + 1, end);
        if self.scene.events[first].op == Opcode::Nl {
            return Ok(None);
        }
        let mut head = first;
        let mut cases = vec![];
        let mut condition = None;
        let mut final_goto = None;
        while head < self.scene.events.len() {
            let event = &self.scene.events[head];
            if event.offset >= end || event.op == Opcode::Nl {
                return Ok(None);
            }
            if event.op == Opcode::Copy {
                let Some(guard) = self.scene.scan(head + 1, end, Opcode::GotoTrue) else {
                    return Ok(None);
                };
                if guard <= head + 1 || self.scene.events[guard - 1].op != Opcode::Operate2 {
                    return Ok(None);
                }
                let expr = self.expression(guard - 1, false);
                let Some((left, right)) =
                    self.rt
                        .memo
                        .borrow_mut()
                        .equality
                        .resolve(&expr, 131072, || {
                            source_split_binary(&expr, &source_token!("=="))
                        })
                else {
                    return Ok(None);
                };
                if left.chars.is_empty() || right.chars.is_empty() {
                    return Ok(None);
                }
                if let Some(old) = &condition {
                    if *old != left {
                        return Ok(None);
                    }
                } else {
                    condition = Some(left);
                }
                let target = self.scene.events[guard]
                    .target(&self.scene.label_offsets)
                    .ok_or_else(|| Failure("switch case target missing".into()))?;
                cases.push((right, target));
                head = guard + 1;
                continue;
            }
            if event.op == Opcode::Pop {
                if condition
                    .as_ref()
                    .is_none_or(|value: &SourceText| value.chars.is_empty())
                {
                    condition = Some(self.expression(head, false));
                }
                if self
                    .scene
                    .events
                    .get(head + 1)
                    .is_none_or(|event| event.op != Opcode::Goto)
                {
                    return Ok(None);
                }
                final_goto = Some(head + 1);
                break;
            }
            head += 1;
        }
        let Some(final_goto) = final_goto else {
            return Ok(None);
        };
        let Some(condition) = condition.filter(|value| !value.chars.is_empty()) else {
            return Ok(None);
        };
        let default = self.scene.events[final_goto]
            .target(&self.scene.label_offsets)
            .ok_or_else(|| Failure("switch default missing".into()))?;
        cases.sort_by_key(|case| case.1);
        let mut out_offset = None;
        let mut blocks = vec![];
        for (order, (value, offset)) in cases.iter().enumerate() {
            let index = self
                .scene
                .event_index(*offset)
                .ok_or_else(|| Failure("switch case missing".into()))?;
            let boundary = cases.get(order + 1).map_or(default, |case| case.1);
            let boundary_index = self
                .scene
                .event_index(boundary)
                .ok_or_else(|| Failure("switch boundary missing".into()))?;
            if boundary_index <= index || self.scene.events[index].op != Opcode::Pop {
                return Ok(None);
            }
            let Some(tail) = self.tail_goto(boundary_index, None) else {
                return Ok(None);
            };
            let target = self.scene.events[tail]
                .target(&self.scene.label_offsets)
                .ok_or_else(|| Failure("switch tail missing".into()))?;
            if out_offset.is_some_and(|offset| offset != target) {
                return Ok(None);
            }
            out_offset = Some(target);
            let mut body = self
                .block(
                    executor.clone(),
                    index + 1,
                    self.scene.events[tail].offset,
                    context,
                )
                .await?;
            body.extend(self.end_labels(tail)?);
            let sort_line = body
                .iter()
                .find_map(|line| line.target)
                .or(self.scene.events[index].line);
            blocks.push(Case {
                value: Some(value.clone()),
                body,
                line: self.scene.events[index + 1].line,
                sort_line,
                order,
            });
        }
        if cases.is_empty() {
            let default_index = self
                .scene
                .event_index(default)
                .ok_or_else(|| Failure("switch default missing".into()))?;
            if default_index != final_goto + 1 {
                return Ok(None);
            }
            let label = self.scene.events[final_goto].jump_label().unwrap_or(0);
            let counts = self.instance.target_counts.get_or_init(|| {
                let mut counts = HashMap::new();
                for event in self.scene.events.iter() {
                    if matches!(
                        event.op,
                        Opcode::Goto | Opcode::GotoTrue | Opcode::GotoFalse
                    ) && let Some(target) = event.target(&self.scene.label_offsets)
                    {
                        *counts.entry(target).or_default() += 1;
                    }
                }
                counts
            });
            if counts.get(&default) != Some(&1) {
                return Ok(None);
            }
            let labels = self
                .scene
                .active_labels(self.instance, default_index)?
                .into_iter()
                .filter(|label| !label.z)
                .collect::<Vec<_>>();
            if labels
                != [SceneLabel {
                    z: false,
                    id: label,
                }]
                || label <= 0
            {
                return Ok(None);
            }
            let Some(offset) = self
                .scene
                .label_offsets
                .get(label as usize - 1)
                .copied()
                .filter(|offset| *offset > default)
            else {
                return Ok(None);
            };
            let Some(index) = self.scene.event_index(offset) else {
                return Ok(None);
            };
            let Some(tail) = self.tail_goto(index, Some(offset)) else {
                return Ok(None);
            };
            if self.scene.events[tail].jump_label() != Some(label - 1) {
                return Ok(None);
            }
            out_offset = Some(offset);
        }
        let out_offset = out_offset.ok_or_else(|| Failure("switch exit missing".into()))?;
        let out_index = self
            .scene
            .event_index(out_offset)
            .ok_or_else(|| Failure("switch exit missing".into()))?;
        for (_, offset) in &cases {
            self.suppress(*offset);
        }
        self.suppress(out_offset);
        if default != out_offset {
            self.suppress(default);
            let default_index = self
                .scene
                .event_index(default)
                .ok_or_else(|| Failure("switch default missing".into()))?;
            if out_index <= default_index {
                return Ok(None);
            }
            let Some(tail) = self.tail_goto(out_index, Some(out_offset)) else {
                return Ok(None);
            };
            let mut body = self
                .block(
                    executor.clone(),
                    default_index,
                    self.scene.events[tail].offset,
                    context,
                )
                .await?;
            body.extend(self.end_labels(tail)?);
            let first_line = body.iter().find_map(|line| line.target);
            let sort_line = first_line.or(self.scene.events[default_index].line);
            blocks.push(Case {
                value: None,
                body,
                line: first_line,
                sort_line,
                order: blocks.len(),
            });
        }
        blocks.sort_by_key(|case| (case.sort_line.unwrap_or(1 << 30), case.order));
        let expr = native_expression_source(self.rt, &condition, false, true);
        let mut out = vec![SourceLine::new(
            source_concat(&[
                &source_token!("switch(").chars,
                &expr.chars,
                &source_token!("){").chars,
            ]),
            None,
        )];
        for case in blocks {
            let head = if let Some(value) = &case.value {
                let expr = native_expression_source(self.rt, value, false, false);
                source_concat(&[&source_token!("    case(").chars, &expr.chars, &[41]])
            } else {
                source_token!("    default")
            };
            let mut body = case.body;
            for line in &mut body {
                line.indent += 8;
            }
            let Some(first) = body.first_mut() else {
                out.push(SourceLine::new(head, case.sort_line));
                continue;
            };
            if let Some(label) = label_definition(&first.text) {
                let tail = label
                    .tail
                    .filter(|tail| *tail < first.text.chars.len())
                    .map(|tail| {
                        SourceLine::new(
                            source_concat(&[
                                &first.text.chars[..label.indent],
                                &first.text.chars[tail..],
                            ]),
                            first.target,
                        )
                        .indented(first.indent)
                    });
                first.text = source_slice(&first.text, 0, label.label_end);
                if let Some(tail) = tail {
                    body.insert(1, tail);
                }
                out.push(SourceLine::new(head, case.line));
            } else {
                let text =
                    source_concat(&[&head.chars, &[9], &trim_source_left(&first.text).chars]);
                *first = SourceLine::new(text, first.target);
            }
            out.extend(body);
        }
        out.push(SourceLine::new(source("}"), None));
        let (out, next) = self.append_trampolines(out, out_index, end, context)?;
        Ok(Some((self.with_event(start, out)?, next)))
    }

    fn can_inline(text: &SourceText) -> bool {
        label_definition(text).is_none()
            && !text.has_line_feed
            && !text.starts_with("switch(")
            && !text.starts_with("command ")
    }

    fn inline_if(
        &self,
        guard: usize,
        first: usize,
        stop: usize,
        context: ParserContext,
    ) -> Result<Option<(SourceLine, usize)>, Failure> {
        let scene = &self.scene;
        let events = &scene.events;
        let Some(out) = scene.labels.target_index(&events[guard]) else {
            return Ok(None);
        };
        let target = events[out].offset;
        if out <= guard + 2
            || out > stop
            || events[out - 1].op != Opcode::Goto
            || events[out - 1].target(&scene.label_offsets) != Some(target)
            || !scene.labels[out - 1].is_empty()
            || events[guard + 1].op != Opcode::Nl
            || events[first].line.is_none()
            || events[guard + 1].line != events[first].line
            || scene.spans[scene.flow[guard + 1]].next_line_offset < events[out - 1].offset
        {
            return Ok(None);
        }
        let tail = out - 1;
        for (i, e) in events.iter().enumerate().take(tail).skip(guard + 1) {
            if (e.op == Opcode::Nl
                && (!scene.labels[i].is_empty() || self.instance.for_loops.contains_key(&i)))
                || self.wrapped_line(i)? > e.line
                || matches!(
                    e.op,
                    Opcode::Goto | Opcode::GotoTrue | Opcode::GotoFalse | Opcode::Copy
                )
            {
                return Ok(None);
            }
        }
        let condition = self.expression(guard, true);
        let mut buf = Vec::with_capacity(condition.chars.len() + 48);
        buf.extend_from_slice(&source_token!("if(").chars);
        buf.extend_from_slice(&condition.chars);
        buf.extend_from_slice(&[41, 123]);
        let mut first_part = true;
        let mut from = guard + 1;
        while from < tail {
            let next = scene.spans[scene.flow[from + 1]].newline.min(tail);
            let (start, end) = scene.trim(from + 1, next);
            if start < end {
                let part = native_render_line(self.rt, self.instance, scene, start, end, context)?;
                let part = trim_source(&part);
                if !part.chars.is_empty() {
                    if !Self::can_inline(&part) {
                        return Ok(None);
                    }
                    if !first_part {
                        buf.push(9);
                    }
                    first_part = false;
                    buf.extend_from_slice(&part.chars);
                }
            }
            from = next;
        }
        buf.push(125);
        self.suppress(target);
        Ok(Some((SourceLine::new(Arc::new(Text::new(buf)), None), out)))
    }

    async fn structured_statement<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        stop: usize,
        context: ParserContext,
    ) -> Result<Option<SourceStatement>, Failure> {
        let first = start + 1;
        if let Some(candidate) = self.instance.for_loops.get(&start) {
            return executor
                .call(self.parse_for(executor.clone(), start, end, context, candidate))
                .await
                .map(Some);
        }
        if first >= stop || self.scene.events[first].op == Opcode::Nl {
            return Ok(None);
        }
        let position = self.scene.skip_selection(first, end);
        if self
            .scene
            .events
            .get(position)
            .is_some_and(|event| event.op == Opcode::Goto)
            && let Some(value) = executor
                .call(self.match_command(executor.clone(), start, end, context))
                .await?
        {
            return Ok(Some(value));
        }
        let conditional = self.scene.scan(position, end, Opcode::GotoFalse);
        if let Some(guard) = conditional
            && self
                .scene
                .events
                .get(position)
                .is_some_and(|event| event.op != Opcode::Nl)
            && let Some(out) = self.scene.labels.target_index(&self.scene.events[guard])
            && out > guard
            && self.scene.events[out - 1].op == Opcode::Goto
            && self.scene.events[out - 1].target(&self.scene.label_offsets)
                == Some(self.scene.events[position].offset)
            && let Some(value) = executor
                .call(self.match_while(executor.clone(), start, end, context))
                .await?
        {
            return Ok(Some(value));
        }
        let mut possible_switch = false;
        for index in position..stop {
            match self.scene.events[index].op {
                Opcode::Nl => break,
                Opcode::Copy => {
                    possible_switch = self
                        .scene
                        .scan(index + 1, end, Opcode::GotoTrue)
                        .is_some_and(|target| {
                            target > index + 1
                                && self.scene.events[target - 1].op == Opcode::Operate2
                                && self
                                    .scene
                                    .tables
                                    .binary
                                    .get(&i64::from(self.scene.events[target - 1].operator))
                                    .is_some_and(|operator| operator.chars[..] == [61, 61])
                        });
                    break;
                }
                Opcode::Pop => {
                    possible_switch = self
                        .scene
                        .events
                        .get(index + 1)
                        .is_some_and(|event| event.op == Opcode::Goto);
                    break;
                }
                _ => (),
            }
        }
        if possible_switch
            && let Some(value) = executor
                .call(self.match_switch(executor.clone(), start, end, context))
                .await?
        {
            return Ok(Some(value));
        }
        if let Some(guard) = conditional
            && let Some((line, next)) = self.inline_if(guard, position, stop, context)?
        {
            let (lines, next) = self.append_trampolines(vec![line], next, end, context)?;
            return Ok(Some((self.with_event(start, lines)?, next)));
        }
        if conditional.is_some() {
            return executor
                .call(self.match_if(executor.clone(), start, end, context))
                .await;
        }
        Ok(None)
    }

    fn append_trampolines(
        &self,
        mut lines: Vec<SourceLine>,
        mut index: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<SourceStatement, Failure> {
        while index < self.scene.events.len()
            && self.scene.events[index].offset < end
            && self.scene.events[index].op == Opcode::Goto
        {
            if !self
                .scene
                .active_labels(self.instance, index)?
                .iter()
                .any(|label| !label.z)
            {
                break;
            }
            let (next, next_index) = self.raw(index, context)?;
            lines.extend(next);
            index = next_index;
        }
        Ok((lines, index))
    }
    async fn match_if<'s>(
        &'s self,
        executor: crate::compile_backend::Executor<'s>,
        start: usize,
        end: i64,
        context: ParserContext,
    ) -> Result<Option<SourceStatement>, Failure> {
        let mut current = self.scene.skip_selection(start + 1, end);
        let mut clauses: Vec<IfClause> = vec![];
        let mut end_target = None;

        loop {
            let Some(guard) = self.scene.scan(current, end, Opcode::GotoFalse) else {
                return Ok(None);
            };
            let Some(false_offset) = self.scene.events[guard].target(&self.scene.label_offsets)
            else {
                return Ok(None);
            };
            let Some(false_index) = self.scene.labels.target_index(&self.scene.events[guard])
            else {
                return Ok(None);
            };
            if false_index <= guard {
                return Ok(None);
            }
            self.suppress(false_offset);
            let tail = false_index - 1;
            let tail_event = &self.scene.events[tail];
            if tail_event.op != Opcode::Goto {
                return Ok(None);
            }
            let Some(clause_end) = tail_event
                .target(&self.scene.label_offsets)
                .filter(|offset| *offset >= false_offset)
            else {
                return Ok(None);
            };
            if end_target.is_some_and(|offset| offset != clause_end) {
                return Ok(None);
            }
            end_target = Some(clause_end);
            let (body, inline, same) = self
                .body(
                    executor.clone(),
                    guard + 1,
                    tail_event.offset,
                    context,
                    self.scene.events[current].line,
                )
                .await?;
            let same = same && self.scene.active_labels(self.instance, tail)?.is_empty();
            clauses.push(IfClause {
                tail: Some(tail),
                condition: Some(self.expression(guard, true)),
                body,
                inline,
                line: self.scene.events[current].line,
                same_line: same,
            });

            if false_offset == clause_end {
                break;
            }
            current = false_index;
            if self.scene.events[current].op == Opcode::Nl {
                let (body, inline, same) = self
                    .body(
                        executor.clone(),
                        current,
                        clause_end,
                        context,
                        self.scene.events[current].line,
                    )
                    .await?;
                clauses.push(IfClause {
                    tail: None,
                    condition: None,
                    body,
                    inline,
                    line: self.scene.events[current].line,
                    same_line: same,
                });
                break;
            }
        }
        let end_target = end_target.unwrap();
        if clauses
            .last()
            .is_some_and(|clause| clause.condition.is_none())
        {
            self.suppress(end_target);
        }
        let end_index = self
            .scene
            .event_index(end_target)
            .ok_or_else(|| Failure("if end missing".into()))?;
        let mut closing = vec![SourceLine::new(source("}"), None)];
        if clauses.last().unwrap().condition.is_none() {
            let jump = clauses[0].tail.unwrap();
            let labels = self.trailing_labels(current, end_index, jump);
            let mut placed = self.instance.placed.borrow_mut();
            if self.scene.labels[end_index]
                .iter()
                .any(|label| placed.contains(label))
            {
                placed.insert(SceneLabel {
                    z: false,
                    id: self.scene.events[jump].jump_label().unwrap_or(0),
                });
            }
            if !labels.is_empty() {
                let clause = clauses.last_mut().unwrap();
                clause.inline = None;
                let line = self.scene.events[end_index - 1].line;
                let end = &self.scene.events[end_index];
                if matches!(end.op, Opcode::Nl | Opcode::Eof) && line < end.line {
                    clause
                        .body
                        .extend(attach_source_labels(&labels, vec![], line));
                } else {
                    closing = attach_source_labels(&labels, closing, line);
                }
            }
        }
        let mut line_values = clauses.iter().filter_map(|clause| clause.line);
        let same_line = line_values
            .next()
            .is_some_and(|first| line_values.all(|other| other == first));
        let mut out = vec![];
        if same_line
            && clauses
                .iter()
                .all(|clause| clause.inline.is_some() && clause.same_line)
        {
            let mut text = Vec::new();
            for (index, clause) in clauses.iter().enumerate() {
                let condition = clause.condition.clone().unwrap_or_else(empty_source);
                if index == 0 {
                    text.extend_from_slice(&source_token!("if(").chars);
                } else if clause.condition.is_some() {
                    text.extend_from_slice(&source_token!("elseif(").chars);
                } else {
                    text.extend_from_slice(&source_token!("else").chars);
                }
                if index == 0 || clause.condition.is_some() {
                    text.extend_from_slice(&condition.chars);
                    text.push(41);
                }
                text.push(123);
                for (j, item) in clause.inline.as_ref().unwrap().iter().enumerate() {
                    if j > 0 {
                        text.push(9);
                    }
                    text.extend_from_slice(&item.chars);
                }
                text.push(125);
            }
            out.push(SourceLine::new(Arc::new(Text::new(text)), None));
        } else {
            let mut last_inline = false;
            for (index, clause) in clauses.iter().enumerate() {
                let condition = clause.condition.clone().unwrap_or_else(empty_source);
                let last = index + 1 == clauses.len();
                let inline = clause.inline.as_ref().filter(|_| clause.same_line);
                let head = if index == 0 {
                    source_concat(&[
                        &source_token!("if(").chars,
                        &condition.chars,
                        &source_token!("){").chars,
                    ])
                } else if clause.condition.is_some() {
                    source_concat(&[
                        &source_token!("}elseif(").chars,
                        &condition.chars,
                        &source_token!("){").chars,
                    ])
                } else {
                    source_token!("}else{")
                };
                let head = if let Some(inline) = inline {
                    let target = clause
                        .body
                        .iter()
                        .find_map(|line| line.target)
                        .or(clause.line);
                    let text = source_concat(&[
                        &head.chars,
                        &source_join(inline, "\t").chars,
                        if last { &[125] } else { &[] },
                    ]);
                    SourceLine::new(text, target)
                } else {
                    SourceLine::new(head, None)
                };
                if index == 0 {
                    out.push(head);
                } else {
                    out.extend(self.with_event(clauses[index - 1].tail.unwrap(), vec![head])?);
                }
                if inline.is_none() {
                    out.extend(clause.body.iter().cloned().map(|line| line.indented(4)));
                }
                last_inline = last && inline.is_some();
            }
            if !last_inline {
                if let Some(tail) = clauses.last().unwrap().tail {
                    closing = self.with_event(tail, closing)?;
                }
                out.extend(closing);
            }
        }
        let (out, next) = self.append_trampolines(out, end_index, end, context)?;
        Ok(Some((self.with_event(start, out)?, next)))
    }
}

fn source_slice(text: &SourceText, start: usize, end: usize) -> SourceText {
    if start == 0 && end == text.chars.len() {
        text.clone()
    } else {
        Arc::new(Text::new(text.chars[start..end].to_vec()))
    }
}
fn find_source_call(text: &[u32], call: &[u32], from: usize) -> Option<usize> {
    source_depths(text).map(|(index, _)| index).find(|&index| {
        index >= from
            && text[index..].starts_with(call)
            && (index == 0 || matches!(text[index - 1], 9 | 32 | 40 | 43 | 45 | 61 | 91 | 126))
    })
}
fn source_depths(chars: &[u32]) -> impl Iterator<Item = (usize, i64)> + '_ {
    let mut depth = 0i64;
    let mut quoted = false;
    let mut escape = false;
    chars
        .iter()
        .copied()
        .enumerate()
        .filter_map(move |(index, code)| {
            if quoted {
                if escape {
                    escape = false;
                } else if code == 92 {
                    escape = true;
                } else if code == 34 {
                    quoted = false;
                }
                return None;
            }
            if code == 34 {
                quoted = true;
                return None;
            }
            if matches!(code, 40 | 91 | 123) {
                depth += 1;
            } else if matches!(code, 41 | 93 | 125) {
                depth -= 1;
            }
            Some((index, depth))
        })
}
fn source_top_positions(chars: &[u32]) -> impl Iterator<Item = usize> + '_ {
    source_depths(chars).filter_map(|(index, depth)| (depth == 0).then_some(index))
}
fn trim_source_parens(chars: &[u32]) -> &[u32] {
    let mut chars = trim_source_chars(chars);
    if chars.first() != Some(&40) || chars.last() != Some(&41) {
        return chars;
    }
    let mut suffix = chars.len() - 1;
    while chars[suffix - 1] == 41 || is_space(chars[suffix - 1]) {
        suffix -= 1;
    }
    let mut layers = chars.len();
    for (index, depth) in source_depths(chars) {
        if !matches!(chars[index], 41 | 93 | 125) {
            continue;
        }
        if depth == 0 && index + 1 < chars.len() {
            return chars;
        }
        if index < suffix {
            layers = layers.min(depth as usize);
        }
    }
    while layers > 0 && chars.first() == Some(&40) && chars.last() == Some(&41) {
        layers -= 1;
        chars = trim_source_chars(&chars[1..chars.len() - 1]);
    }
    chars
}
fn source_strip_parens(text: &SourceText) -> SourceText {
    let chars = trim_source_parens(&text.chars);
    if chars.len() == text.chars.len() {
        text.clone()
    } else {
        Arc::new(Text::new(chars.to_vec()))
    }
}
fn source_split_assign(text: &Text) -> Option<(&[u32], &[u32])> {
    let chars = trim_source_chars(&text.chars);
    for index in source_top_positions(chars) {
        if chars[index] != 61
            || index == 0
            || chars
                .get(index - 1)
                .is_some_and(|code| matches!(*code, 33 | 60 | 62 | 61))
            || chars.get(index + 1) == Some(&61)
        {
            continue;
        }
        let left = trim_source_chars(&chars[..index]);
        let right = trim_source_chars(&chars[index + 1..]);
        if !left.is_empty() && !right.is_empty() {
            return Some((left, right));
        }
    }
    None
}
fn source_split_binary(
    text: &SourceText,
    operator: &SourceText,
) -> Option<(SourceText, SourceText)> {
    let text = source_strip_parens(text);
    for index in source_top_positions(&text.chars) {
        if matches!(text.chars[index], 40 | 41 | 91 | 93 | 123 | 125)
            || !text.chars[index..].starts_with(&operator.chars)
        {
            continue;
        }
        let left = trim_source_slice(&text, 0, index);
        let right = trim_source_slice(&text, index + operator.chars.len(), text.chars.len());
        if !left.chars.is_empty() && !right.chars.is_empty() {
            return Some((left, right));
        }
    }
    None
}
fn source_compound(text: &SourceText) -> SourceText {
    let Some((left, right)) = source_split_assign(text) else {
        return text.clone();
    };
    let right = trim_source_parens(right);
    let operand = trim_source_parens(left);
    let positions = source_top_positions(right)
        .filter(|&index| {
            matches!(
                right[index],
                62 | 60 | 43 | 45 | 42 | 47 | 37 | 38 | 124 | 94
            )
        })
        .collect::<Vec<_>>();
    for operator in [">>>", "<<", ">>", "+", "-", "*", "/", "%", "&", "|", "^"] {
        let op = source(operator);
        let parts = positions.iter().find_map(|&index| {
            let tail = right[index..].strip_prefix(op.chars.as_slice())?;
            let head = trim_source_chars(&right[..index]);
            let tail = trim_source_chars(tail);
            (!head.is_empty() && !tail.is_empty()).then_some((head, tail))
        });
        if let Some((head, tail)) = parts
            && trim_source_parens(head) == operand
        {
            return source_concat(&[left, &[32], &op.chars, &[61, 32], tail]);
        }
    }
    text.clone()
}
fn source_normalize_quoted(text: &SourceText) -> SourceText {
    if text.chars.len() < 2 || text.chars.first() != Some(&34) || text.chars.last() != Some(&34) {
        return text.clone();
    }
    let mut out = Vec::with_capacity(text.chars.len());
    out.push(34);
    let mut index = 1;
    let end = text.chars.len() - 1;
    while index < end {
        let code = text.chars[index];
        if code == 92 {
            if index + 1 >= end {
                out.extend([92, 92]);
                index += 1;
                continue;
            }
            let next = text.chars[index + 1];
            if matches!(next, 92 | 34 | 110) {
                out.extend([92, next]);
                index += 2;
                continue;
            }
            out.extend([92, 92]);
            index += 1;
            continue;
        }
        if code == 34 {
            out.extend([92, 34]);
        } else if matches!(code, 10 | 13) {
            if code == 13 && index + 1 < end && text.chars[index + 1] == 10 {
                index += 1;
            }
            out.extend([92, 110]);
        } else {
            out.push(code);
        }
        index += 1;
    }
    out.push(34);
    if out == text.chars[..] {
        text.clone()
    } else {
        Arc::new(Text::new(out))
    }
}
fn source_expression(text: &SourceText) -> SourceText {
    let chars = &text.chars;
    let mut out = Vec::with_capacity(chars.len());
    let mut index = 0;
    let word_ranges = &SOURCE_CHARACTERS.get().unwrap().word_ranges;
    let word = |code: u32| {
        let index = word_ranges.partition_point(|&(first, _)| first <= code);
        index > 0 && code <= word_ranges[index - 1].1
    };
    while index < chars.len() {
        if chars[index] == 34 {
            let start = index;
            index += 1;
            while index < chars.len() {
                if chars[index] == 92 {
                    index = (index + 2).min(chars.len());
                    continue;
                }
                if chars[index] == 34 {
                    index += 1;
                    break;
                }
                index += 1;
            }
            out.extend_from_slice(
                &source_normalize_quoted(&source_slice(text, start, index)).chars,
            );
            continue;
        }
        if matches!(chars[index], 76 | 90) && (index == 0 || !word(chars[index - 1])) {
            let mut end = index + 1;
            while end < chars.len() && matches!(chars[end], 48..=57) {
                end += 1;
            }
            if end > index + 1 && (end == chars.len() || !word(chars[end])) {
                out.push(35);
                out.push(chars[index] + 32);
                out.extend_from_slice(&chars[index + 1..end]);
                index = end;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    if out == chars[..] {
        text.clone()
    } else {
        Arc::new(Text::new(out))
    }
}
