use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::{PyBackedBytes, PyBackedStr};
use pyo3::types::{PyAny, PyDict};
use std::collections::HashMap;

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct SystemArgConfig {
    pub id: i32,
    pub name: String,
    pub form: String,
    pub def_int: i32,
    pub def_exist: bool,
    pub preserve_int_reference: bool,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct SystemArgListConfig {
    pub id: i32,
    pub args: Vec<SystemArgConfig>,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct SystemElementConfig {
    pub parent: String,
    pub kind: i32,
    pub code: i32,
    pub name: String,
    pub form: String,
    pub arg_map: Vec<SystemArgListConfig>,
    pub origin: String,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct SourceAngouConfig {
    pub easy_code: Vec<u8>,
    pub easy_index: usize,
    pub mask_code: Vec<u8>,
    pub mask_index: usize,
    #[pyo3(item("mask_w_md5_i"))]
    pub mask_w_smd5_i: usize,
    pub mask_w_sur: usize,
    pub mask_w_add: usize,
    #[pyo3(item("mask_h_md5_i"))]
    pub mask_h_smd5_i: usize,
    pub mask_h_sur: usize,
    pub mask_h_add: usize,
    #[pyo3(item("mask_md5_index"))]
    pub mask_smd5_index: usize,
    pub gomi_code: Vec<u8>,
    pub gomi_index: usize,
    #[pyo3(item("gomi_md5_index"))]
    pub gomi_smd5_index: usize,
    pub last_code: Vec<u8>,
    pub last_index: usize,
    pub name_code: Vec<u8>,
    pub name_index: usize,
    #[pyo3(item("map_w_md5_i"))]
    pub map_w_smd5_i: usize,
    pub map_w_sur: usize,
    pub map_w_add: usize,
    pub tile_repx: i32,
    pub tile_repy: i32,
    pub tile_limit: u8,
    pub header_size: usize,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct CompileConstants {
    #[pyo3(from_py_with = extract_form_codes)]
    pub form_code: Vec<(String, i32)>,
    pub form_names: HashMap<String, String>,
    pub la_type: HashMap<String, i32>,
    pub op_code: HashMap<String, i32>,
    pub cd_code: HashMap<String, i32>,
    pub element_code: HashMap<String, i32>,
    pub element_type: HashMap<String, i32>,
    pub system_elements: Vec<SystemElementConfig>,
    pub scn_header_fields: Vec<String>,
    pub scn_header_size: usize,
    pub pack_header_fields: Vec<String>,
    pub pack_header_size: usize,
    pub z_label_count: usize,
    pub z_label_digits: (usize, usize),
    pub logical_and_precedence: i32,
    pub unary_precedence: i32,
    pub easy_angou_code: Vec<u8>,
    pub gameexe_dat_angou_code: Vec<u8>,
    pub exe_angou_a_idx: Vec<usize>,
    pub exe_angou_b_idx: Vec<usize>,
    pub source_angou: SourceAngouConfig,
    #[pyo3(from_py_with = extract_i32_pairs)]
    pub message_block_command_codes: Vec<(i32, i32)>,
    #[pyo3(from_py_with = extract_i32_pairs)]
    pub read_flag_command_codes: Vec<(i32, i32)>,
    #[pyo3(from_py_with = extract_i32_pairs)]
    pub selection_command_codes: Vec<(i32, i32)>,
    pub selection_block: Option<(i32, Option<i32>)>,
    pub allow_property_out_of_command: bool,
    pub allow_empty_global_property: bool,
    pub lowercase_inc_strings: bool,
    pub early_bytecode: bool,
    pub scene_string_xor_multiplier: u16,
}

impl CompileConstants {
    fn lookup_i32(map: &HashMap<String, i32>, name: &str, kind: &str) -> Result<i32, String> {
        map.get(name)
            .copied()
            .ok_or_else(|| format!("missing native compile {kind}: {name}"))
    }

    pub fn form_name(&self, name: &str) -> Result<&str, String> {
        self.form_names
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("missing native compile form name: {name}"))
    }

    pub fn form_id_of(&self, form: &str) -> Result<i32, String> {
        self.form_code
            .binary_search_by(|(name, _)| name.as_str().cmp(form))
            .map(|id| id as i32)
            .map_err(|_| format!("missing native compile form id: {form}"))
    }

    pub fn la(&self, name: &str) -> Result<i32, String> {
        Self::lookup_i32(&self.la_type, name, "LA_T")
    }

    pub fn op(&self, name: &str) -> Result<i32, String> {
        Self::lookup_i32(&self.op_code, name, "OP code")
    }

    pub fn cd(&self, name: &str) -> Result<i32, String> {
        Self::lookup_i32(&self.cd_code, name, "CD code")
    }

    pub fn element(&self, name: &str) -> Result<i32, String> {
        Self::lookup_i32(&self.element_code, name, "element code")
    }

    pub fn element_type(&self, name: &str) -> Result<i32, String> {
        Self::lookup_i32(&self.element_type, name, "element type")
    }
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct CompileOptions {
    pub dat_repack: bool,
    pub max_workers: Option<usize>,
    #[pyo3(item("set_shuffle"), from_py_with = extract_initial_seed)]
    pub initial_seed: u32,
    pub gei: bool,
    pub force_serial_compile: bool,
    pub shuffle_strings: bool,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct CompileContext {
    pub gameexe_ini: String,
    pub exe_el_key: Vec<u8>,
    pub scn_list: Vec<String>,
    pub scene_display_names: HashMap<String, String>,
    pub inc_list: Vec<String>,
    pub source_texts: HashMap<String, PyBackedStr>,
    pub original_sources: Vec<(String, PyBackedBytes, bool)>,
    pub utf8: bool,
    pub debug_outputs: bool,
    pub lzss_mode: bool,
    pub easy_link: bool,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct CompileCache {
    pub compile_scene_names: Vec<String>,
    pub scenes: HashMap<String, (PyBackedBytes, PyBackedBytes)>,
    pub compiled_scene_files: usize,
    pub full_compile_stats: bool,
    pub save_shuffle_seeds: bool,
    pub save_original_sources: bool,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub struct CompileConfig {
    pub input_dir: String,
    pub output_dir: String,
    pub scene_pck: String,
    pub tmp_dir: String,
    #[pyo3(from_py_with = parse_compile_constants)]
    pub constants: CompileConstants,
    pub cache: CompileCache,
    pub options: CompileOptions,
    pub context: CompileContext,
}

pub(super) fn extract_item<'py, T>(dict: &Bound<'py, PyDict>, key: &str) -> PyResult<T>
where
    T: pyo3::conversion::FromPyObjectOwned<'py>,
{
    dict.get_item(key)?
        .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(key.to_string()))?
        .extract()
        .map_err(Into::into)
}

fn extract_i32_pairs(value: &Bound<'_, PyAny>) -> PyResult<Vec<(i32, i32)>> {
    Ok(value
        .extract::<Vec<[i32; 2]>>()?
        .into_iter()
        .map(|[left, right]| (left, right))
        .collect())
}

fn extract_initial_seed(value: &Bound<'_, PyAny>) -> PyResult<u32> {
    value
        .extract::<Option<String>>()?
        .map(|seed| seed.parse())
        .transpose()
        .map(|seed| seed.unwrap_or(1))
        .map_err(|error: std::num::ParseIntError| PyValueError::new_err(error.to_string()))
}

fn extract_form_codes(value: &Bound<'_, PyAny>) -> PyResult<Vec<(String, i32)>> {
    let mut forms: Vec<_> = value
        .extract::<HashMap<String, i32>>()?
        .into_iter()
        .collect();
    if i32::try_from(forms.len().saturating_sub(1)).is_err() {
        return Err(PyValueError::new_err("native compile form id out of range"));
    }
    forms.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(forms)
}

pub fn parse_compile_constants(value: &Bound<'_, PyAny>) -> PyResult<CompileConstants> {
    super::ca::initialize_cp932(value.py())?;
    value.cast::<PyDict>()?.extract()
}

pub fn parse_compile_config(config: Bound<'_, PyAny>, check: bool) -> PyResult<CompileConfig> {
    let mut parsed: CompileConfig = config.cast::<PyDict>()?.extract()?;
    if check {
        parsed.tmp_dir.clear();
        parsed.context.debug_outputs = false;
        parsed.cache.full_compile_stats = false;
    }
    Ok(parsed)
}
