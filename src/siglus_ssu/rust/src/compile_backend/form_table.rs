use std::collections::HashMap;
use std::sync::Arc;

use super::config::CompileConstants;

#[derive(PartialEq)]
pub enum ElementKind {
    Property,
    Command,
}

pub struct ArgInfo {
    pub id: i32,
    pub name: String,
    pub form: i32,
    pub def_int: i32,
    pub def_exist: bool,
    pub preserve_int_reference: bool,
}

pub struct ArgList {
    pub arg_list: Vec<ArgInfo>,
}

pub struct ElementInfo {
    pub kind: ElementKind,
    pub code: i32,
    pub name: String,
    pub form: Option<i32>,
    pub arg_lists: Vec<(i32, ArgList)>,
    pub named_args: Option<ArgList>,
    pub origin: String,
}

#[derive(Clone, Default)]
pub struct FormInfo {
    pub element_map_by_name: HashMap<String, Arc<ElementInfo>>,
    pub element_map_by_code: HashMap<i32, Arc<ElementInfo>>,
}

#[derive(Clone)]
pub struct FormTable {
    pub forms: Arc<Vec<Arc<FormInfo>>>,
    call_base: Arc<FormInfo>,
    form_code: Arc<HashMap<String, i32>>,
    call_form: i32,
}

impl FormTable {
    pub fn form_code_of(&self, form: &str) -> Option<i32> {
        self.form_code.get(form).copied()
    }

    pub fn add(&mut self, form: &str, element: ElementInfo) {
        let Some(form_code) = self.form_code_of(form).filter(|_| !form.is_empty()) else {
            return;
        };
        let is_call_origin = form_code == self.call_form
            && element.origin == form
            && element.kind == ElementKind::Property;
        let info = Arc::make_mut(&mut Arc::make_mut(&mut self.forms)[form_code as usize]);
        if is_call_origin && info.element_map_by_name.contains_key(&element.name) {
            return;
        }
        let element = Arc::new(element);
        info.element_map_by_code
            .entry(element.code)
            .or_insert_with(|| element.clone());
        info.element_map_by_name
            .entry(element.name.clone())
            .or_insert(element);
    }

    pub fn get(&self, form: i32, name: &str) -> Option<&Arc<ElementInfo>> {
        self.forms.get(form as usize)?.element_map_by_name.get(name)
    }

    pub fn reset_call(&mut self) {
        Arc::make_mut(&mut self.forms)[self.call_form as usize] = self.call_base.clone();
    }

    pub fn from_constants(constants: &CompileConstants) -> Result<Self, String> {
        let form_code = constants
            .form_code
            .iter()
            .enumerate()
            .map(|(id, (name, _))| (name.clone(), id as i32))
            .collect();
        let mut table = Self {
            forms: Arc::new(vec![Arc::default(); constants.form_code.len()]),
            call_base: Arc::default(),
            form_code: Arc::new(form_code),
            call_form: constants.form_id_of(constants.form_name("FM_CALL")?)?,
        };
        let command_element_type = constants.element_type("ET_COMMAND")?;
        let void_form = constants.form_id_of(constants.form_name("FM_VOID")?)?;
        for source in &constants.system_elements {
            let mut arg_lists = Vec::new();
            let mut named_args = None;
            for source_list in &source.arg_map {
                let args = ArgList {
                    arg_list: source_list
                        .args
                        .iter()
                        .map(|arg| ArgInfo {
                            id: arg.id,
                            name: arg.name.clone(),
                            form: table.form_code_of(&arg.form).unwrap_or(void_form),
                            def_int: arg.def_int,
                            def_exist: arg.def_exist,
                            preserve_int_reference: arg.preserve_int_reference,
                        })
                        .collect(),
                };
                if source_list.id == -1 {
                    named_args = Some(args);
                } else {
                    arg_lists.push((source_list.id, args));
                }
            }
            table.add(
                &source.parent,
                ElementInfo {
                    kind: if source.kind == command_element_type {
                        ElementKind::Command
                    } else {
                        ElementKind::Property
                    },
                    code: source.code,
                    name: source.name.clone(),
                    form: table.form_code_of(&source.form),
                    arg_lists,
                    named_args,
                    origin: source.origin.clone(),
                },
            );
        }
        table.call_base = table.forms[table.call_form as usize].clone();
        Ok(table)
    }
}

pub fn create_elm_code(owner: i32, group: i32, code: i32) -> i32 {
    ((owner & 0xff) << 24) | ((group & 0xff) << 16) | (code & 0xffff)
}
