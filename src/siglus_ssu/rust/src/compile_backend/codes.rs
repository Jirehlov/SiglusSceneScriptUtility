use super::config::CompileConstants;
use std::collections::HashSet;
use std::sync::Arc;

pub struct FormValue {
    pub name: String,
    pub code: i32,
}

macro_rules! code_table {
    (
        $table:ident $(, $extra:ident: $extra_type:ty)*;
        $value:ty, $lookup:path;
        $($field:ident => $key:literal),+ $(,)?
    ) => {
        pub struct $table {
            $(pub $extra: $extra_type,)*
            $(pub $field: $value,)+
        }

        impl $table {
            fn from_constants(constants: &CompileConstants) -> Result<Self, String> {
                Ok(Self {
                    $($extra: constants.$extra,)*
                    $($field: $lookup(constants, $key)?,)+
                })
            }
        }
    };
}

code_table! {
    FormCodes; FormValue, form_value;
    argsref => "FM___ARGSREF",
    args => "FM___ARGS",
    list => "FM_LIST",
    void => "FM_VOID",
    int => "FM_INT",
    intlist => "FM_INTLIST",
    intlistref => "FM_INTLISTREF",
    intref => "FM_INTREF",
    label => "FM_LABEL",
    call => "FM_CALL",
    scene => "FM_SCENE",
    global => "FM_GLOBAL",
    str_ => "FM_STR",
    strlist => "FM_STRLIST",
    strlistref => "FM_STRLISTREF",
    strref => "FM_STRREF",
}

code_table! {
    LexCodes, z_label_count: usize, z_label_digits: (usize, usize); i32, CompileConstants::la;
    none => "NONE",
    eof => "EOF",
    assign => "ASSIGN",
    plus => "PLUS",
    minus => "MINUS",
    multiple => "MULTIPLE",
    divide => "DIVIDE",
    percent => "PERCENT",
    plus_assign => "PLUS_ASSIGN",
    minus_assign => "MINUS_ASSIGN",
    multiple_assign => "MULTIPLE_ASSIGN",
    divide_assign => "DIVIDE_ASSIGN",
    percent_assign => "PERCENT_ASSIGN",
    equal => "EQUAL",
    not_equal => "NOT_EQUAL",
    greater => "GREATER",
    greater_equal => "GREATER_EQUAL",
    less => "LESS",
    less_equal => "LESS_EQUAL",
    logical_and => "LOGICAL_AND",
    logical_or => "LOGICAL_OR",
    dot => "DOT",
    comma => "COMMA",
    colon => "COLON",
    open_paren => "OPEN_PAREN",
    close_paren => "CLOSE_PAREN",
    open_bracket => "OPEN_BRACKET",
    close_bracket => "CLOSE_BRACKET",
    open_brace => "OPEN_BRACE",
    close_brace => "CLOSE_BRACE",
    open_sumi => "OPEN_SUMI",
    close_sumi => "CLOSE_SUMI",
    val_int => "VAL_INT",
    val_str => "VAL_STR",
    label => "LABEL",
    z_label => "Z_LABEL",
    command => "COMMAND",
    property => "PROPERTY",
    goto => "GOTO",
    gosub => "GOSUB",
    gosubstr => "GOSUBSTR",
    return_ => "RETURN",
    if_ => "IF",
    elseif => "ELSEIF",
    else_ => "ELSE",
    for_ => "FOR",
    while_ => "WHILE",
    continue_ => "CONTINUE",
    break_ => "BREAK",
    switch => "SWITCH",
    case => "CASE",
    default => "DEFAULT",
    unknown => "UNKNOWN",
    tilde => "TILDE",
    and => "AND",
    or => "OR",
    hat => "HAT",
    sl => "SL",
    sr => "SR",
    and_assign => "AND_ASSIGN",
    or_assign => "OR_ASSIGN",
    hat_assign => "HAT_ASSIGN",
    sl_assign => "SL_ASSIGN",
    sr_assign => "SR_ASSIGN",
    sr3 => "SR3",
    sr3_assign => "SR3_ASSIGN",
}

code_table! {
    OperatorCodes; i32, CompileConstants::op;
    none => "OP_NONE",
    plus => "OP_PLUS",
    minus => "OP_MINUS",
    multiple => "OP_MULTIPLE",
    divide => "OP_DIVIDE",
    remainder => "OP_AMARI",
    equal => "OP_EQUAL",
    not_equal => "OP_NOT_EQUAL",
    greater => "OP_GREATER",
    greater_equal => "OP_GREATER_EQUAL",
    less => "OP_LESS",
    less_equal => "OP_LESS_EQUAL",
    logical_and => "OP_LOGICAL_AND",
    logical_or => "OP_LOGICAL_OR",
    tilde => "OP_TILDE",
    and => "OP_AND",
    or => "OP_OR",
    hat => "OP_HAT",
    sl => "OP_SL",
    sr => "OP_SR",
    sr3 => "OP_SR3",
}

code_table! {
    BytecodeCodes; i32, CompileConstants::cd;
    nl => "CD_NL",
    push => "CD_PUSH",
    pop => "CD_POP",
    copy => "CD_COPY",
    property => "CD_PROPERTY",
    copy_elm => "CD_COPY_ELM",
    dec_prop => "CD_DEC_PROP",
    elm_point => "CD_ELM_POINT",
    arg => "CD_ARG",
    goto => "CD_GOTO",
    goto_true => "CD_GOTO_TRUE",
    goto_false => "CD_GOTO_FALSE",
    gosub => "CD_GOSUB",
    gosubstr => "CD_GOSUBSTR",
    return_ => "CD_RETURN",
    eof => "CD_EOF",
    assign => "CD_ASSIGN",
    operate_1 => "CD_OPERATE_1",
    operate_2 => "CD_OPERATE_2",
    command => "CD_COMMAND",
    text => "CD_TEXT",
    name => "CD_NAME",
}

code_table! {
    ElementCodes; i32, CompileConstants::element;
    array => "ELM_ARRAY",
    global_cur_call => "ELM_GLOBAL_CUR_CALL",
    global_msg_block => "ELM_GLOBAL_MSG_BLOCK",
    owner_call_prop => "ELM_OWNER_CALL_PROP",
    owner_user_cmd => "ELM_OWNER_USER_CMD",
    owner_user_prop => "ELM_OWNER_USER_PROP",
}

code_table! {
    ElementTypeCodes; i32, CompileConstants::element_type;
    property => "ET_PROPERTY",
    command => "ET_COMMAND",
}

pub struct RuntimeCodes {
    pub forms: FormCodes,
    pub form_bytecode: Vec<i32>,
    pub form_names: Vec<String>,
    pub selection_command_codes: HashSet<(i32, i32)>,
    pub selection_block: Option<(i32, Option<i32>)>,
    pub message_block_command_codes: HashSet<(i32, i32)>,
    pub read_flag_command_codes: HashSet<(i32, i32)>,
    pub la: LexCodes,
    pub op: OperatorCodes,
    pub cd: BytecodeCodes,
    pub elm: ElementCodes,
    pub element_type: ElementTypeCodes,
    pub binary_operators: Vec<Option<(i32, i32)>>,
    pub unary_precedence: i32,
    pub allow_property_out_of_command: bool,
    pub allow_empty_global_property: bool,
    pub lowercase_inc_strings: bool,
    pub early_bytecode: bool,
}

impl RuntimeCodes {
    pub fn from_constants(constants: &CompileConstants) -> Result<Arc<Self>, String> {
        let (form_names, form_bytecode) = constants.form_code.iter().cloned().unzip();
        let mut codes = Self {
            forms: FormCodes::from_constants(constants)?,
            form_bytecode,
            form_names,
            la: LexCodes::from_constants(constants)?,
            op: OperatorCodes::from_constants(constants)?,
            binary_operators: vec![None; constants.la_type.len()],
            cd: BytecodeCodes::from_constants(constants)?,
            elm: ElementCodes::from_constants(constants)?,
            element_type: ElementTypeCodes::from_constants(constants)?,
            selection_command_codes: constants.selection_command_codes.iter().copied().collect(),
            selection_block: constants.selection_block,
            message_block_command_codes: constants
                .message_block_command_codes
                .iter()
                .copied()
                .collect(),
            read_flag_command_codes: constants.read_flag_command_codes.iter().copied().collect(),
            unary_precedence: constants.unary_precedence,
            allow_property_out_of_command: constants.allow_property_out_of_command,
            allow_empty_global_property: constants.allow_empty_global_property,
            lowercase_inc_strings: constants.lowercase_inc_strings,
            early_bytecode: constants.early_bytecode,
        };
        let la = &codes.la;
        let op = &codes.op;
        for (token, operator, precedence) in [
            (la.logical_or, op.logical_or, 1),
            (
                la.logical_and,
                op.logical_and,
                constants.logical_and_precedence,
            ),
            (la.or, op.or, 3),
            (la.hat, op.hat, 4),
            (la.and, op.and, 5),
            (la.equal, op.equal, 6),
            (la.not_equal, op.not_equal, 6),
            (la.greater, op.greater, 7),
            (la.greater_equal, op.greater_equal, 7),
            (la.less, op.less, 7),
            (la.less_equal, op.less_equal, 7),
            (la.sl, op.sl, 8),
            (la.sr, op.sr, 8),
            (la.sr3, op.sr3, 8),
            (la.plus, op.plus, 9),
            (la.minus, op.minus, 9),
            (la.multiple, op.multiple, 10),
            (la.divide, op.divide, 10),
            (la.percent, op.remainder, 10),
        ] {
            let slot = codes
                .binary_operators
                .get_mut(token as usize)
                .ok_or_else(|| format!("invalid lexical operator token: {token}"))?;
            *slot = Some((operator, precedence));
        }
        Ok(Arc::new(codes))
    }
}

fn form_value(constants: &CompileConstants, name: &str) -> Result<FormValue, String> {
    let form = constants.form_name(name)?.to_string();
    let code = constants.form_id_of(&form)?;
    Ok(FormValue { name: form, code })
}
