from dataclasses import dataclass, replace
from functools import cache
from hashlib import file_digest
import siglus_ssu as _runtime


CD_NONE = 0
CD_NL = 1
CD_PUSH = 2
CD_POP = 3
CD_COPY = 4
CD_PROPERTY = 5
CD_COPY_ELM = 6
CD_DEC_PROP = 7
CD_ELM_POINT = 8
CD_ARG = 9
CD_GOTO = 16
CD_GOTO_TRUE = 17
CD_GOTO_FALSE = 18
CD_GOSUB = 19
CD_GOSUBSTR = 20
CD_RETURN = 21
CD_EOF = 22
CD_ASSIGN = 32
CD_OPERATE_1 = 33
CD_OPERATE_2 = 34
CD_COMMAND = 48
CD_TEXT = 49
CD_NAME = 50
CD_SEL_BLOCK_START = 51
CD_SEL_BLOCK_END = 52
SCN_OP_NAMES = (
    "CD_NONE",
    "CD_NL",
    "CD_PUSH",
    "CD_POP",
    "CD_COPY",
    "CD_PROPERTY",
    "CD_COPY_ELM",
    "CD_DEC_PROP",
    "CD_ELM_POINT",
    "CD_ARG",
    "CD_GOTO",
    "CD_GOTO_TRUE",
    "CD_GOTO_FALSE",
    "CD_GOSUB",
    "CD_GOSUBSTR",
    "CD_RETURN",
    "CD_EOF",
    "CD_ASSIGN",
    "CD_OPERATE_1",
    "CD_OPERATE_2",
    "CD_COMMAND",
    "CD_TEXT",
    "CD_NAME",
    "CD_SEL_BLOCK_START",
    "CD_SEL_BLOCK_END",
)
ET_PROPERTY = 0
ET_COMMAND = 1
CONST_PROFILE_DEFAULT = 0
EXKOE_VOID_NAME = "exkoe_void"
CONST_PROFILE = None
SCENE_STRING_XOR_MULTIPLIER_DEFAULT = 0x7087

_MODERN_FORMS = {
    "__argsref": -3,
    "__args": -2,
    "list": -1,
    "void": 0,
    "voidlist": 1,
    "int": 10,
    "intlist": 11,
    "intlistlist": 12,
    "intref": 13,
    "intlistref": 14,
    "intevent": 15,
    "inteventlist": 16,
    "allevent": 17,
    "str": 20,
    "strlist": 21,
    "strlistlist": 22,
    "strref": 23,
    "strlistref": 24,
    "label": 30,
    "global": 1000,
    "globallist": 1001,
    "scene": 1010,
    "scenelist": 1011,
    "call": 1020,
    "calllist": 1021,
    "math": 1100,
    "file": 1110,
    "cgtable": 1120,
    "bgmtable": 1121,
    "database": 1130,
    "databaselist": 1131,
    "g00buf": 1140,
    "g00buflist": 1141,
    "mask": 1150,
    "masklist": 1151,
    "counter": 1200,
    "counterlist": 1201,
    "frameaction": 1210,
    "frameactionlist": 1211,
    "world": 1290,
    "worldlist": 1291,
    "stage": 1300,
    "stagelist": 1301,
    "object": 1310,
    "objectlist": 1311,
    "objectevent": 1312,
    "objecteventlist": 1313,
    "mwnd": 1320,
    "mwndlist": 1321,
    "group": 1330,
    "grouplist": 1331,
    "btnselitem": 1340,
    "btnselitemlist": 1341,
    "screen": 1350,
    "quake": 1360,
    "quakelist": 1361,
    "editbox": 1370,
    "editboxlist": 1371,
    "effect": 1380,
    "effectlist": 1381,
    "msgbk": 1390,
    "bgm": 1400,
    "bgmlist": 1401,
    "koe": 1410,
    "koelist": 1411,
    "pcm": 1420,
    "pcmch": 1421,
    "pcmchlist": 1422,
    "se": 1430,
    "mov": 1440,
    "pcmevent": 1450,
    "pcmeventlist": 1451,
    "mouse": 1500,
    "key": 1510,
    "keylist": 1511,
    "input": 1520,
    "joypad": 1530,
    "joystick": 1540,
    "joytrigger": 1550,
    "keyboard": 1560,
    "syscom": 1600,
    "syscommenu": 1601,
    "mwndbtn": 1602,
    "script": 1610,
    "system": 1620,
    "excall": 1700,
    "steam": 1800,
}
_INPUT_FORMS = {"joypad", "joystick", "joytrigger", "keyboard"}
_LEGACY_FORMS = {
    name: code for name, code in _MODERN_FORMS.items() if name not in _INPUT_FORMS
}
_FLIX_FORMS = {
    **{name: code for name, code in _MODERN_FORMS.items() if name != "steam"},
    "mobile_direction_command": 1000001,
    "mobile_sheetlist": 1000002,
    "mobile_sheet": 1000003,
    "mobile_googleplay": 1000004,
    "mobile_appstore": 1000005,
    "mobile_appstore_restore": 1000006,
    "mobile_appstore_item_info": 1000007,
    "mobile_appstore_purchase": 1000008,
    "mobile_receipt": 1000009,
    "mobile_touch": 1000010,
    "mobile_sheet_tablelist": 1000011,
    "mobile_sheet_table": 1000012,
    "mobile_sheet_table_grouplist": 1000013,
    "mobile_sheet_table_group": 1000014,
    "mobile_sheet_table_group_celllist": 1000015,
    "mobile_sheet_table_group_cell": 1000016,
    "mobile_sheet_table_group_cell_uilist": 1000017,
    "mobile_sheet_table_group_cell_ui": 1000018,
    "mobile_flixcfg": 1000020,
    "mobile_connectlist": 1000021,
    "mobile_connect": 1000022,
    "mobile_int64str": 1000023,
    "mobile_extend": 1000024,
    "mobile_ssobj": 1000025,
    "mobile_appsflyer": 1000026,
    "mobile_connect_headerparam": 1000027,
    "mobile_connect_headerparamlist": 1000028,
    "mobile_control_timerate": 1000029,
    "mobile_dialogbox": 1000030,
    "mobile_extra": 1000031,
    "mobile_firebase": 1000032,
    "mobile_flixcfg_sound": 1000033,
    "mobile_flixcfg_sound_volume": 1000034,
    "mobile_framerate": 1000035,
    "mobile_ikmap": 1000036,
    "mobile_ikmaplist": 1000037,
    "mobile_imgbuf": 1000038,
    "mobile_imgbuflist": 1000039,
    "mobile_json": 1000040,
    "mobile_jsonlist": 1000041,
    "mobile_keymap_value": 1000042,
    "mobile_keymap_valuelist": 1000043,
    "mobile_local_notification": 1000044,
    "mobile_location": 1000045,
    "mobile_omvbuf": 1000046,
    "mobile_omvbuflist": 1000047,
    "mobile_particle": 1000048,
    "mobile_particle_generator": 1000049,
    "mobile_particle_generatorlist": 1000050,
    "mobile_particle_group": 1000051,
    "mobile_particle_occur": 1000052,
    "mobile_particle_unit": 1000053,
    "mobile_sheet_table_group_cell_ui_subimg": 1000054,
    "mobile_sheet_table_group_cell_ui_subimglist": 1000055,
    "mobile_sheet_table_group_cell_ui_unit": 1000056,
    "mobile_sheet_table_group_cell_ui_unitlist": 1000057,
    "mobile_skmap": 1000058,
    "mobile_skmap_key": 1000059,
    "mobile_skmaplist": 1000060,
    "mobile_smartbeat": 1000061,
    "mobile_sndbuf": 1000062,
    "mobile_sndbuflist": 1000063,
    "mobile_socketio": 1000064,
    "mobile_socketiolist": 1000065,
}

_MODERN_ELEMENTS = (
    (1, "global", "void", "_____test", 0, 0, 104, "0:int;1:int,int;-1:0=aaa=int;"),
    (
        1,
        "global",
        "int",
        "__iapp_dummy",
        0,
        0,
        129,
        "0:int,int,int,int,int,int,int,int,int,int;",
    ),
    (
        1,
        "global",
        "int",
        "__iapp_dummy2",
        0,
        0,
        146,
        "0:int,int,int,int,int,int,str,str,str,str;",
    ),
    (
        1,
        "global",
        "str",
        "__iapp_dummy_str",
        0,
        0,
        147,
        "0:int,int,int,int,int,int,int,int,int,int;",
    ),
    (
        1,
        "global",
        "str",
        "__iapp_dummy2_str",
        0,
        0,
        148,
        "0:int,int,int,int,int,int,str,str,str,str;",
    ),
    (0, "global", "str", "__fog_name", 0, 0, 132, ""),
    (0, "global", "int", "__fog_x", 0, 0, 142, ""),
    (0, "global", "intevent", "__fog_x_eve", 0, 0, 143, ""),
    (0, "global", "int", "__fog_near", 0, 0, 133, ""),
    (0, "global", "int", "__fog_far", 0, 0, 134, ""),
    (1, "global", "void", "nop", 0, 0, 60, "0:;"),
    (1, "global", "void", "owari", 0, 0, 2, "0:;"),
    (1, "global", "void", "returnmenu", 0, 0, 3, "0:;1:str;2:str,int;"),
    (1, "global", "void", "jump", 0, 0, 4, "0:str;1:str,int;"),
    (1, "global", "int", "farcall", 0, 0, 5, "0:str;1:str,int,__args;"),
    (1, "global", "str", "get_scene_name", 0, 0, 131, "0:;"),
    (1, "global", "int", "get_line_no", 0, 0, 158, "0:;"),
    (1, "global", "void", "set_title", 0, 0, 74, "0:str;"),
    (1, "global", "str", "get_title", 0, 0, 75, "0:;"),
    (1, "global", "int", "savepoint", 0, 0, 36, "0:;"),
    (1, "global", "void", "clear_savepoint", 0, 0, 113, "0:;"),
    (1, "global", "int", "check_savepoint", 0, 0, 112, "0:;"),
    (1, "global", "void", "selpoint", 0, 0, 1, "0:;"),
    (1, "global", "void", "clear_selpoint", 0, 0, 111, "0:;"),
    (1, "global", "void", "stack_selpoint", 0, 0, 149, "0:;"),
    (1, "global", "void", "drop_selpoint", 0, 0, 150, "0:;"),
    (1, "global", "int", "check_selpoint", 0, 0, 110, "0:;"),
    (1, "global", "void", "timewait", 0, 0, 54, "0:int;"),
    (1, "global", "int", "timewait_key", 0, 0, 55, "0:int;"),
    (1, "global", "void", "frame", 0, 0, 96, "0:;"),
    (1, "global", "void", "disp", 0, 0, 6, "0:;"),
    (
        1,
        "global",
        "void",
        "wipe",
        0,
        0,
        7,
        "0:;1:int;2:int,int;3:int,int,int;4:int,int,int,__args;-1:0=type=int,1=time=int,2=speed_mode=int,3=option=list,4=start_order=int,5=end_order=int,6=start_layer=int,7=end_layer=int,8=wait=int,9=key_skip=int,10=with_low_order=int,11=start_time=int;",
    ),
    (
        1,
        "global",
        "void",
        "mask_wipe",
        0,
        0,
        51,
        "0:str;1:str,int;2:str,int,int;3:str,int,int,int;4:str,int,int,int,__args;-1:0=type=int,1=time=int,2=speed_mode=int,3=option=list,4=start_order=int,5=end_order=int,6=start_layer=int,7=end_layer=int,8=wait=int,9=key_skip=int,10=with_low_order=int,11=start_time=int;",
    ),
    (
        1,
        "global",
        "void",
        "wipe_all",
        0,
        0,
        23,
        "0:;1:int;2:int,int;3:int,int,int;4:int,int,int,__args;-1:0=type=int,1=time=int,2=speed_mode=int,3=option=list,4=start_order=int,5=end_order=int,6=start_layer=int,7=end_layer=int,8=wait=int,9=key_skip=int,10=with_low_order=int,11=start_time=int;",
    ),
    (
        1,
        "global",
        "void",
        "mask_wipe_all",
        0,
        0,
        50,
        "0:str;1:str,int;2:str,int,int;3:str,int,int,int;4:str,int,int,int,__args;-1:0=type=int,1=time=int,2=speed_mode=int,3=option=list,4=start_order=int,5=end_order=int,6=start_layer=int,7=end_layer=int,8=wait=int,9=key_skip=int,10=with_low_order=int,11=start_time=int;",
    ),
    (1, "global", "void", "wipe_end", 0, 0, 33, "0:;"),
    (1, "global", "int", "wait_wipe", 0, 0, 103, "0:;-1:0=key_skip=int;"),
    (1, "global", "int", "check_wipe", 0, 0, 109, "0:;"),
    (1, "global", "void", "capture", 0, 0, 80, "0:;"),
    (1, "global", "void", "capture_from_file", 0, 0, 163, "0:str;"),
    (1, "global", "void", "capture_free", 0, 0, 81, "0:;"),
    (
        1,
        "global",
        "void",
        "capture_for_object",
        0,
        0,
        130,
        "0:;-1:0=end_order=int,1=end_layer=int,2=disp=int;",
    ),
    (1, "global", "void", "capture_for_object_free", 0, 0, 136, "0:;"),
    (
        1,
        "global",
        "int",
        "capture_for_local_save",
        0,
        0,
        144,
        "0:;-1:0=end_order=int,1=end_layer=int,2=disp=int,3=width=int,4=height=int;",
    ),
    (1, "global", "void", "capture_for_tweet", 0, 0, 164, "0:;"),
    (1, "global", "void", "capture_free_for_tweet", 0, 0, 165, "0:;"),
    (1, "global", "void", "message_box", 0, 0, 0, "0:str;"),
    (1, "global", "void", "set_mwnd", 0, 0, 8, "0:mwnd;1:int;"),
    (1, "global", "int", "get_mwnd", 0, 0, 116, "0:;"),
    (1, "global", "void", "set_sel_mwnd", 0, 0, 71, "0:mwnd;1:int;"),
    (1, "global", "int", "get_sel_mwnd", 0, 0, 117, "0:;"),
    (1, "global", "void", "set_waku", 0, 0, 22, "0:;1:int;2:int,int;"),
    (1, "global", "void", "open", 0, 0, 9, "0:;"),
    (1, "global", "void", "open_wait", 0, 0, 58, "0:;"),
    (1, "global", "void", "open_nowait", 0, 0, 59, "0:;"),
    (1, "global", "void", "close", 0, 0, 10, "0:;1:int,int;"),
    (1, "global", "void", "close_wait", 0, 0, 56, "0:;1:int,int;"),
    (1, "global", "void", "close_nowait", 0, 0, 57, "0:;1:int,int;"),
    (1, "global", "void", "end_close", 0, 0, 125, "0:;"),
    (1, "global", "void", "msg_block", 0, 0, 84, "0:;"),
    (1, "global", "void", "msg_pp_block", 0, 0, 121, "0:;"),
    (1, "global", "void", "clear", 0, 0, 11, "0:;"),
    (1, "global", "void", "print", 0, 0, 12, "0:int;1:str;"),
    (1, "global", "void", "ruby", 0, 0, 61, "0:;1:str;"),
    (1, "global", "void", "msgbtn", 0, 0, 47, "0:;1:int;2:int,int;3:int,int,int,int;"),
    (1, "global", "void", "wait_msg", 0, 0, 21, "0:;"),
    (1, "global", "void", "pp", 0, 0, 13, "0:;"),
    (1, "global", "void", "r", 0, 0, 14, "0:;"),
    (1, "global", "void", "page", 0, 0, 115, "0:;"),
    (1, "global", "void", "nl", 0, 0, 15, "0:;"),
    (1, "global", "void", "nli", 0, 0, 62, "0:;"),
    (1, "global", "void", "indent", 0, 0, 119, "0:;"),
    (1, "global", "void", "clear_indent", 0, 0, 94, "0:;"),
    (1, "global", "void", "rep_pos", 0, 0, 151, "0:;1:int,int;"),
    (1, "global", "void", "size", 0, 0, 16, "0:;1:int;2:int,int;"),
    (1, "global", "void", "color", 0, 0, 17, "0:;1:int;"),
    (1, "global", "void", "multi_msg", 0, 0, 95, "0:;"),
    (1, "global", "void", "next_msg", 0, 0, 93, "0:;"),
    (1, "global", "void", "start_slide_msg", 0, 0, 120, "0:int;"),
    (1, "global", "void", "end_slide_msg", 0, 0, 122, "0:;"),
    (1, "global", "int", "sel", 0, 0, 19, "0:str,__args;"),
    (1, "global", "int", "sel_cancel", 0, 0, 101, "0:str,__args;"),
    (1, "global", "int", "selmsg", 0, 0, 100, "0:str,__args;"),
    (1, "global", "int", "selmsg_cancel", 0, 0, 102, "0:str,__args;"),
    (
        1,
        "global",
        "int",
        "selbtn",
        0,
        0,
        76,
        "0:str,__args;1:int,str,__args;-1:0=rep_pos_y=int,1=capture=int,2=sel_start_call_scn=str,3=sel_start_call_z_no=int,4=sync_type=int;",
    ),
    (
        1,
        "global",
        "void",
        "selbtn_ready",
        0,
        0,
        126,
        "0:str,__args;1:int,str,__args;-1:0=rep_pos_y=int;",
    ),
    (
        1,
        "global",
        "int",
        "selbtn_cancel",
        0,
        0,
        77,
        "0:str,__args;1:int,str,__args;-1:0=rep_pos_y=int,1=capture=int,2=sel_start_call_scn=str,3=sel_start_call_z_no=int;",
    ),
    (
        1,
        "global",
        "void",
        "selbtn_cancel_ready",
        0,
        0,
        128,
        "0:str,__args;1:int,str,__args;-1:0=rep_pos_y=int;",
    ),
    (1, "global", "int", "selbtn_start", 0, 0, 127, "0:;-1:0=rep_pos_y=int;"),
    (
        1,
        "global",
        "int",
        "sel_image",
        0,
        0,
        157,
        "0:__args;-1:0=scale=int,1=sel_type=int,2=centering=int,3=align_count=int,4=align_size_mode=int,5=align_dir=int,6=title_str=str,7=use_cancel=int,8=cancel_by_tap=int,9=cancel_button_str=str,10=enable_delay_time=int,11=open_spread=int,12=background_dark=int,13=selected_no=int,14=looking_no=int;",
    ),
    (1, "global", "str", "get_last_sel_msg", 0, 0, 162, "0:;"),
    (
        1,
        "global",
        "void",
        "koe",
        0,
        0,
        18,
        "0:int;1:int,int;-1:0=nowait_auto_mode=int;",
    ),
    (1, "global", "void", "koe_play_wait", 0, 0, 90, "0:int;1:int,int;"),
    (1, "global", "int", "koe_play_wait_key", 0, 0, 91, "0:int;1:int,int;"),
    (1, "global", "void", "koe_stop", 0, 0, 68, "0:;1:int;"),
    (1, "global", "void", "koe_wait", 0, 0, 85, "0:;"),
    (1, "global", "int", "koe_wait_key", 0, 0, 99, "0:;"),
    (1, "global", "int", "koe_check", 0, 0, 69, "0:;"),
    (1, "global", "int", "koe_check_get_koe_no", 0, 0, 159, "0:;"),
    (1, "global", "int", "koe_check_get_chara_no", 0, 0, 160, "0:;"),
    (1, "global", "int", "koe_check_is_ex_koe", 0, 0, 161, "0:;"),
    (1, "global", "void", "koe_set_volume", 0, 0, 152, "0:int;1:int,int;"),
    (1, "global", "void", "koe_set_volume_max", 0, 0, 153, "0:;1:int;"),
    (1, "global", "void", "koe_set_volume_min", 0, 0, 154, "0:;1:int;"),
    (1, "global", "int", "koe_get_volume", 0, 0, 155, "0:;"),
    (
        1,
        "global",
        "int",
        "exkoe",
        0,
        0,
        87,
        "0:int;1:int,int;-1:0=koe_no=int,1=chara_no=int,2=wait=int,3=key_skip=int,4=jitan=int;",
    ),
    (1, "global", "void", "exkoe_play_wait", 0, 0, 88, "0:int;1:int,int;"),
    (1, "global", "int", "exkoe_play_wait_key", 0, 0, 89, "0:int;1:int,int;"),
    (1, "global", "void", "clear_face", 0, 0, 72, "0:;"),
    (
        1,
        "global",
        "void",
        "set_face",
        0,
        0,
        41,
        "0:str;1:int,str;-1:0=tonecurve_no=int;",
    ),
    (1, "global", "void", "set_namae", 0, 0, 156, "0:str;"),
    (1, "global", "void", "clear_msgbk", 0, 0, 118, "0:;"),
    (1, "global", "void", "insert_msgbk_img", 0, 0, 114, "0:str;1:str,int;"),
    (0, "global", "intlist", "a", 0, 0, 25, ""),
    (0, "global", "intlist", "b", 0, 0, 26, ""),
    (0, "global", "intlist", "c", 0, 0, 27, ""),
    (0, "global", "intlist", "d", 0, 0, 28, ""),
    (0, "global", "intlist", "e", 0, 0, 29, ""),
    (0, "global", "intlist", "f", 0, 0, 30, ""),
    (0, "global", "intlist", "g", 0, 0, 31, ""),
    (0, "global", "intlist", "z", 0, 0, 32, ""),
    (0, "global", "strlist", "s", 0, 0, 34, ""),
    (0, "global", "strlist", "m", 0, 0, 35, ""),
    (0, "global", "intlist", "x", 0, 0, 137, ""),
    (0, "global", "strlist", "namae_local", 0, 0, 106, ""),
    (0, "global", "strlist", "namae_global", 0, 0, 107, ""),
    (1, "global", "strref", "namae", 0, 0, 108, "0:str;"),
    (0, "global", "math", "math", 0, 0, 39, ""),
    (0, "global", "file", "file", 0, 0, 48, ""),
    (0, "global", "databaselist", "database", 0, 0, 105, ""),
    (0, "global", "counterlist", "counter", 0, 0, 40, ""),
    (0, "global", "g00buflist", "g00buf", 0, 0, 124, ""),
    (0, "global", "masklist", "mask", 0, 0, 135, ""),
    (0, "global", "stagelist", "stage", 0, 0, 49, ""),
    (0, "global", "stage", "back", 0, 0, 37, ""),
    (0, "global", "stage", "front", 0, 0, 38, ""),
    (0, "global", "stage", "next", 0, 0, 73, ""),
    (0, "global", "msgbk", "msgbk", 0, 0, 145, ""),
    (0, "global", "bgm", "bgm", 0, 0, 42, ""),
    (0, "global", "koe", "koe_st", 0, 0, 82, ""),
    (0, "global", "pcm", "pcm", 0, 0, 43, ""),
    (0, "global", "pcmchlist", "pcmch", 0, 0, 44, ""),
    (0, "global", "pcmeventlist", "pcmevent", 0, 0, 52, ""),
    (0, "global", "se", "se", 0, 0, 45, ""),
    (0, "global", "mov", "mov", 0, 0, 20, ""),
    (0, "global", "input", "input", 0, 0, 86, ""),
    (0, "global", "keyboard", "keyboard", 0, 0, 167, ""),
    (0, "global", "mouse", "mouse", 0, 0, 46, ""),
    (0, "global", "keylist", "key", 0, 0, 24, ""),
    (0, "global", "joypad", "joypad", 0, 0, 188, ""),
    (0, "global", "screen", "screen", 0, 0, 70, ""),
    (0, "global", "frameaction", "frame_action", 0, 0, 79, ""),
    (0, "global", "frameactionlist", "frame_action_ch", 0, 0, 53, ""),
    (0, "global", "editboxlist", "editbox", 0, 0, 97, ""),
    (0, "global", "script", "script", 0, 0, 64, ""),
    (0, "global", "syscom", "syscom", 0, 0, 63, ""),
    (0, "global", "syscommenu", "syscom_menu", 0, 0, 66, ""),
    (0, "global", "mwndbtn", "mwnd_btn", 0, 0, 67, ""),
    (0, "global", "cgtable", "cgtable", 0, 0, 78, ""),
    (0, "global", "bgmtable", "bgmtable", 0, 0, 123, ""),
    (0, "global", "system", "system", 0, 0, 92, ""),
    (0, "global", "calllist", "call", 0, 0, 98, ""),
    (0, "global", "call", "cur_call", 0, 0, 83, ""),
    (0, "global", "excall", "excall", 0, 0, 65, ""),
    (1, "global", "void", "init_call_stack", 0, 0, 141, "0:;"),
    (1, "global", "int", "get_call_stack_cnt", 0, 0, 139, "0:;"),
    (1, "global", "void", "set_call_stack_cnt", 0, 0, 140, "0:int;"),
    (1, "global", "void", "del_call_stack", 0, 0, 138, "0:int;"),
    (0, "global", "steam", "steam", 0, 0, 166, ""),
    (0, "call", "intlist", "l", 0, 0, 0, ""),
    (0, "call", "strlist", "k", 0, 0, 1, ""),
    (0, "calllist", "call", "array", 0, 0, 0, ""),
    (0, "intlist", "int", "array", 0, 0, 0, ""),
    (1, "intlist", "void", "init", 0, 0, 10, "0:;"),
    (1, "intlist", "void", "resize", 0, 0, 2, "0:int;"),
    (1, "intlist", "int", "get_size", 0, 0, 9, "0:;"),
    (1, "intlist", "void", "sets", 0, 0, 1, "0:int,__args;"),
    (1, "intlist", "void", "clear", 0, 0, 8, "0:int,int;1:int,int,int;"),
    (0, "intlist", "intlist", "bit", 0, 0, 3, ""),
    (0, "intlist", "intlist", "bit2", 0, 0, 4, ""),
    (0, "intlist", "intlist", "bit4", 0, 0, 5, ""),
    (0, "intlist", "intlist", "bit8", 0, 0, 7, ""),
    (0, "intlist", "intlist", "bit16", 0, 0, 6, ""),
    (0, "intlistref", "int", "array", 0, 0, 0, ""),
    (1, "intlistref", "void", "resize", 0, 0, 2, "0:int;"),
    (1, "intlistref", "int", "get_size", 0, 0, 9, "0:;"),
    (1, "intlistref", "void", "sets", 0, 0, 1, "0:int,__args;"),
    (1, "intlistref", "void", "clear", 0, 0, 8, "0:int,int;1:int,int,int;"),
    (0, "intlistref", "intlist", "bit", 0, 0, 3, ""),
    (0, "intlistref", "intlist", "bit2", 0, 0, 4, ""),
    (0, "intlistref", "intlist", "bit4", 0, 0, 5, ""),
    (0, "intlistref", "intlist", "bit8", 0, 0, 7, ""),
    (0, "intlistref", "intlist", "bit16", 0, 0, 6, ""),
    (1, "intevent", "void", "set", 0, 0, 0, "0:int,int,int,int;-1:0=start=int;"),
    (1, "intevent", "void", "set_real", 0, 0, 7, "0:int,int,int,int;-1:0=start=int;"),
    (1, "intevent", "void", "loop", 0, 0, 1, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "loop_real", 0, 0, 8, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "turn", 0, 0, 2, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "turn_real", 0, 0, 9, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "yure", 0, 0, 11, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "yure_real", 0, 0, 12, "0:int,int,int,int,int;"),
    (1, "intevent", "void", "end", 0, 0, 3, "0:;"),
    (1, "intevent", "void", "wait", 0, 0, 4, "0:;"),
    (1, "intevent", "int", "wait_key", 0, 0, 10, "0:;"),
    (1, "intevent", "int", "check", 0, 0, 5, "0:;"),
    (1, "intevent", "int", "get_event_value", 0, 0, 13, "0:;"),
    (1, "intevent", "void", "__set", 0, 0, 6, "0:int;"),
    (0, "inteventlist", "intevent", "array", 0, 0, 0, ""),
    (1, "inteventlist", "void", "resize", 0, 0, 1, "0:int;"),
    (1, "allevent", "void", "end", 0, 0, 0, "0:;"),
    (1, "allevent", "void", "wait", 0, 0, 1, "0:;"),
    (1, "allevent", "int", "check", 0, 0, 2, "0:;"),
    (1, "str", "str", "upper", 0, 0, 0, "0:;"),
    (1, "str", "str", "lower", 0, 0, 1, "0:;"),
    (1, "str", "int", "len", 0, 0, 5, "0:;"),
    (1, "str", "int", "cnt", 0, 0, 6, "0:;"),
    (1, "str", "str", "left", 0, 0, 2, "0:int;"),
    (1, "str", "str", "left_len", 0, 0, 7, "0:int;"),
    (1, "str", "str", "mid", 0, 0, 3, "0:int;1:int,int;"),
    (1, "str", "str", "mid_len", 0, 0, 8, "0:int;1:int,int;"),
    (1, "str", "str", "right", 0, 0, 4, "0:int;"),
    (1, "str", "str", "right_len", 0, 0, 9, "0:int;"),
    (1, "str", "int", "search", 0, 0, 10, "0:str;"),
    (1, "str", "int", "search_last", 0, 0, 11, "0:str;"),
    (1, "str", "int", "get_code", 0, 0, 13, "0:int;"),
    (1, "str", "int", "tonum", 0, 0, 12, "0:;"),
    (0, "strlist", "str", "array", 0, 0, 0, ""),
    (1, "strlist", "void", "init", 0, 0, 3, "0:;"),
    (1, "strlist", "void", "resize", 0, 0, 2, "0:int;"),
    (1, "strlist", "int", "get_size", 0, 0, 4, "0:;"),
    (1, "strlist", "void", "sets", 0, 0, 1, "0:int,int,str;"),
    (1, "math", "int", "max", 0, 0, 3, "0:int,int;"),
    (1, "math", "int", "min", 0, 0, 4, "0:int,int;"),
    (1, "math", "int", "limit", 0, 0, 10, "0:int,int,int;"),
    (1, "math", "int", "abs", 0, 0, 5, "0:int;"),
    (1, "math", "int", "rand", 0, 0, 0, "0:int,int;"),
    (1, "math", "int", "sqrt", 0, 0, 14, "0:int,int;"),
    (1, "math", "int", "log", 0, 0, 19, "0:int,int;"),
    (1, "math", "int", "log2", 0, 0, 20, "0:int,int;"),
    (1, "math", "int", "log10", 0, 0, 21, "0:int,int;"),
    (1, "math", "int", "sin", 0, 0, 6, "0:int,int;"),
    (1, "math", "int", "cos", 0, 0, 7, "0:int,int;"),
    (1, "math", "int", "tan", 0, 0, 8, "0:int,int;"),
    (1, "math", "int", "arcsin", 0, 0, 16, "0:int,int;"),
    (1, "math", "int", "arccos", 0, 0, 17, "0:int,int;"),
    (1, "math", "int", "arctan", 0, 0, 18, "0:int,int;"),
    (1, "math", "int", "distance", 0, 0, 15, "0:int,int,int,int;"),
    (1, "math", "int", "angle", 0, 0, 22, "0:int,int,int,int;"),
    (1, "math", "int", "linear", 0, 0, 9, "0:int,int,int,int,int;"),
    (1, "math", "int", "timetable", 0, 0, 2, "0:int,int,int,__args;"),
    (1, "math", "str", "tostr", 0, 0, 1, "0:int;1:int,int;"),
    (1, "math", "str", "tostr_zero", 0, 0, 11, "0:int,int;"),
    (1, "math", "str", "tostr_zen", 0, 0, 12, "0:int;1:int,int;"),
    (1, "math", "str", "tostr_zen_zero", 0, 0, 13, "0:int,int;"),
    (1, "math", "str", "tostr_by_code", 0, 0, 23, "0:int;"),
    (1, "file", "int", "load_txt", 0, 0, 0, "0:str,strlist;"),
    (1, "file", "void", "preload_omv", 0, 0, 1, "0:str;"),
    (0, "cgtable", "intlist", "flag", 0, 0, 0, ""),
    (1, "cgtable", "void", "set_disable", 0, 0, 7, "0:;"),
    (1, "cgtable", "void", "set_enable", 0, 0, 8, "0:;"),
    (1, "cgtable", "void", "set_all_flag", 0, 0, 9, "0:int;"),
    (1, "cgtable", "int", "get_flag_no_by_name", 0, 0, 1, "0:str;"),
    (1, "cgtable", "str", "get_name_by_flag_no", 0, 0, 10, "0:int;"),
    (1, "cgtable", "void", "set_look_by_name", 0, 0, 3, "0:str,int;"),
    (1, "cgtable", "int", "get_look_by_name", 0, 0, 2, "0:str;"),
    (1, "cgtable", "int", "get_cg_cnt", 0, 0, 4, "0:;"),
    (1, "cgtable", "int", "get_look_cnt", 0, 0, 5, "0:;"),
    (1, "cgtable", "int", "get_look_percent", 0, 0, 6, "0:;"),
    (1, "bgmtable", "int", "get_bgm_cnt", 0, 0, 0, "0:;"),
    (1, "bgmtable", "void", "set_all_flag", 0, 0, 4, "0:int;"),
    (1, "bgmtable", "void", "set_listen_by_name", 0, 0, 2, "0:str,int;"),
    (1, "bgmtable", "int", "get_listen_by_name", 0, 0, 1, "0:str;"),
    (1, "database", "int", "get_num", 0, 0, 0, "0:int,int;"),
    (1, "database", "str", "get_str", 0, 0, 1, "0:int,int;"),
    (1, "database", "void", "get_data", 0, 0, 2, "0:int,__argsref;"),
    (1, "database", "int", "check_item", 0, 0, 3, "0:int;"),
    (1, "database", "int", "check_column", 0, 0, 4, "0:int;"),
    (1, "database", "int", "find_num", 0, 0, 5, "0:int,int;"),
    (1, "database", "int", "find_str", 0, 0, 6, "0:int,str;"),
    (1, "database", "int", "find_str_real", 0, 0, 7, "0:int,str;"),
    (0, "databaselist", "database", "array", 0, 0, 0, ""),
    (1, "databaselist", "int", "get_size", 0, 0, 1, "0:;"),
    (1, "g00buf", "void", "load", 0, 0, 0, "0:str;"),
    (1, "g00buf", "void", "free", 0, 0, 1, "0:;"),
    (0, "g00buflist", "g00buf", "array", 0, 0, 1, ""),
    (1, "g00buflist", "int", "get_size", 0, 0, 2, "0:;"),
    (1, "g00buflist", "void", "free_all", 0, 0, 0, "0:;"),
    (1, "mask", "void", "init", 0, 0, 1, "0:;"),
    (1, "mask", "void", "create", 0, 0, 0, "0:str;"),
    (0, "mask", "int", "x", 0, 0, 4, ""),
    (0, "mask", "int", "y", 0, 0, 5, ""),
    (0, "mask", "intevent", "x_eve", 0, 0, 2, ""),
    (0, "mask", "intevent", "y_eve", 0, 0, 3, ""),
    (0, "masklist", "mask", "array", 0, 0, 0, ""),
    (1, "masklist", "int", "get_size", 0, 0, 1, "0:;"),
    (1, "counter", "void", "set", 0, 0, 0, "0:int;"),
    (1, "counter", "int", "get", 0, 0, 1, "0:;"),
    (1, "counter", "void", "reset", 0, 0, 2, "0:;"),
    (1, "counter", "void", "start", 0, 0, 3, "0:;"),
    (1, "counter", "void", "start_real", 0, 0, 9, "0:;"),
    (1, "counter", "void", "start_frame", 0, 0, 10, "0:int,int,int;"),
    (1, "counter", "void", "start_frame_real", 0, 0, 11, "0:int,int,int;"),
    (1, "counter", "void", "start_frame_loop", 0, 0, 12, "0:int,int,int;"),
    (1, "counter", "void", "start_frame_loop_real", 0, 0, 13, "0:int,int,int;"),
    (1, "counter", "void", "stop", 0, 0, 4, "0:;"),
    (1, "counter", "void", "resume", 0, 0, 5, "0:;"),
    (1, "counter", "void", "wait", 0, 0, 6, "0:int;"),
    (1, "counter", "int", "wait_key", 0, 0, 8, "0:int;"),
    (1, "counter", "int", "check_value", 0, 0, 7, "0:int;"),
    (1, "counter", "int", "check_active", 0, 0, 14, "0:;"),
    (0, "counterlist", "counter", "array", 0, 0, 0, ""),
    (1, "counterlist", "int", "get_size", 0, 0, 1, "0:;"),
    (1, "frameaction", "void", "start", 0, 0, 1, "0:int,str,__args;"),
    (1, "frameaction", "void", "start_real", 0, 0, 3, "0:int,str,__args;"),
    (1, "frameaction", "void", "end", 0, 0, 2, "0:;"),
    (0, "frameaction", "counter", "counter", 0, 0, 0, ""),
    (1, "frameaction", "int", "is_end_action", 0, 0, 4, "0:;"),
    (0, "frameactionlist", "frameaction", "array", 0, 0, 0, ""),
    (1, "frameactionlist", "void", "resize", 0, 0, 1, "0:int;"),
    (1, "frameactionlist", "int", "get_size", 0, 0, 2, "0:;"),
    (0, "world", "int", "camera_eye_x", 0, 0, 0, ""),
    (0, "world", "intevent", "camera_eye_x_eve", 0, 0, 18, ""),
    (0, "world", "int", "camera_eye_y", 0, 0, 1, ""),
    (0, "world", "intevent", "camera_eye_y_eve", 0, 0, 19, ""),
    (0, "world", "int", "camera_eye_z", 0, 0, 2, ""),
    (0, "world", "intevent", "camera_eye_z_eve", 0, 0, 20, ""),
    (0, "world", "int", "camera_pint_x", 0, 0, 3, ""),
    (0, "world", "intevent", "camera_pint_x_eve", 0, 0, 21, ""),
    (0, "world", "int", "camera_pint_y", 0, 0, 4, ""),
    (0, "world", "intevent", "camera_pint_y_eve", 0, 0, 22, ""),
    (0, "world", "int", "camera_pint_z", 0, 0, 5, ""),
    (0, "world", "intevent", "camera_pint_z_eve", 0, 0, 23, ""),
    (0, "world", "int", "camera_up_x", 0, 0, 6, ""),
    (0, "world", "intevent", "camera_up_x_eve", 0, 0, 24, ""),
    (0, "world", "int", "camera_up_y", 0, 0, 7, ""),
    (0, "world", "intevent", "camera_up_y_eve", 0, 0, 25, ""),
    (0, "world", "int", "camera_up_z", 0, 0, 8, ""),
    (0, "world", "intevent", "camera_up_z_eve", 0, 0, 26, ""),
    (0, "world", "int", "camera_view_angle", 0, 0, 13, ""),
    (0, "world", "int", "mono", 0, 0, 17, ""),
    (1, "world", "void", "init", 0, 0, 15, "0:;"),
    (1, "world", "int", "get_no", 0, 0, 14, "0:;"),
    (1, "world", "void", "set_camera_eye", 0, 0, 10, "0:int,int,int;"),
    (1, "world", "void", "calc_camera_eye", 0, 0, 9, "0:int,int,int;"),
    (1, "world", "void", "set_camera_pint", 0, 0, 11, "0:int,int,int;"),
    (1, "world", "void", "calc_camera_pint", 0, 0, 16, "0:int,int,int;"),
    (1, "world", "void", "set_camera_up", 0, 0, 12, "0:int,int,int;"),
    (
        1,
        "world",
        "void",
        "set_camera_eve_xz_rotate",
        0,
        0,
        27,
        "0:int,int,int,int,int;",
    ),
    (0, "world", "int", "order", 0, 0, 28, ""),
    (0, "world", "int", "layer", 0, 0, 29, ""),
    (0, "world", "int", "wipe_copy", 0, 0, 30, ""),
    (0, "world", "int", "wipe_erase", 0, 0, 31, ""),
    (0, "worldlist", "world", "array", 0, 0, 0, ""),
    (1, "worldlist", "int", "create_world", 0, 0, 1, "0:;"),
    (1, "worldlist", "void", "destroy_world", 0, 0, 2, "0:;"),
    (1, "stage", "void", "create_object", 0, 0, 0, "0:int;"),
    (1, "stage", "void", "create_mwnd", 0, 0, 1, "0:int;"),
    (0, "stage", "objectlist", "object", 0, 0, 2, ""),
    (0, "stage", "grouplist", "objbtngroup", 0, 0, 6, ""),
    (0, "stage", "mwndlist", "mwnd", 0, 0, 3, ""),
    (0, "stage", "btnselitemlist", "btnselitem", 0, 0, 5, ""),
    (0, "stage", "effectlist", "effect", 0, 0, 4, ""),
    (0, "stage", "quakelist", "quake", 0, 0, 7, ""),
    (0, "stage", "worldlist", "world", 0, 0, 8, ""),
    (0, "stagelist", "stage", "array", 0, 0, 0, ""),
    (
        1,
        "object",
        "int",
        "__iapp_dummy",
        0,
        0,
        173,
        "0:int,int,int,int,int,int,int,int,int,int;",
    ),
    (1, "object", "str", "get_element_name", 0, 0, 117, "0:;"),
    (0, "object", "int", "disp", 0, 0, 0, ""),
    (0, "object", "int", "patno", 0, 0, 1, ""),
    (0, "object", "int", "world", 0, 0, 44, ""),
    (0, "object", "int", "order", 0, 0, 55, ""),
    (0, "object", "int", "layer", 0, 0, 2, ""),
    (0, "object", "int", "x", 0, 0, 3, ""),
    (0, "object", "int", "y", 0, 0, 4, ""),
    (0, "object", "int", "z", 0, 0, 5, ""),
    (0, "object", "intlist", "x_rep", 0, 0, 54, ""),
    (0, "object", "intlist", "y_rep", 0, 0, 63, ""),
    (0, "object", "intlist", "z_rep", 0, 0, 110, ""),
    (0, "object", "int", "center_x", 0, 0, 6, ""),
    (0, "object", "int", "center_y", 0, 0, 7, ""),
    (0, "object", "int", "center_z", 0, 0, 8, ""),
    (0, "object", "int", "center_rep_x", 0, 0, 9, ""),
    (0, "object", "int", "center_rep_y", 0, 0, 10, ""),
    (0, "object", "int", "center_rep_z", 0, 0, 11, ""),
    (0, "object", "int", "scale_x", 0, 0, 12, ""),
    (0, "object", "int", "scale_y", 0, 0, 13, ""),
    (0, "object", "int", "scale_z", 0, 0, 14, ""),
    (0, "object", "int", "rotate_x", 0, 0, 15, ""),
    (0, "object", "int", "rotate_y", 0, 0, 16, ""),
    (0, "object", "int", "rotate_z", 0, 0, 17, ""),
    (0, "object", "int", "clip_use", 0, 0, 18, ""),
    (0, "object", "int", "clip_left", 0, 0, 19, ""),
    (0, "object", "int", "clip_top", 0, 0, 20, ""),
    (0, "object", "int", "clip_right", 0, 0, 21, ""),
    (0, "object", "int", "clip_bottom", 0, 0, 22, ""),
    (0, "object", "int", "src_clip_use", 0, 0, 149, ""),
    (0, "object", "int", "src_clip_left", 0, 0, 150, ""),
    (0, "object", "int", "src_clip_top", 0, 0, 151, ""),
    (0, "object", "int", "src_clip_right", 0, 0, 152, ""),
    (0, "object", "int", "src_clip_bottom", 0, 0, 153, ""),
    (0, "object", "int", "tr", 0, 0, 27, ""),
    (0, "object", "intlist", "tr_rep", 0, 0, 141, ""),
    (0, "object", "int", "mono", 0, 0, 28, ""),
    (0, "object", "int", "reverse", 0, 0, 29, ""),
    (0, "object", "int", "bright", 0, 0, 30, ""),
    (0, "object", "int", "dark", 0, 0, 31, ""),
    (0, "object", "int", "color_r", 0, 0, 32, ""),
    (0, "object", "int", "color_g", 0, 0, 33, ""),
    (0, "object", "int", "color_b", 0, 0, 34, ""),
    (0, "object", "int", "color_rate", 0, 0, 23, ""),
    (0, "object", "int", "color_add_r", 0, 0, 57, ""),
    (0, "object", "int", "color_add_g", 0, 0, 58, ""),
    (0, "object", "int", "color_add_b", 0, 0, 59, ""),
    (0, "object", "int", "tonecurve_no", 0, 0, 109, ""),
    (0, "object", "int", "mask_no", 0, 0, 145, ""),
    (0, "object", "int", "fog_use", 0, 0, 144, ""),
    (0, "object", "int", "light_no", 0, 0, 168, ""),
    (0, "object", "int", "culling", 0, 0, 146, ""),
    (0, "object", "int", "alpha_test", 0, 0, 147, ""),
    (0, "object", "int", "alpha_blend", 0, 0, 148, ""),
    (0, "object", "int", "blend", 0, 0, 46, ""),
    (0, "object", "int", "wipe_copy", 0, 0, 56, ""),
    (0, "object", "int", "wipe_erase", 0, 0, 92, ""),
    (0, "object", "int", "click_disable", 0, 0, 139, ""),
    (0, "object", "intevent", "patno_eve", 0, 0, 90, ""),
    (0, "object", "intevent", "x_eve", 0, 0, 51, ""),
    (0, "object", "intevent", "y_eve", 0, 0, 64, ""),
    (0, "object", "intevent", "z_eve", 0, 0, 65, ""),
    (0, "object", "inteventlist", "x_rep_eve", 0, 0, 112, ""),
    (0, "object", "inteventlist", "y_rep_eve", 0, 0, 113, ""),
    (0, "object", "inteventlist", "z_rep_eve", 0, 0, 114, ""),
    (0, "object", "intevent", "center_x_eve", 0, 0, 77, ""),
    (0, "object", "intevent", "center_y_eve", 0, 0, 78, ""),
    (0, "object", "intevent", "center_z_eve", 0, 0, 79, ""),
    (0, "object", "intevent", "center_rep_x_eve", 0, 0, 80, ""),
    (0, "object", "intevent", "center_rep_y_eve", 0, 0, 81, ""),
    (0, "object", "intevent", "center_rep_z_eve", 0, 0, 82, ""),
    (0, "object", "intevent", "scale_x_eve", 0, 0, 67, ""),
    (0, "object", "intevent", "scale_y_eve", 0, 0, 68, ""),
    (0, "object", "intevent", "scale_z_eve", 0, 0, 66, ""),
    (0, "object", "intevent", "rotate_x_eve", 0, 0, 69, ""),
    (0, "object", "intevent", "rotate_y_eve", 0, 0, 70, ""),
    (0, "object", "intevent", "rotate_z_eve", 0, 0, 71, ""),
    (0, "object", "intevent", "tr_eve", 0, 0, 72, ""),
    (0, "object", "inteventlist", "tr_rep_eve", 0, 0, 140, ""),
    (0, "object", "intevent", "clip_left_eve", 0, 0, 105, ""),
    (0, "object", "intevent", "clip_top_eve", 0, 0, 106, ""),
    (0, "object", "intevent", "clip_right_eve", 0, 0, 107, ""),
    (0, "object", "intevent", "clip_bottom_eve", 0, 0, 108, ""),
    (0, "object", "intevent", "src_clip_left_eve", 0, 0, 154, ""),
    (0, "object", "intevent", "src_clip_top_eve", 0, 0, 155, ""),
    (0, "object", "intevent", "src_clip_right_eve", 0, 0, 156, ""),
    (0, "object", "intevent", "src_clip_bottom_eve", 0, 0, 157, ""),
    (0, "object", "intevent", "mono_eve", 0, 0, 73, ""),
    (0, "object", "intevent", "reverse_eve", 0, 0, 74, ""),
    (0, "object", "intevent", "bright_eve", 0, 0, 75, ""),
    (0, "object", "intevent", "dark_eve", 0, 0, 76, ""),
    (0, "object", "intevent", "color_r_eve", 0, 0, 87, ""),
    (0, "object", "intevent", "color_g_eve", 0, 0, 88, ""),
    (0, "object", "intevent", "color_b_eve", 0, 0, 89, ""),
    (0, "object", "intevent", "color_rate_eve", 0, 0, 83, ""),
    (0, "object", "intevent", "color_add_r_eve", 0, 0, 84, ""),
    (0, "object", "intevent", "color_add_g_eve", 0, 0, 85, ""),
    (0, "object", "intevent", "color_add_b_eve", 0, 0, 86, ""),
    (0, "object", "allevent", "all_eve", 0, 0, 91, ""),
    (0, "object", "frameaction", "frame_action", 0, 0, 52, ""),
    (0, "object", "frameactionlist", "frame_action_ch", 0, 0, 115, ""),
    (0, "object", "objectlist", "child", 0, 0, 93, ""),
    (0, "object", "intlist", "f", 0, 0, 111, ""),
    (1, "object", "void", "init", 0, 0, 35, "0:;"),
    (1, "object", "void", "init_param", 0, 0, 37, "0:;"),
    (1, "object", "void", "free", 0, 0, 36, "0:;"),
    (
        1,
        "object",
        "void",
        "create",
        0,
        0,
        38,
        "0:str;1:str,int;2:str,int,int,int;3:str,int,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_rect",
        0,
        0,
        40,
        "0:int,int,int,int,int,int,int,int;1:int,int,int,int,int,int,int,int,int;2:int,int,int,int,int,int,int,int,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_string",
        0,
        0,
        39,
        "0:str;1:str,int;2:str,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_number",
        0,
        0,
        132,
        "0:str;1:str,int;2:str,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_weather",
        0,
        0,
        129,
        "0:str;1:str,int;2:str,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_save_thumb",
        0,
        0,
        116,
        "0:int;1:int,int;2:int,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_capture_thumb",
        0,
        0,
        170,
        "0:int;1:int,int;2:int,int,int,int;",
    ),
    (1, "object", "void", "create_capture", 0, 0, 165, "0:;1:int;2:int,int,int;"),
    (1, "object", "void", "create_from_capture_file", 0, 0, 180, "0:str;"),
    (
        1,
        "object",
        "void",
        "create_movie",
        0,
        0,
        120,
        "0:str;1:str,int;2:str,int,int,int;3:str,int,int,int,int;-1:0=auto_free=int,1=real_time=int,2=ready_only=int;",
    ),
    (
        1,
        "object",
        "void",
        "create_movie_loop",
        0,
        0,
        121,
        "0:str;1:str,int;2:str,int,int,int;3:str,int,int,int,int;-1:0=auto_free=int,1=real_time=int,2=ready_only=int;",
    ),
    (
        1,
        "object",
        "void",
        "create_movie_wait",
        0,
        0,
        122,
        "0:str;1:str,int;2:str,int,int,int;3:str,int,int,int,int;-1:0=auto_free=int,1=real_time=int;",
    ),
    (
        1,
        "object",
        "int",
        "create_movie_wait_key",
        0,
        0,
        143,
        "0:str;1:str,int;2:str,int,int,int;3:str,int,int,int,int;-1:0=auto_free=int,1=real_time=int;",
    ),
    (
        1,
        "object",
        "void",
        "create_emote",
        0,
        0,
        177,
        "0:int,int,str;1:int,int,str,int;2:int,int,str,int,int,int;-1:0=rep_x=int,1=rep_y=int;",
    ),
    (
        1,
        "object",
        "void",
        "create_mesh",
        0,
        0,
        43,
        "0:str;1:str,int;2:str,int,int,int;",
    ),
    (
        1,
        "object",
        "void",
        "create_billboard",
        0,
        0,
        45,
        "0:str;1:str,int;2:str,int,int,int;",
    ),
    (1, "object", "void", "create_copy_from", 0, 0, 41, "0:object;"),
    (1, "object", "void", "change_file", 0, 0, 53, "0:str;"),
    (1, "object", "int", "exist_type", 0, 0, 174, "0:;"),
    (1, "object", "void", "set_pos", 0, 0, 48, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "set_scale", 0, 0, 49, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "set_rotate", 0, 0, 50, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "set_center", 0, 0, 158, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "set_center_rep", 0, 0, 159, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "set_clip", 0, 0, 160, "0:int,int,int,int,int;"),
    (1, "object", "void", "set_src_clip", 0, 0, 161, "0:int,int,int,int,int;"),
    (1, "object", "int", "get_type", 0, 0, 94, "0:;"),
    (1, "object", "int", "get_size_x", 0, 0, 24, "0:;1:int;"),
    (1, "object", "int", "get_size_y", 0, 0, 25, "0:;1:int;"),
    (1, "object", "int", "get_size_z", 0, 0, 47, "0:;1:int;"),
    (1, "object", "int", "get_pixel_color_r", 0, 0, 101, "0:int,int;1:int,int,int;"),
    (1, "object", "int", "get_pixel_color_g", 0, 0, 102, "0:int,int;1:int,int,int;"),
    (1, "object", "int", "get_pixel_color_b", 0, 0, 103, "0:int,int;1:int,int,int;"),
    (1, "object", "int", "get_pixel_color_a", 0, 0, 100, "0:int,int;1:int,int,int;"),
    (1, "object", "str", "get_file_name", 0, 0, 62, "0:;"),
    (1, "object", "void", "set_string", 0, 0, 99, "0:str;"),
    (1, "object", "str", "get_string", 0, 0, 135, "0:;"),
    (
        1,
        "object",
        "void",
        "set_string_param",
        0,
        0,
        104,
        "0:int,int,int,int,int,int,int;1:int,int,int,int,int,int,int,int;",
    ),
    (1, "object", "void", "set_number", 0, 0, 133, "0:int;"),
    (1, "object", "int", "get_number", 0, 0, 136, "0:;"),
    (1, "object", "void", "set_number_param", 0, 0, 134, "0:int,int,int,int,int,int;"),
    (
        1,
        "object",
        "void",
        "set_weather_param_type_a",
        0,
        0,
        130,
        "0:;-1:0=cnt=int,1=pat_mode=int,2=pat_no_1=int,3=pat_no_2=int,4=pat_time=int,5=move_time_x=int,6=move_time_y=int,7=sin_time_x=int,8=sin_power_x=int,9=sin_time_y=int,10=sin_power_y=int,11=real_time=int,12=scale_x=int,13=scale_y=int,14=active_time=int;",
    ),
    (
        1,
        "object",
        "void",
        "set_weather_param_type_b",
        0,
        0,
        131,
        "0:;-1:0=cnt=int,1=pat_mode=int,2=pat_no_1=int,3=pat_no_2=int,4=pat_time=int,5=move_time=int,7=sin_time_x=int,8=sin_power_x=int,9=sin_time_y=int,10=sin_power_y=int,11=center_x=int,12=center_y=int,13=appear_range=int,14=zoom_min=int,15=zoom_max=int,16=center_rotate=int,17=real_time=int;",
    ),
    (1, "object", "void", "pause_movie", 0, 0, 125, "0:;"),
    (1, "object", "void", "resume_movie", 0, 0, 126, "0:;"),
    (1, "object", "void", "seek_movie", 0, 0, 137, "0:int;"),
    (1, "object", "int", "get_movie_seek_time", 0, 0, 138, "0:;"),
    (1, "object", "int", "check_movie", 0, 0, 127, "0:;"),
    (1, "object", "void", "wait_movie", 0, 0, 128, "0:;"),
    (1, "object", "int", "wait_movie_key", 0, 0, 142, "0:;"),
    (1, "object", "void", "end_movie_loop", 0, 0, 171, "0:;"),
    (1, "object", "void", "set_movie_auto_free", 0, 0, 172, "0:int;"),
    (1, "object", "void", "clear_button", 0, 0, 61, "0:;"),
    (1, "object", "void", "set_button", 0, 0, 42, "0:int;1:int,int;2:int,int,int,int;"),
    (1, "object", "void", "set_button_group", 0, 0, 164, "0:int;1:group;"),
    (1, "object", "int", "get_button_no", 0, 0, 188, "0:;"),
    (1, "object", "int", "get_button_group_no", 0, 0, 189, "0:;"),
    (1, "object", "int", "get_button_action_no", 0, 0, 190, "0:;"),
    (1, "object", "int", "get_button_se_no", 0, 0, 191, "0:;"),
    (1, "object", "void", "set_button_state_normal", 0, 0, 95, "0:;"),
    (1, "object", "void", "set_button_state_select", 0, 0, 96, "0:;"),
    (1, "object", "void", "set_button_state_disable", 0, 0, 97, "0:;"),
    (1, "object", "int", "get_button_state", 0, 0, 118, "0:;"),
    (1, "object", "int", "get_button_hit_state", 0, 0, 123, "0:;"),
    (1, "object", "int", "get_button_real_state", 0, 0, 124, "0:;"),
    (1, "object", "void", "set_button_pushkeep", 0, 0, 98, "0:int;"),
    (1, "object", "int", "get_button_pushkeep", 0, 0, 119, "0:;"),
    (1, "object", "void", "set_button_alpha_test", 0, 0, 175, "0:int;"),
    (1, "object", "int", "get_button_alpha_test", 0, 0, 176, "0:;"),
    (1, "object", "void", "clear_button_call", 0, 0, 60, "0:;"),
    (1, "object", "void", "set_button_call", 0, 0, 26, "0:str;"),
    (1, "object", "void", "load_gan", 1, 0, 0, "0:str;"),
    (1, "object", "void", "start_gan", 1, 0, 1, "0:int,int;1:int,int,int;"),
    (1, "object", "void", "add_hints", 0, 0, 162, "0:;-1:0=no_event=int;"),
    (1, "object", "void", "clear_hints", 0, 0, 163, "0:;"),
    (1, "object", "void", "set_child_sort_type_default", 0, 0, 166, "0:int;"),
    (1, "object", "void", "set_child_sort_type_test", 0, 0, 167, "0:int;"),
    (1, "object", "int", "get_pat_cnt", 0, 0, 169, "0:;"),
    (1, "object", "void", "emote_play_timeline", 0, 0, 178, "0:int,str;1:int,str,int;"),
    (1, "object", "void", "emote_stop_timeline", 0, 0, 179, "0:;1:int;"),
    (1, "object", "int", "emote_check_playing", 0, 0, 181, "0:;"),
    (1, "object", "void", "emote_wait_playing", 0, 0, 182, "0:;"),
    (1, "object", "int", "emote_wait_playing_key", 0, 0, 183, "0:;"),
    (1, "object", "void", "emote_skip", 0, 0, 184, "0:;"),
    (1, "object", "void", "emote_pass", 0, 0, 185, "0:;"),
    (0, "object", "int", "emote_mouth_volume", 0, 0, 187, ""),
    (0, "object", "int", "emote_koe_chara_no", 0, 0, 186, ""),
    (0, "objectlist", "object", "array", 0, 0, 0, ""),
    (1, "objectlist", "void", "resize", 0, 0, 4, "0:int;"),
    (1, "objectlist", "int", "get_size", 0, 0, 3, "0:;"),
    (1, "objectevent", "void", "set_x", 0, 0, 0, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_y", 0, 0, 1, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_z", 0, 0, 2, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_scale_x", 0, 0, 16, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_scale_y", 0, 0, 18, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_scale_z", 0, 0, 19, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_rotate_x", 0, 0, 17, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_rotate_y", 0, 0, 20, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_rotate_z", 0, 0, 21, "0:int,int,int,int;"),
    (1, "objectevent", "void", "set_tr", 0, 0, 9, "0:int,int,int,int;"),
    (1, "objectevent", "void", "loop_x", 0, 0, 3, "0:int,int,int,int;"),
    (1, "objectevent", "void", "loop_y", 0, 0, 4, "0:int,int,int,int;"),
    (1, "objectevent", "void", "loop_z", 0, 0, 5, "0:int,int,int,int;"),
    (1, "objectevent", "void", "loop_tr", 0, 0, 10, "0:int,int,int,int;"),
    (1, "objectevent", "void", "turn_x", 0, 0, 6, "0:int,int,int,int;"),
    (1, "objectevent", "void", "turn_y", 0, 0, 7, "0:int,int,int,int;"),
    (1, "objectevent", "void", "turn_z", 0, 0, 8, "0:int,int,int,int;"),
    (1, "objectevent", "void", "turn_tr", 0, 0, 11, "0:int,int,int,int;"),
    (1, "objectevent", "void", "stop_x", 0, 0, 12, "0:;"),
    (1, "objectevent", "void", "stop_y", 0, 0, 13, "0:;"),
    (1, "objectevent", "void", "stop_z", 0, 0, 14, "0:;"),
    (1, "objectevent", "void", "stop_scale_x", 0, 0, 34, "0:;"),
    (1, "objectevent", "void", "stop_scale_y", 0, 0, 35, "0:;"),
    (1, "objectevent", "void", "stop_scale_z", 0, 0, 36, "0:;"),
    (1, "objectevent", "void", "stop_rotate_x", 0, 0, 37, "0:;"),
    (1, "objectevent", "void", "stop_rotate_y", 0, 0, 38, "0:;"),
    (1, "objectevent", "void", "stop_rotate_z", 0, 0, 39, "0:;"),
    (1, "objectevent", "void", "stop_tr", 0, 0, 15, "0:;"),
    (1, "objectevent", "void", "stop_all", 0, 0, 22, "0:;"),
    (1, "objectevent", "void", "wait_x", 0, 0, 23, "0:;"),
    (1, "objectevent", "void", "wait_y", 0, 0, 24, "0:;"),
    (1, "objectevent", "void", "wait_z", 0, 0, 25, "0:;"),
    (1, "objectevent", "void", "wait_scale_x", 0, 0, 26, "0:;"),
    (1, "objectevent", "void", "wait_scale_y", 0, 0, 27, "0:;"),
    (1, "objectevent", "void", "wait_scale_z", 0, 0, 28, "0:;"),
    (1, "objectevent", "void", "wait_rotate_x", 0, 0, 29, "0:;"),
    (1, "objectevent", "void", "wait_rotate_y", 0, 0, 30, "0:;"),
    (1, "objectevent", "void", "wait_rotate_z", 0, 0, 31, "0:;"),
    (1, "objectevent", "void", "wait_tr", 0, 0, 33, "0:;"),
    (1, "objectevent", "void", "wait_all", 0, 0, 32, "0:;"),
    (0, "objecteventlist", "objectevent", "array", 0, 0, 0, ""),
    (1, "mwnd", "void", "set_waku", 0, 0, 0, "0:;1:int;2:int,int;"),
    (1, "mwnd", "void", "open", 0, 0, 1, "0:;"),
    (1, "mwnd", "void", "open_wait", 0, 0, 15, "0:;"),
    (1, "mwnd", "void", "open_nowait", 0, 0, 16, "0:;"),
    (1, "mwnd", "void", "close", 0, 0, 2, "0:;"),
    (1, "mwnd", "void", "close_wait", 0, 0, 13, "0:;"),
    (1, "mwnd", "void", "close_nowait", 0, 0, 14, "0:;"),
    (1, "mwnd", "int", "check_open", 0, 0, 65, "0:;"),
    (1, "mwnd", "void", "end_close", 0, 0, 64, "0:;"),
    (1, "mwnd", "void", "msg_block", 0, 0, 49, "0:;"),
    (1, "mwnd", "void", "msg_pp_block", 0, 0, 59, "0:;"),
    (1, "mwnd", "void", "clear", 0, 0, 3, "0:;"),
    (1, "mwnd", "void", "___novel_clear", 0, 0, 55, "0:;"),
    (1, "mwnd", "void", "set_namae", 0, 0, 85, "0:str;"),
    (1, "mwnd", "void", "namae", 0, 0, 62, "0:str;"),
    (1, "mwnd", "void", "___over_flow_namae", 0, 0, 63, "0:str;"),
    (1, "mwnd", "void", "print", 0, 0, 4, "0:int;1:str;"),
    (1, "mwnd", "void", "___over_flow_print", 0, 0, 57, "0:int;1:str;"),
    (1, "mwnd", "void", "ruby", 0, 0, 12, "0:;1:int;"),
    (1, "mwnd", "void", "wait_msg", 0, 0, 18, "0:;"),
    (1, "mwnd", "void", "pp", 0, 0, 19, "0:;"),
    (1, "mwnd", "void", "r", 0, 0, 20, "0:;"),
    (1, "mwnd", "void", "page", 0, 0, 54, "0:;"),
    (1, "mwnd", "int", "sel", 0, 0, 5, "0:str,__args;"),
    (1, "mwnd", "int", "sel_cancel", 0, 0, 51, "0:str,__args;"),
    (1, "mwnd", "int", "selmsg", 0, 0, 50, "0:str,__args;"),
    (1, "mwnd", "int", "selmsg_cancel", 0, 0, 52, "0:str,__args;"),
    (1, "mwnd", "void", "nl", 0, 0, 6, "0:;"),
    (1, "mwnd", "void", "nli", 0, 0, 17, "0:;"),
    (1, "mwnd", "void", "indent", 0, 0, 56, "0:;"),
    (1, "mwnd", "void", "clear_indent", 0, 0, 28, "0:;"),
    (1, "mwnd", "void", "size", 0, 0, 7, "0:;1:int;2:int,int;"),
    (1, "mwnd", "void", "rep_pos", 0, 0, 84, "0:;1:int,int;"),
    (1, "mwnd", "void", "color", 0, 0, 8, "0:;1:int;"),
    (1, "mwnd", "void", "multi_msg", 0, 0, 31, "0:;"),
    (1, "mwnd", "void", "next_msg", 0, 0, 29, "0:;"),
    (1, "mwnd", "void", "start_slide_msg", 0, 0, 58, "0:int;"),
    (1, "mwnd", "void", "___slide_msg", 0, 0, 61, "0:;"),
    (1, "mwnd", "void", "end_slide_msg", 0, 0, 60, "0:;"),
    (1, "mwnd", "void", "msgbtn", 0, 0, 86, "0:;1:int;2:int,int;3:int,int,int,int;"),
    (1, "mwnd", "void", "koe", 0, 0, 9, "0:int;1:int,int;"),
    (1, "mwnd", "void", "koe_play_wait", 0, 0, 26, "0:int;1:int,int;"),
    (1, "mwnd", "int", "koe_play_wait_key", 0, 0, 27, "0:int;1:int,int;"),
    (1, "mwnd", "void", "exkoe", 0, 0, 23, "0:int;1:int,int;"),
    (1, "mwnd", "void", "exkoe_play_wait", 0, 0, 24, "0:int;1:int,int;"),
    (1, "mwnd", "int", "exkoe_play_wait_key", 0, 0, 25, "0:int;1:int,int;"),
    (1, "mwnd", "void", "clear_face", 0, 0, 22, "0:;"),
    (1, "mwnd", "void", "set_face", 0, 0, 21, "0:str;1:int,str;-1:0=tonecurve_no=int;"),
    (0, "mwnd", "int", "world", 0, 0, 11, ""),
    (0, "mwnd", "int", "layer", 0, 0, 10, ""),
    (0, "mwnd", "objectlist", "object", 0, 0, 30, ""),
    (0, "mwnd", "objectlist", "button", 0, 0, 32, ""),
    (0, "mwnd", "objectlist", "face", 0, 0, 53, ""),
    (1, "mwnd", "void", "init_window_pos", 0, 0, 66, "0:;"),
    (1, "mwnd", "void", "init_window_size", 0, 0, 67, "0:;"),
    (1, "mwnd", "void", "init_window_moji_cnt", 0, 0, 74, "0:;"),
    (1, "mwnd", "void", "init_waku_file", 0, 0, 79, "0:;"),
    (1, "mwnd", "void", "init_filter_file", 0, 0, 82, "0:;"),
    (1, "mwnd", "void", "init_open_anime_type", 0, 0, 41, "0:;"),
    (1, "mwnd", "void", "init_open_anime_time", 0, 0, 42, "0:;"),
    (1, "mwnd", "void", "init_close_anime_type", 0, 0, 43, "0:;"),
    (1, "mwnd", "void", "init_close_anime_time", 0, 0, 44, "0:;"),
    (1, "mwnd", "void", "set_window_pos", 0, 0, 68, "0:int,int;"),
    (1, "mwnd", "void", "set_window_size", 0, 0, 69, "0:int,int;"),
    (1, "mwnd", "void", "set_window_moji_cnt", 0, 0, 75, "0:int,int;"),
    (1, "mwnd", "void", "set_waku_file", 0, 0, 78, "0:str;"),
    (1, "mwnd", "void", "set_filter_file", 0, 0, 81, "0:str;"),
    (1, "mwnd", "void", "set_open_anime_type", 0, 0, 37, "0:int;"),
    (1, "mwnd", "void", "set_open_anime_time", 0, 0, 34, "0:int;"),
    (1, "mwnd", "void", "set_close_anime_type", 0, 0, 45, "0:int;"),
    (1, "mwnd", "void", "set_close_anime_time", 0, 0, 35, "0:int;"),
    (1, "mwnd", "int", "get_window_pos_x", 0, 0, 70, "0:;"),
    (1, "mwnd", "int", "get_window_pos_y", 0, 0, 71, "0:;"),
    (1, "mwnd", "int", "get_window_size_x", 0, 0, 72, "0:;"),
    (1, "mwnd", "int", "get_window_size_y", 0, 0, 73, "0:;"),
    (1, "mwnd", "int", "get_window_moji_cnt_x", 0, 0, 77, "0:;"),
    (1, "mwnd", "int", "get_window_moji_cnt_y", 0, 0, 76, "0:;"),
    (1, "mwnd", "str", "get_waku_file", 0, 0, 80, "0:;"),
    (1, "mwnd", "str", "get_filter_file", 0, 0, 83, "0:;"),
    (1, "mwnd", "int", "get_open_anime_type", 0, 0, 48, "0:;"),
    (1, "mwnd", "int", "get_open_anime_time", 0, 0, 47, "0:;"),
    (1, "mwnd", "int", "get_close_anime_type", 0, 0, 38, "0:;"),
    (1, "mwnd", "int", "get_close_anime_time", 0, 0, 46, "0:;"),
    (1, "mwnd", "int", "get_default_open_anime_type", 0, 0, 36, "0:;"),
    (1, "mwnd", "int", "get_default_open_anime_time", 0, 0, 33, "0:;"),
    (1, "mwnd", "int", "get_default_close_anime_type", 0, 0, 40, "0:;"),
    (1, "mwnd", "int", "get_default_close_anime_time", 0, 0, 39, "0:;"),
    (0, "mwndlist", "mwnd", "array", 0, 0, 0, ""),
    (1, "mwndlist", "void", "close", 0, 0, 1, "0:;"),
    (1, "mwndlist", "void", "close_wait", 0, 0, 2, "0:;"),
    (1, "mwndlist", "void", "close_nowait", 0, 0, 3, "0:;"),
    (1, "group", "int", "sel", 0, 0, 0, "0:;"),
    (1, "group", "int", "sel_cancel", 0, 0, 1, "0:;1:int;"),
    (1, "group", "void", "init", 0, 0, 4, "0:;"),
    (1, "group", "void", "start", 0, 0, 2, "0:;"),
    (1, "group", "void", "start_cancel", 0, 0, 10, "0:;1:int;"),
    (1, "group", "void", "end", 0, 0, 5, "0:;"),
    (1, "group", "int", "get_hit_no", 0, 0, 6, "0:;"),
    (1, "group", "int", "get_pushed_no", 0, 0, 7, "0:;"),
    (1, "group", "int", "get_decided_no", 0, 0, 3, "0:;"),
    (1, "group", "int", "on_hit_no", 0, 0, 9, "0:;"),
    (1, "group", "int", "on_pushed_no", 0, 0, 11, "0:;"),
    (1, "group", "int", "on_decided_no", 0, 0, 12, "0:;"),
    (1, "group", "int", "get_result", 0, 0, 15, "0:;"),
    (1, "group", "int", "get_result_button_no", 0, 0, 16, "0:;"),
    (0, "group", "int", "order", 0, 0, 8, ""),
    (0, "group", "int", "layer", 0, 0, 13, ""),
    (0, "group", "int", "cancel_priority", 0, 0, 14, ""),
    (0, "grouplist", "group", "array", 0, 0, 0, ""),
    (1, "grouplist", "void", "alloc", 0, 0, 1, "0:int;"),
    (1, "grouplist", "void", "free", 0, 0, 2, "0:;"),
    (0, "btnselitem", "objectlist", "object", 0, 0, 0, ""),
    (0, "btnselitemlist", "btnselitem", "array", 0, 0, 0, ""),
    (1, "btnselitemlist", "void", "alloc", 0, 0, 1, "0:int;"),
    (1, "btnselitemlist", "void", "free", 0, 0, 2, "0:;"),
    (1, "screen", "void", "init", 0, 0, 1, "0:;"),
    (0, "screen", "int", "x", 0, 0, 10, ""),
    (0, "screen", "int", "y", 0, 0, 26, ""),
    (0, "screen", "int", "z", 0, 0, 27, ""),
    (0, "screen", "int", "mono", 0, 0, 0, ""),
    (0, "screen", "int", "reverse", 0, 0, 2, ""),
    (0, "screen", "int", "bright", 0, 0, 3, ""),
    (0, "screen", "int", "dark", 0, 0, 4, ""),
    (0, "screen", "int", "color_r", 0, 0, 5, ""),
    (0, "screen", "int", "color_g", 0, 0, 6, ""),
    (0, "screen", "int", "color_b", 0, 0, 7, ""),
    (0, "screen", "int", "color_rate", 0, 0, 8, ""),
    (0, "screen", "int", "color_add_r", 0, 0, 19, ""),
    (0, "screen", "int", "color_add_g", 0, 0, 20, ""),
    (0, "screen", "int", "color_add_b", 0, 0, 21, ""),
    (0, "screen", "intevent", "x_eve", 0, 0, 28, ""),
    (0, "screen", "intevent", "y_eve", 0, 0, 29, ""),
    (0, "screen", "intevent", "z_eve", 0, 0, 30, ""),
    (0, "screen", "intevent", "mono_eve", 0, 0, 11, ""),
    (0, "screen", "intevent", "reverse_eve", 0, 0, 12, ""),
    (0, "screen", "intevent", "bright_eve", 0, 0, 13, ""),
    (0, "screen", "intevent", "dark_eve", 0, 0, 14, ""),
    (0, "screen", "intevent", "color_r_eve", 0, 0, 15, ""),
    (0, "screen", "intevent", "color_g_eve", 0, 0, 16, ""),
    (0, "screen", "intevent", "color_b_eve", 0, 0, 17, ""),
    (0, "screen", "intevent", "color_rate_eve", 0, 0, 18, ""),
    (0, "screen", "intevent", "color_add_r_eve", 0, 0, 22, ""),
    (0, "screen", "intevent", "color_add_g_eve", 0, 0, 23, ""),
    (0, "screen", "intevent", "color_add_b_eve", 0, 0, 24, ""),
    (0, "screen", "effectlist", "effect", 0, 0, 31, ""),
    (1, "screen", "void", "shake", 0, 0, 9, "0:int;"),
    (0, "screen", "quakelist", "quake", 0, 0, 25, ""),
    (
        1,
        "quake",
        "void",
        "start",
        0,
        0,
        0,
        "0:int,int,int,list;1:int,int,int,int,list;2:int,int,int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_wait",
        0,
        0,
        1,
        "0:int,int,int,list;1:int,int,int,int,list;2:int,int,int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_wait_key",
        0,
        0,
        2,
        "0:int,int,int,list;1:int,int,int,int,list;2:int,int,int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_nowait",
        0,
        0,
        3,
        "0:int,int,int,list;1:int,int,int,int,list;2:int,int,int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_all",
        0,
        0,
        4,
        "0:int,int,int,list;1:int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_all_wait",
        0,
        0,
        5,
        "0:int,int,int,list;1:int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_all_wait_key",
        0,
        0,
        6,
        "0:int,int,int,list;1:int,int,int,int,list;",
    ),
    (
        1,
        "quake",
        "void",
        "start_all_nowait",
        0,
        0,
        7,
        "0:int,int,int,list;1:int,int,int,int,list;",
    ),
    (1, "quake", "void", "end", 0, 0, 8, "0:;1:int;"),
    (1, "quake", "void", "wait", 0, 0, 10, "0:;"),
    (1, "quake", "void", "wait_key", 0, 0, 11, "0:;"),
    (1, "quake", "int", "check", 0, 0, 9, "0:;"),
    (0, "quakelist", "quake", "array", 0, 0, 0, ""),
    (1, "editbox", "void", "create", 0, 0, 0, "0:int,int,int,int,int;"),
    (1, "editbox", "void", "destroy", 0, 0, 1, "0:;"),
    (1, "editbox", "void", "set_text", 0, 0, 2, "0:str;"),
    (1, "editbox", "str", "get_text", 0, 0, 3, "0:;"),
    (1, "editbox", "void", "set_focus", 0, 0, 6, "0:;"),
    (1, "editbox", "int", "check_decided", 0, 0, 4, "0:;"),
    (1, "editbox", "int", "check_canceled", 0, 0, 5, "0:;"),
    (1, "editbox", "void", "clear_input", 0, 0, 7, "0:;"),
    (0, "editboxlist", "editbox", "array", 0, 0, 0, ""),
    (1, "editboxlist", "void", "clear_input", 0, 0, 1, "0:;"),
    (1, "effect", "void", "init", 0, 0, 30, "0:;"),
    (0, "effect", "int", "wipe_copy", 0, 0, 31, ""),
    (0, "effect", "int", "wipe_erase", 0, 0, 32, ""),
    (0, "effect", "int", "x", 0, 0, 0, ""),
    (0, "effect", "int", "y", 0, 0, 1, ""),
    (0, "effect", "int", "z", 0, 0, 2, ""),
    (0, "effect", "int", "mono", 0, 0, 3, ""),
    (0, "effect", "int", "reverse", 0, 0, 4, ""),
    (0, "effect", "int", "bright", 0, 0, 5, ""),
    (0, "effect", "int", "dark", 0, 0, 6, ""),
    (0, "effect", "int", "color_r", 0, 0, 7, ""),
    (0, "effect", "int", "color_g", 0, 0, 8, ""),
    (0, "effect", "int", "color_b", 0, 0, 9, ""),
    (0, "effect", "int", "color_rate", 0, 0, 10, ""),
    (0, "effect", "int", "color_add_r", 0, 0, 11, ""),
    (0, "effect", "int", "color_add_g", 0, 0, 12, ""),
    (0, "effect", "int", "color_add_b", 0, 0, 13, ""),
    (0, "effect", "intevent", "x_eve", 0, 0, 14, ""),
    (0, "effect", "intevent", "y_eve", 0, 0, 15, ""),
    (0, "effect", "intevent", "z_eve", 0, 0, 16, ""),
    (0, "effect", "intevent", "mono_eve", 0, 0, 17, ""),
    (0, "effect", "intevent", "reverse_eve", 0, 0, 18, ""),
    (0, "effect", "intevent", "bright_eve", 0, 0, 19, ""),
    (0, "effect", "intevent", "dark_eve", 0, 0, 20, ""),
    (0, "effect", "intevent", "color_r_eve", 0, 0, 21, ""),
    (0, "effect", "intevent", "color_g_eve", 0, 0, 22, ""),
    (0, "effect", "intevent", "color_b_eve", 0, 0, 23, ""),
    (0, "effect", "intevent", "color_rate_eve", 0, 0, 24, ""),
    (0, "effect", "intevent", "color_add_r_eve", 0, 0, 25, ""),
    (0, "effect", "intevent", "color_add_g_eve", 0, 0, 26, ""),
    (0, "effect", "intevent", "color_add_b_eve", 0, 0, 27, ""),
    (0, "effect", "int", "begin_order", 0, 0, 28, ""),
    (0, "effect", "int", "end_order", 0, 0, 29, ""),
    (0, "effect", "int", "begin_layer", 0, 0, 33, ""),
    (0, "effect", "int", "end_layer", 0, 0, 34, ""),
    (0, "effectlist", "effect", "array", 0, 0, 0, ""),
    (1, "effectlist", "void", "resize", 0, 0, 1, "0:int;"),
    (1, "effectlist", "int", "get_size", 0, 0, 2, "0:;"),
    (1, "msgbk", "void", "insert_img", 0, 0, 0, "0:str;"),
    (
        1,
        "msgbk",
        "void",
        "insert_msg",
        0,
        0,
        1,
        "0:str;-1:0=debug_scene=str,1=debug_line=int;",
    ),
    (
        1,
        "msgbk",
        "void",
        "add_msg",
        0,
        0,
        3,
        "0:str;-1:0=debug_scene=str,1=debug_line=int;",
    ),
    (
        1,
        "msgbk",
        "void",
        "add_koe",
        0,
        0,
        4,
        "0:int;1:int,int;-1:0=debug_scene=str,1=debug_line=int;",
    ),
    (
        1,
        "msgbk",
        "void",
        "add_namae",
        0,
        0,
        5,
        "0:str;-1:0=debug_scene=str,1=debug_line=int;",
    ),
    (1, "msgbk", "void", "go_next_msg", 0, 0, 2, "0:;"),
    (
        1,
        "bgm",
        "void",
        "play",
        0,
        0,
        0,
        "0:str;1:str,int;2:str,int,int;3:;-1:0=name=str,1=loop=int,2=wait=int,3=start_pos=int,4=fade_in_time=int,5=fade_out_time=int,6=delay=int;",
    ),
    (1, "bgm", "void", "play_oneshot", 0, 0, 1, "0:str;1:str,int;2:str,int,int;"),
    (1, "bgm", "void", "play_wait", 0, 0, 2, "0:str;1:str,int;2:str,int,int;"),
    (
        1,
        "bgm",
        "void",
        "ready",
        0,
        0,
        16,
        "0:str;2:str,int;3:;-1:0=name=str,1=loop=int,3=start_pos=int,5=fade_out_time=int;",
    ),
    (1, "bgm", "void", "ready_oneshot", 0, 0, 17, "0:str;2:str,int;"),
    (1, "bgm", "void", "wait", 0, 0, 3, "0:;"),
    (1, "bgm", "int", "wait_key", 0, 0, 14, "0:;"),
    (1, "bgm", "void", "stop", 0, 0, 4, "0:;1:int;"),
    (1, "bgm", "void", "pause", 0, 0, 10, "0:;1:int;"),
    (1, "bgm", "void", "resume", 0, 0, 11, "0:;1:int;-1:0=delay=int;"),
    (1, "bgm", "void", "resume_wait", 0, 0, 12, "0:;1:int;"),
    (1, "bgm", "void", "wait_fade", 0, 0, 5, "0:;"),
    (1, "bgm", "int", "wait_fade_key", 0, 0, 15, "0:;"),
    (1, "bgm", "int", "check", 0, 0, 18, "0:;"),
    (1, "bgm", "void", "set_volume", 0, 0, 6, "0:int;1:int,int;"),
    (1, "bgm", "void", "set_volume_max", 0, 0, 7, "0:;1:int;"),
    (1, "bgm", "void", "set_volume_min", 0, 0, 8, "0:;1:int;"),
    (1, "bgm", "str", "get_regist_name", 0, 0, 19, "0:;"),
    (1, "bgm", "int", "get_volume", 0, 0, 9, "0:;"),
    (1, "bgm", "int", "get_play_pos", 0, 0, 13, "0:;"),
    (1, "pcm", "void", "play", 0, 0, 0, "0:str;"),
    (1, "pcm", "void", "stop", 0, 0, 1, "0:;"),
    (
        1,
        "pcmch",
        "void",
        "play",
        0,
        0,
        0,
        "0:str;1:str,int;2:;-1:0=loop=int,1=wait=int,2=fade=int,3=volume_type=int,4=bgm_fade_target=int,5=bgm_fade2_target=int,6=chara_no=int,7=file_name=str,8=koe_no=int,9=se_no=int,10=bgm_name=str,11=bgm_fade_source=int,12=random=int;",
    ),
    (1, "pcmch", "void", "play_loop", 0, 0, 2, "0:str;1:str,int;"),
    (1, "pcmch", "void", "play_wait", 0, 0, 1, "0:str;1:str,int;"),
    (
        1,
        "pcmch",
        "void",
        "ready",
        0,
        0,
        11,
        "0:str;1:;-1:0=loop=int,3=volume_type=int,4=bgm_fade_target=int,5=bgm_fade2_target=int,6=chara_no=int,7=file_name=str,8=koe_no=int,9=se_no=int,10=bgm_name=str,11=bgm_fade_source=int,12=random=int;",
    ),
    (1, "pcmch", "void", "ready_loop", 0, 0, 16, "0:str;"),
    (1, "pcmch", "void", "stop", 0, 0, 5, "0:;1:int;"),
    (1, "pcmch", "void", "pause", 0, 0, 10, "0:;1:int;"),
    (1, "pcmch", "void", "resume", 0, 0, 9, "0:;1:int;-1:0=delay=int;"),
    (1, "pcmch", "void", "resume_wait", 0, 0, 17, "0:;1:int;"),
    (1, "pcmch", "void", "wait", 0, 0, 3, "0:;"),
    (1, "pcmch", "int", "wait_key", 0, 0, 6, "0:;"),
    (1, "pcmch", "void", "wait_fade", 0, 0, 8, "0:;"),
    (1, "pcmch", "int", "wait_fade_key", 0, 0, 7, "0:;"),
    (1, "pcmch", "int", "check", 0, 0, 4, "0:;"),
    (1, "pcmch", "int", "get_volume", 0, 0, 12, "0:;"),
    (1, "pcmch", "void", "set_volume", 0, 0, 13, "0:int;1:int,int;"),
    (1, "pcmch", "void", "set_volume_max", 0, 0, 14, "0:;1:int;"),
    (1, "pcmch", "void", "set_volume_min", 0, 0, 15, "0:;1:int;"),
    (0, "pcmchlist", "pcmch", "array", 0, 0, 0, ""),
    (1, "pcmchlist", "void", "stop_all", 0, 0, 1, "0:;"),
    (1, "se", "void", "play", 0, 0, 0, "0:int;"),
    (1, "se", "void", "play_by_file_name", 0, 0, 5, "0:str;"),
    (1, "se", "void", "play_by_koe_no", 0, 0, 6, "0:int;"),
    (1, "se", "void", "play_by_se_no", 0, 0, 9, "0:int;"),
    (1, "se", "void", "stop", 0, 0, 7, "0:;1:int;"),
    (1, "se", "void", "wait", 0, 0, 8, "0:;"),
    (1, "se", "void", "wait_key", 0, 0, 10, "0:;"),
    (1, "se", "int", "check", 0, 0, 11, "0:;"),
    (1, "se", "void", "set_volume", 0, 0, 1, "0:int;1:int,int;"),
    (1, "se", "void", "set_volume_max", 0, 0, 2, "0:;1:int;"),
    (1, "se", "void", "set_volume_min", 0, 0, 3, "0:;1:int;"),
    (1, "se", "int", "get_volume", 0, 0, 4, "0:;"),
    (1, "mov", "void", "play", 0, 0, 0, "0:str;1:str,int,int,int,int;"),
    (1, "mov", "void", "play_wait", 0, 0, 2, "0:str;1:str,int,int,int,int;"),
    (1, "mov", "int", "play_wait_key", 0, 0, 3, "0:str;1:str,int,int,int,int;"),
    (1, "mov", "void", "stop", 0, 0, 1, "0:;"),
    (
        1,
        "pcmevent",
        "void",
        "start_oneshot",
        0,
        0,
        0,
        "0:list,__args;1:int,list,__args;-1:3=volume_type=int,4=bgm_fade_target=int,5=bgm_fade2_target=int,6=chara_no=int,7=file_name=str,8=koe_no=int,9=se_no=int,10=bgm_name=str,11=wait_type=int,12=bgm_fade_source=int;",
    ),
    (
        1,
        "pcmevent",
        "void",
        "start_loop",
        0,
        0,
        1,
        "0:list,__args;1:int,list,__args;-1:3=volume_type=int,4=bgm_fade_target=int,5=bgm_fade2_target=int,6=chara_no=int,7=file_name=str,8=koe_no=int,9=se_no=int,10=bgm_name=str,11=wait_type=int,12=bgm_fade_source=int;",
    ),
    (
        1,
        "pcmevent",
        "void",
        "start_random",
        0,
        0,
        2,
        "0:list,__args;1:int,list,__args;-1:3=volume_type=int,4=bgm_fade_target=int,5=bgm_fade2_target=int,6=chara_no=int,7=file_name=str,8=koe_no=int,9=se_no=int,10=bgm_name=str,11=wait_type=int,12=bgm_fade_source=int;",
    ),
    (1, "pcmevent", "void", "stop", 0, 0, 3, "0:int;"),
    (1, "pcmevent", "void", "wait", 0, 0, 4, "0:;"),
    (1, "pcmevent", "int", "wait_key", 0, 0, 6, "0:;"),
    (1, "pcmevent", "int", "check", 0, 0, 5, "0:;"),
    (0, "pcmeventlist", "pcmevent", "array", 0, 0, 0, ""),
    (1, "mouse", "void", "clear", 0, 0, 4, "0:;"),
    (1, "mouse", "void", "next", 0, 0, 8, "0:;"),
    (1, "mouse", "int", "pos_x", 0, 0, 0, "0:;"),
    (1, "mouse", "int", "pos_y", 0, 0, 1, "0:;"),
    (1, "mouse", "int", "get_pos_x", 0, 0, 2, "0:;"),
    (1, "mouse", "int", "get_pos_y", 0, 0, 3, "0:;"),
    (1, "mouse", "void", "get_pos", 0, 0, 9, "0:intref,intref;"),
    (1, "mouse", "void", "set_pos", 0, 0, 10, "0:int,int;"),
    (1, "mouse", "int", "wheel", 0, 0, 5, "0:;"),
    (0, "mouse", "key", "left", 0, 0, 7, ""),
    (0, "mouse", "key", "right", 0, 0, 6, ""),
    (0, "keyboard", "keylist", "key", 0, 0, 0, ""),
    (1, "keyboard", "void", "clear", 0, 0, 1, "0:;"),
    (1, "keyboard", "void", "next", 0, 0, 2, "0:;"),
    (1, "key", "int", "on_down", 0, 0, 1, "0:;"),
    (1, "key", "int", "on_up", 0, 0, 4, "0:;"),
    (1, "key", "int", "on_down_up", 0, 0, 5, "0:;"),
    (1, "key", "int", "is_down", 0, 0, 6, "0:;"),
    (1, "key", "int", "is_up", 0, 0, 7, "0:;"),
    (1, "key", "int", "on_flick", 0, 0, 10, "0:;"),
    (1, "key", "int", "get_flick_pixel", 0, 0, 14, "0:;"),
    (1, "key", "int", "get_flick_angle", 0, 0, 0, "0:;"),
    (1, "key", "int", "get_flick_mm", 0, 0, 15, "0:;"),
    (1, "key", "int", "on_repeat", 0, 0, 16, "0:;"),
    (0, "keylist", "key", "array", 0, 0, 2, ""),
    (1, "keylist", "void", "__wait", 0, 0, 0, "0:;"),
    (1, "keylist", "void", "__wait_force", 0, 0, 1, "0:;"),
    (1, "keylist", "void", "__clear", 0, 0, 3, "0:;"),
    (1, "keylist", "void", "__next", 0, 0, 5, "0:;"),
    (1, "input", "void", "clear", 0, 0, 2, "0:;"),
    (1, "input", "void", "next", 0, 0, 3, "0:;"),
    (1, "input", "void", "wait", 0, 0, 4, "0:;"),
    (1, "input", "void", "wait_force", 0, 0, 5, "0:;"),
    (0, "input", "key", "decide", 0, 0, 0, ""),
    (0, "input", "key", "cancel", 0, 0, 1, ""),
    (0, "input", "key", "up", 0, 0, 6, ""),
    (0, "input", "key", "down", 0, 0, 7, ""),
    (0, "input", "key", "left", 0, 0, 8, ""),
    (0, "input", "key", "right", 0, 0, 9, ""),
    (1, "input", "int", "__get_last_device_type", 0, 0, 10, "0:"),
    (0, "joypad", "keylist", "key", 0, 0, 0, ""),
    (0, "joypad", "joystick", "left_stick", 0, 0, 1, ""),
    (0, "joypad", "joystick", "right_stick", 0, 0, 2, ""),
    (0, "joypad", "joytrigger", "left_trigger", 0, 0, 3, ""),
    (0, "joypad", "joytrigger", "right_trigger", 0, 0, 4, ""),
    (0, "joystick", "int", "get_x", 0, 0, 0, ""),
    (0, "joystick", "int", "get_y", 0, 0, 1, ""),
    (0, "joytrigger", "int", "get_value", 0, 0, 0, ""),
    (1, "syscom", "void", "set_syscom_menu_enable", 0, 0, 6, "0:;"),
    (1, "syscom", "void", "set_syscom_menu_disable", 0, 0, 7, "0:;"),
    (1, "syscom", "void", "set_mwnd_btn_enable", 0, 0, 11, "0:;1:int;"),
    (1, "syscom", "void", "set_mwnd_btn_disable", 0, 0, 12, "0:;1:int;"),
    (1, "syscom", "void", "set_mwnd_btn_touch_enable", 0, 0, 133, "0:;"),
    (1, "syscom", "void", "set_mwnd_btn_touch_disable", 0, 0, 134, "0:;"),
    (1, "syscom", "void", "call_ex", 0, 0, 236, "0:str;1:str,int,__args;"),
    (1, "syscom", "void", "call_syscom_menu", 0, 0, 0, "0:;"),
    (1, "syscom", "void", "call_save_menu", 0, 0, 1, "0:;"),
    (1, "syscom", "void", "call_load_menu", 0, 0, 2, "0:;"),
    (1, "syscom", "void", "call_config_menu", 0, 0, 3, "0:;"),
    (1, "syscom", "void", "call_config_window_mode_menu", 0, 0, 138, "0:;"),
    (1, "syscom", "void", "call_config_volume_menu", 0, 0, 139, "0:;"),
    (1, "syscom", "void", "call_config_bgmfade_menu", 0, 0, 137, "0:;"),
    (1, "syscom", "void", "call_config_koemode_menu", 0, 0, 147, "0:;"),
    (1, "syscom", "void", "call_config_charakoe_menu", 0, 0, 146, "0:;"),
    (1, "syscom", "void", "call_config_jitan_menu", 0, 0, 151, "0:;"),
    (1, "syscom", "void", "call_config_message_speed_menu", 0, 0, 135, "0:;"),
    (1, "syscom", "void", "call_config_auto_mode_menu", 0, 0, 140, "0:;"),
    (1, "syscom", "void", "call_config_font_menu", 0, 0, 142, "0:;"),
    (1, "syscom", "void", "call_config_filter_color_menu", 0, 0, 136, "0:;"),
    (1, "syscom", "void", "call_config_system_menu", 0, 0, 141, "0:;"),
    (1, "syscom", "void", "call_config_movie_menu", 0, 0, 167, "0:;"),
    (1, "syscom", "void", "call_config_joypad_menu", 0, 0, 334, "0:;"),
    (1, "syscom", "void", "init_syscom_flag", 0, 0, 5, "0:;"),
    (1, "syscom", "void", "set_read_skip_onoff_flag", 0, 0, 200, "0:int;"),
    (1, "syscom", "int", "get_read_skip_onoff_flag", 0, 0, 201, "0:;"),
    (1, "syscom", "void", "set_read_skip_enable_flag", 0, 0, 202, "0:int;"),
    (1, "syscom", "int", "get_read_skip_enable_flag", 0, 0, 203, "0:;"),
    (1, "syscom", "void", "set_read_skip_exist_flag", 0, 0, 204, "0:int;"),
    (1, "syscom", "int", "get_read_skip_exist_flag", 0, 0, 205, "0:;"),
    (1, "syscom", "int", "check_read_skip_enable", 0, 0, 206, "0:;"),
    (1, "syscom", "void", "set_auto_skip_onoff_flag", 0, 0, 207, "0:int;"),
    (1, "syscom", "int", "get_auto_skip_onoff_flag", 0, 0, 208, "0:;"),
    (1, "syscom", "void", "set_auto_skip_enable_flag", 0, 0, 209, "0:int;"),
    (1, "syscom", "int", "get_auto_skip_enable_flag", 0, 0, 210, "0:;"),
    (1, "syscom", "void", "set_auto_skip_exist_flag", 0, 0, 211, "0:int;"),
    (1, "syscom", "int", "get_auto_skip_exist_flag", 0, 0, 212, "0:;"),
    (1, "syscom", "int", "check_auto_skip_enable", 0, 0, 213, "0:;"),
    (1, "syscom", "void", "set_auto_mode_onoff_flag", 0, 0, 214, "0:int;"),
    (1, "syscom", "int", "get_auto_mode_onoff_flag", 0, 0, 215, "0:;"),
    (1, "syscom", "void", "set_auto_mode_enable_flag", 0, 0, 216, "0:int;"),
    (1, "syscom", "int", "get_auto_mode_enable_flag", 0, 0, 217, "0:;"),
    (1, "syscom", "void", "set_auto_mode_exist_flag", 0, 0, 218, "0:int;"),
    (1, "syscom", "int", "get_auto_mode_exist_flag", 0, 0, 219, "0:;"),
    (1, "syscom", "int", "check_auto_mode_enable", 0, 0, 220, "0:;"),
    (1, "syscom", "void", "set_hide_mwnd_onoff_flag", 0, 0, 221, "0:int;"),
    (1, "syscom", "int", "get_hide_mwnd_onoff_flag", 0, 0, 222, "0:;"),
    (1, "syscom", "void", "set_hide_mwnd_enable_flag", 0, 0, 223, "0:int;"),
    (1, "syscom", "int", "get_hide_mwnd_enable_flag", 0, 0, 224, "0:;"),
    (1, "syscom", "void", "set_hide_mwnd_exist_flag", 0, 0, 225, "0:int;"),
    (1, "syscom", "int", "get_hide_mwnd_exist_flag", 0, 0, 226, "0:;"),
    (1, "syscom", "int", "check_hide_mwnd_enable", 0, 0, 227, "0:;"),
    (1, "syscom", "void", "open_msg_back", 0, 0, 192, "0:;"),
    (1, "syscom", "void", "close_msg_back", 0, 0, 193, "0:;"),
    (1, "syscom", "void", "set_msg_back_enable_flag", 0, 0, 194, "0:int;"),
    (1, "syscom", "int", "get_msg_back_enable_flag", 0, 0, 195, "0:;"),
    (1, "syscom", "void", "set_msg_back_exist_flag", 0, 0, 196, "0:int;"),
    (1, "syscom", "int", "get_msg_back_exist_flag", 0, 0, 197, "0:;"),
    (1, "syscom", "int", "check_msg_back_enable", 0, 0, 198, "0:;"),
    (1, "syscom", "int", "check_msg_back_open", 0, 0, 329, "0:;"),
    (1, "syscom", "void", "set_local_extra_switch_onoff_flag", 0, 0, 300, "0:int,int;"),
    (1, "syscom", "int", "get_local_extra_switch_onoff_flag", 0, 0, 301, "0:int;"),
    (
        1,
        "syscom",
        "void",
        "set_local_extra_switch_enable_flag",
        0,
        0,
        302,
        "0:int,int;",
    ),
    (1, "syscom", "int", "get_local_extra_switch_enable_flag", 0, 0, 303, "0:int;"),
    (1, "syscom", "void", "set_local_extra_switch_exist_flag", 0, 0, 304, "0:int,int;"),
    (1, "syscom", "int", "get_local_extra_switch_exist_flag", 0, 0, 305, "0:int;"),
    (1, "syscom", "int", "check_local_extra_switch_enable", 0, 0, 306, "0:int;"),
    (1, "syscom", "void", "set_local_extra_mode_value", 0, 0, 23, "0:int,int;"),
    (1, "syscom", "int", "get_local_extra_mode_value", 0, 0, 57, "0:int;"),
    (1, "syscom", "void", "set_local_extra_mode_enable_flag", 0, 0, 58, "0:int,int;"),
    (1, "syscom", "int", "get_local_extra_mode_enable_flag", 0, 0, 59, "0:int;"),
    (1, "syscom", "void", "set_local_extra_mode_exist_flag", 0, 0, 62, "0:int,int;"),
    (1, "syscom", "int", "get_local_extra_mode_exist_flag", 0, 0, 63, "0:int;"),
    (1, "syscom", "int", "check_local_extra_mode_enable", 0, 0, 64, "0:int;"),
    (1, "syscom", "void", "return_to_sel", 0, 0, 228, "0:int,int,int;"),
    (1, "syscom", "void", "set_return_to_sel_enable_flag", 0, 0, 230, "0:int;"),
    (1, "syscom", "int", "get_return_to_sel_enable_flag", 0, 0, 231, "0:;"),
    (1, "syscom", "void", "set_return_to_sel_exist_flag", 0, 0, 232, "0:int;"),
    (1, "syscom", "int", "get_return_to_sel_exist_flag", 0, 0, 233, "0:;"),
    (1, "syscom", "int", "check_return_to_sel_enable", 0, 0, 234, "0:;"),
    (
        1,
        "syscom",
        "void",
        "return_to_menu",
        0,
        0,
        235,
        "0:int,int,int;-1:0=leave_msgbk=int;",
    ),
    (1, "syscom", "void", "set_return_to_menu_enable_flag", 0, 0, 237, "0:int;"),
    (1, "syscom", "int", "get_return_to_menu_enable_flag", 0, 0, 238, "0:;"),
    (1, "syscom", "void", "set_return_to_menu_exist_flag", 0, 0, 239, "0:int;"),
    (1, "syscom", "int", "get_return_to_menu_exist_flag", 0, 0, 240, "0:;"),
    (1, "syscom", "int", "check_return_to_menu_enable", 0, 0, 241, "0:;"),
    (1, "syscom", "void", "end_game", 0, 0, 242, "0:int;1:int,int,int;"),
    (1, "syscom", "void", "set_end_game_enable_flag", 0, 0, 244, "0:int;"),
    (1, "syscom", "int", "get_end_game_enable_flag", 0, 0, 245, "0:;"),
    (1, "syscom", "void", "set_end_game_exist_flag", 0, 0, 246, "0:int;"),
    (1, "syscom", "int", "get_end_game_exist_flag", 0, 0, 247, "0:;"),
    (1, "syscom", "int", "check_end_game_enable", 0, 0, 248, "0:;"),
    (
        1,
        "syscom",
        "void",
        "get_total_play_time",
        0,
        0,
        199,
        "0:intref,intref,intref,intref,intref;",
    ),
    (1, "syscom", "void", "set_total_play_time", 0, 0, 229, "0:int,int,int,int,int;"),
    (1, "syscom", "void", "replay_koe", 0, 0, 288, "0:;"),
    (1, "syscom", "int", "check_replay_koe", 0, 0, 292, "0:;"),
    (1, "syscom", "int", "get_replay_koe_koe_no", 0, 0, 289, "0:;"),
    (1, "syscom", "int", "get_replay_koe_chara_no", 0, 0, 291, "0:;"),
    (1, "syscom", "void", "clear_replay_koe", 0, 0, 293, "0:;"),
    (1, "syscom", "int", "save", 0, 0, 249, "0:int,int,int;"),
    (1, "syscom", "int", "quick_save", 0, 0, 18, "0:int,int,int;"),
    (1, "syscom", "int", "end_save", 0, 0, 271, "0:int,int;"),
    (1, "syscom", "void", "set_save_enable_flag", 0, 0, 251, "0:int;"),
    (1, "syscom", "int", "get_save_enable_flag", 0, 0, 252, "0:;"),
    (1, "syscom", "void", "set_save_exist_flag", 0, 0, 253, "0:int;"),
    (1, "syscom", "int", "get_save_exist_flag", 0, 0, 254, "0:;"),
    (1, "syscom", "int", "check_save_enable", 0, 0, 255, "0:;"),
    (1, "syscom", "void", "load", 0, 0, 256, "0:int,int,int,int;"),
    (1, "syscom", "void", "quick_load", 0, 0, 20, "0:int,int,int,int;"),
    (1, "syscom", "void", "end_load", 0, 0, 269, "0:int,int,int;"),
    (1, "syscom", "void", "set_load_enable_flag", 0, 0, 258, "0:int;"),
    (1, "syscom", "int", "get_load_enable_flag", 0, 0, 259, "0:;"),
    (1, "syscom", "void", "set_load_exist_flag", 0, 0, 260, "0:int;"),
    (1, "syscom", "int", "get_load_exist_flag", 0, 0, 261, "0:;"),
    (1, "syscom", "int", "check_load_enable", 0, 0, 262, "0:;"),
    (1, "syscom", "int", "get_save_cnt", 0, 0, 68, "0:;"),
    (1, "syscom", "int", "get_quick_save_cnt", 0, 0, 168, "0:;"),
    (1, "syscom", "int", "get_save_exist", 0, 0, 69, "0:int;"),
    (1, "syscom", "int", "get_quick_save_exist", 0, 0, 169, "0:int;"),
    (1, "syscom", "int", "get_end_save_exist", 0, 0, 270, "0:;"),
    (1, "syscom", "int", "get_save_new_no", 0, 0, 79, "0:;1:int,int;"),
    (1, "syscom", "int", "get_quick_save_new_no", 0, 0, 170, "0:;1:int,int;"),
    (1, "syscom", "int", "get_save_year", 0, 0, 70, "0:int;"),
    (1, "syscom", "int", "get_quick_save_year", 0, 0, 171, "0:int;"),
    (1, "syscom", "int", "get_save_month", 0, 0, 71, "0:int;"),
    (1, "syscom", "int", "get_quick_save_month", 0, 0, 172, "0:int;"),
    (1, "syscom", "int", "get_save_day", 0, 0, 72, "0:int;"),
    (1, "syscom", "int", "get_quick_save_day", 0, 0, 173, "0:int;"),
    (1, "syscom", "int", "get_save_weekday", 0, 0, 73, "0:int;"),
    (1, "syscom", "int", "get_quick_save_weekday", 0, 0, 174, "0:int;"),
    (1, "syscom", "int", "get_save_hour", 0, 0, 74, "0:int;"),
    (1, "syscom", "int", "get_quick_save_hour", 0, 0, 175, "0:int;"),
    (1, "syscom", "int", "get_save_minute", 0, 0, 75, "0:int;"),
    (1, "syscom", "int", "get_quick_save_minute", 0, 0, 176, "0:int;"),
    (1, "syscom", "int", "get_save_second", 0, 0, 76, "0:int;"),
    (1, "syscom", "int", "get_quick_save_second", 0, 0, 177, "0:int;"),
    (1, "syscom", "int", "get_save_millisecond", 0, 0, 77, "0:int;"),
    (1, "syscom", "int", "get_quick_save_millisecond", 0, 0, 178, "0:int;"),
    (1, "syscom", "str", "get_save_title", 0, 0, 78, "0:int;"),
    (1, "syscom", "str", "get_quick_save_title", 0, 0, 179, "0:int;"),
    (1, "syscom", "str", "get_save_message", 0, 0, 129, "0:int;"),
    (1, "syscom", "str", "get_save_full_message", 0, 0, 324, "0:int;"),
    (1, "syscom", "str", "get_quick_save_message", 0, 0, 130, "0:int;"),
    (1, "syscom", "str", "get_quick_save_full_message", 0, 0, 325, "0:int;"),
    (1, "syscom", "str", "get_save_comment", 0, 0, 131, "0:int;"),
    (1, "syscom", "void", "set_save_comment", 0, 0, 180, "0:int,str;"),
    (1, "syscom", "str", "get_quick_save_comment", 0, 0, 132, "0:int;"),
    (1, "syscom", "void", "set_quick_save_comment", 0, 0, 181, "0:int,str;"),
    (1, "syscom", "void", "get_save_value", 0, 0, 183, "0:int,intlistref,int,int;"),
    (
        1,
        "syscom",
        "void",
        "get_quick_save_value",
        0,
        0,
        184,
        "0:int,intlistref,int,int;",
    ),
    (1, "syscom", "void", "set_save_value", 0, 0, 182, "0:int,intlistref,int,int;"),
    (
        1,
        "syscom",
        "void",
        "set_quick_save_value",
        0,
        0,
        185,
        "0:int,intlistref,int,int;",
    ),
    (1, "syscom", "str", "get_save_append_dir", 0, 0, 320, "0:int;"),
    (1, "syscom", "str", "get_quick_save_append_dir", 0, 0, 322, "0:int;"),
    (1, "syscom", "str", "get_save_append_name", 0, 0, 321, "0:int;"),
    (1, "syscom", "str", "get_quick_save_append_name", 0, 0, 323, "0:int;"),
    (1, "syscom", "int", "copy_save", 0, 0, 67, "0:int,int;"),
    (1, "syscom", "int", "copy_quick_save", 0, 0, 128, "0:int,int;"),
    (1, "syscom", "int", "change_save", 0, 0, 22, "0:int,int;"),
    (1, "syscom", "int", "change_quick_save", 0, 0, 66, "0:int,int;"),
    (1, "syscom", "int", "delete_save", 0, 0, 19, "0:int;"),
    (1, "syscom", "int", "delete_quick_save", 0, 0, 65, "0:int;"),
    (1, "syscom", "int", "inner_save", 0, 0, 272, "0:int;"),
    (1, "syscom", "int", "inner_load", 0, 0, 273, "0:int,int,int,int;"),
    (1, "syscom", "int", "clear_inner_save", 0, 0, 276, "0:int;"),
    (1, "syscom", "int", "copy_inner_save", 0, 0, 274, "0:int,int;"),
    (1, "syscom", "int", "check_inner_save", 0, 0, 275, "0:int;"),
    (1, "syscom", "int", "msg_back_load", 0, 0, 310, "0:int,int,int;"),
    (1, "syscom", "str", "get_current_save_scene_title", 0, 0, 294, "0:;"),
    (1, "syscom", "str", "get_current_save_message", 0, 0, 295, "0:;"),
    (1, "syscom", "void", "set_window_mode", 0, 0, 4, "0:int;"),
    (1, "syscom", "void", "set_window_mode_default", 0, 0, 99, "0:;"),
    (1, "syscom", "int", "get_window_mode", 0, 0, 9, "0:;"),
    (1, "syscom", "void", "set_window_mode_size", 0, 0, 13, "0:int;"),
    (1, "syscom", "void", "set_window_mode_size_default", 0, 0, 100, "0:;"),
    (1, "syscom", "int", "get_window_mode_size", 0, 0, 16, "0:;"),
    (1, "syscom", "int", "check_window_mode_size_enable", 0, 0, 309, "0:int;"),
    (1, "syscom", "void", "set_all_volume", 0, 0, 39, "0:int;"),
    (1, "syscom", "void", "set_all_volume_default", 0, 0, 40, "0:;"),
    (1, "syscom", "int", "get_all_volume", 0, 0, 41, "0:;"),
    (1, "syscom", "void", "set_bgm_volume", 0, 0, 21, "0:int;"),
    (1, "syscom", "void", "set_bgm_volume_default", 0, 0, 24, "0:;"),
    (1, "syscom", "int", "get_bgm_volume", 0, 0, 25, "0:;"),
    (1, "syscom", "void", "set_koe_volume", 0, 0, 26, "0:int;"),
    (1, "syscom", "void", "set_koe_volume_default", 0, 0, 27, "0:;"),
    (1, "syscom", "int", "get_koe_volume", 0, 0, 28, "0:;"),
    (1, "syscom", "void", "set_pcm_volume", 0, 0, 29, "0:int;"),
    (1, "syscom", "void", "set_pcm_volume_default", 0, 0, 30, "0:;"),
    (1, "syscom", "int", "get_pcm_volume", 0, 0, 31, "0:;"),
    (1, "syscom", "void", "set_se_volume", 0, 0, 32, "0:int;"),
    (1, "syscom", "void", "set_se_volume_default", 0, 0, 33, "0:;"),
    (1, "syscom", "int", "get_se_volume", 0, 0, 34, "0:;"),
    (1, "syscom", "void", "set_mov_volume", 0, 0, 263, "0:int;"),
    (1, "syscom", "void", "set_mov_volume_default", 0, 0, 264, "0:;"),
    (1, "syscom", "int", "get_mov_volume", 0, 0, 265, "0:;"),
    (1, "syscom", "void", "set_sound_volume", 0, 0, 277, "0:int,int;"),
    (1, "syscom", "void", "set_sound_volume_default", 0, 0, 278, "0:int;"),
    (1, "syscom", "int", "get_sound_volume", 0, 0, 279, "0:int;"),
    (1, "syscom", "void", "set_bgmfade_volume", 0, 0, 94, "0:int;"),
    (1, "syscom", "void", "set_bgmfade_volume_default", 0, 0, 95, "0:;"),
    (1, "syscom", "int", "get_bgmfade_volume", 0, 0, 96, "0:;"),
    (1, "syscom", "void", "set_all_onoff", 0, 0, 60, "0:int;"),
    (1, "syscom", "void", "set_all_onoff_default", 0, 0, 101, "0:;"),
    (1, "syscom", "int", "get_all_onoff", 0, 0, 61, "0:;"),
    (1, "syscom", "void", "set_bgm_onoff", 0, 0, 35, "0:int;"),
    (1, "syscom", "void", "set_bgm_onoff_default", 0, 0, 102, "0:;"),
    (1, "syscom", "int", "get_bgm_onoff", 0, 0, 42, "0:;"),
    (1, "syscom", "void", "set_koe_onoff", 0, 0, 36, "0:int;"),
    (1, "syscom", "void", "set_koe_onoff_default", 0, 0, 103, "0:;"),
    (1, "syscom", "int", "get_koe_onoff", 0, 0, 43, "0:;"),
    (1, "syscom", "void", "set_pcm_onoff", 0, 0, 37, "0:int;"),
    (1, "syscom", "void", "set_pcm_onoff_default", 0, 0, 104, "0:;"),
    (1, "syscom", "int", "get_pcm_onoff", 0, 0, 44, "0:;"),
    (1, "syscom", "void", "set_se_onoff", 0, 0, 38, "0:int;"),
    (1, "syscom", "void", "set_se_onoff_default", 0, 0, 105, "0:;"),
    (1, "syscom", "int", "get_se_onoff", 0, 0, 45, "0:;"),
    (1, "syscom", "void", "set_mov_onoff", 0, 0, 266, "0:int;"),
    (1, "syscom", "void", "set_mov_onoff_default", 0, 0, 267, "0:;"),
    (1, "syscom", "int", "get_mov_onoff", 0, 0, 268, "0:;"),
    (1, "syscom", "void", "set_sound_onoff", 0, 0, 280, "0:int,int;"),
    (1, "syscom", "void", "set_sound_onoff_default", 0, 0, 281, "0:int;"),
    (1, "syscom", "int", "get_sound_onoff", 0, 0, 282, "0:int;"),
    (1, "syscom", "void", "set_bgmfade_onoff", 0, 0, 97, "0:int;"),
    (1, "syscom", "void", "set_bgmfade_onoff_default", 0, 0, 106, "0:;"),
    (1, "syscom", "int", "get_bgmfade_onoff", 0, 0, 98, "0:;"),
    (1, "syscom", "void", "set_koemode", 0, 0, 148, "0:int;"),
    (1, "syscom", "void", "set_koemode_default", 0, 0, 149, "0:;"),
    (1, "syscom", "int", "get_koemode", 0, 0, 150, "0:;"),
    (1, "syscom", "void", "set_charakoe_onoff", 0, 0, 143, "0:int,int;"),
    (1, "syscom", "void", "set_charakoe_onoff_default", 0, 0, 144, "0:int;"),
    (1, "syscom", "int", "get_charakoe_onoff", 0, 0, 145, "0:int;"),
    (1, "syscom", "void", "set_charakoe_volume", 0, 0, 186, "0:int,int;"),
    (1, "syscom", "void", "set_charakoe_volume_default", 0, 0, 187, "0:int;"),
    (1, "syscom", "int", "get_charakoe_volume", 0, 0, 188, "0:int;"),
    (1, "syscom", "void", "set_jitan_normal_onoff", 0, 0, 153, "0:int;"),
    (1, "syscom", "void", "set_jitan_normal_onoff_default", 0, 0, 154, "0:;"),
    (1, "syscom", "int", "get_jitan_normal_onoff", 0, 0, 155, "0:;"),
    (1, "syscom", "void", "set_jitan_auto_mode_onoff", 0, 0, 156, "0:int;"),
    (1, "syscom", "void", "set_jitan_auto_mode_onoff_default", 0, 0, 157, "0:;"),
    (1, "syscom", "int", "get_jitan_auto_mode_onoff", 0, 0, 158, "0:;"),
    (1, "syscom", "void", "set_jitan_koe_replay_onoff", 0, 0, 159, "0:int;"),
    (1, "syscom", "void", "set_jitan_koe_replay_onoff_default", 0, 0, 160, "0:;"),
    (1, "syscom", "int", "get_jitan_koe_replay_onoff", 0, 0, 161, "0:;"),
    (1, "syscom", "void", "set_jitan_speed", 0, 0, 152, "0:int;"),
    (1, "syscom", "void", "set_jitan_speed_default", 0, 0, 162, "0:;"),
    (1, "syscom", "int", "get_jitan_speed", 0, 0, 163, "0:;"),
    (1, "syscom", "void", "set_message_speed", 0, 0, 46, "0:int;"),
    (1, "syscom", "void", "set_message_speed_default", 0, 0, 47, "0:;"),
    (1, "syscom", "int", "get_message_speed", 0, 0, 48, "0:;"),
    (1, "syscom", "void", "set_message_nowait", 0, 0, 49, "0:int;"),
    (1, "syscom", "void", "set_message_nowait_default", 0, 0, 107, "0:;"),
    (1, "syscom", "int", "get_message_nowait", 0, 0, 50, "0:;"),
    (1, "syscom", "void", "set_auto_mode_moji_wait", 0, 0, 51, "0:int;"),
    (1, "syscom", "void", "set_auto_mode_moji_wait_default", 0, 0, 52, "0:;"),
    (1, "syscom", "int", "get_auto_mode_moji_wait", 0, 0, 53, "0:;"),
    (1, "syscom", "void", "set_auto_mode_min_wait", 0, 0, 54, "0:int;"),
    (1, "syscom", "void", "set_auto_mode_min_wait_default", 0, 0, 55, "0:;"),
    (1, "syscom", "int", "get_auto_mode_min_wait", 0, 0, 56, "0:;"),
    (1, "syscom", "void", "set_mouse_cursor_hide_onoff", 0, 0, 311, "0:int;"),
    (1, "syscom", "void", "set_mouse_cursor_hide_onoff_default", 0, 0, 312, "0:;"),
    (1, "syscom", "int", "get_mouse_cursor_hide_onoff", 0, 0, 313, "0:;"),
    (1, "syscom", "void", "set_mouse_cursor_hide_time", 0, 0, 317, "0:int;"),
    (1, "syscom", "void", "set_mouse_cursor_hide_time_default", 0, 0, 318, "0:;"),
    (1, "syscom", "int", "get_mouse_cursor_hide_time", 0, 0, 319, "0:;"),
    (1, "syscom", "void", "set_filter_color_r", 0, 0, 82, "0:int;"),
    (1, "syscom", "void", "set_filter_color_r_default", 0, 0, 83, "0:;"),
    (1, "syscom", "int", "get_filter_color_r", 0, 0, 84, "0:;"),
    (1, "syscom", "void", "set_filter_color_g", 0, 0, 85, "0:int;"),
    (1, "syscom", "void", "set_filter_color_g_default", 0, 0, 88, "0:;"),
    (1, "syscom", "int", "get_filter_color_g", 0, 0, 91, "0:;"),
    (1, "syscom", "void", "set_filter_color_b", 0, 0, 86, "0:int;"),
    (1, "syscom", "void", "set_filter_color_b_default", 0, 0, 89, "0:;"),
    (1, "syscom", "int", "get_filter_color_b", 0, 0, 92, "0:;"),
    (1, "syscom", "void", "set_filter_color_a", 0, 0, 87, "0:int;"),
    (1, "syscom", "void", "set_filter_color_a_default", 0, 0, 90, "0:;"),
    (1, "syscom", "int", "get_filter_color_a", 0, 0, 93, "0:;"),
    (1, "syscom", "void", "set_object_disp_onoff", 0, 0, 189, "0:int,int;"),
    (1, "syscom", "void", "set_object_disp_onoff_default", 0, 0, 190, "0:int;"),
    (1, "syscom", "int", "get_object_disp_onoff", 0, 0, 191, "0:int;"),
    (1, "syscom", "void", "set_global_extra_switch_onoff", 0, 0, 14, "0:int,int;"),
    (1, "syscom", "void", "set_global_extra_switch_onoff_default", 0, 0, 15, "0:int;"),
    (1, "syscom", "int", "get_global_extra_switch_onoff", 0, 0, 17, "0:int;"),
    (1, "syscom", "void", "set_global_extra_mode_value", 0, 0, 164, "0:int,int;"),
    (1, "syscom", "void", "set_global_extra_mode_value_default", 0, 0, 165, "0:int;"),
    (1, "syscom", "int", "get_global_extra_mode_value", 0, 0, 166, "0:int;"),
    (1, "syscom", "void", "set_saveload_alert_onoff", 0, 0, 80, "0:int;"),
    (1, "syscom", "void", "set_sleep_onoff", 0, 0, 110, "0:int;"),
    (1, "syscom", "void", "set_no_wipe_anime_onoff", 0, 0, 113, "0:int;"),
    (1, "syscom", "void", "set_no_mwnd_anime_onoff", 0, 0, 8, "0:int;"),
    (1, "syscom", "void", "set_skip_wipe_anime_onoff", 0, 0, 116, "0:int;"),
    (1, "syscom", "void", "set_wheel_next_message_onoff", 0, 0, 119, "0:int;"),
    (1, "syscom", "void", "set_koe_dont_stop_onoff", 0, 0, 122, "0:int;"),
    (1, "syscom", "void", "set_skip_unread_message_onoff", 0, 0, 125, "0:int;"),
    (1, "syscom", "void", "set_play_silent_sound_onoff", 0, 0, 250, "0:int;"),
    (1, "syscom", "void", "set_saveload_alert_onoff_default", 0, 0, 108, "0:;"),
    (1, "syscom", "void", "set_sleep_onoff_default", 0, 0, 111, "0:;"),
    (1, "syscom", "void", "set_no_wipe_anime_onoff_default", 0, 0, 114, "0:;"),
    (1, "syscom", "void", "set_no_mwnd_anime_onoff_default", 0, 0, 109, "0:;"),
    (1, "syscom", "void", "set_skip_wipe_anime_onoff_default", 0, 0, 117, "0:;"),
    (1, "syscom", "void", "set_wheel_next_message_onoff_default", 0, 0, 120, "0:;"),
    (1, "syscom", "void", "set_koe_dont_stop_onoff_default", 0, 0, 123, "0:;"),
    (1, "syscom", "void", "set_skip_unread_message_onoff_default", 0, 0, 126, "0:;"),
    (1, "syscom", "void", "set_play_silent_sound_onoff_default", 0, 0, 257, "0:;"),
    (1, "syscom", "int", "get_saveload_alert_onoff", 0, 0, 10, "0:;"),
    (1, "syscom", "int", "get_sleep_onoff", 0, 0, 112, "0:;"),
    (1, "syscom", "int", "get_no_wipe_anime_onoff", 0, 0, 115, "0:;"),
    (1, "syscom", "int", "get_no_mwnd_anime_onoff", 0, 0, 81, "0:;"),
    (1, "syscom", "int", "get_skip_wipe_anime_onoff", 0, 0, 118, "0:;"),
    (1, "syscom", "int", "get_wheel_next_message_onoff", 0, 0, 121, "0:;"),
    (1, "syscom", "int", "get_koe_dont_stop_onoff", 0, 0, 124, "0:;"),
    (1, "syscom", "int", "get_skip_unread_message_onoff", 0, 0, 127, "0:;"),
    (1, "syscom", "int", "get_play_silent_sound_onoff", 0, 0, 243, "0:;"),
    (1, "syscom", "int", "is_font_exist", 0, 0, 285, "0:str;"),
    (1, "syscom", "void", "set_font_name", 0, 0, 283, "0:str;"),
    (1, "syscom", "void", "set_font_name_default", 0, 0, 326, "0:;"),
    (1, "syscom", "str", "get_font_name", 0, 0, 284, "0:;"),
    (1, "syscom", "void", "set_font_bold", 0, 0, 296, "0:int;"),
    (1, "syscom", "void", "set_font_bold_default", 0, 0, 298, "0:;"),
    (1, "syscom", "int", "get_font_bold", 0, 0, 307, "0:;"),
    (1, "syscom", "void", "set_font_decoration", 0, 0, 297, "0:int;"),
    (1, "syscom", "void", "set_font_decoration_default", 0, 0, 299, "0:;"),
    (1, "syscom", "int", "get_font_decoration", 0, 0, 308, "0:;"),
    (1, "syscom", "void", "create_capture_buffer", 0, 0, 286, "0:int,int;"),
    (1, "syscom", "void", "destroy_capture_buffer", 0, 0, 287, "0:;"),
    (
        1,
        "syscom",
        "void",
        "capture_and_save_buffer_to_png",
        0,
        0,
        290,
        "0:int,int,str;",
    ),
    (1, "syscom", "void", "capture_to_capture_buffer", 0, 0, 316, "0:int,int;"),
    (
        1,
        "syscom",
        "int",
        "save_capture_buffer_to_file",
        0,
        0,
        314,
        "0:str,str;-1:0=dialog=int,1=dialog_title=str,2=flag=intlistref,3=flag_index=int,4=flag_cnt=int,5=str_flag=strlistref,6=str_flag_index=int,7=str_flag_cnt=int;",
    ),
    (
        1,
        "syscom",
        "int",
        "load_flag_from_capture_file",
        0,
        0,
        315,
        "0:str,str;-1:0=dialog=int,1=dialog_title=str,2=flag=intlistref,3=flag_index=int,4=flag_cnt=int,5=str_flag=strlistref,6=str_flag_index=int,7=str_flag_cnt=int;",
    ),
    (1, "syscom", "void", "open_tweet_dialog", 0, 0, 327, "0:;"),
    (1, "syscom", "void", "set_return_scene_once", 0, 0, 328, "0:str;1:str,int;"),
    (1, "syscom", "int", "get_system_extra_int_value", 0, 0, 330, "0:int;"),
    (1, "syscom", "str", "get_system_extra_str_value", 0, 0, 331, "0:int;"),
    (1, "syscom", "void", "__hide_mouse_cursor_oneshot", 0, 0, 332, "0:int;"),
    (1, "syscom", "int", "check_joypad_mode", 0, 0, 333, "0:;"),
    (1, "syscom", "str", "msg_back_get_message", 0, 0, 336, "0:int;"),
    (1, "syscom", "str", "msg_back_get_name", 0, 0, 337, "0:int;"),
    (1, "syscom", "int", "msg_back_get_koe_no", 0, 0, 338, "0:int;"),
    (1, "syscom", "int", "msg_back_get_chr_no", 0, 0, 339, "0:int;"),
    (1, "syscommenu", "void", "set_enable", 0, 0, 0, "0:;"),
    (1, "syscommenu", "void", "set_disable", 0, 0, 1, "0:;"),
    (1, "mwndbtn", "void", "set_enable", 0, 0, 0, "0:;"),
    (1, "mwndbtn", "void", "set_disable", 0, 0, 1, "0:;"),
    (1, "script", "void", "set_auto_savepoint_off", 0, 0, 38, "0:;"),
    (1, "script", "void", "set_auto_savepoint_on", 0, 0, 39, "0:;"),
    (1, "script", "void", "set_skip_disable", 0, 0, 2, "0:;"),
    (1, "script", "void", "set_skip_enable", 0, 0, 5, "0:;"),
    (1, "script", "int", "get_skip_disable_flag", 0, 0, 83, "0:;"),
    (1, "script", "void", "set_skip_disable_flag", 0, 0, 85, "0:int;"),
    (1, "script", "void", "set_ctrl_skip_disable", 0, 0, 6, "0:;"),
    (1, "script", "void", "set_ctrl_skip_enable", 0, 0, 7, "0:;"),
    (1, "script", "int", "get_ctrl_skip_disable_flag", 0, 0, 84, "0:;"),
    (1, "script", "void", "set_ctrl_skip_disable_flag", 0, 0, 86, "0:int;"),
    (1, "script", "int", "check_skip", 0, 0, 18, "0:;"),
    (1, "script", "void", "set_stop_skip_by_key_disable", 0, 0, 30, "0:;"),
    (1, "script", "void", "set_stop_skip_by_key_enable", 0, 0, 31, "0:;"),
    (1, "script", "void", "set_end_msg_by_key_disable", 0, 0, 54, "0:;"),
    (1, "script", "void", "set_end_msg_by_key_enable", 0, 0, 55, "0:;"),
    (1, "script", "void", "set_skip_unread_message_flag", 0, 0, 74, "0:int;"),
    (1, "script", "int", "get_skip_unread_message_flag", 0, 0, 75, "0:;"),
    (1, "script", "void", "start_auto_mode", 0, 0, 0, "0:;"),
    (1, "script", "void", "end_auto_mode", 0, 0, 1, "0:;"),
    (1, "script", "void", "set_auto_mode_moji_wait", 0, 0, 60, "0:int;"),
    (1, "script", "void", "set_auto_mode_moji_wait_default", 0, 0, 62, "0:;"),
    (1, "script", "int", "get_auto_mode_moji_wait", 0, 0, 64, "0:;"),
    (1, "script", "void", "set_auto_mode_min_wait", 0, 0, 61, "0:int;"),
    (1, "script", "void", "set_auto_mode_min_wait_default", 0, 0, 63, "0:;"),
    (1, "script", "int", "get_auto_mode_min_wait", 0, 0, 65, "0:;"),
    (1, "script", "void", "set_auto_mode_moji_cnt", 0, 0, 76, "0:int;"),
    (1, "script", "void", "set_message_speed", 0, 0, 25, "0:int;"),
    (1, "script", "void", "set_message_speed_default", 0, 0, 27, "0:;"),
    (1, "script", "int", "get_message_speed", 0, 0, 26, "0:;"),
    (1, "script", "void", "set_message_nowait_flag", 0, 0, 28, "0:int;"),
    (1, "script", "int", "get_message_nowait_flag", 0, 0, 29, "0:;"),
    (1, "script", "void", "set_msg_async_mode_on", 0, 0, 21, "0:;"),
    (1, "script", "void", "set_msg_async_mode_on_once", 0, 0, 51, "0:;"),
    (1, "script", "void", "set_msg_async_mode_off", 0, 0, 22, "0:;"),
    (1, "script", "void", "set_hide_mwnd_disable", 0, 0, 46, "0:;"),
    (1, "script", "void", "set_hide_mwnd_enable", 0, 0, 47, "0:;"),
    (1, "script", "void", "set_msg_back_disable", 0, 0, 12, "0:;"),
    (1, "script", "void", "set_msg_back_enable", 0, 0, 13, "0:;"),
    (1, "script", "void", "set_msg_back_off", 0, 0, 34, "0:;"),
    (1, "script", "void", "set_msg_back_on", 0, 0, 35, "0:;"),
    (1, "script", "void", "set_msg_back_disp_off", 0, 0, 56, "0:;"),
    (1, "script", "void", "set_msg_back_disp_on", 0, 0, 57, "0:;"),
    (1, "script", "void", "set_msg_back_proc_off", 0, 0, 59, "0:;"),
    (1, "script", "void", "set_msg_back_proc_on", 0, 0, 58, "0:;"),
    (1, "script", "void", "set_mouse_move_by_key_disable", 0, 0, 19, "0:;"),
    (1, "script", "void", "set_mouse_move_by_key_enable", 0, 0, 20, "0:;"),
    (1, "script", "void", "set_mouse_disp_off", 0, 0, 14, "0:;"),
    (1, "script", "void", "set_mouse_disp_on", 0, 0, 15, "0:;"),
    (1, "script", "void", "set_mouse_cursor_hide_onoff", 0, 0, 77, "0:int;"),
    (1, "script", "void", "set_mouse_cursor_hide_onoff_default", 0, 0, 82, "0:;"),
    (1, "script", "int", "get_mouse_cursor_hide_onoff", 0, 0, 78, "0:;"),
    (1, "script", "void", "set_mouse_cursor_hide_time", 0, 0, 79, "0:int;"),
    (1, "script", "void", "set_mouse_cursor_hide_time_default", 0, 0, 80, "0:;"),
    (1, "script", "int", "get_mouse_cursor_hide_time", 0, 0, 81, "0:;"),
    (1, "script", "void", "set_key_disable", 0, 0, 40, "0:int;"),
    (1, "script", "void", "set_key_enable", 0, 0, 41, "0:int;"),
    (1, "script", "void", "set_mwnd_anime_on_flag", 0, 0, 4, "0:int;"),
    (1, "script", "int", "get_mwnd_anime_on_flag", 0, 0, 16, "0:;"),
    (1, "script", "void", "set_mwnd_anime_off_flag", 0, 0, 3, "0:int;"),
    (1, "script", "int", "get_mwnd_anime_off_flag", 0, 0, 9, "0:;"),
    (1, "script", "void", "set_mwnd_disp_off_flag", 0, 0, 8, "0:int;"),
    (1, "script", "int", "get_mwnd_disp_off_flag", 0, 0, 17, "0:;"),
    (1, "script", "void", "set_quake_stop_flag", 0, 0, 11, "0:int;"),
    (1, "script", "int", "get_emote_mouth_stop_flag", 0, 0, 97, "0:;"),
    (1, "script", "void", "set_emote_mouth_stop_flag", 0, 0, 96, "0:int;"),
    (1, "script", "int", "get_quake_stop_flag", 0, 0, 23, "0:;"),
    (1, "script", "void", "set_vsync_wait_off_flag", 0, 0, 10, "0:int;"),
    (1, "script", "int", "get_vsync_wait_off_flag", 0, 0, 24, "0:;"),
    (1, "script", "void", "set_koe_dont_stop_on_flag", 0, 0, 42, "0:int;"),
    (1, "script", "int", "get_koe_dont_stop_on_flag", 0, 0, 43, "0:;"),
    (1, "script", "void", "set_koe_dont_stop_off_flag", 0, 0, 44, "0:int;"),
    (1, "script", "int", "get_koe_dont_stop_off_flag", 0, 0, 45, "0:;"),
    (1, "script", "void", "set_shortcut_disable", 0, 0, 32, "0:;"),
    (1, "script", "void", "set_shortcut_enable", 0, 0, 33, "0:;"),
    (1, "script", "void", "start_bgmfade", 0, 0, 36, "0:;"),
    (1, "script", "void", "end_bgmfade", 0, 0, 37, "0:;"),
    (1, "script", "void", "set_skip_trigger", 0, 0, 48, "0:;"),
    (1, "script", "void", "ignore_r_on", 0, 0, 49, "0:;"),
    (1, "script", "void", "ignore_r_off", 0, 0, 50, "0:;"),
    (1, "script", "void", "set_cursor_no", 0, 0, 52, "0:int;"),
    (1, "script", "int", "get_cursor_no", 0, 0, 53, "0:;"),
    (1, "script", "void", "set_time_stop_flag", 0, 0, 66, "0:int;"),
    (1, "script", "void", "set_counter_time_stop_flag", 0, 0, 68, "0:int;"),
    (1, "script", "void", "set_frame_action_time_stop_flag", 0, 0, 69, "0:int;"),
    (1, "script", "void", "set_stage_time_stop_flag", 0, 0, 70, "0:int;"),
    (1, "script", "int", "get_time_stop_flag", 0, 0, 67, "0:;"),
    (1, "script", "int", "get_counter_time_stop_flag", 0, 0, 73, "0:;"),
    (1, "script", "int", "get_frame_action_time_stop_flag", 0, 0, 72, "0:;"),
    (1, "script", "int", "get_stage_time_stop_flag", 0, 0, 71, "0:;"),
    (1, "script", "void", "set_font_name", 0, 0, 87, "0:str;"),
    (1, "script", "void", "set_font_name_default", 0, 0, 89, "0:;"),
    (1, "script", "str", "get_font_name", 0, 0, 88, "0:;"),
    (1, "script", "void", "set_font_bold", 0, 0, 90, "0:int;"),
    (1, "script", "void", "set_font_bold_default", 0, 0, 91, "0:;"),
    (1, "script", "int", "get_font_bold", 0, 0, 92, "0:;"),
    (1, "script", "void", "set_font_shadow", 0, 0, 93, "0:int;"),
    (1, "script", "void", "set_font_shadow_default", 0, 0, 94, "0:;"),
    (1, "script", "int", "get_font_shadow", 0, 0, 95, "0:;"),
    (1, "script", "void", "set_allow_joypad_mode_onoff", 0, 0, 98, "0:int;"),
    (1, "script", "void", "set_allow_joypad_mode_onoff_default", 0, 0, 99, "0:;"),
    (1, "script", "int", "get_allow_joypad_mode_onoff", 0, 0, 100, "0:;"),
    (1, "system", "int", "check_active", 0, 0, 0, "0:;"),
    (1, "system", "int", "check_debug_flag", 0, 0, 13, "0:;"),
    (1, "system", "void", "shell_open_file", 0, 0, 1, "0:str;"),
    (1, "system", "void", "shell_open_web", 0, 0, 5, "0:str;"),
    (1, "system", "int", "check_file_exist", 0, 0, 6, "0:str;"),
    (1, "system", "int", "check_file_exist_save_dir", 0, 0, 12, "0:str;"),
    (1, "system", "void", "check_dummy_file_once", 0, 0, 2, "0:str,int,str;"),
    (1, "system", "void", "clear_dummy_file", 0, 0, 21, "0:;"),
    (1, "system", "void", "open_dialog_for_chihaya_bench", 0, 0, 3, "0:str;"),
    (1, "system", "str", "get_spec_info_for_chihaya_bench", 0, 0, 4, "0:;"),
    (1, "system", "int", "messagebox_ok", 0, 0, 17, "0:int;1:str;"),
    (1, "system", "int", "messagebox_okcancel", 0, 0, 18, "0:int;1:str;"),
    (1, "system", "int", "messagebox_yesno", 0, 0, 19, "0:int;1:str;"),
    (1, "system", "int", "messagebox_yesnocancel", 0, 0, 20, "0:int;1:str;"),
    (1, "system", "int", "debug_messagebox_ok", 0, 0, 7, "0:int;1:str;"),
    (1, "system", "int", "debug_messagebox_okcancel", 0, 0, 8, "0:int;1:str;"),
    (1, "system", "int", "debug_messagebox_yesno", 0, 0, 9, "0:int;1:str;"),
    (1, "system", "int", "debug_messagebox_yesnocancel", 0, 0, 10, "0:int;1:str;"),
    (1, "system", "void", "debug_write_log", 0, 0, 11, "0:int;1:str;"),
    (
        1,
        "system",
        "void",
        "get_calendar",
        0,
        0,
        14,
        "0:intref,intref,intref,intref,intref,intref,intref,intref;",
    ),
    (1, "system", "int", "get_unix_time", 0, 0, 15, "0:;"),
    (1, "system", "str", "get_language", 0, 0, 16, "0:;"),
    (0, "excall", "excall", "array", 0, 0, 11, ""),
    (1, "excall", "void", "alloc", 0, 0, 4, "0:;"),
    (1, "excall", "int", "check_alloc", 0, 0, 8, "0:;"),
    (1, "excall", "int", "is_excall", 0, 0, 12, "0:;"),
    (1, "excall", "void", "free", 0, 0, 5, "0:;"),
    (0, "excall", "stagelist", "stage", 0, 0, 0, ""),
    (0, "excall", "stage", "back", 0, 0, 2, ""),
    (0, "excall", "stage", "front", 0, 0, 1, ""),
    (0, "excall", "stage", "next", 0, 0, 3, ""),
    (0, "excall", "counterlist", "counter", 0, 0, 6, ""),
    (0, "excall", "frameaction", "frame_action", 0, 0, 9, ""),
    (0, "excall", "frameactionlist", "frame_action_ch", 0, 0, 10, ""),
    (0, "excall", "intlist", "f", 0, 0, 7, ""),
    (0, "excall", "script", "script", 0, 0, 13, ""),
    (1, "steam", "void", "set_achievement", 0, 0, 0, "0:str;"),
    (1, "steam", "void", "reset_all_status", 0, 0, 1, "0:;"),
)
_MESSAGE_HISTORY_MEMBERS = {
    ("syscom", "msg_back_get_message"),
    ("syscom", "msg_back_get_name"),
    ("syscom", "msg_back_get_koe_no"),
    ("syscom", "msg_back_get_chr_no"),
}
_INPUT_MEMBERS = {
    ("global", "keyboard"),
    ("global", "joypad"),
    ("object", "get_button_no"),
    ("object", "get_button_group_no"),
    ("object", "get_button_action_no"),
    ("object", "get_button_se_no"),
    ("key", "on_repeat"),
    ("input", "wait"),
    ("input", "wait_force"),
    ("input", "up"),
    ("input", "down"),
    ("input", "left"),
    ("input", "right"),
    ("input", "__get_last_device_type"),
    ("syscom", "call_config_joypad_menu"),
    ("syscom", "__hide_mouse_cursor_oneshot"),
    ("syscom", "check_joypad_mode"),
    ("script", "set_allow_joypad_mode_onoff"),
    ("script", "set_allow_joypad_mode_onoff_default"),
    ("script", "get_allow_joypad_mode_onoff"),
}
_FLIX_MEMBERS = {
    "global": (
        (
            0,
            0,
            "int",
            "message_box",
            "0:str;-1:0=title_str=str,1=ok_str=str,2=cancel_str=str,3=is_cancel=int;",
        ),
        (0, 158, "mobile_sndbuflist", "sndbuf", ""),
        (0, 159, "void", "exit_force", "0:;"),
        (0, 161, "mobile_googleplay", "googleplay", ""),
        (0, 162, "mobile_appsflyer", "appsflyer", ""),
        (0, 163, "mobile_firebase", "firebase", ""),
        (0, 164, "mobile_smartbeat", "smartbeat", ""),
        (0, 165, "mobile_extra", "extra", ""),
        (0, 166, "mobile_location", "location", ""),
        (1, 0, "mobile_sheetlist", "sheet", ""),
        (1, 1, "mobile_connectlist", "connect", ""),
        (1, 2, "mobile_touch", "touch", ""),
        (1, 3, "mobile_extend", "extend", ""),
        (1, 4, "void", "ex_jump", "0:str;1:str,int;"),
        (1, 5, "mobile_dialogbox", "dialogbox", ""),
        (1, 7, "void", "disp_instant", "0:;"),
        (1, 8, "mobile_ikmaplist", "ikmap", ""),
        (1, 9, "mobile_skmaplist", "skmap", ""),
        (1, 10, "void", "save_global_data", "0:;"),
        (1, 11, "mobile_appstore", "appstore", ""),
        (1, 12, "mobile_flixcfg", "flixcfg", ""),
        (1, 13, "mobile_local_notification", "local_notification", ""),
        (1, 14, "mobile_framerate", "framerate", ""),
        (1, 16, "mobile_control_timerate", "control_timerate", ""),
        (1, 18, "void", "direction_call_sel", "1:str,int;"),
        (1, 23, "mobile_direction_command", "direction_command", ""),
        (1, 24, "mobile_socketiolist", "socketio", ""),
        (1, 25, "mobile_jsonlist", "json", ""),
        (1, 26, "mobile_imgbuflist", "imgbuf", ""),
        (1, 27, "mobile_omvbuflist", "omvbuf", ""),
        (1, 28, "void", "disp_byforce", "0:;"),
        (1, 29, "mobile_receipt", "receipt", ""),
        (1, 30, "mobile_int64str", "int64str", ""),
        (1, 34, "int", "get_current_block_index", "0:;"),
        (1, 38, "str", "get_str_sha256_hash", "0:str;-1:0=key=str;"),
        (
            1,
            39,
            "void",
            "direction_call_purchase",
            "1:str,int,int;-1:0=return_block_index=int;",
        ),
    ),
    "database": (
        (1, 0, "int", "get_item_cnt", "0:;"),
        (1, 1, "void", "load", "0:str;"),
        (1, 2, "void", "free", "0:;"),
    ),
    "intevent": (
        (
            1,
            0,
            "void",
            "turn_once",
            "0:int,int,int,int,int;-1:0=count=int,1=attenuation=int;",
        ),
        (1, 8, "void", "goback", "0:int,int,int,int,int;"),
        (1, 12, "void", "timetable", "0:int,__args;-1:0=start=int;"),
        (1, 14, "void", "timetable_loop", "0:int,__args;-1:0=start=int;"),
        (1, 16, "void", "yure_once", "0:int,int,int,int,int;-1:0=count=int;"),
        (1, 18, "void", "timetable_gei", "0:int,int;"),
    ),
    "intlist": (
        (1, 1, "int", "check_exist_num_equal", "0:int,int,int;"),
        (1, 3, "int", "check_exist_num_greater", "0:int,int,int;"),
        (1, 7, "void", "copy", "0:int,intlistref,int,int;"),
        (1, 11, "void", "push", "0:int;"),
        (1, 14, "int", "erase", "0:int;"),
        (1, 15, "void", "reverse", "0:;"),
        (1, 16, "void", "random", "0:;-1:0=keep_value=int;"),
        (1, 28, "int", "map_maze_ready_greater_or_equal", "0:intlistref,int,int,int;"),
        (1, 33, "int", "map_maze_rep_unit_size", "0:int,int,int,int;"),
        (1, 34, "int", "map_get_random_pos_equal", "0:int,int,intref,intref,int;"),
        (
            1,
            41,
            "int",
            "map_maze_get_route_for_escape",
            "0:int,int,int,int,intlistref,intlistref;-1:0=route_max=int;",
        ),
        (
            1,
            42,
            "int",
            "map_maze_get_route",
            "0:int,int,int,int,int,int,intlistref,intlistref;-1:0=route_max=int;",
        ),
    ),
    "math": (
        (0, 24, "int", "keta", "0:int;"),
        (0, 25, "int", "muldiv", "0:list,list;"),
        (1, 1, "void", "swap", "0:intref,intref;"),
        (1, 2, "str", "tostr_comma", "0:int;"),
    ),
    "object": (
        (1, 8, "int", "white", ""),
        (1, 9, "intevent", "white_eve", ""),
    ),
    "strlist": (
        (1, 0, "void", "clear", "1:int,int,str;"),
        (1, 2, "void", "push", "0:str;"),
    ),
    "system": (
        (0, 14, "void", "copy_text_to_clipboard", "0:str;"),
        (0, 17, "int", "get_app_current_version_code_for_android", "0:;"),
        (0, 19, "int", "get_battery_level", "0:;"),
        (0, 20, "str", "get_app_current_version_for_android", "0:;"),
        (0, 21, "void", "shell_open_mail", "0:str,str,str;"),
        (0, 22, "int", "android_spec_get_sdk_version", "0:;"),
        (0, 24, "str", "android_spec_get_brand", "0:;"),
        (0, 26, "str", "android_spec_get_manufacture", "0:;"),
        (0, 27, "str", "android_spec_get_model", "0:;"),
        (0, 29, "int", "android_spec_get_connected_state", "0:;"),
        (0, 30, "str", "android_spec_get_sim_operation_name", "0:;"),
        (0, 31, "str", "iphone_spec_get_model", "0:;"),
        (0, 32, "str", "iphone_spec_get_os_version", "0:;"),
        (0, 33, "int", "iphone_spec_get_connected_state", "0:str;"),
        (0, 35, "str", "get_advertising_id", "0:;-1:0=byforce=int;"),
        (0, 37, "int", "save_str_savedata", "0:int,str;"),
        (0, 38, "str", "load_str_savedata", "0:int;"),
        (0, 39, "int", "check_str_savedata", "0:int;"),
        (0, 40, "int", "delete_str_savedata", "0:int;"),
        (1, 0, "int", "get_platform_type", "0:;"),
        (
            1,
            1,
            "void",
            "get_calendar",
            "0:intref,intref,intref,intref,intref,intref,intref,intref;-1:0=unix_time=int;",
        ),
        (1, 2, "int", "get_unix_time", "0:;1:int,int,int,int,int,int;"),
        (1, 3, "void", "restart", "0:;"),
        (1, 5, "int", "get_restart_code", "0:;"),
        (1, 8, "void", "open_web", "0:str;-1:0=close_btn_str=str,1=cache_use=int;"),
        (1, 10, "str", "get_app_current_version_for_iphone", "0:;"),
        (1, 15, "int", "get_app_current_version_code_for_iphone", "0:;"),
        (1, 16, "int", "get_web_command_type", "0:;"),
        (1, 17, "str", "get_web_command_param", "0:str;"),
        (1, 18, "int", "check_web", "0:;"),
        (1, 20, "int", "get_screen_height", "0:;"),
        (1, 21, "int", "get_screen_width", "0:;"),
        (1, 39, "str", "get_ui_encode_str", "0:str;"),
        (1, 40, "str", "get_url_encode_str", "0:str;"),
        (1, 42, "void", "delete_cookie", "1:str,str;"),
        (1, 44, "int", "get_language_mod", "0:;"),
    ),
    "mobile_appsflyer": (
        (0, 0, "void", "set_customer_user_id", "0:str;"),
        (0, 1, "void", "init_event", "0:;"),
        (0, 2, "void", "add_string_value", "0:str,str;"),
        (0, 3, "void", "track_event", "0:str;"),
        (0, 4, "str", "get_id", "0:;"),
    ),
    "mobile_appstore": (
        (1, 0, "mobile_appstore_item_info", "item_info", ""),
        (1, 1, "mobile_appstore_purchase", "purchase", ""),
        (1, 2, "int", "check_enable_purchase_in_app", "0:;"),
        (1, 9, "mobile_appstore_restore", "restore", ""),
    ),
    "mobile_appstore_item_info": (
        (1, 1, "int", "request", "0:str;-1:0=sync=int;"),
        (1, 2, "int", "get_status", "0:;"),
        (1, 4, "str", "get_error_str", "0:;"),
        (1, 5, "int", "get_item_info_cnt", "0:;"),
        (1, 6, "str", "get_item_name_for_index", "0:int;"),
        (1, 7, "str", "get_item_price_for_index", "0:int;"),
        (1, 13, "str", "get_item_price_for_id", "0:str;"),
        (1, 15, "int", "check_exist_item_for_id", "0:str;"),
    ),
    "mobile_appstore_purchase": (
        (1, 1, "int", "request", "0:str;-1:0=sync=int,1=check_receipt=int;"),
        (1, 2, "int", "get_status", "0:;"),
        (1, 4, "str", "get_error_str", "0:;"),
    ),
    "mobile_appstore_restore": (
        (1, 1, "int", "request", "0:;-1:0=sync=int,1=save_receipt=int;"),
        (1, 2, "int", "get_status", "0:;"),
        (1, 4, "str", "get_error_str", "0:;"),
        (1, 5, "int", "get_restore_cnt", "0:;"),
        (1, 6, "str", "get_restore_item_id", "0:int;-1:0=is_upper=int;"),
    ),
    "mobile_connect": (
        (
            0,
            10,
            "str",
            "get_received_json_str_for_gzip_aes_128_cbc_pkcs7",
            "0:;-1:0=receive_buffer_free=int,10=aes_key=str;",
        ),
        (0, 12, "str", "get_http_header_value", "0:str;"),
        (0, 13, "str", "get_received_data_digest_for_sha256", "0:;-1:0=hmac_key=str;"),
        (
            0,
            14,
            "str",
            "json_table_get_digest_for_msgpack_sha256",
            "0:;-1:0=hmac_key=str;",
        ),
        (0, 15, "str", "get_received_json_str_for_gzip", "0:;"),
        (1, 1, "int", "get_state", "0:;"),
        (1, 2, "int", "get_total_bytes", "0:;"),
        (1, 3, "int", "get_received_bytes", "0:;"),
        (1, 5, "void", "init", "0:;"),
        (1, 6, "void", "json_table_add_table", "0:str;-1:0=path=str;"),
        (1, 7, "void", "json_table_add_list", "0:str;-1:0=path=str;"),
        (1, 8, "void", "json_table_add_value", "0:str,int;1:str,str;-1:0=path=str;"),
        (1, 9, "void", "json_table_init", "0:;"),
        (1, 10, "void", "json_list_add_table", "0:;-1:0=path=str;"),
        (1, 11, "void", "json_list_add_list", "0:;-1:0=path=str;"),
        (1, 12, "void", "json_list_add_value", "0:int;-1:0=path=str;"),
        (1, 13, "int", "json_parser_get_list_cnt", "0:;-1:0=path=str;"),
        (
            1,
            14,
            "int",
            "server_request",
            "0:str,str;-1:0=json_table_init=int,3=gzip=int,20=method=int,23=body_type=int,25=response_msgpack_header=str;",
        ),
        (1, 15, "void", "json_parser_parsing", "0:;"),
        (1, 16, "int", "json_parser_get_table_int_value", "0:str;-1:0=path=str;"),
        (1, 17, "str", "json_parser_get_table_str_value", "0:str;-1:0=path=str;"),
        (1, 24, "int", "get_received_percent", "0:;-1:0=rate=int;"),
        (
            1,
            29,
            "void",
            "load_extend_byforce",
            "0:str,str;-1:10=add_extend_name=str,11=save_filename=str;",
        ),
        (1, 32, "int", "get_error_code", "0:;"),
        (1, 33, "str", "get_error_str", "0:;"),
        (1, 35, "str", "get_received_str", "0:;"),
        (1, 36, "int", "get_http_status_code", "0:;"),
        (1, 37, "str", "get_http_status_str", "0:;"),
        (1, 45, "void", "json_table_parsing", "0:str;"),
        (1, 60, "mobile_connect_headerparamlist", "headerparam", ""),
        (1, 62, "str", "get_received_json_str", "0:;-1:0=receive_buffer_free=int;"),
        (1, 63, "str", "json_parser_get_table_int64str_value", "0:str;-1:0=path=str;"),
    ),
    "mobile_connect_headerparam": ((1, 1, "void", "set", "0:str,str;"),),
    "mobile_connect_headerparamlist": (
        (0, 0, "mobile_connect_headerparam", "array", ""),
    ),
    "mobile_connectlist": ((0, 0, "mobile_connect", "array", ""),),
    "mobile_control_timerate": (
        (1, 0, "void", "init", "0:;"),
        (1, 1, "void", "set", "0:int;"),
    ),
    "mobile_dialogbox": (
        (
            1,
            0,
            "int",
            "open_edit_box",
            "0:;-1:0=title_str=str,1=start_str=str,2=init_str=str,3=ok_btn_str=str,4=cancel_btn_str=str,5=init_btn_str=str;",
        ),
        (1, 1, "str", "get_edit_box_str", "0:;"),
    ),
    "mobile_direction_command": (
        (1, 0, "void", "cancel_back", "0:;"),
        (1, 3, "void", "set_skip_control_mod", "0:int;"),
        (1, 4, "void", "set_sysbtn_disp_mod", "0:int;"),
        (1, 5, "void", "set_stage_centering_mod", "0:int;"),
        (1, 7, "void", "set_image_view_use", "0:int;"),
        (1, 10, "void", "set_slide_change_use", "0:int;"),
        (1, 11, "void", "set_back_sysbtn_use", "0:int;"),
        (1, 13, "void", "set_all_sysbtn_use", "0:int;"),
    ),
    "mobile_extend": (
        (1, 0, "void", "delete_all", "0:;"),
        (1, 1, "void", "restart", "0:;1:int;-1:10=add_extend_name=str;"),
        (1, 25, "int", "check_hash", "0:str,str;-1:10=add_extend_name=str;"),
        (1, 27, "int", "check_exist", "0:str;"),
        (1, 36, "void", "add_link_bgm", "0:int,str;"),
        (1, 37, "void", "add_link_mov", "0:int,str;"),
        (1, 40, "void", "add_link_dat", "0:int,str;"),
        (1, 41, "void", "add_link_g00", "0:int,str;"),
        (1, 45, "void", "add_link_wav", "0:int,str;"),
        (1, 61, "void", "add_link_ssd", "0:int,str;"),
    ),
    "mobile_extra": (
        (
            0,
            0,
            "void",
            "rim_room_sort_furniture_for_floor_or_carpet",
            "0:int,int,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref;",
        ),
        (
            0,
            1,
            "void",
            "rim_room_sort_furniture_for_wall_l",
            "0:int,int,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref;",
        ),
        (
            0,
            2,
            "void",
            "rim_room_sort_furniture_for_wall_r",
            "0:int,int,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref,intlistref;",
        ),
    ),
    "mobile_firebase": (
        (0, 0, "void", "set_user_property", "0:str,str;"),
        (0, 1, "void", "add_int_value", "0:str,int;"),
        (0, 2, "void", "add_string_value", "0:str,str;"),
        (0, 3, "void", "log_event", "0:str;"),
        (0, 4, "void", "init_event", "0:;"),
        (0, 5, "void", "subscribe_topic", "0:str;"),
    ),
    "mobile_flixcfg": (
        (1, 0, "int", "statusbar", ""),
        (1, 1, "int", "sleep", ""),
        (1, 2, "int", "orientation", ""),
        (1, 8, "mobile_flixcfg_sound", "sound", ""),
    ),
    "mobile_flixcfg_sound": ((1, 0, "mobile_flixcfg_sound_volume", "volume", ""),),
    "mobile_flixcfg_sound_volume": (
        (1, 1, "int", "bgm", ""),
        (1, 2, "int", "koe", ""),
        (1, 3, "int", "pcm", ""),
        (1, 4, "int", "se", ""),
    ),
    "mobile_framerate": ((1, 8, "void", "set_timer_frame_rate_hi", "1:int;"),),
    "mobile_googleplay": (
        (0, 4, "void", "purchase_item", "0:str;"),
        (0, 5, "int", "purchase_item_status", "0:;"),
        (0, 6, "str", "purchase_item_error_msg", "0:;"),
        (0, 7, "void", "use_item", "0:str;"),
        (0, 8, "int", "use_item_status", "0:;"),
        (0, 9, "str", "use_item_error_msg", "0:;"),
        (0, 11, "int", "is_googleplay", "0:;"),
        (0, 13, "int", "get_item_info_cnt", "0:;"),
        (0, 17, "str", "get_item_price_for_index", "0:int;"),
        (0, 18, "str", "get_purchase_data", "0:str;"),
        (0, 19, "str", "get_purchase_signature", "0:str;"),
        (0, 20, "void", "get_item_info", "0:str;"),
        (0, 22, "int", "get_item_info_status", "0:;"),
        (0, 23, "str", "get_item_info_error_msg", "0:;"),
        (0, 26, "str", "get_item_price_for_id", "0:str;"),
    ),
    "mobile_ikmap": (
        (0, 0, "void", "sort_for_index", "0:;"),
        (0, 2, "void", "add_keys", "0:intlistref,int,int;"),
        (0, 3, "void", "add_keys_with_index", "0:intlistref,int,int;"),
        (1, 0, "void", "init_map", "0:;"),
        (1, 1, "void", "add_key", "0:int;"),
        (1, 2, "void", "delete_key", "0:int;"),
        (1, 4, "int", "check_exist_key", "0:int;"),
        (1, 6, "int", "get_key_for_index", "0:int;"),
        (1, 7, "mobile_keymap_valuelist", "key", ""),
        (1, 8, "mobile_keymap_valuelist", "ind", ""),
        (1, 9, "int", "get_map_cnt", "0:;"),
        (1, 11, "void", "timer_proc_start", "0:int;"),
        (1, 12, "void", "timer_proc_end", "0:;"),
        (1, 13, "int", "timer_get_trigger_count", "0:;"),
        (1, 14, "int", "timer_get_trigger_index", "0:int;"),
    ),
    "mobile_ikmaplist": ((0, 0, "mobile_ikmap", "array", ""),),
    "mobile_imgbuf": (
        (1, 0, "void", "load", "0:str;"),
        (1, 1, "void", "free", "0:;"),
    ),
    "mobile_imgbuflist": ((0, 0, "mobile_imgbuf", "array", ""),),
    "mobile_int64str": (
        (1, 0, "str", "add", "0:str,str;"),
        (1, 1, "str", "sub", "0:str,str;"),
        (1, 2, "str", "mul", "1:str,int;"),
        (1, 3, "str", "div", "0:str,str;1:str,int;"),
    ),
    "mobile_json": (
        (
            0,
            0,
            "void",
            "table_get_int_value_for_list",
            "0:int,int,intlistref,int,str;-1:0=path=str;",
        ),
        (
            0,
            1,
            "void",
            "table_get_str_value_for_list",
            "0:int,int,strlistref,int,str;-1:0=path=str;",
        ),
        (
            0,
            2,
            "void",
            "list_get_int_value_for_list",
            "0:int,int,intlistref,int;-1:0=path=str;",
        ),
        (1, 0, "void", "init", "0:;"),
        (1, 1, "str", "serialize", "0:;"),
        (1, 2, "void", "parsing", "0:str;"),
        (1, 4, "int", "table_check_exist", "0:;-1:0=path=str;"),
        (1, 5, "int", "table_check_exist_int_value", "0:str;-1:0=path=str;"),
        (1, 6, "int", "table_check_exist_str_value", "0:str;-1:0=path=str;"),
        (1, 7, "int", "table_get_int_value", "0:str;-1:0=path=str;"),
        (1, 8, "str", "table_get_str_value", "0:str;-1:0=path=str;"),
        (1, 9, "void", "table_add_table", "0:str;-1:0=path=str;"),
        (1, 10, "void", "table_add_list", "0:str;-1:0=path=str;"),
        (1, 11, "void", "table_add_value", "0:str,int;1:str,str;-1:0=path=str;"),
        (1, 12, "int", "list_check_exist", "0:;-1:0=path=str;"),
        (1, 15, "int", "list_get_cnt", "0:;-1:0=path=str;"),
        (1, 16, "int", "list_get_int_value", "0:int;-1:0=path=str;"),
        (1, 17, "str", "list_get_str_value", "0:int;-1:0=path=str;"),
        (1, 18, "void", "list_add_table", "0:;-1:0=path=str;"),
        (1, 20, "void", "list_add_value", "0:int;1:str;-1:0=path=str;"),
        (1, 21, "void", "list_sort", "0:str;-1:0=path=str;"),
        (1, 22, "void", "load", "0:str;"),
        (
            1,
            23,
            "int",
            "table_list_find_index",
            "0:str,int;1:str,str;2:str,int,str,int;-1:0=path=str;",
        ),
    ),
    "mobile_jsonlist": ((0, 0, "mobile_json", "array", ""),),
    "mobile_keymap_value": (
        (1, 0, "int", "ival", ""),
        (1, 1, "str", "sval", ""),
        (1, 2, "intlist", "ilst", ""),
        (1, 3, "strlist", "slst", ""),
        (1, 5, "void", "set_timer_oneshot", "0:int;"),
    ),
    "mobile_keymap_valuelist": ((0, 0, "mobile_keymap_value", "array", ""),),
    "mobile_local_notification": (
        (
            1,
            0,
            "void",
            "regist",
            "0:str;-1:0=message=str,1=action=str,2=time=int,4=description=str;",
        ),
    ),
    "mobile_location": (
        (0, 0, "void", "start", "0:;"),
        (0, 1, "int", "get_state", "0:;"),
        (0, 2, "int", "get_coordinate_latitude", "0:;"),
        (0, 3, "int", "get_coordinate_longitude", "0:;"),
    ),
    "mobile_omvbuf": (
        (1, 0, "void", "load", "0:str;"),
        (1, 1, "void", "free", "0:;"),
    ),
    "mobile_omvbuflist": ((0, 0, "mobile_omvbuf", "array", ""),),
    "mobile_particle": (
        (1, 0, "mobile_particle_generatorlist", "generator", ""),
        (1, 1, "mobile_particle_occur", "occur", ""),
        (1, 2, "mobile_particle_group", "group", ""),
        (1, 3, "mobile_particle_unit", "unit", ""),
        (1, 7, "void", "set_generator_count", "0:int;"),
        (1, 8, "void", "set_initial_past_time", "0:int;"),
        (1, 23, "void", "set_interval_event_use", "0:int;"),
        (1, 24, "void", "set_interval_event_sub_particle_param_filename", "0:str;"),
        (1, 28, "void", "set_interval_event_time", "1:int,int;"),
    ),
    "mobile_particle_generator": (
        (1, 0, "void", "set_delay_time", "0:int;"),
        (1, 1, "void", "set_appear_pos", "0:int,int,int;"),
        (1, 6, "void", "set_gather_pos", "0:int,int,int;"),
    ),
    "mobile_particle_generatorlist": (
        (0, 0, "mobile_particle_generator", "array", ""),
    ),
    "mobile_particle_group": (
        (1, 0, "void", "set_count", "1:int,int;"),
        (1, 2, "void", "set_unit_count", "0:int;1:int,int;"),
    ),
    "mobile_particle_occur": (
        (1, 0, "void", "set_count", "0:int;1:int,int;"),
        (1, 1, "void", "set_time", "1:int,int;"),
    ),
    "mobile_particle_unit": (
        (1, 29, "void", "set_variable_vector_move_distance", "1:int,int;"),
        (1, 93, "void", "set_appear_area_rect", "0:int,int,int,int;"),
        (1, 111, "void", "set_fixed_scale", "1:int,int;"),
        (1, 114, "void", "set_fixed_vector_degree", "1:int,int;"),
    ),
    "mobile_receipt": (
        (1, 0, "int", "get_file_count", "0:;"),
        (1, 1, "str", "get_file_name", "0:;"),
        (1, 2, "str", "get_base64_str", "0:str;"),
        (1, 3, "void", "delete", "0:str;"),
        (1, 5, "int", "get_file_name_list", "0:strlistref;"),
    ),
    "mobile_sheet": (
        (1, 0, "mobile_sheet_tablelist", "table", ""),
        (1, 1, "void", "set_create_anime_enable", "0:int;"),
        (1, 2, "void", "close", "0:;"),
        (1, 4, "void", "open", "0:;"),
    ),
    "mobile_sheet_table": (
        (1, 0, "mobile_sheet_table_grouplist", "group", ""),
        (
            1,
            1,
            "void",
            "create_table",
            "0:int;-1:0=table_space=int,1=group_space=int,2=cell_space=int,3=left_margin=int,4=right_margin=int,5=yoko_scale=int,6=yoko_scale_limit_min=int,7=yoko_scale_limit_max=int,8=align_mod=int,9=scroll_byforce=int,10=own_select_enable=int,11=background_dark=int,12=screen_fit_enable=int,13=screen_fit_height=int,14=safe_area_enable=int;",
        ),
        (1, 2, "void", "delete_table", "1:int;-1:1=delay=int;"),
        (1, 3, "int", "check_exist", "0:;"),
        (1, 4, "void", "disp_show", "1:int;"),
        (1, 5, "void", "disp_hide", "1:int;"),
        (1, 6, "void", "set_control_enable", "0:int;"),
        (1, 8, "int", "y", ""),
        (1, 12, "intevent", "tr_eve", ""),
        (1, 16, "void", "set_create_anime_enable", "0:int;"),
        (1, 24, "intlist", "x_rep", ""),
    ),
    "mobile_sheet_table_group": (
        (
            0,
            0,
            "void",
            "delete_cells",
            "0:int,int,int;-1:1=delay=int,2=delete_mod=int;",
        ),
        (1, 0, "mobile_sheet_table_group_celllist", "cell", ""),
        (
            1,
            1,
            "void",
            "create_group",
            "0:;-1:0=cell_space=int,1=column_count=int,2=column_space_x=int,3=column_space_y=int;",
        ),
        (1, 2, "void", "delete_group", "0:;1:int;-1:1=delay=int;"),
        (1, 3, "int", "check_exist", "0:;"),
        (1, 4, "void", "disp_show", "1:int;"),
        (1, 5, "void", "disp_hide", "0:;1:int;"),
        (1, 6, "void", "set_control_enable", "0:int;"),
        (1, 7, "int", "x", ""),
        (1, 8, "int", "y", ""),
        (1, 9, "int", "tr", ""),
        (1, 10, "intevent", "x_eve", ""),
        (1, 11, "intevent", "y_eve", ""),
        (1, 12, "intevent", "tr_eve", ""),
        (1, 13, "void", "set_free_pos_enable", "1:int;"),
        (1, 14, "void", "set_clip_rect", "1:int,int,int,int;"),
        (1, 16, "void", "set_clip_top_bottom", "1:int,int;"),
        (1, 24, "void", "set_create_anime_enable", "0:int;"),
        (1, 36, "int", "layer", ""),
        (1, 39, "void", "delete_cell_all", "0:int;"),
        (1, 40, "intlist", "x_rep", ""),
        (1, 41, "intlist", "y_rep", ""),
        (1, 42, "intlist", "tr_rep", ""),
        (1, 43, "inteventlist", "x_rep_eve", ""),
        (1, 44, "inteventlist", "y_rep_eve", ""),
        (1, 45, "inteventlist", "tr_rep_eve", ""),
    ),
    "mobile_sheet_table_group_cell": (
        (0, 0, "int", "canvas_scale_x", ""),
        (0, 1, "int", "canvas_scale_y", ""),
        (0, 2, "int", "canvas_center_rep_x", ""),
        (0, 3, "int", "canvas_center_rep_y", ""),
        (0, 4, "intevent", "canvas_scale_x_eve", ""),
        (0, 5, "intevent", "canvas_scale_y_eve", ""),
        (0, 9, "intevent", "canvas_rotate_z_eve", ""),
        (0, 10, "int", "canvas_dark", ""),
        (0, 11, "int", "canvas_white", ""),
        (0, 15, "intevent", "canvas_dark_eve", ""),
        (0, 19, "intevent", "canvas_white_eve", ""),
        (0, 20, "void", "delete_uis", "0:int,int,int;-1:2=delete_mod=int;"),
        (0, 21, "void", "set_canvas_height", "0:int;"),
        (1, 0, "mobile_sheet_table_group_cell_uilist", "ui", ""),
        (
            1,
            1,
            "void",
            "create_cell",
            "0:int,str;-1:0=url=str,1=outside_left_margin=int,2=outside_right_margin=int,3=inside_top_margin=int,4=inside_bottom_margin=int,5=inside_left_margin=int,6=inside_right_margin=int,7=canvas_height=int,8=canvas_height_fixed=int,9=select_enable=int,10=magnify_enable=int;",
        ),
        (1, 2, "void", "set_enable", "0:int;"),
        (1, 3, "void", "set_disenable_disp_mod", "0:int;"),
        (
            1,
            9,
            "void",
            "set_color_nor",
            "0:int,int,int,int;1:int,int,int,int,int,int,int,int;",
        ),
        (1, 10, "void", "set_color_hit", "0:int,int,int,int;"),
        (1, 15, "void", "set_select_state", "0:;-1:0=scale=int,1=white=int;"),
        (1, 16, "void", "delete_cell", "0:;1:int;-1:1=delay=int;"),
        (1, 17, "void", "set_se", "0:;-1:1=decide=str;"),
        (1, 18, "int", "check_exist", "0:;"),
        (1, 19, "void", "disp_show", "1:int;"),
        (1, 20, "void", "disp_hide", "1:int;"),
        (1, 21, "void", "set_control_enable", "0:int;"),
        (1, 22, "int", "x", ""),
        (1, 23, "int", "y", ""),
        (1, 24, "int", "tr", ""),
        (1, 25, "intevent", "x_eve", ""),
        (1, 26, "intevent", "y_eve", ""),
        (1, 27, "intevent", "tr_eve", ""),
        (1, 28, "int", "canvas_x", ""),
        (1, 29, "int", "canvas_y", ""),
        (1, 35, "void", "set_clip_left_right", "1:int,int;"),
        (1, 42, "void", "set_fixed_width", "0:int;"),
        (1, 43, "void", "set_free_pos_enable", "1:int;"),
        (1, 45, "intlist", "f", ""),
        (1, 48, "void", "set_create_anime_enable", "0:int;"),
        (1, 49, "int", "btn_id", ""),
        (1, 58, "void", "set_select_enable", "0:int;"),
        (1, 60, "int", "layer", ""),
        (1, 63, "void", "set_ui_sort_mod", "1:int;"),
        (1, 65, "intlist", "x_rep", ""),
        (1, 66, "intlist", "y_rep", ""),
        (1, 67, "intlist", "tr_rep", ""),
        (1, 68, "inteventlist", "tr_rep_eve", ""),
        (1, 69, "inteventlist", "x_rep_eve", ""),
        (1, 70, "inteventlist", "y_rep_eve", ""),
        (1, 71, "void", "set_btn_id_link_enable", "0:int;"),
    ),
    "mobile_sheet_table_group_cell_ui": (
        (0, 0, "int", "color_r", ""),
        (0, 1, "int", "color_g", ""),
        (0, 2, "int", "color_b", ""),
        (0, 3, "intevent", "color_r_eve", ""),
        (0, 4, "intevent", "color_g_eve", ""),
        (0, 5, "intevent", "color_b_eve", ""),
        (0, 6, "int", "white", ""),
        (0, 7, "intevent", "white_eve", ""),
        (
            1,
            0,
            "void",
            "create_image",
            "0:str,int,int,int,int;-1:10=select_enable=int,11=align_x_mod=int,21=load_now=int,22=rendering_enable=int,23=center_pos_mod=int,30=unit_cnt=int,31=unit_param_mod=int,32=unit_create=int,33=unit_sort_mod=int;",
        ),
        (
            1,
            1,
            "void",
            "create_button",
            "0:str,int,int,int,int;-1:10=select_enable=int,13=use_disenable_color=int;",
        ),
        (
            1,
            2,
            "void",
            "create_imgbtn",
            "0:str,int,int,int,int;-1:10=select_enable=int;",
        ),
        (
            1,
            5,
            "void",
            "create_string",
            "0:int,int,int;-1:10=select_enable=int,11=align_x_mod=int;",
        ),
        (1, 6, "void", "set_string_moji_size", "0:int;"),
        (
            1,
            7,
            "void",
            "set_string_param",
            "0:;-1:0=moji_size=int,1=moji_cnt=int,2=moji_space=int,3=line_space=int,5=kinsoku_mod=int,6=word_mod=int,7=control_mod=int,8=alignment_mod=int,11=center_moji=str;",
        ),
        (
            1,
            8,
            "void",
            "create_number",
            "0:str,int,int,int,int;-1:10=select_enable=int,11=align_x_mod=int;",
        ),
        (
            1,
            9,
            "void",
            "set_number_value",
            "0:int;-1:0=time=int,1=amount=int,2=min_time=int,3=max_time=int,4=delay=int;",
        ),
        (1, 10, "void", "set_number_param", "0:int,int,int,int,int,int;"),
        (1, 25, "void", "create_progress", "0:str,int,int,int,int;"),
        (1, 26, "void", "set_progress_value", "0:int;"),
        (1, 27, "void", "set_progress_range", "0:int,int;"),
        (1, 35, "void", "set_enable", "0:int;"),
        (1, 36, "void", "set_disenable_state", "0:;-1:0=tr=int,1=dark=int;"),
        (1, 37, "void", "set_select_state", "0:;-1:3=scale=int,4=white=int;"),
        (1, 48, "void", "set_str", "0:str;-1:1=size=int;"),
        (1, 49, "void", "set_color_nor", "1:int,int,int,int,int,int,int,int;"),
        (1, 50, "void", "set_color_hit", "1:int,int,int,int,int,int,int,int;"),
        (1, 52, "void", "set_color_not", "1:int,int,int,int,int,int,int,int;"),
        (
            1,
            53,
            "void",
            "set_moji_decoration_nor",
            "0:int,int,int,int,int,int,int,int,int;",
        ),
        (
            1,
            54,
            "void",
            "set_moji_decoration_hit",
            "0:int,int,int,int,int,int,int,int,int;",
        ),
        (
            1,
            55,
            "void",
            "set_moji_decoration_sel",
            "0:int,int,int,int,int,int,int,int,int;",
        ),
        (
            1,
            56,
            "void",
            "set_moji_decoration_not",
            "0:int,int,int,int,int,int,int,int,int;",
        ),
        (1, 66, "void", "set_cell_disenable_link_enable", "0:int;"),
        (1, 67, "intevent", "x_eve", ""),
        (1, 68, "intevent", "y_eve", ""),
        (1, 69, "int", "x", ""),
        (1, 70, "int", "y", ""),
        (1, 72, "int", "layer", ""),
        (
            1,
            74,
            "void",
            "create_waku",
            "0:str,int,int,int,int;-1:10=select_enable=int,20=waku_disp=int,21=back_disp=int,22=magnify_enable=int;",
        ),
        (1, 75, "int", "tr", ""),
        (1, 76, "int", "scale_x", ""),
        (1, 77, "int", "scale_y", ""),
        (1, 78, "int", "rotate_z", ""),
        (1, 79, "intevent", "tr_eve", ""),
        (1, 80, "intevent", "scale_x_eve", ""),
        (1, 81, "intevent", "scale_y_eve", ""),
        (1, 82, "intevent", "rotate_z_eve", ""),
        (1, 83, "int", "center_rep_x", ""),
        (1, 84, "int", "center_rep_y", ""),
        (1, 87, "int", "center_pos_x", ""),
        (1, 88, "int", "center_pos_y", ""),
        (1, 90, "intevent", "center_pos_y_eve", ""),
        (1, 91, "int", "real_scale_x", ""),
        (1, 92, "int", "real_scale_y", ""),
        (1, 95, "mobile_sheet_table_group_cell_ui_subimglist", "subimg", ""),
        (1, 96, "void", "alloc_subimg", "0:int;"),
        (1, 98, "void", "set_select_enable", "0:int;"),
        (1, 99, "void", "set_hit_patno", "0:int;"),
        (1, 101, "int", "patno", ""),
        (1, 102, "int", "dark", ""),
        (1, 104, "intevent", "patno_eve", ""),
        (1, 105, "intevent", "dark_eve", ""),
        (1, 106, "void", "set_alignment_base_size", "0:int,int;"),
        (1, 108, "void", "delete_ui", "0:;1:int;-1:1=delay=int;"),
        (1, 109, "void", "set_se", "0:;-1:0=push=str,1=decide=str;"),
        (1, 110, "int", "check_exist", "0:;"),
        (1, 113, "intlist", "x_rep", ""),
        (1, 114, "intlist", "y_rep", ""),
        (1, 115, "intlist", "tr_rep", ""),
        (1, 116, "inteventlist", "x_rep_eve", ""),
        (1, 117, "inteventlist", "y_rep_eve", ""),
        (1, 118, "inteventlist", "tr_rep_eve", ""),
        (1, 119, "int", "disp", ""),
        (1, 120, "int", "blend", ""),
        (1, 121, "void", "change_file", "0:str;-1:2=width=int,3=height=int;"),
        (1, 122, "intlist", "f", ""),
        (1, 125, "int", "btn_id", ""),
        (1, 127, "intlist", "scale_x_rep", ""),
        (1, 128, "intlist", "scale_y_rep", ""),
        (1, 129, "inteventlist", "scale_x_rep_eve", ""),
        (1, 130, "inteventlist", "scale_y_rep_eve", ""),
        (1, 131, "int", "get_string_text_height", "0:;"),
        (1, 132, "void", "set_cell_disenable_state_enable", "0:int;"),
        (1, 134, "void", "set_clip_left_right", "0:int,int;"),
        (1, 135, "void", "set_clip_top_bottom", "0:int,int;"),
        (1, 136, "void", "set_clip_left", "0:int;"),
        (1, 137, "void", "set_clip_right", "0:int;"),
        (1, 141, "void", "init_own_clip", "0:;"),
        (1, 143, "void", "set_own_clip_left_right", "0:int,int;"),
        (1, 146, "void", "set_own_clip_right", "0:int;"),
        (1, 149, "int", "own_clip_left", ""),
        (1, 150, "int", "own_clip_right", ""),
        (1, 153, "intevent", "own_clip_left_eve", ""),
        (1, 154, "intevent", "own_clip_right_eve", ""),
        (1, 155, "intevent", "own_clip_top_eve", ""),
        (1, 156, "intevent", "own_clip_bottom_eve", ""),
        (1, 157, "void", "set_btn_id_link_enable", "0:int;"),
        (1, 158, "int", "width", ""),
        (1, 159, "int", "height", ""),
        (1, 160, "intevent", "width_eve", ""),
        (1, 161, "intevent", "height_eve", ""),
        (
            1,
            162,
            "void",
            "create_ssobj",
            "0:str,int,int,int,int;-1:10=select_enable=int,21=load_now=int;",
        ),
        (1, 163, "mobile_ssobj", "ssobj", ""),
        (
            1,
            165,
            "void",
            "create_particle",
            "0:str,int,int,int,int;-1:30=generator_count=int,31=auto_free=int,32=particle=str;",
        ),
        (1, 167, "mobile_particle", "particle", ""),
        (1, 168, "void", "create_omv", "0:str,int,int,int,int;-1:30=loop=int;"),
        (1, 171, "mobile_sheet_table_group_cell_ui_unitlist", "unit", ""),
        (1, 172, "int", "check_pixel", "0:int,int;"),
        (1, 173, "int", "get_image_size", "0:intref,intref;"),
    ),
    "mobile_sheet_table_group_cell_ui_subimg": (
        (0, 3, "intevent", "color_r_eve", ""),
        (0, 4, "intevent", "color_g_eve", ""),
        (0, 5, "intevent", "color_b_eve", ""),
        (0, 7, "intevent", "white_eve", ""),
        (0, 10, "intevent", "pre_rotate_z_eve", ""),
        (1, 0, "void", "create_image", "0:str;"),
        (1, 17, "int", "scale_x", ""),
        (1, 18, "int", "scale_y", ""),
        (1, 20, "int", "center_pos_x", ""),
        (1, 21, "int", "center_pos_y", ""),
        (1, 29, "intevent", "tr_eve", ""),
        (1, 30, "intevent", "scale_x_eve", ""),
        (1, 31, "intevent", "scale_y_eve", ""),
        (1, 32, "intevent", "rotate_z_eve", ""),
        (1, 41, "int", "patno", ""),
        (1, 55, "inteventlist", "tr_rep_eve", ""),
        (1, 57, "int", "blend", ""),
        (1, 77, "mobile_particle", "particle", ""),
        (1, 78, "void", "create_omv", "0:str;-1:0=loop=int;"),
        (1, 79, "void", "load_particle", "0:str,str;"),
        (1, 80, "intlist", "scale_x_rep", ""),
        (1, 81, "intlist", "scale_y_rep", ""),
        (1, 82, "inteventlist", "scale_x_rep_eve", ""),
        (1, 83, "inteventlist", "scale_y_rep_eve", ""),
    ),
    "mobile_sheet_table_group_cell_ui_subimglist": (
        (0, 0, "mobile_sheet_table_group_cell_ui_subimg", "array", ""),
    ),
    "mobile_sheet_table_group_cell_ui_unit": (
        (1, 3, "int", "disp", ""),
        (1, 4, "int", "patno", ""),
        (1, 5, "int", "x", ""),
        (1, 6, "int", "y", ""),
        (1, 7, "int", "tr", ""),
        (1, 11, "intevent", "tr_eve", ""),
        (1, 13, "void", "set_param", "0:int,int,int,int,int;"),
        (1, 14, "void", "set_pos", "0:int,int;"),
        (1, 26, "int", "scale_x", ""),
        (1, 27, "int", "scale_y", ""),
        (1, 28, "int", "rotate_z", ""),
        (1, 31, "int", "center_rep_x", ""),
        (1, 32, "int", "center_rep_y", ""),
        (1, 66, "intevent", "scale_x_eve", ""),
        (1, 67, "intevent", "scale_y_eve", ""),
        (1, 68, "intevent", "rotate_z_eve", ""),
        (1, 73, "inteventlist", "x_rep_eve", ""),
    ),
    "mobile_sheet_table_group_cell_ui_unitlist": (
        (0, 0, "mobile_sheet_table_group_cell_ui_unit", "array", ""),
    ),
    "mobile_sheet_table_group_cell_uilist": (
        (0, 0, "mobile_sheet_table_group_cell_ui", "array", ""),
    ),
    "mobile_sheet_table_group_celllist": (
        (0, 0, "mobile_sheet_table_group_cell", "array", ""),
    ),
    "mobile_sheet_table_grouplist": ((0, 0, "mobile_sheet_table_group", "array", ""),),
    "mobile_sheet_tablelist": ((0, 0, "mobile_sheet_table", "array", ""),),
    "mobile_sheetlist": ((0, 0, "mobile_sheet", "array", ""),),
    "mobile_skmap": (
        (0, 2, "void", "add_keys_with_index", "0:strlistref,int,int;"),
        (1, 0, "void", "init_map", "0:;"),
        (1, 1, "void", "add_key", "0:str;"),
        (1, 2, "void", "delete_key", "0:str;"),
        (1, 4, "int", "check_exist_key", "0:str;"),
        (1, 7, "mobile_skmap_key", "key", ""),
        (1, 8, "mobile_keymap_valuelist", "ind", ""),
        (1, 9, "int", "get_map_cnt", "0:;"),
        (1, 10, "void", "sort_for_index", "0:;"),
    ),
    "mobile_skmap_key": (
        (1, 0, "int", "get_index", "0:str;"),
        (1, 1, "void", "set_int_value", "0:str,int;"),
        (1, 2, "int", "get_int_value", "0:str;"),
        (1, 3, "void", "set_str_value", "0:str,str;"),
    ),
    "mobile_skmaplist": ((0, 0, "mobile_skmap", "array", ""),),
    "mobile_smartbeat": (
        (0, 0, "void", "set_user_id", "0:str;"),
        (0, 1, "void", "leave_bread_crumbs", "0:str;"),
        (0, 2, "void", "add_extra_data", "0:str,str;"),
    ),
    "mobile_sndbuf": (
        (0, 0, "void", "load", "0:str;"),
        (0, 1, "void", "free", "0:;"),
    ),
    "mobile_sndbuflist": ((0, 0, "mobile_sndbuf", "array", ""),),
    "mobile_socketio": (
        (
            0,
            3,
            "void",
            "json_parser_get_list_int_value_for_list",
            "0:int,int,intlistref,int;-1:0=path=str;",
        ),
        (1, 0, "void", "start_connection", "0:str;"),
        (1, 1, "int", "get_state", "0:;"),
        (1, 2, "int", "get_received_count", "0:;"),
        (1, 3, "int", "send_str", "0:str,str;-1:11=with_ack=int;"),
        (1, 4, "void", "stop_connection", "0:;"),
        (1, 7, "void", "json_table_add_list", "0:str;-1:0=path=str;"),
        (1, 8, "void", "json_table_add_value", "0:str,int;-1:0=path=str;"),
        (1, 9, "void", "json_table_init", "0:;"),
        (1, 10, "void", "json_list_add_table", "0:;-1:0=path=str;"),
        (1, 13, "int", "json_parser_get_list_cnt", "0:;-1:0=path=str;"),
        (1, 15, "void", "json_parser_parsing", "0:;"),
        (1, 16, "int", "json_parser_get_table_int_value", "0:str;-1:0=path=str;"),
        (1, 17, "str", "json_parser_get_table_str_value", "0:str;-1:0=path=str;"),
        (1, 18, "int", "json_parser_get_list_int_value", "0:int;-1:0=path=str;"),
        (1, 23, "int", "send_json", "0:str;-1:0=json_table_init=int;"),
        (
            1,
            25,
            "int",
            "json_parser_check_exist_table_int_value",
            "0:str;-1:0=path=str;",
        ),
        (1, 35, "str", "get_received_event", "0:;"),
        (1, 39, "int", "json_parser_check_exist_list", "0:;-1:0=path=str;"),
        (1, 51, "void", "delete_received_data_one", "0:;"),
    ),
    "mobile_socketiolist": ((0, 0, "mobile_socketio", "array", ""),),
    "mobile_ssobj": (
        (1, 0, "void", "play", "0:str;-1:1=delay=int,10=loop_cnt=int;"),
        (1, 3, "void", "set_reverse_lr", "0:int;"),
        (1, 8, "int", "check_motion_exist", "0:str;"),
        (1, 9, "void", "play_loop", "0:str;-1:1=delay=int;"),
        (1, 10, "void", "play_oneshot", "0:str;-1:1=delay=int;"),
        (1, 14, "void", "stop", "0:;-1:0=base_motion=int;"),
        (1, 16, "int", "check", "0:;"),
        (1, 18, "void", "change_oneshot", "0:;"),
        (1, 21, "void", "end", "0:;"),
        (1, 29, "int", "get_total_time", "0:;"),
        (1, 40, "void", "plays", "0:list;-1:1=delay=int,10=loop_cnt=int;"),
        (1, 41, "int", "get_motion_time", "0:str;-1:10=loop_cnt=int;"),
        (1, 42, "int", "get_motions_time", "0:list;"),
        (1, 44, "void", "set_speed", "0:int;"),
        (1, 46, "void", "set_base_motion", "0:str;-1:0=next=int,10=loop_cnt=int;"),
        (1, 48, "void", "init_base_motion", "0:;"),
        (1, 49, "int", "is_base_motion", "0:;"),
        (1, 53, "void", "set_hit_box", "0:int,int,int,int;"),
        (1, 56, "void", "set_auto_free", "0:;"),
        (1, 59, "int", "get_motion_box", "0:str,intref,intref,intref,intref;"),
        (1, 62, "void", "set_stop_time", "0:int;"),
    ),
    "mobile_touch": (
        (0, 0, "int", "get_all", "0:intlistref;-1:0=time=int;"),
        (1, 0, "int", "get_new", "0:;"),
        (1, 1, "int", "check_exist", "0:int;"),
        (
            1,
            2,
            "int",
            "get_cell_flick_power_dot",
            "0:int,int,int,int,int,intref,intref;",
        ),
        (
            1,
            3,
            "int",
            "get_sheet_control",
            "0:intref,intref,intref,intref,intref,intref;2:intref,intref,intref,intref,intref,intref,intref,intref;",
        ),
        (1, 4, "int", "check_move", "0:int;"),
        (1, 7, "int", "get_stage_pos", "0:int,intref,intref;"),
        (1, 8, "int", "get_flick_power_mil", "0:int,intref,intref;"),
        (1, 9, "int", "check_end", "0:int;"),
        (1, 10, "void", "init_sheet_control", "0:;"),
        (1, 12, "int", "get_cell_pos", "0:int,int,int,int,int,intref,intref;"),
        (1, 22, "int", "get_time", "0:int;"),
        (1, 23, "void", "init_with_sheet_control", "0:;"),
        (1, 24, "void", "init", "0:;"),
        (1, 25, "int", "get_instant_tap", "0:;"),
        (1, 26, "void", "init_without_sheet_control", "0:;"),
        (
            1,
            27,
            "int",
            "get_sheet_control_real",
            "2:intref,intref,intref,intref,intref,intref,intref,intref;",
        ),
    ),
}

_FLIX_EXTENDED_FORMS = _FLIX_FORMS | {
    "mobile_appstore_verify": 1000066,
    "mobile_photonchat": 1000067,
    "mobile_photonchatlist": 1000068,
    "mobile_sysui": 1000069,
    "mobile_sysui_chatbox": 1000070,
}
_FLIX_EXTENDED_MEMBERS = {
    "global": (
        (1, 32, "keyboard", "keyboard", ""),
        (1, 33, "mobile_sysui", "sysui", ""),
        (1, 40, "mobile_photonchatlist", "photonchat", ""),
    ),
    "intevent": ((1, 4, "void", "repeat", "0:int,int,int,int,int;"),),
    "intlist": (
        (1, 0, "int", "check_exist_not_zero", "0:int,int;"),
        (1, 5, "int", "check_exist_num_greater_or_equal", "0:int,int,int;"),
    ),
    "keyboard": ((1, 0, "int", "get_height", "0:;"),),
    "str": (
        (1, 0, "str", "get_sha256_hash", "0:;-1:0=key=str;"),
        (1, 3, "str", "get_ui_encode_str", "0:;"),
        (1, 4, "str", "get_base64_encode_str", "0:;"),
        (1, 5, "str", "get_base64_decode_str", "0:;"),
    ),
    "strlist": (
        (1, 1, "void", "copy", "0:int,strlistref,int,int;"),
        (1, 8, "int", "find_real", "0:int,int,str;"),
    ),
    "system": (
        (1, 46, "int", "get_safe_area_margin_top", "0:;"),
        (1, 47, "int", "get_safe_area_margin_bottom", "0:;"),
        (1, 48, "int", "get_safe_area_margin_left", "0:;"),
        (1, 49, "int", "get_safe_area_margin_right", "0:;"),
        (1, 53, "str", "get_gzip_base64_decode_str", "0:str;"),
        (1, 54, "void", "request_review", "0:;"),
        (1, 55, "void", "request_tracking_authorization", "0:;"),
        (1, 56, "int", "get_tracking_authorization_status", "0:;"),
    ),
    "mobile_appstore": ((1, 8, "mobile_appstore_verify", "verify", ""),),
    "mobile_appstore_item_info": (
        (1, 8, "int", "get_invalid_id_cnt", "0:;"),
        (1, 9, "str", "get_invalid_id", "0:int;"),
        (1, 12, "str", "get_item_name_for_id", "0:str;"),
    ),
    "mobile_appstore_verify": (
        (1, 1, "int", "request", "0:str;-1:0=sync=int,1=is_sandbox=int;"),
        (1, 2, "int", "get_status", "0:;"),
        (1, 4, "str", "get_error_str", "0:;"),
        (1, 5, "int", "get_result_code", "0:;"),
        (1, 6, "str", "get_result_str", "0:;"),
    ),
    "mobile_connect": (
        (1, 8, "void", "json_list_add_int_value", "0:int;-1:0=path=str;"),
        (1, 69, "void", "json_table_add_int_value", "0:str,int;-1:0=path=str;"),
        (1, 70, "void", "json_table_add_str_value", "0:str,str;-1:0=path=str;"),
        (1, 72, "void", "json_list_add_str_value", "0:str;-1:0=path=str;"),
    ),
    "mobile_dialogbox": (
        (1, 2, "int", "check_open", "0:;"),
        (
            1,
            3,
            "void",
            "open_edit_box_async",
            "0:;-1:0=title_str=str,1=start_str=str,2=init_str=str,3=ok_btn_str=str,4=cancel_btn_str=str,5=init_btn_str=str;",
        ),
        (1, 4, "int", "get_edit_box_result", "0:;"),
    ),
    "mobile_extend": (
        (1, 26, "void", "delete", "0:str;"),
        (1, 65, "int", "check_resource_hash", "0:str,str;"),
        (
            1,
            67,
            "int",
            "copy_from_resource",
            "1:str,str;-1:1=already_exist_no_copy=int;",
        ),
    ),
    "mobile_flixcfg": ((1, 3, "int", "auto_power_off", ""),),
    "mobile_flixcfg_sound_volume": (
        (1, 0, "int", "all", ""),
        (1, 7, "int", "bgm_fade", ""),
    ),
    "mobile_ikmap": ((0, 1, "void", "add_key_with_index", "0:int,int;"),),
    "mobile_int64str": (
        (1, 0, "str", "add", "0:str,str;1:str,int;"),
        (1, 1, "str", "sub", "0:str,str;1:str,int;2:int,str;"),
        (1, 2, "str", "mul", "0:str,str;1:str,int;2:int,str;3:int,int;"),
        (1, 4, "str", "mod", "0:str,str;1:str,int;"),
        (1, 5, "int", "cmp", "0:str,str;1:str,int;2:int,str;3:int,int;"),
        (1, 7, "str", "min", "0:str,str;1:str,int;"),
    ),
    "mobile_json": (
        (
            0,
            3,
            "void",
            "list_get_str_value_for_list",
            "0:int,int,strlistref,int;-1:0=path=str;",
        ),
        (1, 11, "void", "list_add_int_value", "0:int;-1:0=path=str;"),
        (1, 24, "int", "table_check_exist_int64str_value", "0:str;-1:0=path=str;"),
        (1, 25, "str", "table_get_int64str_value", "0:str;-1:0=path=str;"),
        (
            1,
            29,
            "void",
            "list_get_int64str_value_for_list",
            "0:int,int,strlistref,int;-1:0=path=str;",
        ),
        (1, 30, "void", "table_add_int_value", "0:str,int;-1:0=path=str;"),
        (1, 31, "void", "table_add_str_value", "0:str,str;-1:0=path=str;"),
        (1, 33, "void", "list_add_str_value", "0:str;-1:0=path=str;"),
    ),
    "mobile_local_notification": (
        (1, 1, "void", "delete", "0:str;"),
        (1, 2, "void", "delete_all", "0:;"),
    ),
    "mobile_particle_group": (
        (1, 1, "void", "set_time", "1:int,int;"),
        (1, 130, "void", "set_fixed_scale", "1:int,int;"),
    ),
    "mobile_particle_occur": (
        (1, 1, "void", "set_time", "0:int;1:int,int;"),
        (1, 111, "void", "set_appear_area_rect", "0:int,int,int,int;"),
        (1, 129, "void", "set_fixed_scale", "1:int,int;"),
    ),
    "mobile_particle_unit": (
        (1, 0, "void", "set_alive_time", "1:int,int;"),
        (1, 1, "void", "set_show_tr_time", "1:int,int;"),
        (1, 4, "void", "set_show_scale_time", "1:int,int;"),
        (1, 15, "void", "set_hide_tr_time", "1:int,int;"),
        (1, 18, "void", "set_hide_scale_time", "1:int,int;"),
        (1, 40, "void", "set_variable_scale_start", "1:int,int;"),
        (1, 30, "void", "set_variable_vector_move_time", "0:int;1:int,int;"),
        (1, 34, "void", "set_variable_vector_move_scale_mod", "0:int;"),
        (1, 65, "void", "set_eternal_x_move_distance", "0:int;"),
        (1, 67, "void", "set_eternal_y_move_time", "1:int,int;"),
        (1, 69, "void", "set_eternal_y_move_distance", "0:int;"),
        (1, 81, "void", "set_sin_scale_time", "1:int,int;"),
        (1, 83, "void", "set_sin_x_move", "1:int,int;"),
        (1, 84, "void", "set_sin_x_move_time", "0:int;1:int,int;"),
        (1, 85, "void", "set_sin_x_move_start_random", "0:int;"),
        (1, 86, "void", "set_sin_y_move", "1:int,int;"),
        (1, 87, "void", "set_sin_y_move_time", "0:int;"),
        (1, 88, "void", "set_sin_y_move_start_random", "0:int;"),
        (1, 94, "void", "set_appear_area_circle", "1:int,int;"),
        (1, 105, "void", "set_fixed_tr", "1:int,int;"),
    ),
    "mobile_photonchat": (
        (
            1,
            3,
            "void",
            "start_connection",
            "0:str,str,str,str,str;-1:0=namespace=str,1=cookie_url=str,2=cookie_name=str,3=force_websocket=int,4=force_polling=int,10=auth_id=str,11=auth_pass=str,12=region_str=str;",
        ),
        (1, 4, "void", "stop_connection", "0:;"),
        (1, 7, "int", "get_state", "0:;"),
        (1, 8, "int", "get_error_code", "0:;"),
        (1, 9, "str", "get_error_str", "0:;"),
        (1, 10, "void", "delete_received_data_one", "0:;"),
        (1, 15, "int", "get_received_element_cnt", "0:;"),
        (1, 16, "int", "get_received_element_type", "0:;-1:0=element_no=int;"),
        (1, 17, "str", "get_received_element_str", "0:;-1:0=element_no=int;"),
        (1, 18, "int", "get_received_element_int", "0:;-1:0=element_no=int;"),
        (1, 19, "int", "check_received_element_is_json", "0:;-1:0=element_no=int;"),
        (1, 21, "int", "get_received_count", "0:;"),
        (1, 26, "int", "private_send_str", "0:str,str;"),
        (1, 27, "int", "channel_send_str", "0:str,str;"),
        (1, 33, "void", "data_list_init", "0:;"),
        (1, 34, "void", "data_list_add_str", "0:str;"),
        (1, 35, "void", "data_list_add_int", "0:int;"),
        (1, 36, "void", "data_list_add_json_string", "0:str;"),
        (1, 37, "void", "data_list_add_json_table", "0:;"),
        (1, 77, "int", "get_state_for_connection", "0:;"),
        (1, 79, "str", "pop_error_str_for_connection", "0:;"),
        (1, 80, "str", "pop_error_str_for_server", "0:;"),
        (1, 81, "str", "pop_error_str_for_client", "0:;"),
        (1, 82, "str", "pop_error_str_for_warning", "0:;"),
        (1, 83, "str", "pop_error_str_for_join", "0:;"),
        (1, 84, "int", "get_error_cnt_for_connection", "0:;"),
        (1, 85, "int", "get_error_cnt_for_join", "0:;"),
        (1, 87, "int", "get_error_cnt_for_server", "0:;"),
        (1, 88, "int", "get_error_cnt_for_warning", "0:;"),
        (
            1,
            89,
            "int",
            "get_error_cnt_for_all",
            "0:;1:intref,intref,intref,intref,intref,intref;",
        ),
        (1, 90, "void", "join_channel", "0:__args;-1:0=log_history_count=int;"),
        (1, 92, "void", "leave_channel", "1:str;"),
        (1, 100, "str", "pop_error_str_for_info", "0:;"),
        (1, 101, "int", "get_error_cnt_for_info", "0:;"),
        (1, 111, "int", "get_channel_join_state", "0:str;"),
        (1, 113, "void", "set_online_status", "0:int;-1:0=message=str;"),
        (1, 114, "void", "add_friend", "0:str;"),
        (1, 121, "int", "get_friend_status", "0:str;"),
    ),
    "mobile_photonchatlist": ((0, 0, "mobile_photonchat", "array", ""),),
    "mobile_sheet_table": (
        (1, 7, "int", "x", ""),
        (1, 9, "int", "tr", ""),
        (1, 10, "intevent", "x_eve", ""),
        (1, 25, "intlist", "y_rep", ""),
    ),
    "mobile_sheet_table_group": ((1, 15, "void", "set_clip_left_right", "1:int,int;"),),
    "mobile_sheet_table_group_cell": (
        (1, 30, "int", "canvas_tr", ""),
        (1, 33, "intevent", "canvas_tr_eve", ""),
        (1, 64, "void", "delete_ui_all", "0:int;"),
    ),
    "mobile_sheet_table_group_cell_ui": (
        (1, 111, "void", "disp_show", "1:int;"),
        (1, 112, "void", "disp_hide", "1:int;"),
        (1, 133, "void", "set_clip_rect", "0:int,int,int,int;"),
        (1, 144, "void", "set_own_clip_top_bottom", "0:int,int;"),
        (1, 145, "void", "set_own_clip_left", "0:int;"),
        (1, 147, "void", "set_own_clip_top", "0:int;"),
        (1, 148, "void", "set_own_clip_bottom", "0:int;"),
        (1, 180, "int", "get_string_text_width", "0:;"),
    ),
    "mobile_sheet_table_group_cell_ui_subimg": (
        (1, 0, "void", "create_image", "0:str;1:str,int,int;"),
        (1, 16, "int", "tr", ""),
        (1, 56, "int", "disp", ""),
    ),
    "mobile_skmap": (
        (0, 0, "void", "add_key_with_index", "0:str,int;"),
        (1, 6, "str", "get_key_for_index", "0:int;"),
    ),
    "mobile_skmap_key": (
        (1, 4, "str", "get_str_value", "0:str;"),
        (1, 6, "void", "resize_int_list", "0:str,int;"),
        (1, 13, "void", "set_int_list", "0:str,int,int;"),
    ),
    "mobile_ssobj": (
        (1, 2, "void", "set_scale_rep", "0:int,int;"),
        (1, 11, "void", "pause", "0:;"),
        (1, 17, "void", "stop_end", "0:;"),
        (1, 31, "void", "set_time_now", "0:int;"),
        (1, 57, "void", "change_texture", "0:str;"),
    ),
    "mobile_sysui": ((1, 0, "mobile_sysui_chatbox", "chatbox", ""),),
    "mobile_sysui_chatbox": (
        (1, 0, "void", "create", "0:str,int,int,int,int;-1:0=disp=int;"),
        (1, 1, "void", "delete", "0:;"),
        (1, 2, "void", "set_value", "0:str;"),
        (1, 3, "str", "get_value", "0:;"),
        (1, 4, "void", "set_rect", "0:int,int,int,int;"),
        (1, 12, "void", "end_edit", "0:;"),
        (1, 13, "int", "check_exist", "0:;"),
        (1, 14, "void", "set_moji_size", "0:int;"),
        (1, 15, "int", "check_end_flag", "0:;-1:0=init=int;"),
        (1, 17, "void", "set_disp", "0:int;"),
        (1, 18, "void", "set_moji_color", "0:int,int,int,int;"),
        (1, 19, "void", "set_background_color", "0:int,int,int,int;"),
    ),
}


def _override_elements(base, forms, overrides, named_args):
    members = tuple(
        (ET_COMMAND if spec else ET_PROPERTY, parent, ret, name, owner, 0, code, spec)
        for parent, rows in overrides.items()
        for owner, code, ret, name, spec in rows
    )
    names = {(r[1], r[3]) for r in members}
    codes = {(r[1], *r[4:7]) for r in members}
    inherited = []
    for row in base:
        key = row[1], row[3]
        if row[1] not in forms or key in names or (row[1], *row[4:7]) in codes:
            continue
        if key in named_args:
            spec = row[7]
            prefix = spec.removesuffix(";") + "," if "-1:" in spec else spec + "-1:"
            row = (*row[:7], prefix + named_args[key])
        inherited.append(row)
    return tuple(inherited) + members


def _flix_purchase_query(name):
    return (
        (1, "mobile_googleplay", "void", name, 0, 0, 0, "0:str;"),
        (1, "mobile_googleplay", "int", name + "_result", 0, 0, 1, "0:;"),
        (1, "mobile_googleplay", "int", name + "_status", 0, 0, 2, "0:;"),
        (1, "mobile_googleplay", "str", name + "_error_msg", 0, 0, 3, "0:;"),
    )


_FLIX_ELEMENTS = _override_elements(
    _MODERN_ELEMENTS,
    _FLIX_FORMS,
    _FLIX_MEMBERS,
    {
        ("intevent", "turn"): "0=count=int;",
        ("intevent", "yure"): "0=count=int,1=attenuation=int;",
        ("pcm", "play"): "1=delay=int;",
        ("pcmch", "play"): "20=delay=int;",
    },
)

_MESSAGE_BLOCK_NAMES = (
    ("global", "ELM_GLOBAL_KOE"),
    ("global", "ELM_GLOBAL_SET_FACE"),
    ("global", "ELM_GLOBAL_SET_NAMAE"),
    ("global", "ELM_GLOBAL_PRINT"),
    ("global", "ELM_GLOBAL_RUBY"),
    ("global", "ELM_GLOBAL_NL"),
    ("global", "ELM_GLOBAL_NLI"),
    ("mwnd", "ELM_MWND_KOE"),
    ("mwnd", "ELM_MWND_SET_FACE"),
    ("mwnd", "ELM_MWND_SET_NAMAE"),
    ("mwnd", "ELM_MWND_PRINT"),
    ("mwnd", "ELM_MWND_RUBY"),
    ("mwnd", "ELM_MWND_NL"),
    ("mwnd", "ELM_MWND_NLI"),
)
_READ_FLAG_NAMES = (
    ("global", "ELM_GLOBAL_PRINT"),
    ("global", "ELM_GLOBAL_KOE"),
    ("global", "ELM_GLOBAL_KOE_PLAY_WAIT"),
    ("global", "ELM_GLOBAL_KOE_PLAY_WAIT_KEY"),
    ("global", "ELM_GLOBAL_SEL"),
    ("global", "ELM_GLOBAL_SEL_CANCEL"),
    ("global", "ELM_GLOBAL_SELMSG"),
    ("global", "ELM_GLOBAL_SELMSG_CANCEL"),
    ("global", "ELM_GLOBAL_SELBTN"),
    ("global", "ELM_GLOBAL_SELBTN_CANCEL"),
    ("global", "ELM_GLOBAL_SELBTN_START"),
    ("global", "ELM_GLOBAL_SEL_IMAGE"),
    ("mwnd", "ELM_MWND_PRINT"),
    ("mwnd", "ELM_MWND_KOE"),
    ("mwnd", "ELM_MWND_KOE_PLAY_WAIT"),
    ("mwnd", "ELM_MWND_KOE_PLAY_WAIT_KEY"),
    ("mwnd", "ELM_MWND_SEL"),
    ("mwnd", "ELM_MWND_SEL_CANCEL"),
    ("mwnd", "ELM_MWND_SELMSG"),
    ("mwnd", "ELM_MWND_SELMSG_CANCEL"),
)
_SELECTION_COMMANDS = (
    "ELM_GLOBAL_SEL",
    "ELM_GLOBAL_SEL_CANCEL",
    "ELM_GLOBAL_SELMSG",
    "ELM_GLOBAL_SELMSG_CANCEL",
    "ELM_GLOBAL_SEL_IMAGE",
)


_EARLY_Z_LABEL_COUNT = 100


@dataclass(frozen=True, slots=True)
class _Profile:
    forms: dict[str, int]
    elements: tuple[tuple[int, str, str, str, int, int, int, str], ...]
    message_block_names: tuple[tuple[str, str], ...] = _MESSAGE_BLOCK_NAMES
    read_flag_names: tuple[tuple[str, str], ...] = _READ_FLAG_NAMES
    selection_commands: tuple[str, ...] = _SELECTION_COMMANDS
    selection_block: tuple[int, int | None] | None = (
        CD_SEL_BLOCK_START,
        CD_SEL_BLOCK_END,
    )
    string_xor_multiplier: int = SCENE_STRING_XOR_MULTIPLIER_DEFAULT
    shuffle_strings: bool = True
    lowercase_inc_strings: bool = False
    allow_property_out_of_command: bool = False
    allow_empty_global_property: bool = False
    early_bytecode: bool = False
    logical_and_precedence: int = 2
    z_label_count: int = 1000
    z_label_digits: tuple[int, int] = (1, 3)
    named_int_reference_arguments: frozenset[tuple[str, str, str]] = frozenset()


def _with_returns(elements, members, ret="void"):
    return tuple(
        (*row[:2], ret, *row[3:]) if (row[1], row[3]) in members else row
        for row in elements
    )


_PROFILES = {0: _Profile(_MODERN_FORMS, _MODERN_ELEMENTS)}
_PROFILES[1] = replace(
    _PROFILES[0],
    elements=tuple(
        row
        for row in _MODERN_ELEMENTS
        if (row[1], row[3]) not in _MESSAGE_HISTORY_MEMBERS
    ),
)
_PROFILES[2] = _Profile(
    _LEGACY_FORMS,
    tuple(
        (*row[:3], row[3].removeprefix("__"), *row[4:])
        if row[1] == "keylist" and row[0] == ET_COMMAND
        else row
        for row in _PROFILES[1].elements
        if row[1] not in _INPUT_FORMS and (row[1], row[3]) not in _INPUT_MEMBERS
    ),
)
_PROFILES[14] = replace(
    _PROFILES[2],
    z_label_count=_EARLY_Z_LABEL_COUNT,
    elements=_with_returns(
        _PROFILES[2].elements,
        {
            ("global", "wait_wipe"),
            ("global", "koe_wait_key"),
            ("global", "exkoe"),
            ("counter", "wait_key"),
            ("pcmch", "wait_key"),
            ("pcmch", "wait_fade_key"),
        },
    ),
    read_flag_names=tuple(
        item
        for item in _PROFILES[2].read_flag_names
        if item != ("global", "ELM_GLOBAL_KOE")
    ),
    allow_property_out_of_command=True,
    logical_and_precedence=1,
    selection_commands=(),
    selection_block=None,
)
_PROFILES[4] = replace(
    _PROFILES[14],
    read_flag_names=_PROFILES[2].read_flag_names,
    z_label_digits=(2, 2),
)
_PROFILES[6] = replace(
    _PROFILES[14],
    string_xor_multiplier=0,
    shuffle_strings=False,
    read_flag_names=tuple(
        item
        for item in _PROFILES[14].read_flag_names
        if item != ("global", "ELM_GLOBAL_KOE_PLAY_WAIT")
    ),
)
_PROFILES[3] = replace(
    _PROFILES[2],
    z_label_count=_EARLY_Z_LABEL_COUNT,
    elements=_PROFILES[2].elements
    + tuple(
        (*row[:3], EXKOE_VOID_NAME, *row[4:])
        for row in _PROFILES[14].elements
        if (row[1], row[3]) == ("global", "exkoe")
    ),
)
_PROFILES[7] = replace(
    _PROFILES[2],
    z_label_count=_EARLY_Z_LABEL_COUNT,
    string_xor_multiplier=0,
    shuffle_strings=False,
    read_flag_names=_PROFILES[14].read_flag_names,
    elements=_with_returns(
        _PROFILES[2].elements,
        {
            ("global", "wait_wipe"),
            ("global", "exkoe"),
            ("global", "exkoe_play_wait_key"),
            ("counter", "wait_key"),
            ("pcmch", "wait_fade_key"),
            ("mov", "play_wait_key"),
        },
    ),
    message_block_names=tuple(
        item
        for item in _PROFILES[2].message_block_names
        if item != ("global", "ELM_GLOBAL_RUBY")
    ),
)
_PROFILES[15] = replace(
    _PROFILES[7],
    forms=_PROFILES[7].forms | {"intlistref": 11, "frameaction": 1212},
    elements=_with_returns(_PROFILES[7].elements, {("pcmch", "wait_key")}),
    selection_commands=(),
    selection_block=None,
    allow_property_out_of_command=True,
    named_int_reference_arguments=frozenset(
        {("global", "wipe", "key_skip"), ("global", "mask_wipe", "key_skip")}
    ),
)
_PROFILES[11] = replace(_PROFILES[2], allow_property_out_of_command=True)
_PROFILES[12] = replace(_PROFILES[0], allow_empty_global_property=True)
_PROFILES[17] = replace(
    _PROFILES[2],
    elements=tuple(
        (ET_PROPERTY, "global", "worldlist", "world", 0, 0, 47, "")
        if (row[1], row[3]) == ("global", "msgbtn")
        else row
        for row in _PROFILES[2].elements
    ),
)
_PROFILES[5] = replace(
    _PROFILES[0],
    forms=_FLIX_FORMS,
    elements=_FLIX_ELEMENTS + _flix_purchase_query("check_item_in_hand"),
)
_PROFILES[9] = replace(_PROFILES[5], selection_block=None)
_PROFILES[16] = replace(_PROFILES[9], z_label_count=_EARLY_Z_LABEL_COUNT)
_PROFILES[10] = replace(_PROFILES[5], selection_block=(CD_SEL_BLOCK_START, None))
_PROFILES[8] = replace(
    _PROFILES[5],
    elements=_FLIX_ELEMENTS
    + _flix_purchase_query("check_item_in_hand_v2")
    + (
        (1, "mobile_googleplay", "void", "acknowledge_item", 0, 0, 27, "0:str;"),
        (1, "mobile_googleplay", "int", "acknowledge_item_status", 0, 0, 28, "0:;"),
        (1, "mobile_googleplay", "str", "acknowledge_item_error_msg", 0, 0, 29, "0:;"),
    ),
)
_PROFILES[13] = replace(
    _PROFILES[8],
    forms=_FLIX_EXTENDED_FORMS,
    elements=_override_elements(
        _with_returns(
            _PROFILES[8].elements,
            {
                ("mobile_googleplay", "check_item_in_hand_v2"),
                ("mobile_googleplay", "get_item_info"),
                ("mobile_googleplay", "purchase_item"),
                ("mobile_googleplay", "use_item"),
            },
            "int",
        ),
        _FLIX_EXTENDED_FORMS,
        _FLIX_EXTENDED_MEMBERS,
        {
            ("intevent", "turn"): "1=attenuation=int,3=sync=int;",
            ("intevent", "yure"): "3=sync=int;",
            ("intevent", "loop"): "3=sync=int;",
            ("intevent", "timetable_loop"): "3=sync=int;",
            ("mobile_extend", "add_link_bgm"): "1=is_resource=int;",
            ("mobile_extend", "add_link_dat"): "1=is_resource=int;",
            ("mobile_extend", "add_link_g00"): "1=is_resource=int;",
            ("mobile_extend", "add_link_mov"): "1=is_resource=int;",
            ("mobile_extend", "add_link_ssd"): "1=is_resource=int;",
            ("mobile_extend", "add_link_wav"): "1=is_resource=int;",
            ("mobile_json", "serialize"): "0=init=int;",
            ("mobile_sheet_table_group_cell", "set_se"): "0=push=str;",
            ("mobile_sheet_table_group_cell_ui", "create_button"): "21=back_disp=int;",
            ("mobile_sheet_table_group_cell_ui", "set_select_state"): "0=tr=int;",
            (
                "mobile_sheet_table_group_cell_ui",
                "set_string_param",
            ): "10=e_moji_scale=int;",
            (
                "mobile_sheet_table_group_cell_ui_subimg",
                "create_omv",
            ): "1=auto_free=int;",
        },
    ),
)
_EARLY_ELEMENTS = _override_elements(
    _PROFILES[15].elements,
    _PROFILES[15].forms,
    {
        "global": (
            (
                0,
                7,
                "void",
                "wipe",
                "0:int;1:int,int;2:int,int,int;3:int,int,int,__args;",
            ),
            (0, 33, "intlist", "l", ""),
            (0, 70, "screen", "effect", ""),
            (
                0,
                79,
                "void",
                "mask_wipe",
                "0:int,str;1:int,str,int;2:int,str,int,int;3:int,str,int,int,__args;",
            ),
        ),
        "script": (
            (0, 3, "void", "init_mwnd_anime_mode", "0:;"),
            (0, 4, "void", "set_mwnd_anime_mode_off", "0:;"),
            (0, 8, "void", "ex_set_mwnd_disp_on", "0:;"),
            (0, 9, "void", "ex_set_mwnd_disp_off", "0:;"),
            (0, 17, "frameaction", "frame_action", ""),
        ),
        "object": ((0, 94, "void", "alloc_child", "0:int;"),),
        "frameaction": (
            (0, 0, "void", "start", "0:int,str,__args;"),
            (0, 1, "void", "end", "0:;"),
            (0, 2, "counter", "counter", ""),
        ),
    },
    {},
)
_PROFILES[18] = replace(
    _PROFILES[15],
    elements=_with_returns(
        _with_returns(
            tuple(
                (*row[:7], row[7].partition("-1:")[0])
                for row in _EARLY_ELEMENTS
                if (row[1], row[3]) != ("call", "l")
            ),
            {("global", "timewait_key")},
        ),
        {("syscom", "load"), ("syscom", "quick_load")},
        "int",
    ),
    message_block_names=(),
    lowercase_inc_strings=True,
    named_int_reference_arguments=frozenset(),
    early_bytecode=True,
)


LA_NAMES = [
    "NONE",
    "EOF",
    "ASSIGN",
    "PLUS",
    "MINUS",
    "MULTIPLE",
    "DIVIDE",
    "PERCENT",
    "PLUS_ASSIGN",
    "MINUS_ASSIGN",
    "MULTIPLE_ASSIGN",
    "DIVIDE_ASSIGN",
    "PERCENT_ASSIGN",
    "EQUAL",
    "NOT_EQUAL",
    "GREATER",
    "GREATER_EQUAL",
    "LESS",
    "LESS_EQUAL",
    "LOGICAL_AND",
    "LOGICAL_OR",
    "DOT",
    "COMMA",
    "COLON",
    "OPEN_PAREN",
    "CLOSE_PAREN",
    "OPEN_BRACKET",
    "CLOSE_BRACKET",
    "OPEN_BRACE",
    "CLOSE_BRACE",
    "OPEN_SUMI",
    "CLOSE_SUMI",
    "VAL_INT",
    "VAL_STR",
    "LABEL",
    "Z_LABEL",
    "COMMAND",
    "PROPERTY",
    "GOTO",
    "GOSUB",
    "GOSUBSTR",
    "RETURN",
    "IF",
    "ELSEIF",
    "ELSE",
    "FOR",
    "WHILE",
    "CONTINUE",
    "BREAK",
    "SWITCH",
    "CASE",
    "DEFAULT",
    "UNKNOWN",
    "TILDE",
    "AND",
    "OR",
    "HAT",
    "SL",
    "SR",
    "AND_ASSIGN",
    "OR_ASSIGN",
    "HAT_ASSIGN",
    "SL_ASSIGN",
    "SR_ASSIGN",
    "SR3",
    "SR3_ASSIGN",
]
LA_T = {s: i for i, s in enumerate(LA_NAMES)}
FM_CALL = "call"
FM_GLOBAL = "global"
FM_MWND = "mwnd"
FM_INT = "int"
FM_INTLIST = "intlist"
FM_INTLISTREF = "intlistref"
FM_INTREF = "intref"
FM_LABEL = "label"
FM_LIST = "list"
FM_SCENE = "scene"
FM_STR = "str"
FM_STRLIST = "strlist"
FM_STRLISTREF = "strlistref"
FM_STRREF = "strref"
FM_VOID = "void"
FM___ARGS = "__args"
FM___ARGSREF = "__argsref"
ELM_OWNER_USER_PROP = 127
ELM_OWNER_USER_CMD = 126
ELM_OWNER_CALL_PROP = 125
ELM_ARRAY = -1
_PROFILE_ELEMENT_NAMES = ()

IAPPDC_TABLE_FLAG_SET = 31
IAPPDC_TEXT_DUMMY = 54
IAPPDC_TEXT_DUMMY_CODE_NORMAL = 1


def is_global_sel_command(parent_form, element_code):
    if parent_form != FM_GLOBAL:
        return False
    try:
        ec = int(element_code)
    except Exception:
        return False
    return any(
        isinstance((v := globals().get(n)), int) and ec == v
        for n in SEL_GLOBAL_CODE_NAMES
    )


def create_elm_code(owner, group, code):
    return (int(owner) << 24) | (int(group) << 16) | (int(code) & 0xFFFF)


def resolve_form_code(value):
    if isinstance(value, int):
        return int(value)
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except Exception:
        pass
    forms = _FORM_CODE
    if isinstance(forms, dict) and text in forms:
        return int(forms[text])
    return None


@cache
def _sanitize_ident(s):
    s = str(s)
    out = []
    for ch in s:
        out.append(
            ch.upper() if ("0" <= ch <= "9" or "A" <= ch.upper() <= "Z") else "_"
        )
    t = "".join(out)
    while "__" in t:
        t = t.replace("__", "_")
    if t and t[0].isdigit():
        t = "_" + t
    return t


def profile_candidates(z_label_count):
    return sorted(
        _runtime.CONST_PROFILE_IDS,
        key=lambda n: _PROFILES[n].z_label_count != z_label_count,
    )


def set_profile(profile=CONST_PROFILE_DEFAULT):
    global CONST_PROFILE, _FORM_CODE, SYSTEM_ELEMENT_DEFS, FORM_SET
    global NAMED_INT_REFERENCE_ARGUMENTS, LOGICAL_AND_PRECEDENCE
    global Z_LABEL_DIGITS, TNM_Z_LABEL_CNT
    global ALLOW_PROPERTY_OUT_OF_COMMAND, ALLOW_EMPTY_GLOBAL_PROPERTY
    global SCENE_STRING_XOR_MULTIPLIER, SHUFFLE_STRINGS, LOWERCASE_INC_STRINGS
    global EARLY_BYTECODE
    global SEL_GLOBAL_CODE_NAMES, MESSAGE_BLOCK_COMMAND_CODES, READ_FLAG_COMMAND_CODES
    global _PROFILE_ELEMENT_NAMES, SELECTION_BLOCK

    if profile is None:
        profile = CONST_PROFILE_DEFAULT
    if profile not in _runtime.CONST_PROFILE_IDS:
        raise ValueError(f"unsupported const profile: {profile}")
    if profile == CONST_PROFILE:
        if not _runtime._SCENE_STRING_XOR_MULTIPLIER_EXPLICIT:
            _runtime._SCENE_STRING_XOR_MULTIPLIER = SCENE_STRING_XOR_MULTIPLIER
        return
    CONST_PROFILE = profile
    config = _PROFILES[profile]
    _FORM_CODE = dict(config.forms)
    SYSTEM_ELEMENT_DEFS = list(config.elements)
    FORM_SET = _FORM_CODE.keys() - {FM___ARGS, FM___ARGSREF}
    NAMED_INT_REFERENCE_ARGUMENTS = config.named_int_reference_arguments
    Z_LABEL_DIGITS = config.z_label_digits
    TNM_Z_LABEL_CNT = config.z_label_count
    LOGICAL_AND_PRECEDENCE = config.logical_and_precedence
    ALLOW_PROPERTY_OUT_OF_COMMAND = config.allow_property_out_of_command
    ALLOW_EMPTY_GLOBAL_PROPERTY = config.allow_empty_global_property
    EARLY_BYTECODE = config.early_bytecode
    SCENE_STRING_XOR_MULTIPLIER = config.string_xor_multiplier
    SHUFFLE_STRINGS = config.shuffle_strings
    LOWERCASE_INC_STRINGS = config.lowercase_inc_strings
    SEL_GLOBAL_CODE_NAMES = config.selection_commands
    SELECTION_BLOCK = config.selection_block
    elements = {}
    for it in SYSTEM_ELEMENT_DEFS:
        tp, parent, form, name, owner, group, code, *rest = it
        key = f"ELM_{_sanitize_ident(parent)}_{_sanitize_ident(name)}"
        elements[key] = create_elm_code(owner, group, code)
    MESSAGE_BLOCK_COMMAND_CODES = frozenset(
        (int(_FORM_CODE[parent]), int(elements[name]))
        for parent, name in config.message_block_names
    )
    READ_FLAG_COMMAND_CODES = frozenset(
        (int(_FORM_CODE[parent]), int(elements[name]))
        for parent, name in config.read_flag_names
    )
    for name in _PROFILE_ELEMENT_NAMES:
        globals().pop(name, None)
    globals().update(elements)
    _PROFILE_ELEMENT_NAMES = tuple(elements)
    if not _runtime._SCENE_STRING_XOR_MULTIPLIER_EXPLICIT:
        _runtime._SCENE_STRING_XOR_MULTIPLIER = SCENE_STRING_XOR_MULTIPLIER


OP_AMARI = 5
OP_AND = 49
OP_DIVIDE = 4
OP_EQUAL = 16
OP_GREATER = 18
OP_GREATER_EQUAL = 19
OP_HAT = 51
OP_LESS = 20
OP_LESS_EQUAL = 21
OP_LOGICAL_AND = 32
OP_LOGICAL_OR = 33
OP_MINUS = 2
OP_MULTIPLE = 3
OP_NONE = 0
OP_NOT_EQUAL = 17
OP_OR = 50
OP_PLUS = 1
OP_SL = 52
OP_SR = 53
OP_SR3 = 54
OP_TILDE = 48
NT_S_LABEL = 0
NT_S_Z_LABEL = 1
NT_S_DEF_SUB = 2
NT_S_DEF_CMD = 3
NT_S_DEF_PROP = 4
NT_S_GOTO = 5
NT_S_RETURN = 6
NT_S_IF = 7
NT_S_FOR = 8
NT_S_WHILE = 9
NT_S_CONTINUE = 10
NT_S_BREAK = 11
NT_S_SWITCH = 12
NT_S_ASSIGN = 13
NT_S_COMMAND = 14
NT_S_TEXT = 15
NT_S_NAME = 16
NT_S_EOF = 17
NT_GOTO_GOTO = 18
NT_GOTO_GOSUB = 19
NT_GOTO_GOSUBSTR = 20
NT_GOTO_LABEL = 21
NT_GOTO_Z_LABEL = 22
NT_RETURN_WITH_ARG = 23
NT_RETURN_WITHOUT_ARG = 24
NT_IF_IF = 25
NT_IF_ELSEIF = 26
NT_IF_ELSE = 27
NT_COMMAND_WITHOUT_ARG = 28
NT_COMMAND_WITH_ARG = 29
NT_EXP_SIMPLE = 30
NT_EXP_OPR1 = 31
NT_EXP_OPR2 = 32
NT_SMP_KAKKO = 33
NT_SMP_GOTO = 34
NT_SMP_ELM_EXP = 35
NT_SMP_EXP_LIST = 36
NT_SMP_LITERAL = 37
NT_ELM_ELEMENT = 38
NT_ELM_ARRAY = 39
NT_ARG_NO_NAME = 40
NT_ARG_WITH_NAME = 41
SA_PRI_MAX = 999
PACK_HDR_FIELDS = (
    "header_size",
    "inc_prop_list_ofs",
    "inc_prop_cnt",
    "inc_prop_name_index_list_ofs",
    "inc_prop_name_index_cnt",
    "inc_prop_name_list_ofs",
    "inc_prop_name_cnt",
    "inc_cmd_list_ofs",
    "inc_cmd_cnt",
    "inc_cmd_name_index_list_ofs",
    "inc_cmd_name_index_cnt",
    "inc_cmd_name_list_ofs",
    "inc_cmd_name_cnt",
    "scn_name_index_list_ofs",
    "scn_name_index_cnt",
    "scn_name_list_ofs",
    "scn_name_cnt",
    "scn_data_index_list_ofs",
    "scn_data_index_cnt",
    "scn_data_list_ofs",
    "scn_data_cnt",
    "scn_data_exe_angou_mod",
    "original_source_header_size",
)
SCN_HDR_FIELDS = (
    "header_size",
    "scn_ofs",
    "scn_size",
    "str_index_list_ofs",
    "str_index_cnt",
    "str_list_ofs",
    "str_cnt",
    "label_list_ofs",
    "label_cnt",
    "z_label_list_ofs",
    "z_label_cnt",
    "cmd_label_list_ofs",
    "cmd_label_cnt",
    "scn_prop_list_ofs",
    "scn_prop_cnt",
    "scn_prop_name_index_list_ofs",
    "scn_prop_name_index_cnt",
    "scn_prop_name_list_ofs",
    "scn_prop_name_cnt",
    "scn_cmd_list_ofs",
    "scn_cmd_cnt",
    "scn_cmd_name_index_list_ofs",
    "scn_cmd_name_index_cnt",
    "scn_cmd_name_list_ofs",
    "scn_cmd_name_cnt",
    "call_prop_name_index_list_ofs",
    "call_prop_name_index_cnt",
    "call_prop_name_list_ofs",
    "call_prop_name_cnt",
    "namae_list_ofs",
    "namae_cnt",
    "read_flag_list_ofs",
    "read_flag_cnt",
)
PACK_HDR_SIZE = 92
SCN_HDR_SIZE = 132
TPC = bytes.fromhex(
    "8be55dc3a1e030440085c074095f5e33c05b8be55dc38b450c85c075148b55ec83c220526a00e8f528010083c40889450c8b45e46a006a005053ff1534b143008b451085c074058b4dec89088a45f084c07578a1e03044008b7de88b750c85c075448b1dd0b0430085ff763781ff000004006a0076438b45f88d55fc5268000004005650ff152cb143006a05ffd3a1e030440081ef0000040081c60000040085c074c58b5df853e8f4fbffff8b450c83c4045f5e5b8be55dc38b55f88d4dfc51575652ff152cb14300ebd88b45e883c020506a00e8472801008b7de88945f48bf0a1e030440083c40885c075568b1dd0b0430085ff764981ff000004006a0076"
)
EXE_ORG = bytes.fromhex("3659c9732eb509bae44cf26aa234ec7c")
EXE_ANGOU_A_IDX = (8, 6, 5, 1, 3, 14, 10, 15)
EXE_ANGOU_B_IDX = (7, 2, 11, 0, 13, 4, 9, 12)
EASY_ANGOU_CODE = bytes.fromhex(
    "70f8a6b0a1a5284fb52f48fae1e94bdeb74f62958be00380e7cf0f6b9201ebf8a288ce630438d26d8cd28876a792718f4eb68d017988830af9e92cdb67db9114d59a4e79172308960e1d15f9a5a06f5817c8a946da22fffd871242fba9b8676c916764f9d11ee450646ff20bde40e747f103cc2aad7f3421a06426986ced69f4b523086e7d92f6eb93f07a895ef9f87aafe8a948c2ac116b2b33a7400ddc7da75bcfc831d177528d82ac41b873a54f267c0f39da5b374adea4490b7c17a343ae77066473c043a3185a0f9f024c7e8b019f2dae725413ff96ae0b3458cfe30078bee3f561e4877cfc80afc48d463a5dd036bce5607768084fbbabe27807e873bf"
)
GAMEEXE_DAT_ANGOU_CODE = bytes.fromhex(
    "d829b9163d1a76d0879b2d0c7bd1a919229f91736a35b17ed1b5e7e6d5f506d6babff3453ff161dd4c676a6f74ec7a6f26740edb274ca5f10e2d70c4405d4fda9ec5497bbde8dfeecaf492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097e5b62302dd384c9b1f9ad549e9340f282d1b52395c368956a79614be2ec53e085f47a9df889fd4cc691f309fe7cd8045f3e72a1d16b2f154c86c2b0dd465f7e336d4a53bd1794c54f02ab4b256452eab7b88c5fa74ad03b89ed5f56fdcfa444931f68332ffc2b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f2365c345a0c392489deadd312ce9e21022aae1ad2cc42d7f"
)
SOURCE_ANGOU = {
    "easy_code": bytes.fromhex(
        "a9190f282d1b52395c36229f91736a35676a6f74ec7a6f26740edb274ca5f10e2d70c4405d4fda9ec5497bbde8dfeecaf492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097e5b62302dd384c2cc42d7f9b1f9ad549e9348956a79614be2ec5b17ed1b5e7e6d5f506d6babff3453ff161dd4c3e085f47a9df889fd4cc691f309fe7cd8045f3e72a1d16b2f154c86c2b0dd465f7e336d4a53bd1794c54f02ab4b256452eab7b88c5fa74ad03b89ed5f56fdcfa4422aad829b9163d1a76d0879b2d0c7bd1e1ada9190f282d1b52395c36229f4931f68332ffc2b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f2365c345"
    ),
    "easy_index": 173,
    "mask_code": bytes.fromhex(
        "6a35b17ed1b5e7e6d5a9190f282df4c392489deadd312ce9e21091734c3e085f47a9df889fd4cc691f309fe7cd8045f3e72a1d16b2f16a35676a6f74ec7a6f267492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097e5b62302dd384c2cc42d395c36229f9173f506d6babff3453ff161dd4c7f9b1f9ad549e9348956a79614be2ec53e085f47a9df889fd4cc691f309fe7cd8045f3e72a1d16b2f154c86c2b0dd465f7e336d4a53bd1794c54f02ab4b256452ecaf492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097ab2365c345a0c392489deadd312ce9e2107b88c5fa74ad03b89ed5f56fdcfa444931f68332ffc2"
    ),
    "mask_index": 96,
    "mask_w_md5_i": 20,
    "mask_w_sur": 16,
    "mask_w_add": 16,
    "mask_h_md5_i": 32,
    "mask_h_sur": 16,
    "mask_h_add": 16,
    "mask_md5_index": 11,
    "gomi_code": bytes.fromhex(
        "282d1b52395c36229f9173f506d6e576d0879b2d0c7bd1e1adeee5b62302dd384c2cc42d395c36a9190f229f14be2ec53e085f47a9df889fd4cc691f309fe7e6d5b62302dd384c2cc42d7f9b1f9ad549e9348956a79614be2ec53e085f47a9df889fd4cc691f30f3453ff1f10e2d70c4405d4fda9ec5497bbde89fe7cd8045f3e72a1d16b2f154c86c2b0dd461dd4c676a6f74ec7a6f26740edb274ca565f7e336d4a53bd1794c54f02ab4b256452eab2365c345a0c392489deadd312ce9e2107b88c5fa74ad03b89ed5f56fdcfa444931f68332ffc2b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f22aa6a35b17ed1b5e7e6d5a9190f"
    ),
    "gomi_index": 221,
    "gomi_md5_index": 7,
    "last_code": bytes.fromhex(
        "0edb274ca5f10e2d70c4405d4fdaa0c392489deadd312ce9e21022aad829b9163d1a76d0879b2d0c7bd1e1ad9ec5497bbde8dfeecaf492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097e5b62302dd384c2cc42d7f9b1f9ad549e9348956a79614be2ec5b17ed1b5e7e6d5f506d6babff3453ff161dd54c82eab7b88c5fa74ad03b89ed5f56f6c2b0dd465f7e336d4a53bd1794c54f02ab4b25645dcfa444931f68332ffc2b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f2365c345a01b52676a6f74ec7a6f26740edb274ca5f10e2d70c4405d4fda9ec5497bbde8dfd829b9163d1a76d0879b2d0c7bd1e1adeeca"
    ),
    "last_index": 13,
    "name_code": bytes.fromhex(
        "282d9173f506d6babff3453ff161b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f22aadd4c7f9b1f9ad549e9348956a7961b52676a6f74cd8045f3e72a1d16b2f154c86c2b0dd465f7e336d4a53bd1794c54f02ab4b256452eab2365c345a0c392489deadd312ce9e2107b88c5fa74ad03b89ed5f56fdcfa444931f68332ffc2b1e9e1983d6f310dacb108839d0d10d141f900ba1acf1371e486212f22aa6a35b17ed1b5e7ec7a6f26740edb274ca5f10e2d70c4405d4fda9ec5497bbde8dfd829b9163d1ababfdfd829b9163d1a76d0879b2d0c7bd1e1adeecaf492dee47610dd2a52dc734e548c303d9ab29bb8932955fa7ac9da1097"
    ),
    "name_index": 59,
    "map_w_md5_i": 36,
    "map_w_sur": 32,
    "map_w_add": 32,
    "tile_repx": 111,
    "tile_repy": 37,
    "tile_limit": 128,
    "header_size": 72,
}
DBS_XOR32_CODE = 0x89F4622D
DBS_XOR32_CODE_A = 0x7190C70E
DBS_XOR32_CODE_B = 0x499BF135
DBS_MAP_WIDTH = 16
DBS_TILE_WIDTH = 5
DBS_TILE_HEIGHT = 5
DBS_TILE = bytes(
    [
        255,
        0,
        0,
        255,
        255,
        0,
        0,
        255,
        255,
        0,
        255,
        255,
        255,
        0,
        255,
        0,
        0,
        255,
        0,
        0,
        0,
        0,
        0,
        255,
        255,
    ]
)
G00_XOR_T = bytes.fromhex(
    "450c85c07514e55d8b55ecc05b8bc38b81ff0000040085ff6a0076b043007649008b7de88b75a1e00c85c0c0757830440085ff7637811dd0ff000075448bb04345f88d55fc52007668000004006a438bb143006a05ff50ffd3a1e0040056152c440085c07409c3a15f5e338be55de030040081c6000081ef04008530440000005dc38b55f88d5e5b4dfc51c4045f8be54300ebd88b45ff15e883c05756522cb101008b7de88900e845f48b20506a4728005053ff1534e46ab143000c8b45006a8b4dec89088a85c045f0848b45107405f528010083c4526a08894583c22000e8e8f4fbffff8b8b5d450c83c074c5f853c40885c0755630448b1dd0f0a1e00083"
)
G00_CUT_SZ = 116
G00_CHIP_SZ = 92
NAME_W = 40
MAX_LIST_PREVIEW = 8

_UNICODE_DECIMAL_CODEPOINT_RANGES = (
    (0x0030, 0x0039),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0BE6, 0x0BEF),
    (0x0C66, 0x0C6F),
    (0x0CE6, 0x0CEF),
    (0x0D66, 0x0D6F),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x104A0, 0x104A9),
    (0x10D30, 0x10D39),
    (0x10D40, 0x10D49),
    (0x11066, 0x1106F),
    (0x110F0, 0x110F9),
    (0x11136, 0x1113F),
    (0x111D0, 0x111D9),
    (0x112F0, 0x112F9),
    (0x11450, 0x11459),
    (0x114D0, 0x114D9),
    (0x11650, 0x11659),
    (0x116C0, 0x116C9),
    (0x116D0, 0x116E3),
    (0x11730, 0x11739),
    (0x118E0, 0x118E9),
    (0x11950, 0x11959),
    (0x11BF0, 0x11BF9),
    (0x11C50, 0x11C59),
    (0x11D50, 0x11D59),
    (0x11DA0, 0x11DA9),
    (0x11DE0, 0x11DE9),
    (0x11F50, 0x11F59),
    (0x16130, 0x16139),
    (0x16A60, 0x16A69),
    (0x16AC0, 0x16AC9),
    (0x16B50, 0x16B59),
    (0x16D70, 0x16D79),
    (0x1CCF0, 0x1CCF9),
    (0x1D7CE, 0x1D7FF),
    (0x1E140, 0x1E149),
    (0x1E2F0, 0x1E2F9),
    (0x1E4F0, 0x1E4F9),
    (0x1E5F1, 0x1E5FA),
    (0x1E950, 0x1E959),
    (0x1FBF0, 0x1FBF9),
)
UNICODE_DECIMAL_RANGES = "".join(
    f"{chr(first)}-{chr(last)}" for first, last in _UNICODE_DECIMAL_CODEPOINT_RANGES
)
UNICODE_DECIMAL_TO_ASCII = {
    codepoint: ord("0") + (codepoint - first) % 10
    for first, last in _UNICODE_DECIMAL_CODEPOINT_RANGES
    for codepoint in range(first, last + 1)
}
UNICODE_INT_WHITESPACE = (
    " \t\n\v\f\r\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
UNICODE_WHITESPACE = UNICODE_INT_WHITESPACE + "\x1c\x1d\x1e\x1f"

UNICODE_NONPRINTING_RANGES = (
    r"\x00-\x1F\x7F-\xA0\xAD\u0600-\u0605\u061C\u06DD\u070F\u0890-\u0891\u08E2"
    r"\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u2066-\u206F\u3000"
    r"\uD800-\uF8FF\uFEFF\uFFF9-\uFFFB\U000110BD\U000110CD\U00013430-\U0001343F"
    r"\U0001BCA0-\U0001BCA3\U0001D173-\U0001D17A\U000E0001\U000E0020-\U000E007F"
    r"\U000F0000-\U000FFFFD\U00100000-\U0010FFFD"
)

UNICODE_MARK_RANGES = (
    r"\u0300-\u036F\u0483-\u0489\u0591-\u05BD\u05BF\u05C1-\u05C2\u05C4-\u05C5"
    r"\u05C7-\u05C9\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06DC\u06DF-\u06E4"
    r"\u06E7-\u06E8\u06EA-\u06ED\u0711\u0730-\u074A\u07A6-\u07B0\u07EB-\u07F3"
    r"\u07FD\u0816-\u0819\u081B-\u0823\u0825-\u0827\u0829-\u082D\u0859-\u085B"
    r"\u0897-\u089F\u08CA-\u08E1\u08E3-\u0903\u093A-\u093C\u093E-\u094F"
    r"\u0951-\u0957\u0962-\u0963\u0981-\u0983\u09BC\u09BE-\u09C4\u09C7-\u09C8"
    r"\u09CB-\u09CD\u09D7\u09E2-\u09E3\u09FE\u0A01-\u0A03\u0A3C\u0A3E-\u0A42"
    r"\u0A47-\u0A48\u0A4B-\u0A4D\u0A51\u0A70-\u0A71\u0A75\u0A81-\u0A83\u0ABC"
    r"\u0ABE-\u0AC5\u0AC7-\u0AC9\u0ACB-\u0ACD\u0AE2-\u0AE3\u0AFA-\u0AFF"
    r"\u0B01-\u0B03\u0B3C\u0B3E-\u0B44\u0B47-\u0B48\u0B4B-\u0B4D\u0B53-\u0B57"
    r"\u0B62-\u0B63\u0B82\u0BBE-\u0BC2\u0BC6-\u0BC8\u0BCA-\u0BCD\u0BD7"
    r"\u0C00-\u0C04\u0C3C\u0C3E-\u0C44\u0C46-\u0C48\u0C4A-\u0C4D\u0C55-\u0C56"
    r"\u0C62-\u0C63\u0C81-\u0C83\u0CBC\u0CBE-\u0CC4\u0CC6-\u0CC8\u0CCA-\u0CCD"
    r"\u0CD5-\u0CD6\u0CE2-\u0CE3\u0CF3\u0D00-\u0D03\u0D3B-\u0D3C\u0D3E-\u0D44"
    r"\u0D46-\u0D48\u0D4A-\u0D4D\u0D57\u0D62-\u0D63\u0D81-\u0D83\u0DCA"
    r"\u0DCF-\u0DD4\u0DD6\u0DD8-\u0DDF\u0DF2-\u0DF3\u0E31\u0E34-\u0E3A"
    r"\u0E47-\u0E4E\u0EB1\u0EB4-\u0EBC\u0EC8-\u0ECE\u0F18-\u0F19\u0F35\u0F37\u0F39"
    r"\u0F3E-\u0F3F\u0F71-\u0F84\u0F86-\u0F87\u0F8D-\u0F97\u0F99-\u0FBC\u0FC6"
    r"\u102B-\u103E\u1056-\u1059\u105E-\u1060\u1062-\u1064\u1067-\u106D"
    r"\u1071-\u1074\u1082-\u108D\u108F\u109A-\u109D\u135D-\u135F\u1712-\u1715"
    r"\u1732-\u1734\u1752-\u1753\u1772-\u1773\u17B4-\u17D3\u17DD\u180B-\u180D"
    r"\u180F\u1885-\u1886\u18A9\u1920-\u192B\u1930-\u193B\u1A17-\u1A1B"
    r"\u1A55-\u1A5E\u1A60-\u1A7C\u1A7F\u1AB0-\u1AF0\u1B00-\u1B04"
    r"\u1B34-\u1B44\u1B6B-\u1B73\u1B80-\u1B82\u1BA1-\u1BAD\u1BE6-\u1BF3"
    r"\u1C24-\u1C37\u1CD0-\u1CD2\u1CD4-\u1CE8\u1CED\u1CF4\u1CF7-\u1CF9"
    r"\u1DC0-\u1DFF\u20D0-\u20F0\u2CEF-\u2CF1\u2D7F\u2DE0-\u2DFF\u302A-\u302F"
    r"\u3099-\u309A\uA66F-\uA672\uA674-\uA67D\uA69E-\uA69F\uA6F0-\uA6F1\uA802"
    r"\uA806\uA80B\uA823-\uA827\uA82C\uA880-\uA881\uA8B4-\uA8C5\uA8E0-\uA8F1\uA8FF"
    r"\uA926-\uA92D\uA947-\uA953\uA980-\uA983\uA9B3-\uA9C0\uA9E5\uAA29-\uAA36"
    r"\uAA43\uAA4C-\uAA4D\uAA7B-\uAA7D\uAAB0\uAAB2-\uAAB4\uAAB7-\uAAB8"
    r"\uAABE-\uAABF\uAAC1\uAAEB-\uAAEF\uAAF5-\uAAF6\uABE3-\uABEA\uABEC-\uABED"
    r"\uFB1E\uFE00-\uFE0F\uFE20-\uFE2F\U000101FD\U000102E0\U00010376-\U0001037A"
    r"\U00010A01-\U00010A03\U00010A05-\U00010A06\U00010A0C-\U00010A0F"
    r"\U00010A38-\U00010A3A\U00010A3F\U00010AE5-\U00010AE6\U00010D24-\U00010D27"
    r"\U00010D69-\U00010D6D\U00010EAB-\U00010EAC\U00010ECB-\U00010ECF"
    r"\U00010EF0-\U00010EFF"
    r"\U00010F46-\U00010F50\U00010F82-\U00010F85\U00011000-\U00011002"
    r"\U00011038-\U00011046\U00011070\U00011073-\U00011074\U0001107F-\U00011082"
    r"\U000110B0-\U000110BA\U000110C2\U00011100-\U00011102\U00011127-\U00011134"
    r"\U00011145-\U00011146\U00011173\U00011180-\U00011182\U000111B3-\U000111C0"
    r"\U000111C9-\U000111CC\U000111CE-\U000111CF\U0001122C-\U00011237\U0001123E"
    r"\U00011241\U000112DF-\U000112EA\U00011300-\U00011303\U0001133B-\U0001133C"
    r"\U0001133E-\U00011344\U00011347-\U00011348\U0001134B-\U0001134D\U00011357"
    r"\U00011362-\U00011363\U00011366-\U0001136C\U00011370-\U00011374"
    r"\U000113B8-\U000113C0\U000113C2\U000113C5\U000113C7-\U000113CA"
    r"\U000113CC-\U000113D0\U000113D2\U000113E1-\U000113E2\U00011435-\U00011446"
    r"\U0001145E\U000114B0-\U000114C3\U000115AF-\U000115B5\U000115B8-\U000115C0"
    r"\U000115DC-\U000115DD\U00011630-\U00011640\U000116AB-\U000116B7"
    r"\U0001171D-\U0001172B\U0001182C-\U0001183A\U00011930-\U00011935"
    r"\U00011937-\U00011938\U0001193B-\U0001193E\U00011940\U00011942-\U00011943"
    r"\U000119D1-\U000119D7\U000119DA-\U000119E0\U000119E4\U00011A01-\U00011A0A"
    r"\U00011A33-\U00011A39\U00011A3B-\U00011A3E\U00011A47\U00011A51-\U00011A5B"
    r"\U00011A8A-\U00011A99\U00011B60-\U00011B67\U00011C2F-\U00011C36"
    r"\U00011C38-\U00011C3F\U00011C92-\U00011CA7\U00011CA9-\U00011CB6"
    r"\U00011D31-\U00011D36\U00011D3A\U00011D3C-\U00011D3D\U00011D3F-\U00011D45"
    r"\U00011D47\U00011D8A-\U00011D8E\U00011D90-\U00011D91\U00011D93-\U00011D97"
    r"\U00011DF0"
    r"\U00011EF3-\U00011EF6\U00011F00-\U00011F01\U00011F03\U00011F34-\U00011F3A"
    r"\U00011F3E-\U00011F42\U00011F5A\U00013440\U00013447-\U00013455"
    r"\U0001611E-\U0001612F\U00016AF0-\U00016AF4\U00016B30-\U00016B36\U00016F4F"
    r"\U00016F51-\U00016F87\U00016F8F-\U00016F92\U00016FE4\U00016FF0-\U00016FF1"
    r"\U0001BC9D-\U0001BC9E\U0001CF00-\U0001CF2D\U0001CF30-\U0001CF46"
    r"\U0001D127-\U0001D128"
    r"\U0001D165-\U0001D169\U0001D16D-\U0001D172\U0001D17B-\U0001D182"
    r"\U0001D185-\U0001D18B\U0001D1AA-\U0001D1AD\U0001D242-\U0001D244"
    r"\U0001D250-\U0001D252\U0001D25B-\U0001D25C\U0001D25F\U0001D280-\U0001D281"
    r"\U0001DA00-\U0001DA36\U0001DA3B-\U0001DA6C\U0001DA75\U0001DA84"
    r"\U0001DA9B-\U0001DA9F\U0001DAA1-\U0001DAAF\U0001E000-\U0001E006"
    r"\U0001E008-\U0001E018\U0001E01B-\U0001E021\U0001E023-\U0001E024"
    r"\U0001E026-\U0001E02A\U0001E08F\U0001E130-\U0001E136\U0001E2AE"
    r"\U0001E2EC-\U0001E2EF\U0001E4EC-\U0001E4EF\U0001E5EE-\U0001E5EF\U0001E6E3"
    r"\U0001E6E6\U0001E6EE-\U0001E6EF\U0001E6F5\U0001E8D0-\U0001E8D6"
    r"\U0001E944-\U0001E94A\U000E0100-\U000E01EF"
)

UNICODE_NONDECIMAL_ALNUM_RANGES = (
    r"\u0041-\u005A\u0061-\u007A\u00AA\u00B2-\u00B3\u00B5\u00B9-\u00BA"
    r"\u00BC-\u00BE\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u02C1\u02C6-\u02D1"
    r"\u02E0-\u02E4\u02EC\u02EE\u0370-\u0374\u0376-\u0377\u037A-\u037D\u037F\u0386"
    r"\u0388-\u038A\u038C\u038E-\u03A1\u03A3-\u03F5\u03F7-\u0481\u048A-\u052F"
    r"\u0531-\u0556\u0558-\u0559\u0560-\u0588\u058B-\u058C\u05D0-\u05EA"
    r"\u05EF-\u05F2\u0620-\u064A"
    r"\u066E-\u066F\u0671-\u06D3\u06D5\u06E5-\u06E6\u06EE-\u06EF\u06FA-\u06FC"
    r"\u06FF\u0710\u0712-\u072F\u074D-\u07A5\u07B1\u07CA-\u07EA\u07F4-\u07F5\u07FA"
    r"\u0800-\u0815\u081A\u0824\u0828\u0840-\u0858\u0860-\u086A\u0870-\u0887"
    r"\u0889-\u088F\u08A0-\u08C9\u0904-\u0939\u093D\u0950\u0958-\u0961"
    r"\u0971-\u0980\u0985-\u098C\u098F-\u0990\u0993-\u09A8\u09AA-\u09B0\u09B2"
    r"\u09B6-\u09B9\u09BD\u09CE\u09DC-\u09DD\u09DF-\u09E1\u09F0-\u09F1"
    r"\u09F4-\u09F9\u09FC\u0A05-\u0A0A\u0A0F-\u0A10\u0A13-\u0A28\u0A2A-\u0A30"
    r"\u0A32-\u0A33\u0A35-\u0A36\u0A38-\u0A39\u0A59-\u0A5C\u0A5E\u0A72-\u0A74"
    r"\u0A85-\u0A8D\u0A8F-\u0A91\u0A93-\u0AA8\u0AAA-\u0AB0\u0AB2-\u0AB3"
    r"\u0AB5-\u0AB9\u0ABD\u0AD0\u0AE0-\u0AE1\u0AF9\u0B05-\u0B0C\u0B0F-\u0B10"
    r"\u0B13-\u0B28\u0B2A-\u0B30\u0B32-\u0B33\u0B35-\u0B39\u0B3D\u0B5C-\u0B5D"
    r"\u0B5F-\u0B61\u0B71-\u0B77\u0B83\u0B85-\u0B8A\u0B8E-\u0B90\u0B92-\u0B95"
    r"\u0B99-\u0B9A\u0B9C\u0B9E-\u0B9F\u0BA3-\u0BA4\u0BA8-\u0BAA\u0BAE-\u0BB9"
    r"\u0BD0\u0BF0-\u0BF2\u0C05-\u0C0C\u0C0E-\u0C10\u0C12-\u0C28\u0C2A-\u0C39"
    r"\u0C3D\u0C58-\u0C5A\u0C5C-\u0C5D\u0C60-\u0C61\u0C78-\u0C7E\u0C80"
    r"\u0C85-\u0C8C\u0C8E-\u0C90\u0C92-\u0CA8\u0CAA-\u0CB3\u0CB5-\u0CB9\u0CBD"
    r"\u0CDC-\u0CDE\u0CE0-\u0CE1\u0CF1-\u0CF2\u0D04-\u0D0C\u0D0E-\u0D10"
    r"\u0D12-\u0D3A\u0D3D\u0D4E\u0D54-\u0D56\u0D58-\u0D61\u0D70-\u0D78"
    r"\u0D7A-\u0D7F\u0D85-\u0D96\u0D9A-\u0DB1\u0DB3-\u0DBB\u0DBD\u0DC0-\u0DC6"
    r"\u0E01-\u0E30\u0E32-\u0E33\u0E40-\u0E46\u0E81-\u0E82\u0E84\u0E86-\u0E8A"
    r"\u0E8C-\u0EA3\u0EA5\u0EA7-\u0EB0\u0EB2-\u0EB3\u0EBD\u0EC0-\u0EC4\u0EC6"
    r"\u0EDC-\u0EDF\u0F00\u0F2A-\u0F33\u0F40-\u0F47\u0F49-\u0F6C\u0F88-\u0F8C"
    r"\u1000-\u102A\u103F\u1050-\u1055\u105A-\u105D\u1061\u1065-\u1066"
    r"\u106E-\u1070\u1075-\u1081\u108E\u10A0-\u10C5\u10C7\u10CD\u10D0-\u10FA"
    r"\u10FC-\u1248\u124A-\u124D\u1250-\u1256\u1258\u125A-\u125D\u1260-\u1288"
    r"\u128A-\u128D\u1290-\u12B0\u12B2-\u12B5\u12B8-\u12BE\u12C0\u12C2-\u12C5"
    r"\u12C8-\u12D6\u12D8-\u1310\u1312-\u1315\u1318-\u135A\u1369-\u137C"
    r"\u1380-\u138F\u13A0-\u13F5\u13F8-\u13FD\u1401-\u166C\u166F-\u167F"
    r"\u1681-\u169A\u16A0-\u16EA\u16EE-\u16F8\u1700-\u1711\u171F-\u1731"
    r"\u1740-\u1751\u1760-\u176C\u176E-\u1770\u1780-\u17B3\u17D7\u17DC"
    r"\u17F0-\u17F9\u1820-\u1878\u1880-\u1884\u1887-\u18A8\u18AA\u18B0-\u18F5"
    r"\u1900-\u191E\u1950-\u196D\u1970-\u1974\u1980-\u19AB\u19B0-\u19C9\u19DA"
    r"\u1A00-\u1A16\u1A20-\u1A54\u1AA7\u1B05-\u1B33\u1B45-\u1B4C\u1B83-\u1BA0"
    r"\u1BAE-\u1BAF\u1BBA-\u1BE5\u1C00-\u1C23\u1C4D-\u1C4F\u1C5A-\u1C7D"
    r"\u1C80-\u1C8A\u1C90-\u1CBA\u1CBD-\u1CBF\u1CE9-\u1CEC\u1CEE-\u1CF3"
    r"\u1CF5-\u1CF6\u1CFA\u1D00-\u1DBF\u1E00-\u1F15\u1F18-\u1F1D\u1F20-\u1F45"
    r"\u1F48-\u1F4D\u1F50-\u1F57\u1F59\u1F5B\u1F5D\u1F5F-\u1F7D\u1F80-\u1FB4"
    r"\u1FB6-\u1FBC\u1FBE\u1FC2-\u1FC4\u1FC6-\u1FCC\u1FD0-\u1FD3\u1FD6-\u1FDB"
    r"\u1FE0-\u1FEC\u1FF2-\u1FF4\u1FF6-\u1FFC\u2070-\u2071\u2074-\u2079"
    r"\u207F-\u2089\u208F-\u209F\u2102\u2107\u210A-\u2113\u2115\u2119-\u211D"
    r"\u2124"
    r"\u2126\u2128\u212A-\u212D\u212F-\u2139\u213C-\u213F\u2145-\u2149\u214E"
    r"\u2150-\u2189\u2460-\u249B\u24EA-\u24FF\u2776-\u2793\u2C00-\u2CE4"
    r"\u2CEB-\u2CEE\u2CF2-\u2CF3\u2CFD\u2D00-\u2D25\u2D27\u2D2D\u2D30-\u2D67\u2D6F"
    r"\u2D80-\u2D96\u2DA0-\u2DA6\u2DA8-\u2DAE\u2DB0-\u2DB6\u2DB8-\u2DBE"
    r"\u2DC0-\u2DC6\u2DC8-\u2DCE\u2DD0-\u2DD6\u2DD8-\u2DDE\u2E2F\u3005-\u3007"
    r"\u3021-\u3029\u3031-\u3035\u3038-\u303C\u3041-\u3096\u309D-\u309F"
    r"\u30A1-\u30FA\u30FC-\u30FF\u3105-\u312F\u3131-\u318E\u3192-\u3195"
    r"\u31A0-\u31BF\u31F0-\u31FF\u3220-\u3229\u3248-\u324F\u3251-\u325F"
    r"\u3280-\u3289\u32B1-\u32BF\u3400-\u4DBF\u4E00-\uA48C\uA4D0-\uA4FD"
    r"\uA500-\uA60C\uA610-\uA61F\uA62A-\uA62B\uA640-\uA66E\uA67F-\uA69D"
    r"\uA6A0-\uA6EF\uA717-\uA71F\uA722-\uA788\uA78B-\uA7DD\uA7E2\uA7F1-\uA801"
    r"\uA803-\uA805\uA807-\uA80A\uA80C-\uA822\uA830-\uA835\uA840-\uA873"
    r"\uA882-\uA8B3\uA8F2-\uA8F7\uA8FB\uA8FD-\uA8FE\uA90A-\uA925\uA930-\uA946"
    r"\uA960-\uA97C\uA984-\uA9B2\uA9CF\uA9E0-\uA9E4\uA9E6-\uA9EF\uA9FA-\uA9FE"
    r"\uAA00-\uAA28\uAA40-\uAA42\uAA44-\uAA4B\uAA60-\uAA76\uAA7A\uAA7E-\uAAAF"
    r"\uAAB1\uAAB5-\uAAB6\uAAB9-\uAABD\uAAC0\uAAC2\uAADB-\uAADD\uAAE0-\uAAEA"
    r"\uAAF2-\uAAF4\uAB01-\uAB06\uAB09-\uAB0E\uAB11-\uAB16\uAB20-\uAB26"
    r"\uAB28-\uAB2E\uAB30-\uAB5A\uAB5C-\uAB69\uAB6C-\uAB6D\uAB70-\uABE2"
    r"\uAC00-\uD7A3"
    r"\uD7B0-\uD7C6\uD7CB-\uD7FB\uF900-\uFA6D\uFA70-\uFAD9\uFB00-\uFB06"
    r"\uFB13-\uFB17\uFB1D\uFB1F-\uFB28\uFB2A-\uFB36\uFB38-\uFB3C\uFB3E"
    r"\uFB40-\uFB41\uFB43-\uFB44\uFB46-\uFBB1\uFBD3-\uFD3D\uFD50-\uFD8F"
    r"\uFD92-\uFDC7\uFDF0-\uFDFB\uFE70-\uFE74\uFE76-\uFEFC\uFF21-\uFF3A"
    r"\uFF41-\uFF5A\uFF66-\uFFBE\uFFC2-\uFFC7\uFFCA-\uFFCF\uFFD2-\uFFD7"
    r"\uFFDA-\uFFDC\U00010000-\U0001000B\U0001000D-\U00010026\U00010028-\U0001003A"
    r"\U0001003C-\U0001003D\U0001003F-\U0001004D\U00010050-\U0001005D"
    r"\U00010080-\U000100FA\U00010107-\U00010133\U00010140-\U00010178"
    r"\U0001018A-\U0001018B\U00010280-\U0001029C\U000102A0-\U000102D0"
    r"\U000102E1-\U000102FB\U00010300-\U00010323\U0001032D-\U0001034A"
    r"\U00010350-\U00010375\U00010380-\U0001039D\U000103A0-\U000103C3"
    r"\U000103C8-\U000103CF\U000103D1-\U000103D5\U00010400-\U0001049D"
    r"\U000104B0-\U000104D3\U000104D8-\U000104FB\U00010500-\U00010527"
    r"\U00010530-\U00010563\U00010570-\U0001057A\U0001057C-\U0001058A"
    r"\U0001058C-\U00010592\U00010594-\U00010595\U00010597-\U000105A1"
    r"\U000105A3-\U000105B1\U000105B3-\U000105B9\U000105BB-\U000105BC"
    r"\U000105C0-\U000105F3\U00010600-\U00010736\U00010740-\U00010755"
    r"\U00010760-\U00010767\U00010780-\U00010785\U00010787-\U000107B0"
    r"\U000107B2-\U000107BF\U00010800-\U00010805\U00010808\U0001080A-\U00010835"
    r"\U00010837-\U00010838\U0001083C\U0001083F-\U00010855\U00010858-\U00010876"
    r"\U00010879-\U0001089E\U000108A7-\U000108AF\U000108E0-\U000108F2"
    r"\U000108F4-\U000108F5\U000108FB-\U0001091B\U00010920-\U00010939"
    r"\U00010940-\U00010959\U00010980-\U000109B7\U000109BC-\U000109CF"
    r"\U000109D2-\U00010A00\U00010A10-\U00010A13\U00010A15-\U00010A17"
    r"\U00010A19-\U00010A35\U00010A40-\U00010A48\U00010A60-\U00010A7E"
    r"\U00010A80-\U00010A9F\U00010AC0-\U00010AC7\U00010AC9-\U00010AE4"
    r"\U00010AEB-\U00010AEF\U00010B00-\U00010B35\U00010B40-\U00010B55"
    r"\U00010B58-\U00010B72\U00010B78-\U00010B91\U00010BA9-\U00010BAF"
    r"\U00010C00-\U00010C48\U00010C80-\U00010CB2\U00010CC0-\U00010CF2"
    r"\U00010CFA-\U00010D23\U00010D4A-\U00010D65\U00010D6F-\U00010D85"
    r"\U00010E60-\U00010E7E\U00010E80-\U00010EA9\U00010EB0-\U00010EB1"
    r"\U00010EC2-\U00010EC7\U00010ED9-\U00010EEE\U00010F00-\U00010F27"
    r"\U00010F30-\U00010F45"
    r"\U00010F51-\U00010F54\U00010F70-\U00010F81\U00010FB0-\U00010FCB"
    r"\U00010FE0-\U00010FF6\U00011003-\U00011037\U00011052-\U00011065"
    r"\U00011071-\U00011072\U00011075\U00011083-\U000110AF\U000110D0-\U000110E8"
    r"\U00011103-\U00011126\U00011144\U00011147\U00011150-\U00011172\U00011176"
    r"\U00011183-\U000111B2\U000111C1-\U000111C4\U000111DA\U000111DC"
    r"\U000111E1-\U000111F4\U00011200-\U00011211\U00011213-\U0001122B"
    r"\U0001123F-\U00011240\U00011280-\U00011286\U00011288\U0001128A-\U0001128D"
    r"\U0001128F-\U0001129D\U0001129F-\U000112A8\U000112B0-\U000112DE"
    r"\U00011305-\U0001130C\U0001130F-\U00011310\U00011313-\U00011328"
    r"\U0001132A-\U00011330\U00011332-\U00011333\U00011335-\U00011339\U0001133D"
    r"\U00011350\U0001135D-\U00011361\U00011380-\U00011389\U0001138B\U0001138E"
    r"\U00011390-\U000113B5\U000113B7\U000113D1\U000113D3\U00011400-\U00011434"
    r"\U00011447-\U0001144A\U0001145F-\U00011461\U00011480-\U000114AF"
    r"\U000114C4-\U000114C5\U000114C7\U00011580-\U000115AE\U000115D8-\U000115DB"
    r"\U00011600-\U0001162F\U00011644\U00011680-\U000116AA\U000116B8"
    r"\U00011700-\U0001171A\U0001173A-\U0001173B\U00011740-\U00011746"
    r"\U00011800-\U0001182B\U000118A0-\U000118DF\U000118EA-\U000118F2"
    r"\U000118FF-\U00011906\U00011909\U0001190C-\U00011913\U00011915-\U00011916"
    r"\U00011918-\U0001192F\U0001193F\U00011941\U000119A0-\U000119A7"
    r"\U000119AA-\U000119D0\U000119E1\U000119E3\U00011A00\U00011A0B-\U00011A32"
    r"\U00011A3A\U00011A50\U00011A5C-\U00011A89\U00011A9D\U00011AB0-\U00011AF8"
    r"\U00011B0A"
    r"\U00011BC0-\U00011BE0\U00011C00-\U00011C08\U00011C0A-\U00011C2E\U00011C40"
    r"\U00011C5A-\U00011C6C\U00011C72-\U00011C8F\U00011D00-\U00011D06"
    r"\U00011D08-\U00011D09\U00011D0B-\U00011D30\U00011D46\U00011D60-\U00011D65"
    r"\U00011D67-\U00011D68\U00011D6A-\U00011D89\U00011D98\U00011DB0-\U00011DDB"
    r"\U00011DF1"
    r"\U00011EE0-\U00011EF2\U00011F02\U00011F04-\U00011F10\U00011F12-\U00011F33"
    r"\U00011FB0\U00011FC0-\U00011FD4\U00012000-\U00012399\U00012400-\U0001246F"
    r"\U00012475-\U00012543\U00012550-\U00012686\U00012F90-\U00012FF0"
    r"\U00013000-\U0001342F"
    r"\U00013441-\U00013446\U00013460-\U000143FA\U00014400-\U00014646"
    r"\U00016100-\U0001611D\U00016800-\U00016A38\U00016A40-\U00016A5E"
    r"\U00016A70-\U00016ABE\U00016AD0-\U00016AED\U00016B00-\U00016B2F"
    r"\U00016B40-\U00016B43\U00016B5B-\U00016B61\U00016B63-\U00016B77"
    r"\U00016B7D-\U00016B8F\U00016D40-\U00016D6C\U00016E40-\U00016E96"
    r"\U00016EA0-\U00016EB8\U00016EBB-\U00016ED3\U00016F00-\U00016F4A\U00016F50"
    r"\U00016F93-\U00016F9F\U00016FE0-\U00016FE1\U00016FE3\U00016FF2-\U00016FF6"
    r"\U00017000-\U00018CDA\U00018CFF-\U00018D20\U00018D80-\U00018DF2"
    r"\U00018E00-\U00019191\U000191A0-\U000191D2"
    r"\U0001AFF0-\U0001AFF3\U0001AFF5-\U0001AFFB\U0001AFFD-\U0001AFFE"
    r"\U0001B000-\U0001B128\U0001B132\U0001B150-\U0001B152\U0001B155"
    r"\U0001B164-\U0001B168\U0001B170-\U0001B2FB\U0001BC00-\U0001BC6A"
    r"\U0001BC70-\U0001BC7C\U0001BC80-\U0001BC88\U0001BC90-\U0001BC99"
    r"\U0001D2C0-\U0001D2D3\U0001D2E0-\U0001D2F3\U0001D360-\U0001D378"
    r"\U0001D400-\U0001D454\U0001D456-\U0001D49C\U0001D49E-\U0001D49F\U0001D4A2"
    r"\U0001D4A5-\U0001D4A6\U0001D4A9-\U0001D4AC\U0001D4AE-\U0001D4B9\U0001D4BB"
    r"\U0001D4BD-\U0001D4C3\U0001D4C5-\U0001D505\U0001D507-\U0001D50A"
    r"\U0001D50D-\U0001D514\U0001D516-\U0001D51C\U0001D51E-\U0001D539"
    r"\U0001D53B-\U0001D53E\U0001D540-\U0001D544\U0001D546\U0001D54A-\U0001D550"
    r"\U0001D552-\U0001D6A6\U0001D6A8-\U0001D6C0\U0001D6C2-\U0001D6DA"
    r"\U0001D6DC-\U0001D6FA\U0001D6FC-\U0001D714\U0001D716-\U0001D734"
    r"\U0001D736-\U0001D74E\U0001D750-\U0001D76E\U0001D770-\U0001D788"
    r"\U0001D78A-\U0001D7A8\U0001D7AA-\U0001D7C2\U0001D7C4-\U0001D7CB"
    r"\U0001DF00-\U0001DF81\U0001DF90-\U0001DF96\U0001DFCD-\U0001DFFF"
    r"\U0001E030-\U0001E06D"
    r"\U0001E100-\U0001E12C\U0001E137-\U0001E13D\U0001E14E\U0001E290-\U0001E2AD"
    r"\U0001E2C0-\U0001E2EB\U0001E4D0-\U0001E4EB\U0001E5D0-\U0001E5ED\U0001E5F0"
    r"\U0001E6C0-\U0001E6DE\U0001E6E0-\U0001E6E2\U0001E6E4-\U0001E6E5"
    r"\U0001E6E7-\U0001E6ED\U0001E6F0-\U0001E6F4\U0001E6FE-\U0001E6FF"
    r"\U0001E7E0-\U0001E7E6\U0001E7E8-\U0001E7EB\U0001E7ED-\U0001E7EE"
    r"\U0001E7F0-\U0001E7FE\U0001E800-\U0001E8C4\U0001E8C7-\U0001E8CF"
    r"\U0001E900-\U0001E943\U0001E94B\U0001EC71-\U0001ECAB\U0001ECAD-\U0001ECAF"
    r"\U0001ECB1-\U0001ECB4\U0001ED01-\U0001ED2D\U0001ED2F-\U0001ED3D"
    r"\U0001EE00-\U0001EE03\U0001EE05-\U0001EE1F\U0001EE21-\U0001EE22\U0001EE24"
    r"\U0001EE27\U0001EE29-\U0001EE32\U0001EE34-\U0001EE37\U0001EE39\U0001EE3B"
    r"\U0001EE42\U0001EE47\U0001EE49\U0001EE4B\U0001EE4D-\U0001EE4F"
    r"\U0001EE51-\U0001EE52\U0001EE54\U0001EE57\U0001EE59\U0001EE5B\U0001EE5D"
    r"\U0001EE5F\U0001EE61-\U0001EE62\U0001EE64\U0001EE67-\U0001EE6A"
    r"\U0001EE6C-\U0001EE72\U0001EE74-\U0001EE77\U0001EE79-\U0001EE7C\U0001EE7E"
    r"\U0001EE80-\U0001EE89\U0001EE8B-\U0001EE9B\U0001EEA1-\U0001EEA3"
    r"\U0001EEA5-\U0001EEA9\U0001EEAB-\U0001EEBB\U0001F100-\U0001F10C"
    r"\U00020000-\U0002A6DF\U0002A700-\U0002B81E\U0002B820-\U0002CEAD"
    r"\U0002CEB0-\U0002EBE0\U0002EBF0-\U0002EE5D\U0002F800-\U0002FA1D"
    r"\U00030000-\U0003134A\U00031350-\U00033479"
    r"\U0003D000-\U0003FC3F"
)

UNICODE_WORD_RANGES = (
    UNICODE_NONDECIMAL_ALNUM_RANGES.encode("ascii").decode("unicode_escape")
    + UNICODE_DECIMAL_RANGES
    + "_"
)


UNICODE_BRACKET_QUOTE_RANGES = (
    r"\u0028-\u0029\u005B\u005D\u007B\u007D\u00AB\u00BB\u0F3A-\u0F3D\u169B-\u169C"
    r"\u2018-\u201F\u2039-\u203A\u2045-\u2046\u207D-\u207E\u208D-\u208E"
    r"\u2308-\u230B\u2329-\u232A\u2768-\u2775\u27C5-\u27C6\u27E6-\u27EF"
    r"\u2983-\u2998\u29D8-\u29DB\u29FC-\u29FD\u2E02-\u2E05\u2E09-\u2E0A"
    r"\u2E0C-\u2E0D\u2E1C-\u2E1D\u2E20-\u2E29\u2E42\u2E55-\u2E5C\u2E62-\u2E63"
    r"\u3008-\u3011"
    r"\u3014-\u301B\u301D-\u301F\uFD3E-\uFD3F\uFE17-\uFE18\uFE35-\uFE44"
    r"\uFE47-\uFE48\uFE59-\uFE5E\uFF08-\uFF09\uFF3B\uFF3D\uFF5B\uFF5D\uFF5F-\uFF60"
    r"\uFF62-\uFF63"
)

UNICODE_WIDE_RANGES = (
    r"\u1100-\u115F\u231A-\u231B\u2329-\u232A\u23E9-\u23EC\u23F0\u23F3"
    r"\u25FD-\u25FE\u2614-\u2615\u2630-\u2637\u2648-\u2653\u267F\u268A-\u268F"
    r"\u2693\u26A1\u26AA-\u26AB\u26BD-\u26BE\u26C4-\u26C5\u26CE\u26D4\u26EA"
    r"\u26F2-\u26F3\u26F5\u26FA\u26FD\u2705\u270A-\u270B\u2728\u274C\u274E"
    r"\u2753-\u2755\u2757\u2795-\u2797\u27B0\u27BF\u2B1B-\u2B1C\u2B50\u2B55"
    r"\u2E80-\u2E99\u2E9B-\u2EF3\u2F00-\u2FD5\u2FF0-\u303E\u3041-\u3096"
    r"\u3099-\u30FF\u3105-\u312F\u3131-\u318E\u3190-\u31E5\u31EF-\u321E"
    r"\u3220-\u3247\u3250-\uA48C\uA490-\uA4C6\uA960-\uA97C\uAC00-\uD7A3"
    r"\uF900-\uFAFF\uFE10-\uFE19\uFE30-\uFE52\uFE54-\uFE66\uFE68-\uFE6B"
    r"\uFF01-\uFF60\uFFE0-\uFFE6\U00016FE0-\U00016FE4\U00016FF0-\U00016FF6"
    r"\U00017000-\U00018CDA\U00018CFF-\U00018D20\U00018D80-\U00018DF2"
    r"\U00018E00-\U00019191\U000191A0-\U000191D2"
    r"\U0001AFF0-\U0001AFF3\U0001AFF5-\U0001AFFB\U0001AFFD-\U0001AFFE"
    r"\U0001B000-\U0001B128\U0001B132\U0001B150-\U0001B152\U0001B155"
    r"\U0001B164-\U0001B168\U0001B170-\U0001B2FB\U0001D300-\U0001D356"
    r"\U0001D360-\U0001D376\U0001F004\U0001F0CF\U0001F18E\U0001F191-\U0001F19A"
    r"\U0001F1AE"
    r"\U0001F200-\U0001F202\U0001F210-\U0001F23B\U0001F240-\U0001F248"
    r"\U0001F250-\U0001F251\U0001F260-\U0001F265\U0001F300-\U0001F320"
    r"\U0001F32D-\U0001F335\U0001F337-\U0001F37C\U0001F37E-\U0001F393"
    r"\U0001F3A0-\U0001F3CA\U0001F3CF-\U0001F3D3\U0001F3E0-\U0001F3F0\U0001F3F4"
    r"\U0001F3F8-\U0001F43E\U0001F440\U0001F442-\U0001F4FC\U0001F4FF-\U0001F53D"
    r"\U0001F54B-\U0001F54E\U0001F550-\U0001F567\U0001F57A\U0001F595-\U0001F596"
    r"\U0001F5A4\U0001F5FB-\U0001F64F\U0001F680-\U0001F6C5\U0001F6CC"
    r"\U0001F6D0-\U0001F6D2\U0001F6D5-\U0001F6D9\U0001F6DC-\U0001F6DF"
    r"\U0001F6EB-\U0001F6EC\U0001F6F4-\U0001F6FC\U0001F7DA\U0001F7E0-\U0001F7EB"
    r"\U0001F7F0"
    r"\U0001F90C-\U0001F93A\U0001F93C-\U0001F945\U0001F947-\U0001F9FF"
    r"\U0001FA70-\U0001FA7C\U0001FA80-\U0001FAC6\U0001FAC8\U0001FACC-\U0001FADD"
    r"\U0001FADF-\U0001FAEB\U0001FAEF-\U0001FAFA"
    r"\U00020000-\U0002FFFD\U00030000-\U0003FFFD"
)

UNICODE_NON_ASCII_CASE_MAPPED = frozenset(
    codepoint
    for first, last in (
        (0x00B5, 0x00B5),
        (0x00C0, 0x00D6),
        (0x00D8, 0x00F6),
        (0x00F8, 0x0137),
        (0x0139, 0x018C),
        (0x018E, 0x01A9),
        (0x01AC, 0x01B9),
        (0x01BC, 0x01BD),
        (0x01BF, 0x01BF),
        (0x01C4, 0x0220),
        (0x0222, 0x0233),
        (0x023A, 0x0254),
        (0x0256, 0x0257),
        (0x0259, 0x0259),
        (0x025B, 0x025C),
        (0x0260, 0x0261),
        (0x0263, 0x0266),
        (0x0268, 0x026C),
        (0x026F, 0x026F),
        (0x0271, 0x0272),
        (0x0275, 0x0275),
        (0x0277, 0x0277),
        (0x027C, 0x027D),
        (0x0280, 0x0280),
        (0x0282, 0x0283),
        (0x0287, 0x028C),
        (0x0292, 0x0292),
        (0x029D, 0x029E),
        (0x0345, 0x0345),
        (0x0370, 0x0373),
        (0x0376, 0x0377),
        (0x037B, 0x037D),
        (0x037F, 0x037F),
        (0x0386, 0x0386),
        (0x0388, 0x038A),
        (0x038C, 0x038C),
        (0x038E, 0x03A1),
        (0x03A3, 0x03D1),
        (0x03D5, 0x03F5),
        (0x03F7, 0x03FB),
        (0x03FD, 0x0481),
        (0x048A, 0x052F),
        (0x0531, 0x0556),
        (0x0561, 0x0587),
        (0x10A0, 0x10C5),
        (0x10C7, 0x10C7),
        (0x10CD, 0x10CD),
        (0x10D0, 0x10FA),
        (0x10FD, 0x10FF),
        (0x13A0, 0x13F5),
        (0x13F8, 0x13FD),
        (0x1C80, 0x1C8A),
        (0x1C90, 0x1CBA),
        (0x1CBD, 0x1CBF),
        (0x1D79, 0x1D79),
        (0x1D7D, 0x1D7D),
        (0x1D8E, 0x1D8E),
        (0x1E00, 0x1E9B),
        (0x1E9E, 0x1E9E),
        (0x1EA0, 0x1F15),
        (0x1F18, 0x1F1D),
        (0x1F20, 0x1F45),
        (0x1F48, 0x1F4D),
        (0x1F50, 0x1F57),
        (0x1F59, 0x1F59),
        (0x1F5B, 0x1F5B),
        (0x1F5D, 0x1F5D),
        (0x1F5F, 0x1F7D),
        (0x1F80, 0x1FB4),
        (0x1FB6, 0x1FBC),
        (0x1FBE, 0x1FBE),
        (0x1FC2, 0x1FC4),
        (0x1FC6, 0x1FCC),
        (0x1FD0, 0x1FD3),
        (0x1FD6, 0x1FDB),
        (0x1FE0, 0x1FEC),
        (0x1FF2, 0x1FF4),
        (0x1FF6, 0x1FFC),
        (0x2126, 0x2126),
        (0x212A, 0x212B),
        (0x2132, 0x2132),
        (0x214E, 0x214E),
        (0x2160, 0x217F),
        (0x2183, 0x2184),
        (0x24B6, 0x24E9),
        (0x2C00, 0x2C70),
        (0x2C72, 0x2C73),
        (0x2C75, 0x2C76),
        (0x2C7E, 0x2CE3),
        (0x2CEB, 0x2CEE),
        (0x2CF2, 0x2CF3),
        (0x2D00, 0x2D25),
        (0x2D27, 0x2D27),
        (0x2D2D, 0x2D2D),
        (0xA640, 0xA66D),
        (0xA680, 0xA69B),
        (0xA722, 0xA72F),
        (0xA732, 0xA76F),
        (0xA779, 0xA787),
        (0xA78B, 0xA78D),
        (0xA790, 0xA794),
        (0xA796, 0xA7AE),
        (0xA7B0, 0xA7DD),
        (0xA7E2, 0xA7E2),
        (0xA7F5, 0xA7F6),
        (0xAB4B, 0xAB4C),
        (0xAB53, 0xAB53),
        (0xAB6C, 0xAB6D),
        (0xAB70, 0xABBF),
        (0xFB00, 0xFB06),
        (0xFB13, 0xFB17),
        (0xFF21, 0xFF3A),
        (0xFF41, 0xFF5A),
        (0x10400, 0x1044F),
        (0x104B0, 0x104D3),
        (0x104D8, 0x104FB),
        (0x10570, 0x1057A),
        (0x1057C, 0x1058A),
        (0x1058C, 0x10592),
        (0x10594, 0x10595),
        (0x10597, 0x105A1),
        (0x105A3, 0x105B1),
        (0x105B3, 0x105B9),
        (0x105BB, 0x105BC),
        (0x10C80, 0x10CB2),
        (0x10CC0, 0x10CF2),
        (0x10D50, 0x10D65),
        (0x10D70, 0x10D85),
        (0x118A0, 0x118DF),
        (0x16E40, 0x16E7F),
        (0x16EA0, 0x16EB8),
        (0x16EBB, 0x16ED3),
        (0x1DF40, 0x1DF41),
        (0x1DF48, 0x1DF4B),
        (0x1DF4D, 0x1DF4E),
        (0x1DF51, 0x1DF52),
        (0x1DF68, 0x1DF6F),
        (0x1DF72, 0x1DF7F),
        (0x1DF95, 0x1DF95),
        (0x1E900, 0x1E943),
    )
    for codepoint in range(first, last + 1)
)

with open(__file__, "rb") as _source_file:
    CONST_SHA512 = file_digest(_source_file, "sha512").hexdigest()

set_profile()
