# siglus-ssu 使用手册

> **仅支持 CLI：** 本项目仅支持 `siglus-ssu` 命令行接口，不提供也不支持直接导入或调用 Python 模块，亦不对由此产生的任何问题负责。

**版本：** 0.6.1

**仓库地址：** [GitHub](https://github.com/Jirehlov/SiglusSceneScriptUtility)

**英文手册：** [manual.md](manual.md)

`siglus-ssu`（SiglusSceneScriptUtility）是一款用于 **SiglusEngine** 场景脚本（SceneScript）编译、解包、反汇编、反编译、语义载荷对比、语言服务（LSP）以及各类游戏资源（`.g00` 图像、`.nwa`/`.ovk`/`.owp` 音频、`.omv` 视频、`.dbs` 数据库、`.sav` 存档、`Gameexe.dat` 与可执行文件补丁）处理的命令行工具。

其核心目标是提供**定义级一致**的编译前端与字节码后端，尽可能精确地复现官方 SiglusEngine 场景脚本行为，并围绕游戏本地化、脚本开发与资源校验提供完整工具链。

- **高性能与跨平台回退**：内置纯安全 Rust 原生加速扩展，可用时自动启用；当原生扩展不可用或指定 `--legacy` / `--legacy-full` 时自动回退至行为一致的纯 Python 实现。
- **兼容性范围**：对于 `siglus-ssu` 支持的生成路径（使用有效输入与受支持选项）所产出的 `.pck` 磁盘布局、元数据与载荷编码组合，本工具提供完整的解析与编译兼容性保证；**FlixEngine** 资源 `.pck` 作为只读特例，支持单文件分析（`-a`）与解包（`-x`）。

---

## 目录

- [1. 安装与环境要求](#1-安装与环境要求)
- [2. 命令行通用约定与全局选项](#2-命令行通用约定与全局选项)
- [3. 加密密钥机制与 `--angou`](#3-加密密钥机制与---angou)
- [4. 引擎常量配置档案（`--const-profile`）](#4-引擎常量配置档案--const-profile)
  - [4.1 按行为查档案](#41-按行为查档案)
  - [4.2 各档案的差异与适用作品](#42-各档案的差异与适用作品)
- [5. 各模式详细参考](#5-各模式详细参考)
  - [5.1 编译模式（`-c` / `--compile`）](#51-编译模式-c----compile)
  - [5.2 解包、反汇编与反编译模式（`-x` / `--extract`）](#52-解包反汇编与反编译模式-x----extract)
  - [5.3 分析与对比模式（`-a` / `--analyze`）](#53-分析与对比模式-a----analyze)
  - [5.4 语言服务器模式（`-lsp`）](#54-语言服务器模式-lsp)
  - [5.5 数据库模式（`-d` / `--db`）](#55-数据库模式-d----db)
  - [5.6 语音收集模式（`-k` / `--koe`）](#56-语音收集模式-k----koe)
  - [5.7 文本映射模式（`-m` / `--textmap`）](#57-文本映射模式-m----textmap)
  - [5.8 图像模式（`-g` / `--g00`）](#58-图像模式-g----g00)
  - [5.9 音频模式（`-s` / `--sound`）](#59-音频模式-s----sound)
  - [5.10 视频模式（`-v` / `--video`）](#510-视频模式-v----video)
  - [5.11 引擎补丁模式（`-p` / `--patch`）](#511-引擎补丁模式-p----patch)
  - [5.12 引擎调试启动模式（`-e` / `--exec` / `--execute`）](#512-引擎调试启动模式-e----exec----execute)
  - [5.13 往返测试模式（`test`）](#513-往返测试模式test)
- [6. 与官方工具的刻意差异与兼容性说明](#6-与官方工具的刻意差异与兼容性说明)
- [7. SiglusSS 语言规范](#7-siglusss-语言规范)
  - [7.1 源文件、编码与预处理流程](#71-源文件编码与预处理流程)
  - [7.2 词法记号（Tokens）](#72-词法记号tokens)
  - [7.3 Include 声明（`.inc` 与 `#inc_start`..`#inc_end`）](#73-include-声明inc-与-inc_startinc_end)
  - [7.4 场景语法（Scene Grammar）](#74-场景语法scene-grammar)
  - [7.5 表单系统、作用域解析与语义规则](#75-表单系统作用域解析与语义规则)
  - [7.6 完整语法示例](#76-完整语法示例)
- [8. 典型工作流](#8-典型工作流)
- [9. 许可证](#9-许可证)

---

## 1. 安装与环境要求

### 基本要求

- **Python**：`>= 3.12`
- **必选运行时依赖**：无（核心脚本编译、解包、分析、LSP、数据库、文本映射、语音提取、视频、引擎补丁与往返测试均仅依赖 Python 标准库与内置原生扩展）。

### 安装方式

#### 方式一：从 PyPI 安装（推荐）

```bash
pip install siglus-ssu
```

或使用 `uv` 作为全局命令行工具安装：

```bash
uv tool install siglus-ssu
```

PyPI 提供的平台预编译 wheel 已内置 Rust 原生加速扩展，同时亦提供纯 Python 通用 wheel。

#### 方式二：从源码运行与构建

需要 `uv` 与 Rust `>= 1.88` 工具链。在仓库根目录执行：

```bash
uv sync
uv run siglus-ssu --help
```

后续可通过 `uv run siglus-ssu ...` 直接调用，或在本地环境中执行 `pip install .` 安装至当前环境。

安装完成后支持以下两种命令行入口：

```bash
siglus-ssu --version
python -m siglus_ssu --version
```

### 可选依赖与外部工具

仅在使用特定媒体功能时需要额外安装以下组件：

| 组件 | 类型 | 所需模式与场景 | 安装 / 准备方式 |
| :--- | :--- | :--- | :--- |
| `pillow` | Python 包 | `-g`（`.g00` 图像提取、合成、创建与更新；`-g --a` 分析与未启用 `--trim` 的 Type 3 JPEG 提取无需 Pillow） | `pip install pillow` |
| `psutil` | Python 包 | `-s --play`（暂停与恢复 `ffplay` 进程） | `pip install psutil` |
| `ffmpeg` | 外部命令 | `-s --x --trim` 裁剪 `.owp` 时重编码（`libvorbis -q:a 6`）；`.nwa` 裁剪不需要 `ffmpeg` | 加入系统 `PATH` |
| `ffplay` | 外部命令 | `-s --play` 终端 BGM 循环播放 | 加入系统 `PATH` |

---

## 2. 命令行通用约定与全局选项

### 基本语法

```text
siglus-ssu [-h] [-V|--version] [--legacy] [--legacy-full] [--const-profile N] [--string-xor-multiplier N] (-lsp|-c|-x|-a|-d|-k|-e|-m|-g|-s|-v|-p|test) [args]
```

### 全局选项

全局选项可放在 `--` 之前、模式标记的任意一侧。`--const-profile=N` 与 `--string-xor-multiplier=N` 等号赋值形式同样受支持；**所有长选项均必须完整拼写，不支持缩写**。

| 选项 | 说明 |
| :--- | :--- |
| `-h`, `--help`, `help` | 打印全局帮助信息并退出（`siglus-ssu help`、紧跟模式后的 `help` 如 `siglus-ssu -c help`，以及 `--` 之前任意位置的 `-h`/`--help` 均生效）。 |
| `-V`, `--version`, `version` | 输出 `siglus-ssu <版本号>` 并退出（`siglus-ssu version` 以及 `--` 之前任意位置的 `-V`/`--version` 均生效）。 |
| `--legacy` | `-c` 编译和 `test` 重编译均使用 Python 编译器。LZSS、XOR 和反汇编等 Rust 辅助功能仍可用。 |
| `--legacy-full` | 禁用全部 Rust 原生加速（自动隐含 `--legacy`），全程使用纯 Python 实现。 |
| `--const-profile N` | 选择引擎常量配置档案（`0`–`18`，默认 `0`）。详见 [第 4 节](#4-引擎常量配置档案--const-profile)。不可与 `-c --tmp` 同时使用；显式指定档案会关闭 `test` 模式的自动档案回退；`test --decompile` 要求必须显式指定该项。 |
| `--string-xor-multiplier N` | 覆盖场景字符串表的逐索引 XOR 乘数（`0`..`0xFFFF`，接受十进制或 `0x` 十六进制）。档案 `6`、`7`、`15`、`18` 默认为 `0`，其余档案默认为 `0x7087`，详见 [下方说明](#--string-xor-multiplier-详解)。 |
| `--` | 位于模式标记及必选子操作之后时，将其后的所有参数均按位置参数处理（例如 `siglus-ssu test -- --sample.pck`）。所有选项必须置于 `--` 之前；若某**选项的参数值**以 `-` 开头，请改用绝对路径或加 `./` 前缀。 |

### `--string-xor-multiplier` 详解

SiglusEngine 在 `.dat` 场景字符串表中会对第 `i` 条 UTF-16LE 字符串的每个 16 位码元异或 `(multiplier * i) & 0xFFFF`。

- **`0` 表示明文 UTF-16LE**：该逐索引 XOR 独立于 LZSS 压缩与外层加密，`--no-angou` **不会**关闭场景字符串 XOR。
- **作用范围与一致性**：单次调用对所有场景和对比输入使用同一个乘数；解包输出目录不会保存此参数设置，提取、编辑、对比和重编译同一部作品时请保持一致的 `--const-profile` 与乘数。
- **缓存与模式联动**：更改乘数会使 `-c --tmp` 场景缓存失效。仅在读写或解析场景字符串的操作中生效：`-c`（不含 `--gei`/`--dat-repack`）、`-x --disam`/`--decompile`、`-a --disam`/`--payload`/`--word`、`-k`（不含 `--single`）、`-m`、`test`。普通解包、`--dat-repack` 与 `--gei` 忽略该项，且不支持字符串乘数的操作在显式传入 `--string-xor-multiplier` 时会输出警告。

```bash
# 针对明文 UTF-16LE 字符串作品的典型用法
siglus-ssu --string-xor-multiplier 0 -x --disam Scene.pck
siglus-ssu --string-xor-multiplier 0 -m extracted/chapter1.dat
siglus-ssu --string-xor-multiplier 0 -m --apply extracted/chapter1.dat
siglus-ssu --string-xor-multiplier 0 -c src_dir translated.pck
```

### 退出码

| 退出码 | 含义 |
| :--- | :--- |
| `0` | 执行成功（或正常显示帮助/版本；注意 `-a` 双文件对比仅存在内容差异且无不完整解析时亦返回 `0`）。 |
| `1` | 运行时错误、输入文件格式无效、校验/测试失败或 I/O 失败。 |
| `2` | 命令行参数错误、选项互斥、无效选项缩写或缺少必需参数。 |

### 路径大小写策略、写入安全与锁目录

- **跨平台多文件大小写冲突校验**：在所有操作系统上处理已选中的多文件输入（如编译目录、解包目录、批量处理、多输入合成、对比等）时，工具统一使用冻结的 **Windows 11 26H2 (26300.9974) BMP 大小写折叠表**检测文件名冲突，结果完全不依赖宿主机文件系统大小写特性或系统语言环境。必选输入之间发生重名冲突时立即报错；自动搜索辅助文件出现多候选歧义时发出警告并优先精确拼写。单文件输入与输出路径遵循宿主机原生文件系统规则。
- **写入安全与非硬链接文件系统行为**：输出前会校验目标路径禁止覆写任何输入文件；写出文件采用临时文件原子替换（或分阶段提交与失败回滚）。在 Linux / macOS 不支持硬链接的文件系统上，禁止覆盖目标文件时会通过复制暂存文件写入新文件；若在复制中途强制终止进程，目标位置可能残留不完整文件。
- **就地更新校验与遗留锁目录处理**：就地应用翻译（`-m --apply`）、修改存档（`-a --readall`/`--apply`）、就地补丁（`-p --inplace`）或就地更新 G00（`-g --c --refer`）会在替换前校验原文件未发生外部改动。若相关进程被异常中断，目录中可能遗留以下锁目录；请先**确认无对应操作正在运行**，再手动删除对应锁目录：
  - `.siglus-update.lockdir`：通用就地更新文件所在目录；
  - `.siglus-publish.lockdir`：编译输出和 OVK 提取（`-s --x`）的分阶段发布目录；
  - `_compile.lockdir`：`-c --tmp` 增量编译缓存目录；
  - `.siglus-g00.lockdir`：`-g --c --refer` 更新目标输出目录。
- **并行工作线程**：默认及 `--max-workers` 并行线程数限制见 [5.1 编译模式](#51-编译模式-c----compile)。

---

## 3. 加密密钥机制与 `--angou`

### 加密层次与派生规则

SiglusEngine 的加密 `Scene.pck`（包头 `scn_data_exe_angou_mod != 0`）与加密 `Gameexe.dat` 使用 16 字节引擎密钥 `exe_el`：

- **场景数据**：`明文 .dat` → LZSS 压缩 → 内置简单 XOR 密钥循环 XOR → `exe_el` 循环 XOR（若启用加密）。
- **`Gameexe.dat`**：UTF-16LE 文本 → LZSS 压缩 → 内置配置 XOR 密钥循环 XOR → `exe_el` 循环 XOR（当包头加密模式非 0）。
- **`exe_el` 派生**使用 `暗号.dat` 或 `angou=<text>` 的首行文本，保留行尾空格。按 **CP932** 编码时跳过无法表示的字符，编码后至少需要 8 字节。工具将这些字节与引擎内置密钥模板异或，生成 16 字节的 `exe_el`。与官方 Windows 转换的差异见[第 6 节](#6-与官方工具的刻意差异与兼容性说明)。

### `--angou VALUE` 使用规范

> **重要限制**：`--angou VALUE` 必须是命令行中（或 `--` 之前）**最后两个参数**（位于其他选项及前置位置参数之后，如 `siglus-ssu -x Scene.pck --angou key.txt` 或 `siglus-ssu -x --angou key.txt -- Scene.pck`），且必须以空格分隔传入单独的非空非选项参数（不接受 `--angou=VALUE`）。对于文件或目录路径，参数首尾空白均视作路径本身的一部分。

`VALUE` 支持以下 4 种写法：

| 值形式 | 解析方式与示例 |
| :--- | :--- |
| `key=<bytes>` | 直接提供 16 字节密钥。强烈建议使用显式 `0xNN` 十六进制避免歧义，例如：`--angou "key=0xA9,0x86,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00"`。 |
| `angou=<text>` | 按字面 `暗号.dat` 首行文本（含首行末尾空格，CP932 至少 8 字节）派生密钥，例如：`--angou "angou=literal_angou_string"`。 |
| 单个密钥源文件 | 从 `暗号.dat`、`key.txt`、`SiglusEngine*.exe`（扫描 PE32 `.text`）或 `.pck`（读取内嵌原始源码 OS 段中的密钥）读取。 |
| 目录路径 | 仅搜索该目录**直接下层**文件（不递归）；搜索顺序为 `Scene.pck` → `Scene*.pck` → `.siglus-ssu-keys/暗号.dat` → `暗号.dat` → `key.txt` → `SiglusEngine*.exe`（大小写冲突判定见 [第 2 节](#路径大小写策略写入安全与锁目录)）。`-p --altkey` 不接受目录。 |

### `key.txt` 与包内 `暗号.dat` 解析细节

- 若 `key.txt` 长度**恰好为 16 字节**，直接按原始二进制读取。
- 若为其他文本内容，依次尝试以下三种模式，取首个至少匹配 16 个数值的格式中的**前 16 个值**：① `0xNN` 十六进制；② 独立的两位十六进制词元；③ 独立的 1–3 位十进制数字词元（按项目内置固定 Unicode 十进制数字表解析）。因此，文本中的十六个 `10` 会优先命中两位十六进制并被解析为 `0x10` 字节；手写 `key.txt` 请始终使用 `0xNN` 格式。
- 内嵌在 `.pck` 原始源码中的 `暗号.dat` 支持带 BOM 的 UTF-16 与 UTF-32。

### 自动密钥探测顺序与严格校验

解密 `.pck`、`.dat` 或 `Gameexe.dat` 时按以下顺序逐一尝试候选密钥直至解密通过：

1. 显式传入的 `--angou`；
2. 输入 `.pck` 自身内嵌原始源码（OS）段中的密钥文件；
3. 输入文件所在目录；
4. 输入文件所在目录的上级目录（若显式传入文件或目录形式的 `--angou` 已成功产出一个密钥，则跳过上级目录查找）。

- **失败回退策略**：在 `-x` 提取 `.pck` 和反汇编 `.dat` 目录时，遇到无效显式密钥源或不可读密钥目录会发出警告并跳过继续查找后续候选；其他命令则要求显式 `--angou` 必须能够产出密钥。当某个候选密钥无法解开数据时，程序会自动尝试列表中的下一个候选。
- 验证场景密钥时，工具会检查解码后的 `.dat` 文件头、各段的起止位置和 UTF-16 字符串索引。对于加密的 `.pck`，候选密钥须使至少一个场景通过检查。`--dat-repack` 对每个输入场景执行相同的结构检查。
- 解密**加密的 `Gameexe.dat`** 时，候选密钥必须能解出完整的 LZSS 数据流，解压结果的长度须与声明值一致。每组 8 个编码项，最后一组满 8 项时允许紧跟一个空组。去除注释后，每条非空行均须符合 INI 赋值格式，例如 `#WINDOW_XSIZE=640`。名称前可加 `#`，名称以 ASCII 字母、数字或 `_` 开头，还可包含 `.`、`[]`、`+`、`-`、空格和制表符。值可含 Unicode。若多个候选密钥解出不同的有效 INI 文本，解密将报错中止。

### `.siglus-ssu-keys/暗号.dat` 避让机制

当游戏中存在名为 `暗号` 的场景脚本（即 `暗号.dat` 为场景数据文件）时，解包器会自动把嵌入的密钥文件 `暗号.dat` 单独输出至 `<解包目录>/.siglus-ssu-keys/暗号.dat`，防止场景文件与密钥文件互相覆盖。编译器（`-c`）与密钥查找逻辑都会自动从 `.siglus-ssu-keys/` 识别密钥。

---

## 4. 引擎常量配置档案（`--const-profile`）

通过全局选项 `--const-profile N` 选择与目标作品匹配的 SiglusEngine 或 FlixEngine 档案，默认使用 `0`。编译、反汇编、反编译、LSP 和载荷对比应使用同一档案。读写场景字符串时还需保持 XOR 乘数一致。

### 4.1 按行为查档案

档案 `0`、`1`、`2` 共用下表的基准行为。每行独立列出所有例外，包括从参考档案继承的差异。类型编号、系统属性、命令编号、签名与返回类型另见 [4.2 节](#42-各档案的差异与适用作品)。

| 行为 | 基准行为 | 例外档案及其行为 |
| :--- | :--- | :--- |
| 场景字符串 XOR 乘数 | `0x7087` | `6`、`7`、`15`、`18` 使用 `0`，存放明文 UTF-16LE。 |
| 场景字符串池顺序 | 打乱 | `6`、`7`、`15`、`18` 按源码顺序存放。 |
| 全局 `.inc` 的双引号字符串 | 保留大小写 | 仅 `18` 在展开宏前将 ASCII `A`–`Z` 转为 `a`–`z`。 |
| Z 标签槽位 | 1000 个，编号 `0`–`999` | `3`、`4`、`6`、`7`、`14`、`15`、`16`、`18` 有 100 个，编号 `0`–`99`。 |
| Z 标签数字位数 | 1 至 3 位，编号须在范围内 | 仅 `4` 要求恰好两位，如 `#z01`。 |
| 逻辑运算符优先级 | `&&` 高于 `\|\|` | `4`、`6`、`14` 中两者同级，左结合。 |
| 调用局部 `property` | 仅可在 `command` 体内声明 | `4`、`6`、`11`、`14`、`15`、`18` 也允许在体外声明。 |
| 空全局 `#property` | 禁止 | 仅 `12` 允许，保留一个名称为 `U+0000` 的 `int` 槽位。 |
| 选择命令的表达式限制 | 禁止用于条件、`case` 值、实参和下标等位置 | `4`、`6`、`14`、`15`、`18` 解除这些限制。 |
| 选择块标记 | 生成 `CD_SEL_BLOCK_START` 和 `CD_SEL_BLOCK_END` | `10` 仅生成起始标记。`4`、`6`、`9`、`14`、`15`、`16`、`18` 两者均省略。 |
| 自动插入消息块 | 在正文、姓名和指定命令前插入 | `7`、`15` 仅排除 `global.ruby`。`18` 完全不插入。 |
| 已读标记 | 为正文和指定命令分配 | `6`、`7`、`14`、`15`、`18` 排除 `global.koe`。`6` 还排除 `global.koe_play_wait`。 |
| `int` 命名实参 | 按值传递 | `15` 对 `global.wipe` 和 `global.mask_wipe` 的 `key_skip` 保留整型变量引用。`18` 仅支持位置实参。 |
| 字节码格式 | `CD_COMMAND` 写入命名实参数量与编号，`CD_ASSIGN` 写入实参列表编号 | 仅 `18` 省略这些字段，并直接引用调用局部属性。 |

`--string-xor-multiplier` 只覆盖 XOR 乘数。`-c --set-shuffle` 和 `-c --test-shuffle` 会启用乱序。`--serial` 保留档案的乱序设置。

- **选择命令**包括 `global` 下的 `sel`、`sel_cancel`、`selmsg`、`selmsg_cancel` 和 `sel_image`。档案 `9`、`16` 省略选择块标记，仍保留表达式限制。
- **消息块**的基准命令包括 `global` 和 `mwnd` 下的 `koe`、`set_face`、`set_namae`、`print`、`ruby`、`nl`、`nli`。
- **已读标记**的基准命令包括 `global` 和 `mwnd` 下的 `print`、`koe`、`koe_play_wait`、`koe_play_wait_key`、`sel`、`sel_cancel`、`selmsg`、`selmsg_cancel`，以及 `global` 下的 `selbtn`、`selbtn_cancel`、`selbtn_start`、`sel_image`。

### 4.2 各档案的差异与适用作品

下表按参考档案列出各档案的变化和代表作品。完整定义见 [const.py](src/siglus_ssu/const.py)。

| 档案 `N` | 参考档案 | 相对参考档案的具体差异 | 引擎 / 作品示例 |
| :---: | :---: | :--- | :--- |
| `0` | `1` | 新增 `syscom.msg_back_get_chr_no`、`syscom.msg_back_get_koe_no`、`syscom.msg_back_get_message`、`syscom.msg_back_get_name`。 | 现代 SiglusEngine；**默认档案**。 |
| `1` | `2` | 新增类型 `joypad=1530`、`joystick=1540`、`joytrigger=1550`、`keyboard=1560` 及键鼠/手柄输入、按键查询与手柄模式接口；同一类型下将 `keylist.clear`、`keylist.next`、`keylist.wait`、`keylist.wait_force` 分别改名为 `__clear`、`__next`、`__wait`、`__wait_force`。 | 官方引擎 `1.1.140.4`。 |
| `2` | — | 采用基准行为，使用 `keylist.clear`、`keylist.next`、`keylist.wait`、`keylist.wait_force`，不含档案 `1` 新增的类型与输入接口。 | 官方引擎 `1.1.137.0`。 |
| `3` | `2` | 100 个 Z 标签槽位。支持 `global.exkoe` 同一命令编号的两种已见返回表单。反编译时将 `int` 形式写作 `exkoe`，将 `void` 形式写作工具定义的别名 `exkoe_void`。 | 100 槽的后期版本，包括 *はつゆきパズル*、*ましろサマー* 和 *異種族の虜姫* 体验版。 |
| `4` | `14` | 为 `global.koe` 分配已读标记。Z 标签须用两位数字（`#z00`–`#z99`）。 | 原版 *Rewrite*、*Rurumi*、*Yamiiro*、*ChihayaRolling*。 |
| `5` | `0` | 移除 `steam` 表单及其接口。新增 64 个移动端表单和下文列出的 FlixEngine 共用接口。使用 `googleplay.check_item_in_hand` 及其 `_result`、`_status`、`_error_msg` 成员。同时生成 `CD_SEL_BLOCK_START` 和 `CD_SEL_BLOCK_END`。 | *FlixEngine*，*Little Busters! SS* 第 5 卷、*planetarian* iOS 1.0.3（日英双语）、*Angel Beats! -Operation Wars-* iOS 下载器、*Rewrite Ignis Memoria* 安卓版、*Summer Pockets* 2019 年移动版和 *Summer Pockets REFLECTION BLUE* iOS 版。 |
| `6` | `14` | 按源码顺序存放明文 UTF-16LE 字符串（默认 XOR 乘数 `0`）。`global.koe_play_wait` 也不分配已读标记。 | *ムコ取り十番勝負！*、*TheGodofDeath HD*、*ChihayaRolling WE Ver. 1.01*。 |
| `7` | `2` | 100 个 Z 标签槽位。按源码顺序存放明文 UTF-16LE 字符串（默认 XOR 乘数 `0`）。`global.koe` 不分配已读标记。将 `global.wait_wipe`、`global.exkoe`、`global.exkoe_play_wait_key`、`counter.wait_key`、`pcmch.wait_fade_key`、`mov.play_wait_key` 的返回表单由 `int` 改为 `void`。不在 `global.ruby` 前插入消息块。 | *nanami* / *Kisaragi*（キサラギ）。 |
| `8` | `5` | 将 `googleplay.check_item_in_hand` 及其 `_result`、`_status`、`_error_msg` 成员改为 `check_item_in_hand_v2` 系列，编号不变。新增 `acknowledge_item`、`acknowledge_item_status` 和 `acknowledge_item_error_msg`。保留选择块的起止标记。 | *FlixEngine*，*LOOPERS*、*Summer Pockets* 后期版本、*LUNARiA* 和 *Summer Pockets REFLECTION BLUE* 安卓版。 |
| `9` | `5` | 1000 个 Z 标签槽位。省略 `CD_SEL_BLOCK_START` 和 `CD_SEL_BLOCK_END`，保留选择命令的表达式限制。 | *FlixEngine*，*Little Busters! SS* 第 1–3 卷。 |
| `10` | `5` | 只生成 `CD_SEL_BLOCK_START`，保留选择命令的表达式限制。 | *FlixEngine*，*Little Busters! SS* 第 4 卷、*planetarian* iOS 1.0.2（日英双语）。 |
| `11` | `2` | 允许在 `command` 块外部声明调用局部 `property`。 | *Karumaruka*。 |
| `12` | `0` | 允许空的全局 `#property` 声明，以保留名为 `U+0000` 的 `int` 属性槽位（反编译亦对应输出空 `#property`）。 | *星逢のプリズムギア*。 |
| `13` | `8` | `googleplay` 的 `check_item_in_hand_v2`、`get_item_info`、`purchase_item` 和 `use_item` 的返回类型由 `void` 改为 `int`。将 `global.keyboard` 的元素编号从 `0x000000A7` 改为 `0x01000020`，`keyboard` 表单编号仍为 `1560`。调整部分 JSON 接口，新增 5 个移动端表单，扩展界面、资源、App Store 验证及 Photon Chat 接口。 | *FlixEngine*，*偽りのアリス* 启动器和主包。 |
| `14` | `2` | 100 个 Z 标签槽位。`global.wait_wipe`、`global.koe_wait_key`、`global.exkoe`、`counter.wait_key`、`pcmch.wait_key`、`pcmch.wait_fade_key` 返回 `void`。不生成选择块，也不施加选择命令表达式限制。`global.koe` 不分配已读标记。允许 `command` 外声明局部 `property`。`&&` 与 `\|\|` 同优先级，左结合。 | *Rewrite* 体验版 Ver. 2.00。 |
| `15` | `7` | 类型编号改用 `frameaction=1212`、`intlistref=11`。允许 `command` 外声明局部 `property`。`global.wipe(key_skip=...)` 与 `global.mask_wipe(key_skip=...)` 保留整型变量引用，其他整型表达式仍按值传递。`pcmch.wait_key` 返回 `void`。不生成选择块，也不施加选择命令表达式限制。 | *姫剣士エステル* 体验版、*Rewrite* 早期体验版。 |
| `16` | `9` | Z 标签槽位减至 100 个。无选择块标记，保留选择命令的表达式限制。 | *FlixEngine*，*planetarian* iOS 1.0.0–1.0.1（日语）。 |
| `17` | `2` | 元素编号 `47` 定义为 `worldlist` 类型的 `global.world` 属性，取代 `global.msgbtn` 命令。 | *Rewrite Harvest festa!*。 |
| `18` | `15` | 将全局 `.inc` 双引号字符串中的 ASCII 字母转为小写。使用早期字节码，仅支持位置实参，直接引用调用局部属性，`l` 属于全局作用域，不自动插入消息块。调整转场、帧动作、窗口、等待、子对象分配和读档等命令的签名或编号。 | *メアメアメアSP* 体验版。 |

**如何选择 SiglusEngine 档案**　档案编号用于确定 `test` 的尝试顺序，可能随工具版本变化。参考档案表示定义的复用关系。档案 `1` 和 `2` 对应已知官方版本。其余档案依据可观察的脚本和字节码特征划分，各分支的确切版本关系仍有待确认。

- 早期档案 `18` 只支持位置实参。`CD_COMMAND` 省略命名实参数量与编号，`CD_ASSIGN` 省略实参列表编号。反汇编时将省略的计数和编号记为零。
- 对于 100 槽的 SiglusEngine 档案，可通过字符串顺序、已读标记和命令签名进一步区分。`6`、`7`、`15`、`18` 按源码顺序存放字符串。`3`、`4`、`14` 默认打乱顺序。相比 `14`，`4` 为 `global.koe` 分配已读标记，且要求 Z 标签使用两位数字。`3` 采用与档案 `2` 一致的逻辑运算符优先级。若内嵌源码混用两种返回表单却都写作 `exkoe`，仅凭源码无法区分。

**如何选择 FlixEngine 档案**　根据脚本与字节码推测，主要演进顺序为 `16 → 9 → 10 → 5 → 8`，`13` 是基于 `8` 的变体。若选择命令没有选择块标记，按 DAT 头的 `z_label_cnt` 区分 `16`（100）和 `9`（1000）。只有起始标记时选 `10`。起止标记齐全时，若源码使用 `check_item_in_hand`，选 `5`。若使用 `check_item_in_hand_v2`，可根据字节码中的返回类型选择 `8`（`void`）或 `13`（`int`）。仅凭四个查询编号无法区分这三个档案。缺少这些线索时，同一脚本可能匹配多个档案。

除上述计费差异外，`16`、`9`、`10`、`5` 和 `8` 共用已观察到的界面、触控、动画、映射表、JSON、网络、商店和资源接口。`13` 在此基础上调整了部分编号的含义，例如 `json` 的移动端成员编号 `11` 从 `table_add_value` 改为 `list_add_int_value`。`mobile_*` 表单名和数值编号是工具内部的占位定义。共用接口表不能证明各接口首次出现的版本。移动端的定义优先于同名或同编号的桌面端定义。例如，`system` 编号 `0x11` 用于查询 Android 应用版本号，`get_calendar` 和 `get_unix_time` 改用移动端编号，`message_box` 返回 `int` 并接受 `title_str`、`ok_str`、`cancel_str` 和 `is_cancel` 命名参数。

验证启动器和主包时，*Rewrite Ignis Memoria* 安卓版使用 `--const-profile 5 test --decompile`，*偽りのアリス* 使用 `--const-profile 13 test --decompile`。这两款游戏的内嵌源码都引用了包中缺失的构建定义。

> **自动选择档案**　对于含内嵌源码的包，可直接运行 `siglus-ssu test Scene.pck`。工具优先尝试与首个可读场景 DAT 头中 Z 标签槽位数相符的档案，再尝试其余档案。各组内按编号升序尝试，因此 100 槽先试 `3`，1000 槽先试 `0`。无法读取槽位数时，所有档案按编号升序尝试。找到首个载荷一致的档案即停止。若需确认整包字节一致，请显式指定档案并使用 `test --serial`。

---

## 5. 各模式详细参考

### 5.1 编译模式（`-c` / `--compile`）

将 `<input_dir>` 直接下层的 `.inc` 头文件、`.ss` 场景脚本（含点开头文件名）以及可选的 `Gameexe.ini`、密钥文件编译并链接为 `.pck`（和 `Gameexe.dat`）。

#### 语法

```bash
siglus-ssu -c [options] <input_dir> <output_pck|output_dir>
siglus-ssu -c --gei [--debug] [--charset ENC] [--allow-invalid] [--no-angou] <input_dir|Gameexe.ini> <output_dir>
siglus-ssu -c --check [--charset ENC] [--allow-invalid] [--serial] [--max-workers N] <input_dir>
siglus-ssu -c --test-shuffle [seed0] [--set-shuffle SEED] [--csv <seed_csv>] [--charset ENC] [--allow-invalid] [兼容编译选项...] <input_dir> <output_pck|output_dir> <test_dir>
```

#### 参数与选项说明

| 参数 / 选项 | 说明 |
| :--- | :--- |
| `<input_dir>` | 非 `--gei` / `--dat-repack` 模式下至少需包含 1 个带场景名的 `.ss`，可选放置 `.inc`、`Gameexe.ini`、`暗号.dat`（优先查找 `.siglus-ssu-keys/暗号.dat`）与 `key.txt`。 |
| `<output_pck\|output_dir>` | 若为已存在目录或路径以 `/`、`\` 结尾，则在其中生成 `Scene.pck`；其他路径按精确输出文件名写出。输出路径不能为空且不可指向输入文件。 |
| `--check` | 检查所选 `.ss` / `.inc` 源码、全局 `#command` 链接（要求每个已声明的全局命令在目录内**恰有 1 处实现**）以及存在时的 `Gameexe.ini`；仅在内存中生成场景字节码，不写出任何文件或缓存。仅接收 `<input_dir>`；不可与 `--tmp`、`--debug`、`--dat-repack`、`--gei`、`--test-shuffle`、`--csv`、`--no-os`、`--no-lzss` 同用。 |
| `--debug` | 保留临时目录 `tmp_YYYYMMDD_HHMMSS_*`，其中包含 `_source_hashes.json`，写入加密的 `Gameexe.dat` 时还会生成 `EXE_ANGOU.h`。编译场景时保留 `inc/*.txt`、`ca/*.txt` 和 `bs/*.dat`，启用场景压缩时还保留 `bs/*.lzss`。使用 `--gei` 时只记录所选 INI 的哈希值，未找到 INI 时不创建调试目录。不可与 `--tmp` 同用。 |
| `--charset ENC` | 强制所有文本输入使用指定编码（Python 文本编码 ASCII 名）；`shift-jis` 等别名统一映射为 Windows CP932。未指定时逐文件自动识别 UTF-8（含 BOM 与 CJK 启发式）、CP932 及带 BOM 的 UTF-16 / UTF-32；BOM、换行与 DOS EOF 规范化见 [7.1 节](#71-源文件编码与预处理流程)。 |
| `--allow-invalid` | 使用所选或 BOM 检测出的编码解码时将非法字节替换为 `U+FFFD`。在未指定 `--charset` 且无 UTF-16/32 BOM 的自动模式下，**仅当严格 UTF-8 与 CP932 均解码失败时**才回退为带替换的 UTF-8。 |
| `--no-os` | 不嵌入原始源码（OS）段，不改变场景加密与压缩设置。 |
| `--dat-repack` | 直接重打包 `<input_dir>` 中的场景 `.dat` 文件。跳过 `.ss` 编译，但启用 OS 段时仍会嵌入同目录的 `.ss`。自动跳过非场景的 `Gameexe.dat` 与 `暗号.dat`，存在无效场景 `.dat` 时中止发布。同目录 `.inc` 提供包级命令和属性元数据，缺少 `.inc` 时发出警告。仅可搭配 `--no-os`、`--no-lzss`、`--charset`、`--allow-invalid` 及全局选项。有效的 `key.txt` 优先于 `暗号.dat`。 |
| `--no-angou` | 直接打包明文场景 `.dat`，禁用场景 LZSS、外层 XOR 与 OS 段嵌入。场景字符串 XOR 设置仍生效。`Gameexe.dat` 的非空载荷仍经 LZSS 压缩并用内置配置密钥做 XOR，省略 `exe_el` 层。不可与 `--tmp` 同用。 |
| `--no-lzss` | 官方“简易链接（easy link）”模式：禁用场景 LZSS 压缩并省略 OS 段，保留外层脚本加密。不可与 `--tmp` 同用。 |
| `--serial` | 串行编译 `.ss` 场景脚本，打包阶段仍可多线程执行。优先级高于 `--max-workers`。 |
| `--max-workers N` | 将并行**场景编译**限制为正整数 `N` 个工作线程（打包/链接阶段独立使用默认线程数 `max(1, min(CPU // 2, 16))`）。省略时编译与打包阶段均使用默认值，且在 Rust 后端预打包阶段并发共享两组池；Python 后端在 Windows 上限为 `61`。 |
| `--set-shuffle SEED` | 启用场景字符串表乱序并设置 MSVCRand 初始种子（`0`–`0xFFFFFFFF`，十进制或十六进制）。自动启用 `--serial`，不可与 `--tmp` 同用。 |
| `--tmp <tmp_dir>` | 复用目录进行增量编译（通过 [第 2 节](#路径大小写策略写入安全与锁目录) 所述 `_compile.lockdir` 加锁，不可并发共享）。版本号、串/并行模式、编码设置、`--allow-invalid`、`--string-xor-multiplier`、常量表或 `.inc` 文件变更时，会重新编译所有场景。编译器在检查缓存时删除 `_source_hashes.json`，在链接成功后、发布输出前重新写入。如果编译在这两步之间失败或中断，下次构建会重新编译所有场景。串行构建从首个变化的场景起重编后续场景以保持乱序链。未变化的原始源码仍可复用 OS 段中已压缩加密的源码块。不可与 `--check`、`--debug`、`--dat-repack`、`--no-angou`、`--no-lzss`、`--set-shuffle`、`--test-shuffle`、`--csv`、`--gei` 或全局 `--const-profile` 同用。 |
| `--test-shuffle [seed0]` | 从 `seed0`（默认 `0`；省略 `seed0` 时若有 `--set-shuffle` 则用其值作起点）向上限 `0xFFFFFFFF` 最多检索 `2^31` 个候选种子（仅最高位不同的 32 位种子排列相同），寻找使每个编译场景的字符串索引顺序与 `<test_dir>` 中全部参考 `.dat` 一致的连续种子链（按固定大小写映射匹配场景名，见 [第 2 节](#路径大小写策略写入安全与锁目录)）。需提供 3 个位置路径参数 `<input_dir> <output_pck\|output_dir> <test_dir>`；未找到匹配链时不发布 PCK 和 CSV。不可与 `--check`、`--tmp`、`--gei`、`--dat-repack` 同用。 |
| `--csv <seed_csv>` | 配合 `--test-shuffle` 使用，与链接后的 `.pck` 一并写入各对象起止种子 CSV（列：`object,initial_seed,initial_seed_hex,final_seed,final_seed_hex,matched`；保留路径空白；目标为目录时写入 `test_shuffle_seeds.csv`）。不可与 `--tmp` 同用。 |
| `--gei` | 仅编译 `Gameexe.ini` 生成 `<output_dir>/Gameexe.dat`。输入为不含 `Gameexe.ini` 的目录时发出警告并跳过生成。常规编译中 `Gameexe.ini` 同样可选（缺失则跳过，空文件警告后仍编译）。不可与 `--check`、`--tmp`、`--test-shuffle`、`--dat-repack`、`--no-os`、`--no-lzss`、`--serial`、`--max-workers`、`--set-shuffle` 同用。 |

#### 统计输出与注意事项

- **Compiling Stats**：结束时输出各阶段耗时（编译与压缩阶段计时可能重叠）、`inc_files`、`scene_files`（总场景数）、`compiled_scene_files`（本次实际重建数），并在完整编译时输出预处理、语句、表达式、字符串、宏使用、已读标记及二进制体积统计，若使用了 `暗号.dat` 还会输出摘要。
- 档案 `6`、`7`、`15`、`18` 默认按源码顺序存放场景字符串，其他档案默认使用种子 `1` 打乱顺序。`--serial` 本身不改变档案的乱序设置。`--set-shuffle` 和 `--test-shuffle` 会显式启用乱序。`--string-xor-multiplier` 独立控制字符串 XOR。
- **重现 `--test-shuffle` 结果**时，将匹配成功时打印的 `seed` 传给 `--set-shuffle` 即可。使用 `--csv` 时，首条数据行的 `initial_seed` 也会记录该值。
- **场景名大小写规范**：运行时 `.pck` 场景名表遵循官方编译器仅折叠 ASCII 字母小写的行为，非 ASCII 字符（如全角 `ＥＤ`）保持原样；嵌入 OS 段的原始文件名完整保留原拼写。

#### 示例

```bash
# 重新编译 -x 解包后输出目录（output_...）
siglus-ssu -c translation_work/output_20260101_120000_000000000 translated.pck

# 使用增量缓存与指定编码编译
siglus-ssu -c --charset utf-8 --tmp build_cache src_dir Scene.pck

# 静态检查源码与全局命令实现一致性
siglus-ssu -c --check src_dir

# 仅重打包已修改的 .dat 目录或单独编译 Gameexe.ini
siglus-ssu -c --dat-repack dat_dir repacked.pck
siglus-ssu -c --gei src_dir out_dir/

# 搜索连续乱序种子链并导出种子 CSV
siglus-ssu -c --test-shuffle 12345 --csv seeds.csv src_dir out_dir/ original_dats/
```

---

### 5.2 解包、反汇编与反编译模式（`-x` / `--extract`）

用于解包 `.pck`、生成 `.dat.txt` 反汇编清单、将完整 Siglus `.pck` 反编译为 `.ss` 与 `__decompiled.inc` 源码，或将 `Gameexe.dat` 还原为 `Gameexe.ini`。

#### 语法

```bash
siglus-ssu -x [--disam] [--decompile] <input_pck> [output_dir] [--angou VALUE]
siglus-ssu -x --disam <input_dir> [output_dir] [--angou VALUE]
siglus-ssu -x --gei <Gameexe.dat|input_dir> [output_dir] [--angou VALUE]
```

#### 参数与行为说明

| 参数 / 选项 | 说明 |
| :--- | :--- |
| `<input_pck>` | 场景 `.pck` 或 FlixEngine 资源 `.pck`（Flix 资源容器不支持 `--disam` / `--decompile`）。解密 Siglus 加密场景 `.dat` 需要有效密钥。 |
| `<input_dir>` | 配合 `--disam` 时扫描直接下层 `.dat`（自动跳过非场景 `.dat`）；配合 `--gei` 时按固定大小写映射查找 `Gameexe.dat`（见 [第 2 节](#路径大小写策略写入安全与锁目录)）。 |
| `[output_dir]` | 基础输出目录；省略时默认为输入文件所在目录（输入为目录时默认为该目录自身）。 |
| `--disam` | 额外生成 `<scene>.dat.txt`（UTF-8 CRLF），涵盖包头、索引表、`pack_context`、解异或 `str_list`、`namae_list`、`read_flag_list`、标签、`uncovered_bytes` 与完整字节码反汇编。不可与 `--gei` 同用。 |
| `--decompile` | 输入须为完整的场景 `.pck`，包括 FlixEngine 场景包。单个 `.dat`、目录与 FlixEngine 资源包均不支持。工具根据字节码和包元数据在 `<解包目录>/decompiled/` 下重构 `<scene>.ss` 与共享的 `__decompiled.inc`。这两类文件均使用带 BOM 的 UTF-8 编码和 CRLF 换行，便于重编时识别编码。重构无需内嵌源码，密钥可来自 OS 段。反汇编不完整，或场景字符串含有 `U+0000`（NUL）、`U+000D`（回车）、`U+001A`（DOS 文件结束符）中的任意一个字符时，反编译失败。说话人名直接以 `【】` 写出，必要时加引号（如 `【"Alice"】`）。与 `--disam` 合用时还会输出 `.dat.txt`。 |
| `--gei` | 将 `Gameexe.dat` 还原为使用带 BOM 的 UTF-8 编码和 CRLF 换行的 `Gameexe.ini`；若目标文件已存在，自动递增命名 `Gameexe_1.ini`、`Gameexe_2.ini` 等以免覆盖。 |
| `--angou VALUE` | 指定[解密密钥源](#3-加密密钥机制与---angou)；显式密钥文件也会与其他选中输入做大小写冲突检测。 |

- **反编译与重编**　`--decompile` 保留全局和场景局部属性名中的全角空格。为保留未使用的字符串，生成的源码可能在命令返回类型的方括号中写入字符串表达式，或在属性名后写入字符串实参，例如 `a("memo")[1]`。这些字符串不会在运行时求值，删除后会改变字符串池，导致 `--payload` 对比出现差异。
- 若局部命令的编号顺序与定义顺序不一致，或调用所需的参数与实现不同，`--decompile` 会按编号顺序补写场景局部 `#command` 声明。参数类型从调用中推断，未被调用的命令沿用实现的形参。
- **时间戳子目录与冲突处理**：提取 `.pck` 总是在 `output_dir` 下新建 `output_YYYYMMDD_HHMMSS_nnnnnnnnn` 子目录并打印其路径。同名文件会加上数字后缀，目标文件系统无法表示的文件名会被报告。编辑其中的内嵌源码后可直接把该目录传给 `-c`。
- **无法解密时的处理**：若找不到有效密钥解开加密场景，解包器会提取可用的内嵌源码并将加密场景保留为 `<scene>.enc`；不带 `--disam`/`--decompile` 时返回 `0`，若请求了需要明文场景的反汇编或反编译，则在保存可用文件后返回 `1`。

#### 示例

```bash
# 提取 Scene.pck 及内嵌源码
siglus-ssu -x Scene.pck translation_work/ --angou SiglusEngine.exe

# 反汇编整个 .dat 目录
siglus-ssu -x --disam scene_dir/

# 还原 Gameexe.ini
siglus-ssu -x --gei Gameexe.dat output_dir/ --angou SiglusEngine.exe

# 按档案 0 反编译完整 Scene.pck，并重编且校验语义一致性
siglus-ssu --const-profile 0 -x --decompile Scene.pck translation_work/
siglus-ssu --const-profile 0 -c translation_work/output_.../decompiled rebuilt.pck
siglus-ssu --const-profile 0 -a --payload Scene.pck rebuilt.pck
```

---

### 5.3 分析与对比模式（`-a` / `--analyze`）

分析或对比 `.pck`、`.dat`、`.gan`、`.sav`、`.cgm`、`.tcr`、密钥源及 `Gameexe.dat`，以及统计对话字数与导出未读标记报告。

#### 语法

```bash
siglus-ssu -a [--disam] <input_file> [input_file_2] [--angou VALUE]
siglus-ssu -a --payload <input_1.pck> <input_2.pck> [--angou VALUE]
siglus-ssu -a --payload [--disam] <input_1.dat> <input_2.dat> [--angou VALUE]
siglus-ssu -a [--readall|--apply] <input_file.sav>
siglus-ssu -a --read-flags <read.sav> [Scene.pck] [--report-json FILE] [--angou VALUE]
siglus-ssu -a --word <input_pck> [output_csv] [--angou VALUE]
siglus-ssu -a --angou <path|angou=text|key=bytes>
siglus-ssu -a --gei <Gameexe.dat> [Gameexe.dat_2] [--angou VALUE]
```

#### 通用规则

- `-a` 双文件模式下，只要任一输入是 FlixEngine 资源 `.pck`，即返回 `2`，使用 `--payload` 时也一样。要查看资源包结构，请单独传入该文件。
- 对于其他输入，`-a` 对同类型文件执行结构对比，对不同类型文件分别进行分析。
- 对比场景 `.pck` 时，即使不加 `--payload`，也会列出全局属性表和命令表的差异，包括名称索引和名称。内嵌源码按解码后的文件内容对比。`SIZE1` 和 `SIZE2` 表示各段在对应包中占用的字节数，包含 `START` 和 `LAST` 所指的两个端点。
- 任一文件分析失败均返回非零退出码。`.tcr` 文件被截断或非零曲线偏移指向文件头内部时，单文件分析和对比均返回 `1`。`.gan` 分析和对比会去除 G00 资源名末尾的 NUL 字节。对比 `.gan`、`.cgm` 或 `.tcr` 时，任一输入无法完整解析都会导致结构对比失败。
- `--readall`、`--apply`、`--read-flags` 与 `--word` 均为独立子操作，彼此及对比修饰符均不可混用。
- 分析或对比场景 `.pck` 时，如果 `-a` 在内嵌 `.ss` 的首行读到 `// #SCENE_SCRIPT_ID = NNNN`，表格会显示 `ID` 列。支持 UTF-8、CP932 及带 BOM 的 UTF-16/UTF-32。编译场景的 ID 取自完整场景名后追加 `.ss` 的源文件。例如，场景 `main.ss` 的 ID 取自 `main.ss.ss`。对比时会计入 ID 差异。
- 分析 `config.sav` 或 `global.sav` 时会在同目录导出单行化转义字符串的 `<stem>.txt`（若已存在则保留不覆盖）。
- 如果 `M` 或 `global_namae` 中的字符串超出所在数组的边界，`--readall` 和 `--apply` 会报错并保留原始 `global.sav`。比较这两个数组时，`None` 表示缺少该项，`""` 表示空字符串。
- 单独分析本地存档时，若非空载荷解压或解析失败，`-a` 返回 `1`。对比两个本地存档时，`-a` 比较头部字段，按从 0 开始的下标列出每个变动标志的原值和新值。每个变动标志在 `diff_fields` 中计为一项。

#### 专项选项说明

| 选项 | 说明 |
| :--- | :--- |
| `--disam` | 在每个被分析的 `.dat` 同目录写入 `<scene>.dat.txt`；仅支持 1 个或 2 个场景 `.dat` 输入。 |
| `--payload` | 规范化比对两个场景 `.pck` 或两个 `.dat` 的运行时语义载荷，计算开销较高（`.pck` 自动并行）。 |
| `--word` | 按内置固定 Unicode 码位范围统计 `.pck` 中各场景 `.dat` 与内嵌 `.ss` 的对话单元数，写出 UTF-8-BOM CRLF CSV（默认 `<pck_stem>.word.csv`；列：`type,path,status,dialogue_lines,dialogue_count,error`）。输出不可覆盖输入 PCK 或密钥文件。 |
| `--readall` | 就地解锁 `read.sav` 的全部已读标记，或解锁 `global.sav` 中引擎管理的 `cg_table`、`bgm_table` 与 `chrkoe[*].look_flag`（不解锁 Steam 成就，也不改动无关的通用全局标志数组）。修改前自动创建不覆盖已有备份的 `.bak` 备份。 |
| `--apply` | 读取与输入存档同目录的同名 `<stem>.txt`（例如 `global.sav` 对应 `global.txt`，支持 UTF-8（含或不含 BOM）或 CP932）并应用回 `global.sav`（修改前创建不覆盖 `.bak` 备份）。支持字段：`G[n]`、`Z[n]`、`cg_table[n]`、`bgm_table[n]`、`chrkoe[n].look_flag`（值接受 `true`/`false` 或整数），其余字段忽略；若同条目出现冲突值会在写入前报错中止。 |
| `--read-flags` | 在不修改存档的前提下将 `read.sav` 的未读标记导出为 UTF-8 JSON（默认 `<save_stem>.flags.json`）。可选传入 `Scene.pck` 以校验场景名与标记总数并回溯原 `.ss` 源码 1-based 行号；仅当提供 PCK 时才可搭配 `--angou`。 |
| `--report-json FILE` | 配合 `--read-flags` 自定义 JSON 报告路径（亦支持 `--report-json=FILE`），自动创建缺失父目录，禁止覆盖输入存档、PCK 或密钥文件。 |
| `--angou VALUE` | 作为 `.pck`/`.dat`/`Gameexe.dat`/`--word`/带 PCK 的 `--read-flags` 密钥源，或单独运行 `-a --angou VALUE` 检查并打印 `key.txt` 格式 16 字节密钥。 |
| `--gei` | 分析单个或对比两个 `Gameexe.dat`。对比时引号外的 CRLF/LF/CR 视作等价，并保留键值中的非 ASCII 字符。`#BGM.N` 按编号的数值分组，按出现顺序对比同一编号的全部定义，保留原始键名。仅可与 `--angou` 合用。 |

#### `--payload` 对比结果说明

载荷对比覆盖字节码及操作数、标签、属性、**完整字符串池（含未使用字符串）**、已读标记，以及包级命令/属性路由和标识符名；自动忽略字符串物理存储顺序、末尾未使用的全零 Z 标签槽位以及仅用于调试的 `namae_list` 差异。非法跳转目标/标签、负参数计数以及 `CD_EOF` 之后的字节码均报 `INCOMPLETE`。

| `.pck` 表格列 `PAYLOAD` | `.dat` 对比输出 | 含义 |
| :--- | :--- | :--- |
| `same` | `identical` | 规范化语义载荷完全一致。 |
| `text_only` | `text_only` | 字节码结构一致，仅字符串内容不同（注意资源名或场景名变化同样可能改变游戏行为）。 |
| `real_diff` | `real_diff` | 存在非文本的结构或字节码差异。 |
| `-` | `unavailable` | 某一侧场景缺失或无法解码。 |
| `INCOMPLETE` | `INCOMPLETE` | 反汇编或结构校验不完整（即使两侧原始字节相同也会报此项）。 |

> 整包语义相等要求无增删场景，且无任何 `text_only`、`real_diff`、不可用或 `INCOMPLETE` 项。文件头与内嵌源码差异另行列出；已验证完全相同的场景不列入 `.pck` 场景差异表，其汇总仅统计列出场景。**注意**：存在普通差异时不代表失败，退出码 `0` 不能单独判定两包一致；出现 `INCOMPLETE` 或声明的内嵌源码损坏时返回 `1`。

#### `--read-flags` JSON 报告格式

报告包含 `savePath`、`pckPath`（无 PCK 时为 `null`）、`summary` 与 `scenes`。`unreadFlags` 每项含 `index` 与 `line`（匹配时为原 `.ss` 从 1 开始的源码行号，非反编译位置；不可用时为 `null`）。未在 `read.sav` 中建立记录的场景游戏内初始均为未读，不列入报告；所有已存记录均会保留，包括同名记录，每条记录分别列出自己的未读标记。

| `status` 取值 | 含义与退出码行为 |
| :--- | :--- |
| `notChecked` | 未提供 PCK，未校验索引与总数。 |
| `matched` | 场景名与标记总数均与 PCK 匹配。 |
| `ignored` | 该存档场景在 PCK 中不存在（引擎忽略；不导致失败）。 |
| `countMismatch` | 标记总数不一致（引擎会忽略这批存档标记；写出报告后返回 `1`）。 |
| `sceneUnavailable` | 无法解码 PCK 中对应场景或标记表（写出报告后返回 `1`）。 |

#### `-a --word` 计数规则与状态

对话单元数依据内置固定 Unicode 码位区间计算，而非通用自然语言分词：

- **单字计数**：汉字（Han）、平假名、片假名、注音符号（Bopomofo）及叠字记号（如 `々`）按单字符计 `1`；半角片假名基础字符与其紧随的浊音/半浊音标记合算 `1`。
- **词/数字连续串计数**：**谚文（Hangul）**、其他非东亚文字母与数字按连续词/数字串计 `1`。词内撇号、连字符、下划线连接同一词串；数字间的 `.`、`,`、`/`、`:` 及对应全角符号在两侧均为十进制数字时连接同一数字串。
- **忽略符号**：标点、空白、组合标记、Emoji、键帽序列（`[0-9#*]` + 可选 `U+FE0F` + `U+20E3`）等均不计入。
- **`print` 表达式**支持字符串拼接（`+`）和重复（`*`）。重复次数可以是整数常量，也可以用一元正负号、加减乘计算。单个表达式展开结果最多为 1,048,576 个 Unicode 码位。超限时跳过该表达式，保留其余可确定的台词。整数形式的 `print(...)` 无论数值如何都计 `1` 个单元。
- **自定义台词命令**按可静态确定的调用位置计数。命令中的固定台词和由参数生成的台词都归入调用方场景，经过多层命令转发时只计一次。如果命令含有循环，或输出哪些台词取决于运行时的值，则其中每处台词输出各计一次，包括所有分支和循环体，但不含调用时的常量参数已排除的分支。以字符串指定名称启动的命令（如 `set_button_call("name")`）在定义它的场景中计一次，除非已计入的命令或调用输出过其中任何一处台词。只要有字符串与命令名相同（ASCII 不区分大小写），就视为以这种方式启动；场景内定义的命令只看同一场景中的字符串。能确认没有调用者或仅输出空串的命令计 `0`。带有 `intref` 或 `strref` 参数的命令，以及内部含有 `gosub` 目标的命令，不按调用次数统计，其中的台词在定义它的场景中计一次。
- **统计不完整**时，相应行标为 `partial`。程序跳过无法确定的内容和可识别的运行时姓名占位符（如 `％Ａ０`），保留周围固定文本。解析失败或不可用的行数值留空，终端显示 `N/A`。只要存在不完整、失败或不可用的行，程序就会在写出已有结果后返回 `1`。
- **内嵌源码**读取到 DOS EOF 为止。缺少 OS 段时显示 `ss_status=not_embedded`，若全部 `.dat` 统计成功则返回 `0`。已声明的 OS 段无法读取或损坏时显示 `ss_status=unavailable` 并返回 `1`。

#### 示例

```bash
siglus-ssu -a Scene.pck
siglus-ssu -a --payload original.pck rebuilt.pck --angou SiglusEngine.exe
siglus-ssu -a --word Scene.pck counts.csv --angou 暗号.dat
siglus-ssu -a --read-flags savedata/read.sav Scene.pck --report-json unread.json
siglus-ssu -a --readall savedata/read.sav
siglus-ssu -a savedata/global.sav
siglus-ssu -a --apply savedata/global.sav
siglus-ssu -a --angou "angou=literal_angou_string"
siglus-ssu -a --gei Gameexe_jp.dat Gameexe_zh.dat --angou SiglusEngine.exe
```

---

### 5.4 语言服务器模式（`-lsp`）

基于标准输入输出（stdio）JSON-RPC 2.0 的 SiglusSceneScript 语言服务器，为 `.ss` 与 `.inc` 提供编译器驱动的分析与编辑能力。启动时请传入与编译一致的全局 `--const-profile`。

#### 语法

```bash
siglus-ssu [--const-profile N] -lsp [--serial] [--read-sav <read.sav>]
```

#### 选项与缓存目录

- `--serial`：逐个分析工作区中的场景，不再并行分析。检查索引缓存时仍可能用多个线程读取文件。
- `--read-sav <read.sav>`：在悬停提示中展示已读状态，并开放 `siglus/readFlags`、`siglus/setReadFlag` 与 `siglus/setReadFlags` 协议请求（存档文件尚未存在时服务器也可正常启动）。
- **索引缓存目录**：可通过环境变量 `SIGLUS_SSU_LSP_CACHE_DIR` 覆盖；不兼容的旧索引会自动重建。保存新索引时，仅清理经元数据确认属于本工具、超过 30 天未使用的 SQLite 索引文件。默认路径依次为：
  - Windows：`%LOCALAPPDATA%\siglus_ssu\lsp-index` → `%APPDATA%\siglus_ssu\lsp-index`；
  - 其他平台及环境变量为空时回退：`$XDG_CACHE_HOME/siglus_ssu/lsp-index` → `~/.cache/siglus_ssu/lsp-index`。

#### 支持的 LSP 能力

- 初始化响应中的 `capabilities.experimental.siglusConstProfile` 给出 `--const-profile` 解析后的编号，使用服务器默认配置时为 `null`。
- 自动补全与悬停提示使用当前档案的内置命令签名，显示编号最小的一组位置参数，跳过命名参数表。多个别名共用命令编号时，悬停提示按源码中的名称显示对应签名。
- **位置编码协商**：`utf-8`、`utf-16`、`utf-32`。
- **文档与工作区同步**：全量文档同步（`didOpen`/`didChange`/`didSave`/`didClose`，含未保存缓冲区与同目录 `.inc`），以及 `workspace/didChangeWatchedFiles`。客户端支持动态注册时，服务器会请求客户端监视 `.ss` 和 `.inc` 文件。外部变更不会覆盖编辑器中已打开的缓冲区。
- **推送与拉取诊断**：`textDocument/publishDiagnostics` 与 `textDocument/diagnostic`；基于当前文档所在目录的 `.ss` 与 `.inc` 检查链接状态，在打开/保存/关闭未保存文件或编辑时自动刷新或复用缓存。
- **自动补全（`.`、`#`、`@`）与文档符号**。Z 标签补全保留前导零。命令形参从命令体起点开始可见，局部 `property` 从声明处开始可见。任何命令体结束时都会清空 `call` 作用域，包括嵌套命令。宏生成的声明和大括号按调用位置判断可见范围。
- **悬停提示（Hover）、跳转定义与查找引用**。支持 `#inc_start` 与 `#inc_end` 之间的场景局部 `#property` 和 `#command` 声明。宏正文中的同一名称在不同展开位置绑定到多个符号时，跳转定义和查找引用会合并结果并去除重复位置。
- **`prepareRename` 与 `rename`**。重命名支持上述场景局部声明，要求同目录的 `.ss` 与 `.inc` 文件（含未保存的缓冲区）全部通过编译和链接检查。如果符号绑定有歧义，或改名会改变宏展开后的字面量、语法或其他符号的绑定，服务器会拒绝改名。源码分析止于首个 DOS 文件结束符（`U+001A`）。光标位于其后的文本中时不会选中待重命名的符号，新名称也不能包含 `U+001A`。
- **全量语义高亮（Semantic Tokens）**。支持 `keyword`、`function`、`variable`、`parameter`、`macro`、`type`、`string`、`dialogue`、`element`、`speakerName` 与修饰符 `declaration`、`unused`。`#ifdef` 和 `#elseifdef` 对可见宏、全局属性和全局命令的检查计入引用，受检查的宏视为已使用。修改可能影响其他已打开文档的高亮时，服务器会向支持刷新请求的客户端请求刷新语义高亮。
- **进度与取消**：`workDoneProgress` 与 `$/cancelRequest`。

#### 实验性已读标记协议（`experimental.siglusReadFlags` v1）

- **位置映射原则**：标记索引在每个场景从 `0` 开始；映射区间精确指向产生该标记的文本、命令或宏展开调用点，多个标记可共享同一源码区间。
- **`siglus/readFlags`**：传入 `textDocument.uri` 查询该文档已读状态；可选传入上次 `mappingId` 与 `saveRevision` 实现增量缓存（映射不变且存档变动时仅通过 `states` 返回 Base64 编码的状态字节数组，每条标记 1 字节；未变时省略区间与 `states`；传入 `verifySave: true` 强制重新校验磁盘存档）。`status` 取值包括 `notConfigured`、`unsupportedDocument`、`documentUnavailable`、`saveUnavailable`、`analysisError`、`missingScene`、`countMismatch`、`matched`。若按 ASCII 大小写折叠后有多条记录匹配场景名，服务器会对该场景返回 `saveUnavailable` 并拒绝修改其已读标记。
- **`siglus/setReadFlag` 和 `siglus/setReadFlags`** 接受打开文档的 `{ uri, version }`、`mappingId`、目标状态布尔值 `read`，以及单个 `index` 或非空 `indices` 数组。服务器会验证源码映射、对索引去重，并在原子写回前再次校验 `read.sav`。成功时返回 `readCount`、`unreadCount`、`previousRevision` 和 `saveRevision`。源码版本或映射失效时返回 `sourceChanged`，写回失败时返回 `writeFailed`。
- 当 `experimental.siglusReadFlags.checkSaveRevision` 为真时，两种写请求都可以传入 `siglus/readFlags` 返回的 `saveRevision` 字符串。如果源码映射和标记数量仍匹配，但重新读取的存档版本与传入值不同，服务器返回 `saveChanged`。省略 `saveRevision` 可跳过这次比较。无论是否传入该字段，如果替换文件前的最终校验发现存档自重新读取后又发生了变化，服务器返回 `writeFailed`。两种冲突均不会覆盖存档。

#### 客户端配置示例

```json
{
  "command": "siglus-ssu",
  "args": ["--const-profile", "0", "-lsp", "--read-sav", "savedata/read.sav"]
}
```

---

### 5.5 数据库模式（`-d` / `--db`）

用于解包、分析对比与编译 SiglusEngine `.dbs` 数据表文件。

#### 语法

```bash
siglus-ssu -d --x <input_dir|input_file.dbs> <output_dir>
siglus-ssu -d --a <input_file.dbs> [input_file_2.dbs]
siglus-ssu -d --c [--type N] [--set-shuffle SEED] <input_csv|input_dir> <output_dbs|output_dir>
siglus-ssu -d --c [--type N] [--set-shuffle SEED] --test-shuffle [skip0] <expected.dbs> <input_csv> <output_dbs|output_dir>
```

#### 参数与行为细节

| 参数 / 选项 | 说明 |
| :--- | :--- |
| `--x` | 递归扫描导出 `.dbs` 至 CSV 并保留子目录结构，遇到已存在的 `.csv` 文件自动跳过以免覆盖。 |
| `--a` | 分析单个 `.dbs` 或比对两个文件。比对时分别统计每个行调用号以及每组列调用号与数据类型的出现次数，保留重复项。行列头及其顺序一致时，按解码后的字符串值比对单元格，最多检查 `2,000,000` 个，打印前 `20` 处差异并提示上限。 |
| `--c` | 将 CSV 编译为 `.dbs`；目录模式递归扫描并保留子目录。已存在的输出目录即使名字以 `.dbs` 结尾也按目录接收输出；编译单 CSV 时传入 `.dbs` 结尾路径即可精确指定输出文件名。批量编译会提前拒绝 `name.csv` 与 `name.dbs.csv`（含大小写折叠后同名）的输出路径冲突。 |
| `--type N` | 设置输出数据库字符串编码类型（`0`–`2147483647`）：`0` 为 CP932，其余非零值（普通创建默认 `1`）为 UTF-16LE。使用 `--test-shuffle` 且未传 `--type` 时默认继承参考 `.dbs` 的类型。 |
| `--set-shuffle SEED` | 设置用于尾部填充随机字节的 MSVCRand 种子（十进制或十六进制，默认 `1`）。 |
| `--test-shuffle [skip0]` | 仅限单文件编译。从步进偏移 `skip0`（默认 `0`）起最多尝试 `16,777,216` 次 MSVCRand 步进以匹配 `<expected.dbs>` 的随机填充模式，兼容旧版在末尾写入空 LZSS 控制组的文件。**仅当编译结果与参考文件逐字节完全一致时**才写出产物，并确保不破坏参考文件。 |

分析、对比和导出时，若字符串偏移越界、UTF-16LE 偏移未按双字节对齐，或字符串在字符串池内缺少 NUL 终止符，工具会报错。导出失败的表不会留下不完整的 CSV。

#### CSV 格式规范

导出采用 **UTF-8 with BOM + CRLF**，便于 Excel 直接打开。编译接受带或不带 BOM 的 UTF-8 文件。请保留两行表头与第一列标识。

- `#DATANO` 表头列出各列的调用号（call number）。
- `#DATATYPE` 表头指定各列的数据类型，`S` 表示字符串，`V` 表示有符号 32 位整数。`V` 单元格按下述十进制前缀规则读取，没有数字前缀时取 `0`。超出 `-2147483648` 至 `2147483647` 的值会使编译失败，并报告记录起始行号和列号。
- 编译器跳过前导空白后，读取字段开头可带正负号的十进制整数作为调用号。没有数字前缀的行或列会被跳过，可用作注释。数据行从 `#DATATYPE` 之后开始。
- 数据行首列为行调用号，其后按表头顺序填写单元格。所有行、列调用号均须在**有符号 32 位整数**范围内。编译时，表内偏移量与填充前的总字节数也须在此范围内。
- 使用标准 CSV 引号转义：字段内双引号双写为 `""`，反斜杠保持字面量不转义，真实换行符与制表符直接写入带引号字段内。格式错误、列数多出、编码无法表示的字符或包含 `U+0000` 的字符串均会使编译失败，并报告记录起始行号与列位置。

#### 示例

```bash
siglus-ssu -d --x dbs_dir/ csv_out/
siglus-ssu -d --c gamedb.dbs.csv translated.dbs
siglus-ssu -d --a original.dbs translated.dbs
siglus-ssu -d --c --test-shuffle 0 original.dbs original.dbs.csv exact.dbs
```

---

### 5.6 语音收集模式（`-k` / `--koe`）

基于已编译场景控制流/数据流静态分析匹配 `z%04d.ovk` 语音条目，按说话角色分类提取 `.ogg` 并写出 `koe_master.csv`；或直接提取单条全局编号语音。

#### 语法

```bash
siglus-ssu -k [--stats-only] <scene_input> <voice_dir> <output_dir> [--angou VALUE]
siglus-ssu -k [--stats-only] --single KOE_NO <voice_dir> <output_dir>
```

#### 参数与提取规则

| 参数 / 选项 | 说明 |
| :--- | :--- |
| `<scene_input>` | `Scene.pck`、单个场景 `.dat` 或递归扫描的 `.dat` 目录（`--single` 时不传）。 |
| `<voice_dir>` | 单个 `z%04d.ovk` 文件，或包含此类文件的目录（**不递归**）。前缀 `z` 不区分大小写，场景号不足 4 位时左补零。条目号超出 `0`–`99999` 时中止索引。同一归档中条目号重复时取索引表中首个匹配行。 |
| `<output_dir>` | 输出目录。 |
| `--stats-only` | 从输入 OVK 归档统计时长，不读写输出目录中的 `.ogg` 文件。常规模式打印摘要并写出 `koe_master.csv`，与 `--single` 合用时仅打印摘要。 |
| `--single KOE_NO` / `--single=KOE_NO` | 按非负整数语音编号直接写出单个 `<output_dir>/KOE(%09d).ogg`，不建立角色子目录也不写 CSV；找不到对应条目返回 `1`；不兼容 `--angou`。 |
| `--angou VALUE` | 解密加密场景输入（不可与 `--single` 同用）。 |

#### 输出布局与 `koe_master.csv`

```text
<output_dir>/
  koe_master.csv
  <角色名 或 %EMPTY>/KOE(000000001).ogg
  unreferenced/KOE(000000002).ogg
```

- **角色目录归类**：仅当某 `koe_no` 在脚本证据中能唯一确定同一个说话角色名时放入对应角色目录（目录名对不安全字符作百分号转义，CSV 保留原文本并将孤立代理项写成 `\udXXX`，仅大小写差异按输出文件系统规则处理）；未知或存在冲突归入 `%EMPTY/`；未被引用的条目提取到 `unreferenced/`。摘要中的 `Scene unresolved` 是至少有一个可能的语音编号无法确定的语音调用数，因此 `unreferenced/` 中可能含有脚本实际会播放的语音。统计摘要的语音总时长仅计入已引用条目（无法读取时长的计入 `Duration failed` 但不阻断 CSV 输出）；场景扫描或 OVK 索引出错会中止写出；CSV 禁止覆盖密钥读取文件。文本中出现孤立代理项时会输出警告，通常说明 `--const-profile` 或 `--string-xor-multiplier` 不对。
- **CSV 列定义**（均按全局 `koe_no` 排序）：
  - `koe_no`：`scene_no * 100000 + entry_no`
  - `character`：静态分析确定出的角色名（无确定值时为空）
  - `text`：已编译脚本中的台词原文（含原始引号，无静态可验证本地文本时为空）
  - `duration_sec`：秒为单位的音频时长（不可用时为空）
  - `callsite`：分号分隔的 `filename:line` 或 `Scene.pck!scene.dat:line`
- **静态分析追踪能力**：沿编译后控制流关联消息窗口、子消息及 `next_msg()` / `multi_msg()` / `msgbk.go_next_msg()` / `msgbk.insert_msg()` / `pp()` / `clear()` / 自动回放记录 / 舞台与窗口切换 / 自定义说话人及台词封装命令（含字符串运算与标量辅助函数返回值），并覆盖仅缩进/换行不同的分支汇总及静态不可达消息块；来自外部 `.dbs` 等运行时文本仍会保留已解析的 `koe_no` 与 `callsite`；同一 `koe_no` 出现多组不同 `(character, text)` 时保留多行并去重相同组合。

#### 示例

```bash
siglus-ssu -k Scene.pck voice/ voice_out/ --angou SiglusEngine.exe
siglus-ssu -k --stats-only scene_dir/ voice/ voice_out/
siglus-ssu -k --single 123456789 voice/ voice_out/
```

---

### 5.7 文本映射模式（`-m` / `--textmap`）

从已编译的场景 `.dat` 导出字符串表为 `.dat.csv`，并在编辑后原位写回译文。**不支持直接编辑 `.ss` 源码**。

#### 语法

```bash
siglus-ssu -m <path_to_dat|path_to_dir> [--angou VALUE]
siglus-ssu -m --apply <path_to_dat|path_to_dir> [--angou VALUE]
```

#### 工作流程与规则

- **目录递归与密钥解析**：输入为目录时递归扫描全部 `.dat`（自动跳过配置与密钥文件）；若顶级目录密钥无法解开某个子目录内的嵌套 `.dat`，还会从该 `.dat` 所在目录开始继续搜索密钥。目录处理中遇到单文件失败会继续其余文件，并最终返回 `1`。
- **导出（不带 `--apply`）**：在 `.dat` 同目录写入 `<scene>.dat.csv`（UTF-8-BOM；**若已存在 `.dat.csv` 则完整保留不覆盖**）。
  - 若反汇编不完整或已读标记与场景元数据不一致，工具会读取 `.dat` 同目录的 `.inc` 文件重试。若仍无法正确解析，则跳过该场景的 CSV，处理完其余文件后返回 `1`。
  - 列定义：`index`（从 0 开始的字符串表索引，数字解析使用项目固定 Unicode 范围）、`kind`（`1`=对话、`2`=说话人名、`3`=其他文本）、`original`、`replacement`（初始等于 `original`）。空字符串跳过导出。
  - 转义规则：使用 `\\`、`\n`、`\r`、`\t` 表示反斜杠、换行、回车与制表符；孤立 UTF-16 代理码位以 `\uD800`–`\uDFFF` 形式转义以便文本与表格编辑器安全编辑。回写时，紧邻的高、低代理码位转义会合并为一个 Unicode 字符。
- **回写（`--apply`）**：保留原 `.dat` 的压缩（LZSS）与加密（简单 XOR / `exe_el`）状态原子更新文件（更新前请务必备份）。CSV 须包含 `index`、`original`、`replacement` 列；任意索引越界/重复或 `original` 与 `.dat` 当前字符串不一致（除非当前字符串已等于 `replacement`）均会保留该 `.dat` 原封不动并返回 `1`。

#### 示例

```bash
siglus-ssu -m extracted/chapter1.dat
siglus-ssu -m --apply extracted/chapter1.dat
```

---

### 5.8 图像模式（`-g` / `--g00`）

分析、提取、图层合成、创建与更新 `.g00` 图像文件。除 `-g --a` 与未启用 `--trim` 的 Type 3 JPEG 提取外，需安装 `pillow`（见 [第 1 节](#可选依赖与外部工具)）。

Type 0 的宽高必须为正数，解压后每像素占 4 字节。若 LZSS32 头声明的解压大小与宽高不符，分析、提取、合成和参考更新都会报错。更新失败时保留原参考文件。

不带 `--trim` 提取 Type 0 和 Type 2 时，PNG 编码器将 G00 存储的像素按 RGBA 原样写入，仅压缩 Type 2 图块之间较长的空白，完整保留颜色和透明度。各张 PNG 的总大小通常接近 G00 在 LZSS 压缩前的数据大小，文件头、图块重叠和多个 Cut 共用数据都会影响实际大小。Rust 编码不可用或失败时，自动回退到采用相同方法的 Python 实现。

#### 类型支持一览

| 类型 | 说明 | 提取输出 | 创建 / 更新支持 |
| :--- | :--- | :--- | :--- |
| Type 0 | 32 位 BGRA 不透明图（创建/更新含透明像素时强制将 Alpha 设为 255 并警告） | `.png` | 支持创建与更新（PNG 默认输入） |
| Type 1 | 调色板索引图（最多 256 色） | `.png` | 支持 `--refer` 参考更新（像素须完全落入原调色板）；不支持新建 |
| Type 2 | 多 Cut 瓦片 BGRA 图（带透明度与位置中心点） | 单 Cut 为 `.png`，多 Cut 为 `_cutNNN.png`；未启用 `--trim` 时同时生成 `.type2.json` | 支持 `--type 2` 新建与多 Cut `--refer` 参考更新 |
| Type 3 | XOR 混淆 JPEG 图 | `.jpeg` | 支持创建与更新（JPG/JPEG 默认输入） |

#### 语法

```bash
siglus-ssu -g --a <input_g00>
siglus-ssu -g --x [--trim] <input_g00|input_dir> <output_dir>
siglus-ssu -g --m [--trim] <input_g00[:cutNNN]> <input_g00[:cutNNN]> [...] [--o <output_dir>]
siglus-ssu -g --c [--type N] [--refer <ref_g00|ref_dir>] <input_png|input_jpeg|input_layout|input_dir> [output_g00|output_dir]
```

#### 参数与规则详解

- **`--x`** 提取单个文件或目录直接下层的 `.g00`，保留已存在的 PNG、JPEG 和 JSON 文件。为 Type 2 补写缺失的 `.type2.json` 时，工具会解码复用的 PNG，核对尺寸是否与对应 Cut 的画布一致。PNG 损坏或尺寸不符时不会写出布局。`--trim` 会裁掉透明边缘或左上角背景色边缘（也适用于 Type 3 JPEG），并省略布局文件。未启用 `--trim` 的 Type 3 会校验主 JPEG 标记后直接写出原 JPEG 字节。
  - 每行 `[*]` 表示工作进程刚领取的输入文件。多个进程可并行解码，同一时间只写出一个文件。所有待写文件处理完毕后才显示 `Done` 汇总。
  - 提取时先在输出目录暂存每个文件，由系统安排写盘。突然断电可能导致刚提取的文件丢失或不完整。请删除损坏的文件后重新提取。
- **`--m`** 将至少 2 个 `.g00` 图层按中心点 `center` 对齐，进行 Alpha 合成并输出 `<层1>+<层2>+....png`。仅 Type 2 图层接受 `:cutNNN` 后缀，如 `sprite.g00:cut002`。`--o`（别名 `-o`、`--output`、`--output-dir`）默认为当前目录。`--trim` 裁掉合成结果的透明或背景边缘。
- **`--c`（全新创建与参考更新）**：
  - `--type N`（别名 `--t N`）：在创建模式指定目标类型（`0`、`2`、`3`），或在 `--refer` 更新模式校验参考文件类型。
  - **创建模式（无 `--refer`）**默认将 PNG 编为 Type 0，JPEG 编为 Type 3。`--type 2` 接受 PNG、JPEG 或 `.json`/`.jsonc` 布局文件。传入单张图片时，工具会自动查找 `.g00.json`、`.g00.jsonc`、`.type2.json`、`.type2.jsonc`、`.json` 或 `.jsonc` 侧车布局，找不到时创建单个 Cut。传入目录时仅处理直接下层文件，指定 `--type 2` 时优先处理布局文件。直接用图片创建时拒绝 `_cut###` 后缀。省略输出路径时写到输入文件旁。
  - **覆盖已有文件**：输出参数指向已存在的文件时，无论扩展名是什么，都会把 G00 写入该文件。覆盖已有文件前会显示警告，然后继续执行。`--m` 覆盖已有 PNG 时也会警告。就地更新参考文件时不警告。
  - **更新模式（`--refer <ref_g00|ref_dir>`）**下，目录输入须传参考目录，单张图片可传参考文件或目录。在目录中查找参考文件时使用[固定大小写映射](#路径大小写策略写入安全与锁目录)。使用 `<basename>_cut###.png` 指定要更新的 Cut。已有输出目录即使名以 `.g00` 结尾也按目录处理。输出不得覆盖输入图片及其他目标的参考文件。省略输出路径时**就地更新参考文件**。就地更新时，Type 0–2 按像素判断是否改动，Type 3 先校验参考文件中的主 JPEG 标记，再按 JPEG 字节判断。校验失败时保留参考文件，内容相同则跳过重写。

#### Type 2 布局 JSON / JSONC 规范

提取未裁剪的 Type 2 时，`.png` 会保留透明像素下方的原始 RGB 颜色值以供无损编辑与重建。布局文件支持标准 JSON 及含 `//` 和 `/* ... */` 注释的 **JSONC**，**不支持尾随逗号**。整数字段接受 JSON 整数或按项目固定十进制数字表解析的字符串。浮点数和布尔值会报错。

```json
{
  "type": 2,
  "canvas": { "width": 2048, "height": 2048 },
  "default_center": { "x": 1023, "y": 0 },
  "cuts": [
    {
      "index": 0,
      "source": "face/base.png",
      "canvas_rect": { "x": 0, "y": 0, "w": 2048, "h": 2048 }
    },
    null
  ]
}
```

- `type`：可选，若出现必须为 `2`。
- `canvas`：必填，支持 `{"width": w, "height": h}` 或 `[w, h]`。
- `defaults`（可选）与顶层 `default_source` / `default_center`：`center` 支持 `{"x": x, "y": y}` 或 `[x, y]`（默认 `(0, 0)`）。
- `cuts[]` 中的 `null` 表示空槽位。`index` 从 0 开始，自动扩展后的槽位总数最多比 `cuts[]` 的长度多 65,536 个。更大的间隔需显式填写 `null`。每个对象可指定 `index`、`source`（相对布局路径，`/` 与 `\` 均可）、`center`（缺省取 `default_center`）、`source_rect`（别名 `crop` 和 `rect`，缺省取整张图片）及 `canvas_rect`（别名 `target_rect`，缺省同 `source_rect`）。省略 `source` 时使用配置的默认图片（`default_source` 或 `defaults.source`），或自动匹配到该侧车布局的输入图片。两个矩形的宽高必须一致，支持 `{"x","y","w","h"}`、`{"x0","y0","x1","y1"}`（含右下端点）或 `[x,y,w,h]`。

#### 示例

```bash
siglus-ssu -g --x sprite.g00 work/
siglus-ssu -g --m sprite.g00:cut005 overlay.g00 --o out/
siglus-ssu -g --c new_bg.png game_bg.g00
siglus-ssu -g --c new_bg.png game_bg.g00 --refer original_bg.g00
siglus-ssu -g --c --type 2 work/sprite.type2.json rebuilt/sprite.g00
```

---

### 5.9 音频模式（`-s` / `--sound`）

处理 `.nwa`（PCM/ADPCM → `.wav`）、`.owp`（XOR Ogg → `.ogg`）、`.ovk`（编号 `.ogg` 归档）与 `.ogg`，并内置支持循环点的 BGM 终端播放器。

#### 语法

```bash
siglus-ssu -s --x <input_dir|input_file> <output_dir> [--trim <Gameexe.dat|Gameexe.ini> [--angou VALUE]]
siglus-ssu -s --a <input_file.(nwa|ovk|owp)> [input_file_2.ovk]
siglus-ssu -s --c <input_ogg|input_dir> <output_dir>
siglus-ssu -s --play <input_file.(nwa|owp)|input_dir> [Gameexe.dat|Gameexe.ini] [--angou VALUE]
```

#### 参数与格式说明

- **`--x`**：提取 `.nwa`（`pack_mod` -1 与 0..5，16 位单/双声道 PCM）、`.owp` 与 `.ovk`。按固定大小写映射（见 [第 2 节](#路径大小写策略写入安全与锁目录)）检查扩展名；目录输入**递归**并保留子目录结构；默认覆盖已存在输出（除非与本轮其他输出或输入冲突；解码、裁剪或非完整 NWA 块失败时保留旧目标）；OVK 提取先完整读取再发布并在失败时回滚。
- 提取、裁剪和播放 NWA 时，采样率必须大于 0，PCM 数据必须由完整的采样帧组成。校验失败时保留已有的 WAV 文件。
- **`--trim <Gameexe.dat|Gameexe.ini>`**：仅将匹配的 `.nwa` / `.owp` 裁剪至 `repeat`–`end` 循环区间（`.owp` 需 `ffmpeg`，`.nwa` 无需；不影响 `.ovk`；循环区无采样时失败并保留旧文件）。
- **`--angou VALUE`**：加密 `Gameexe.dat` 的密钥来源，仅可用于 `--play` 或 `--x --trim`。
- **`--a`**：分析单个 `.nwa`/`.ovk`/`.owp`，或对比两个 `.ovk` 归档。按条目号和同号条目的出现次序（`OCC`，每个编号从 1 起算）配对，对比大小、采样数与解码后载荷的 SHA-256。两个文件名均能确定场景号时，还会对比全局语音编号 `KOE_NO`。场景号已知但条目号超出 `0`–`99999` 时，工具会发出警告，将该条目的 `KOE_NO` 显示为 `-`，并继续对比。
- **`--c`**：目录输入**递归**并保留子目录。创建或提取 `.ovk`/`.owp` 均要求完整无误的 Ogg 流：
  - **OVK 提取命名**：多条目且条目号严格递增输出 `<basename>_<entry_no>.ogg`；单条目、含重复或乱序条目号输出 `<basename>.ovk.<position>.<entry_no>.ogg`（`position` 从 1 起，如 `z0502.ovk.102.593.ogg`）。
  - **OVK 打包规则**：`<basename>.ovk.<position>.<entry_no>.ogg` 即使单文件传入也可创建单条目 `.ovk`（`position` 归档内须唯一，保序且保留重复号）；目录输入时 ≥2 个 `<basename>_<N>.ogg` 自动按序号打包为 `<basename>.ovk`（同一 `z`/`Z` 场景号自动合并为小写 `zNNNN.ovk`，`zNNNN.ovk` 强制要求条目号 `0`–`99999`，超限报错并跳过该归档）；其余 `.ogg` 分别编码为 `.owp`（固定 XOR `0x39`）。
  - **链式 Ogg（Chained Ogg）**：创建 OVK 与 `--play` 循环播放均要求各链接段采样率相同（循环播放还要求编解码器、声道数及 FLAC 位深一致）。

#### `#BGM.*` 解析与 `--play` 交互播放器

`--trim` 与 `--play` 读取 `#BGM.N` 循环表。引号外识别 CRLF、LF、CR 为换行，引号内保留 Unicode、空白及孤立 CR，支持 `\"` 与 `\\` 转义。`#BGM.0` 的点周围与整数正负号后允许空格或 Tab。同编号以最后一次定义为准。文件名字段按[固定大小写映射](#路径大小写策略写入安全与锁目录)匹配去掉扩展名的音频文件名。

- `--play` 用于播放官方音频，只接受 `.nwa` 和 `.owp`。
- **目录播放**只扫描输入目录的直接下层文件。每个匹配到音频文件的注册条目独立成曲，按注册编号数值升序排列，分别使用各自的起播点、结束点和循环点。列表显示播放序号、`#BGM.N`、注册名和文件名。同一基名同时有两种格式时优先选取 NWA。未注册的文件会跳过并提示。
- **单文件播放与 `--trim`** 为指定文件选择一条注册记录。多个条目引用同一文件时，优先选取注册名与音频基名相同（忽略 ASCII 大小写）且编号最小的条目。若无同名条目，则取该文件对应的最小编号条目。

播放从 `start` 起播，到 `end`（`-1` 或超出文件长度即文件尾）跳回 `repeat` 循环。省略 Gameexe 参数时，`--play` 按固定大小写映射在音频目录的上级目录查找 `Gameexe.dat`，否则从该上级目录筛选以 `Gameexe` 开头且含 `.` 的文件（优先 `Gameexe.ini`、其余 `.ini`、再其余 `.dat`）。播放须在交互式 TTY 终端中搭配 `ffplay` 与 `psutil` 使用。

| 命令 | 说明（仅限 ASCII；仅多曲目播放列表支持切歌与视图导航，`N` 须为正 ASCII 数字 `0`–`9`） |
| :--- | :--- |
| `p` / `pause` / `toggle` | 暂停或恢复播放 |
| `q` / `quit` / `exit` / `stop` / `s` | 停止并退出（亦支持 `Ctrl+C` / `Ctrl+D`） |
| `h` / `help` / `?` | 显示帮助 |
| `b` / `back` / `prev` / `previous` | 播放列表上一曲 |
| `n` / `next` | 播放列表下一曲 |
| `play N` / `go N` / `goto N` / `jump N` | 跳转到播放列表第 `N` 首（从 1 开始，独立于 `#BGM` 注册编号） |
| `l` / `list` / `playlist` | 将播放列表视图重新居中到当前曲目 |
| `u` / `d` | 播放列表向上 / 向下翻页 |
| `gg` / `G` | 滚动至播放列表首页 / 末页（仅 `G` 区分大小写） |

#### 示例

```bash
siglus-ssu -s --x voice/z0001.ovk ogg_out/
siglus-ssu -s --x bgm/ trimmed/ --trim Gameexe.dat --angou SiglusEngine.exe
siglus-ssu -s --c translated_ogg/ audio_out/
siglus-ssu -s --a old/z0001.ovk new/z0001.ovk
siglus-ssu -s --play bgm/
```

---

### 5.10 视频模式（`-v` / `--video`）

提取拷贝内嵌全部 Ogg 流（含音轨）；封装 `.omv` 仅取第一条 Theora 视频流且不重编码。两者均严格校验缺失、截断或 CRC 无效的 Ogg 分页；已有目标需输入 `y`/`yes` 确认覆盖（拒绝或途中目标被占用则保旧文件并返回失败；封装中途源 Theora 数据变动亦报错）。若输出会覆盖输入文件或 `--refer` 参考文件，工具会在询问前拒绝操作。目录提取递归扫描并保留子目录，写入前统一检查路径冲突。批量模式下拒绝覆盖单个文件后会继续处理其余文件。

若无法通过 OMV 文件头定位 Ogg 起始页，分析和提取都会扫描文件，寻找首个通过结构和 CRC 校验的起始页。提取时还会校验后续所有分页。

#### 语法

```bash
siglus-ssu -v --x <input_dir|input_file.omv> <output_dir>
siglus-ssu -v --a <input_file.omv>
siglus-ssu -v --c <input_ogv> <output_omv|output_dir> [--refer ref.omv] [--mode N] [--flags SPEC]
```

#### 参数与像素布局

| 选项 | 说明 |
| :--- | :--- |
| `--refer <ref.omv>` | 从参考 `.omv` 复制 `mode` 与每帧 `flags_hi24` 的区间分布。显式指定 `--mode` 和 `--flags` 会覆盖对应值。参考文件的帧表（TableB）必须非空，且条目数须与文件头声明的帧数一致。若两者不一致，`-v --a` 会显示 `expected_frames_match: 0`。 |
| `--mode N` | 设置头部（`@0x28`）像素解释模式（不转码像素），接受十进制或十六进制；无参考文件时默认为 `2`。 |
| `--flags SPEC` | 设置 TableB 高 24 位标志（默认 `0`；低 8 位自动生成），如 `0x1A2B3C00` 或分段范围 `0-9:0x1A2B3C00,10-:0x00000000`。 |

`-v --c` 在输出路径为目录、以分隔符结尾或无扩展名时按目录处理并输出 `<stem>.omv`；若需精确输出文件路径请指定 `.omv` 后缀。

输入 `.ogv` 须为匹配目标模式的全尺寸 Theora 4:4:4 平面（先用 `-v --a` 查看原片 `mode`）：

| `mode` | 平面像素布局 |
| :---: | :--- |
| `0` | B、G、R 平面，不透明。 |
| `1` | B、G、R 平面，各附一段 Alpha 通道。可见高度 `H` 需 Theora 编码画面高度 `H + ceil(H / 3)`（如 1080 行画面需 1440 行编码高度）；头部高度写入 `pic_h * 3 // 4`。 |
| `2` | Full-range BT.601 Y、U、V（默认）。 |

常规不透明 SDR 视频准备示例（不保留音轨与透明通道；原视频色彩元数据缺失或有误时请通过 `scale` 的 `in_range` / `in_color_matrix` 修正）：

```bash
ffmpeg -i input_video -map 0:v:0 -an -vf "scale=out_range=full:out_color_matrix=bt601,format=yuv444p" -c:v libtheora -q:v 8 -color_range pc output.ogv
siglus-ssu -v --c output.ogv output.omv --mode 2
siglus-ssu -v --c translated.ogv translated.omv --refer original.omv
```

---

### 5.11 引擎补丁模式（`-p` / `--patch`）

对 32 位 PE32 `SiglusEngine.exe` 进行只读检测、替换加密密钥、开关区域检测或可逆语言配置补丁。输入与输出均拒绝符号链接；默认写入新文件，所有写出均为原子替换；`-o`/`--output` 与 `--inplace` 互斥。程序已处于目标状态时只提示没有可做的改动，仅在指定 `-o` 时写出副本。

#### 语法

```bash
siglus-ssu -p --info <input_exe>
siglus-ssu -p --altkey <input_exe> <input_key> [-o output_exe | --inplace]
siglus-ssu -p --loc (0|1) <input_exe> [-o output_exe | --inplace]
siglus-ssu -p --lang (cjk|cjk-path|config.json|JSON_STRING) <input_exe> [-o output_exe | --inplace] [--allow-partial] [--revert]
```

#### 参数与补丁细节

| 选项 | 说明与默认输出文件名 |
| :--- | :--- |
| `--info` | 打印 SHA-256、`ALTKEY`、`LANG` 字体槽位、活动 UTF-16LE 字符串引用（`Locale`/`Code`/`Scene`/`Save`/`Gameexe`）、可逆叠加层及 `LOC` 状态，不写入文件。 |
| `--altkey` | 使用 `<input_key>`（`key.txt`、`暗号.dat`、`SiglusEngine*.exe`、`Scene.pck` 文件，或 `key=bytes`/`angou=text`；**不接受目录**；校验与输入 EXE 的大小写冲突，禁止输出覆盖密钥文件）替换内嵌 16 字节 `exe_el`。默认输出 `<stem>_alt.exe`。 |
| `--loc (0\|1)` | `0` 禁用区域检测（函数序言 `55 8B EC` 改写为 `B0 01 C3` 强制通过）；`1` 恢复原检测（仅限由本工具 `--loc 0` 打过补丁的 EXE）。默认输出 `<stem>_LOC0.exe` / `<stem>_LOC1.exe`。 |
| `--lang cjk` | 改写识别到的日文/CJK 字体字符集槽位为 `134`（GB2312）、`locale="chinese"`、`language_code="zh"`；保持原 `Scene.pck`、`Gameexe.dat`、`savedata` 路径。默认输出 `<stem>_CJK.exe`。 |
| `--lang cjk-path` | 在 `cjk` 基础上重定位路径为 `SceneZH.pck`、`GameexeZH.dat`、`savedata_zh`。默认输出 `<stem>_CJKPATH.exe`。 |
| `--lang config.json` / `JSON_STRING` | 应用 JSON 文件或单个内联 JSON 字符串中的完整 6 字段配置（输出不可覆盖配置文件）。默认输出 `<stem>_<CONFIG>.exe` 或 `<stem>_JSON.exe`。 |
| `--allow-partial` | 当部分目标位点在当前构建中未识别时仍写入受支持部分（未传时须全部目标可用，若全部缺失仍失败）。不可与 `--revert` 同用。 |
| `--revert` | 须与匹配补丁时的 `--lang` 选项联用，校验尾随补丁叠加层配置与原始 SHA-256 后逐字节还原未经补丁的原程序。默认输出 `<stem>_ORIGINAL.exe`。 |

- **重新应用补丁**。已打过可逆语言补丁的 EXE 可直接用 `--lang` 切换配置。`--altkey` 和 `--loc` 在 `--lang` 之前或之后应用，结果相同。切换或还原语言时会保留密钥和区域补丁。工具识别到语言补丁但校验失败时会中止，不写出文件。重新应用语言补丁时产生的警告也会显示。
- **6 字段 JSON 配置格式**（缺少或多余字段均报错；`pck`、`gameexe`、`save` 不允许含 `/`、`\`、`:`；`charset` 常见值 `0`=ANSI、`128`=Shift-JIS、`134`=GB2312）：

```json
{
  "pck": "SceneZH.pck",
  "gameexe": "GameexeZH.dat",
  "save": "savedata_zh",
  "charset": 134,
  "locale": "chinese",
  "language_code": "zh"
}
```

#### 示例

```bash
siglus-ssu -p --info SiglusEngine.exe
siglus-ssu -p --altkey SiglusEngine.exe key.txt -o patched.exe
siglus-ssu -p --lang cjk-path SiglusEngine.exe
siglus-ssu -p --lang config.json --revert SiglusEngine_CONFIG.exe
siglus-ssu -p --loc 0 SiglusEngine.exe
```

---

### 5.12 引擎调试启动模式（`-e` / `--exec` / `--execute`）

在指定场景与 `#z` 标签位置启动 `SiglusEngine.exe`。要求在兼容的 Windows 执行环境中运行；本命令不配置也不自动调用 Wine。

#### 语法

```bash
siglus-ssu -e <path_to_engine> <scene_name> <label>
```

- `<path_to_engine>`：引擎可执行文件路径；创建或复用同目录 `work_YYYYMMDD`，以引擎所在目录为工作目录启动引擎并立即返回（保留 `work_YYYYMMDD`）。
- `<scene_name>`：非空纯场景名（不能是纯空白或包含目录路径；可选带 `.ss` 后缀）。
- `<label>`：非负十进制整数（可带 `#`、`z`、`#z` 前缀，不区分大小写）。实际传参 `/work_dir="<...>" /start="<scene>" /z_no=<N> /end_start`。引擎要求字符串参数加双引号，并把其中的 `\` 写成 `\\`。

#### 示例

```bash
siglus-ssu -e game/SiglusEngine.exe chapter2 5
siglus-ssu -e game/SiglusEngine.exe chapter2.ss "#z5"
```

---

### 5.13 往返测试模式（`test`）

提取并重编译单个 `.pck` 或目录直接下层的所有 `.pck`（非递归，单文件失败后继续，结束后自动清理临时目录），检验逐字节完全一致（`EXACT`）或规范化语义载荷一致（`PAYLOAD_SAME`）。

#### 语法

```bash
siglus-ssu [--const-profile N] test [--serial] [--report-json FILE] <input_pck|input_dir>
siglus-ssu --const-profile N test --allow-invalid [--serial] [--report-json FILE] <input_pck|input_dir>
siglus-ssu --const-profile N test --decompile [--serial] [--report-json FILE] <input_pck|input_dir>
```

#### 规则与结果状态

- **默认（内嵌源码往返）模式**　未声明 OS 段的 `.pck` 记为 `SKIP`，声明了 OS 段但不可读或为空时记为 `FAIL`。省略 `--const-profile` 时按[档案选择规则](#4-引擎常量配置档案--const-profile)自动尝试，全部失败后按相同顺序以 `--charset utf8 --allow-invalid` 重试。显式指定档案时仅测试该档案，此时可附加 `--allow-invalid` 对内嵌源码启用 UTF-8 替换解码。显式 `--string-xor-multiplier` 作用于所有尝试。
- **`--decompile`（反编译往返）模式**：要求**显式指定 `--const-profile N`**（不接受 `--allow-invalid`）；使用 `--charset utf8 --no-lzss` 从反编译源码重编并检查载荷相等，成功固定记为 `PAYLOAD_SAME`。
- **`--serial`**：在重编译阶段禁用并行场景编译（改用串行编译）。
- **`--report-json FILE`**（或 `--report-json=FILE`）：输出 `{"decompile": bool, "results": [...]}` JSON（含 `path`、`status`、`detail`、`elapsed`、`timings`、`profile`、`allow_invalid`、`compile_backend`；失败或跳过项后三者为 `null`）。报告不得覆盖输入 `.pck` 或密钥文件。
- **退出码**：至少 1 个文件为 `EXACT` 或 `PAYLOAD_SAME` 且 `FAIL == 0` 时返回 `0`；存在任何 `FAIL` 或全部为 `SKIP` 时返回 `1`。注意连 `text_only` 或 `INCOMPLETE` 亦判定为 `FAIL`。

---

## 6. 与官方工具的刻意差异与兼容性说明

在精确对齐官方 SiglusEngine 行为的基础上，`siglus-ssu` 出于正确性修正、跨平台确定性、安全性与可维护性考量，存在以下**刻意设计与官方编译器/工具不同的行为**：

1. **二元表达式字节码操作数类型修正（`s[0] * 3` vs. `s[0] *= 3`）**
   官方参考编译器在编译复合赋值 `s[0] *= 3` 时正确写入左右操作数各自的类型（`str` 与 `int`），但在生成常规二元表达式（例如 `s[0] * 3`）的 `CD_OPERATE_2` 字节码时会将左操作数表单错误地写出两次（`str`、`str`）。`siglus-ssu` 两侧后端均按规范如实记录左右操作数的实际表单，`--payload` 对比与反编译亦按完整真实操作数语义工作。
2. **固定 CP932 密钥派生（vs. 官方 Windows 转换）**
   通过 [第 3 节](#3-加密密钥机制与---angou) 的 `暗号.dat` 或 `angou=<text>` 派生 `exe_el` 时，`siglus-ssu` 在所有平台上统一采用 CP932 编码，部分字符序列可能与官方 Windows 代码页转换不同。处理官方加密产物时优先使用 `SiglusEngine.exe` 或 `key.txt`；标准重编译建议将原始密钥放入 `key.txt` 并移除输入目录中优先级更高的 `暗号.dat`。
3. **全平台冻结 Unicode 数据与大小写规则**
   不依赖宿主机区域设置或运行库版本：多文件冲突检测与辅助文件发现使用 [第 2 节](#路径大小写策略写入安全与锁目录) 所述冻结 Windows 11 26H2 BMP 大小写折叠表，文本十进制数字识别使用冻结 UCD 18.0.0 固定范围表；编译期场景名仅折叠 ASCII 大小写（见 [5.1 节](#51-编译模式-c----compile)）。
4. **多编码自动识别与跨平台 DOS EOF**
   官方编译器主要面向本地 CP932；`siglus-ssu` 按 [7.1 节](#71-源文件编码与预处理流程) 规则支持 UTF-8 / CP932 / 带 BOM 的 UTF-16 与 UTF-32（含严格解码默认值），并在所选编码字符级首个 `U+001A` 处停止编译输入，避免多字节编码中的 `0x1A` 字节误触发截断。
5. **展开与解析安全护栏**
   预处理与解析器采用迭代式状态机避免递归栈溢出，并按 [第 7 节](#7-siglusss-语言规范) 施加条件编译深度、宏递归深度与展开步数硬上限，以及深嵌套与表达式树高度警告。
6. **`Gameexe.ini` 缺失跳过与加密 `Gameexe.dat` 严格语法验证**
   在 `-c` 中输入目录缺少 `Gameexe.ini` 时，`siglus-ssu` 发出警告并跳过（不生成空 `Gameexe.dat`）；解密 `exe_el` 加密的 `Gameexe.dat` 时执行严格配置赋值校验并拒绝多密钥歧义（见 [第 3 节](#3-加密密钥机制与---angou)）。

---

## 7. SiglusSS 语言规范

本节为 `siglus-ssu` 两侧编译后端与 LSP 共同遵循的**定义级 SiglusSS 语言规范**。运行时内置表单（form）、系统元素编码、内置命令签名、`#z` 标签上限、默认字符串 XOR 乘数、选择命令限制及档案级语法开关均由所选 `--const-profile`（`0`–`18`）提供；完整定义见 [const.py](src/siglus_ssu/const.py)，档案差异见 [第 4 节](#4-引擎常量配置档案--const-profile)。

### 7.1 源文件、编码与预处理流程

- **文件组织**：每个场景对应一个 `.ss` 源文件；同目录下所有 `.inc` 全局头文件按文件名 **ASCII 小写**顺序（不含递归子目录，含点开头文件名）作为共享全局上下文载入。
- 编译器按 [5.1 节](#51-编译模式-c----compile) 的 `--charset` 和 `--allow-invalid` 规则逐文件解码，遇到首个 **DOS EOF（`U+001A`）** 字符即停止。编译器移除前导 BOM，将 CRLF 和孤立的 CR 统一为 LF（`\n`）。嵌入源码时，OS 段保留完整的原始文件字节。
- 预处理 `.ss` 和 `.inc` 时，注释扫描器遇到解码后文本中的首个 **NUL（`U+0000`）** 字符即停止，后续文本不参与语法分析。NUL 之后、DOS EOF 之前的字节仍须按上述规则解码。
- **四阶段编译管线**：全局 `.inc` 在处理所有 `.ss` 之前优先完成解析（声明收集与注册顺序见 [7.3 节](#73-include-声明inc-与-inc_startinc_end)）。随后每个场景按以下步骤编译：
  1. 去除注释并将引号外的 ASCII 字符折叠为小写；
  2. 解析条件编译指令（`#ifdef` / `#elseifdef` / `#else` / `#endif`）并提取 `#inc_start` 与 `#inc_end` 之间的场景局部声明文本；
  3. 解析上述场景局部声明并展开剩余场景正文中的全部替换与宏调用；
  4. 词法分析（LA）、语法分析（SA）、语义与表单校验（MA）、按档案及编译选项生成字节码与字符串表（BS），并在全目录范围内校验每个全局 `#command` 恰有一处实现定义（全局链接）。
- **注释规则**：
  - `;` 与 `//` 开启单行注释，直至行尾；
  - `/* ... */` 为**非嵌套**块注释，移除内部内容同时保留其中换行符以维持行号；块注释前后的相邻字符可直接拼接；`/*/` 亦可作为空块注释立即闭合；
  - 引号字面量内的 `;`、`//`、`/*`、`*/` 均按普通文本处理，不触发注释；未闭合的块注释为语法错误。
- **场景脚本 ID 标记**：若 `.ss` 第一行以精确前缀 `// #SCENE_SCRIPT_ID = ` 开头并紧跟 4 位 ASCII 数字（如 `// #SCENE_SCRIPT_ID = 0012`），工具链提取该 4 位整数作为场景显示与比较 ID，忽略该行其余内容。

#### 条件编译与场景局部声明区

```text
#ifdef name
#elseifdef name
#else
#endif
```

- **名称检查**：`#ifdef` 与 `#elseifdef` 测试目标名 `name` 是否已在当前可见的声明集合中注册。被测名称必须以 ASCII 字母、CP932 双字节字符、`_` 或 `@` 开头，后续字符还可包含 ASCII 数字。
- **嵌套规则**：最大嵌套深度为 **15 层**（深度 `>= 16` 报 `if depth overflow`）。**重要语义：仅由当前最内层条件状态决定文本是否被保留**——若外层分支为假，而其内部存在一个条件为真的内层分支，该内层真分支中的文本仍然会被保留。
- **可见性差异**：在 `.ss` 中，条件指令仅在扫描局部 `#inc_start` 声明之前执行，因此只能测试全局 `.inc` 已注册的名称；在 `.inc` 内部声明文本（`#replace`、`#define`、`#define_s`、`#macro`、`#expand` 的正文体）中，条件指令可测试截止当前已收集完成的任何声明名。
- **`#inc_start` / `#inc_end`**：`#inc_start` 将当前文本收集切换至场景局部 Include 声明区，`#inc_end` 切回普通场景正文。在已开启区域内重复出现 `#inc_start` 保持开启状态，单个 `#inc_end` 即关闭该区域；在区域外出现 `#inc_end` 或文件结束时仍未关闭均报错。

### 7.2 词法记号（Tokens）

空格、制表符（`\t`）与换行符分隔记号；语句可跨多行书写，也可多个语句共享同一行。

下文 EBNF 中，`{ ... }` 表示零次或多次重复，`[ ... ]` 表示可选部分，双引号内部为字面字符；`ascii-letter` 表示经 ASCII 小写折叠后的 `a`–`z`，`digit` 为 `0`–`9`，`hex-digit` 为 `0`–`9` 与 `a`–`f`。

```text
identifier ::= id-start { id-start | digit }
id-start   ::= "_" | "$" | "@" | ascii-letter
label      ::= "#" { "_" | ascii-letter | digit }
decimal    ::= digit { digit }
integer    ::= decimal | "0b" { "0" | "1" } | "0x" { hex-digit }
```

#### 保留字（16 个，ASCII 大小写不敏感）

```text
command  property  goto  gosub  gosubstr  return
if  elseif  else  for  while  continue  break  switch  case  default
```

#### 标签与 Z 标签

- 档案 `3`、`4`、`6`、`7`、`14`–`16`、`18` 有 100 个 Z 标签槽位，编号为 `0`–`99`。其余档案有 1000 个槽位，编号为 `0`–`999`。词法器将 `#z` 后接一至三位数字且编号在范围内的标签识别为 **`Z_LABEL`**。只有档案 `4` 要求恰好两位数字，因此 `#z01` 是 Z 标签，`#z1` 和 `#z001` 均为普通标签。其他符合 `label` 的写法均识别为普通 **`LABEL`**。
- Z 标签**定义**按十进制编号占用槽位。在接受多种位数的档案中，同时定义 `#z1` 和 `#z01` 会产生冲突。标签**引用**按 ASCII 小写折叠后的完整拼写查找。
- 每个场景**必须存在 Z 标签 `0` 号（如 `#z00`）的定义**；所有标签定义在当前场景内须唯一，所有引用须在本场景内可解析。
- 标签名不能以 `ifdef`、`elseifdef`、`else`、`endif`、`inc_start` 或 `inc_end` 开头（不区分大小写）。预处理早于词法分析，只按前缀识别 `.ss` 中引号和注释以外的 `#else` 等指令，因此会把 `#else_route` 读成 `#else` 和 `_route`。`#route_else` 可以正常使用。

#### 整数、字符与字符串字面量

- **整数与字符**：整数字面量运算按有符号 32 位二进制补码回绕；前置 `+`/`-` 为一元运算符而非字面量一部分；空写 `0b` 或 `0x` 值为 `0`。单引号字符字面量经转义后必须恰好包含 1 个字符，返回其码点对应的 `int` 值。
- **双引号字符串**：表单为 `str`。在 `.ss` 场景正文中，单引号与双引号字面量**禁止跨物理行**。转义行为见下表（出现其他 `\x` 反斜杠转义均报错）：

| 转义序列 | 单引号字符字面量 | 双引号字符串字面量 |
| :---: | :--- | :--- |
| `\\` | 反斜杠（`\`） | 反斜杠（`\`） |
| `\n` | 字母 `n`（保留原字符 `n`） | 换行符 LF（`\n`） |
| `\'` | 撇号（`'`） | 报错（非法转义） |
| `\"` | 报错（非法转义） | 双引号（`"`） |

- **裸日文/CP932 字符串**：在 Windows CP932 编码下占 2 字节的全角字符（`【` 与 `】` 除外）连续片段直接构成裸字符串记号；`【`（`U+3010`）与 `】`（`U+3011`）为独立分隔符记号。非 CP932 双字节字符或需要在一个字符串记号内保留空白、ASCII 标点时，必须使用双引号。

### 7.3 Include 声明（`.inc` 与 `#inc_start`..`#inc_end`）

全局 `.inc` 文件与场景内的 `#inc_start`..`#inc_end` 区域共用同一套声明语法。

仅档案 `18` 在全局 `.inc` 去注释阶段将双引号字符串中的 ASCII 大写字母转为小写。例如，`#define music_file "TrackＡ01"` 展开为 `"trackＡ01"`，其中全角 `Ａ` 保持原样。此规则根据内嵌源码与场景字符串表的差异推断，只作用于编译输入中的全局头文件。单引号内容、`.ss` 中的字面量（含场景局部声明）及 OS 段保存的原始源码均保持原样。

```text
inc-file    ::= { declaration }
declaration ::= ("#replace" | "#define" | "#define_s") name text
              | "#macro" macro-name ["(" parameter {"," parameter} ")"] text
              | "#property" name [":" form-name ["[" decimal "]"]]
              | "#command" name ["(" inc-arg {"," inc-arg} ")"] [":" form-name]
              | "#expand" text

parameter   ::= parameter-name ["(" default-text ")"]
inc-arg     ::= form-name ["(" default-literal ")"]
```

各声明名称的终止符集如下：

| 声明指令 | 名称结束于以下任一字符 |
| :--- | :--- |
| `#replace`、`#define` | 空格、`\t`、`\n` |
| `#define_s` | `\t`、`\n`（因此允许名称内部包含空格） |
| `#macro` | 空格、`\t`、`\n`、`(`（名称必须以 `@` 开头） |
| `#property` | 空格、`\t`、`\n`、`:` |
| `#command` | 空格、`\t`、`\n`、`(`、`:` |

所有 Include 名称（全局 `.inc` 之间及同一场景可见声明内）共享命名空间并禁止重复定义；直接作为场景标识符引用的声明名还需符合场景 `identifier` 规范。

#### 文本替换与宏展开规则

- **声明体正文采集**：Include 去注释阶段将单引号按字符串级保护处理（支持 `\\`、`\"`、`\n` 转义，不强制单字符长度）。随后采集 `#replace`、`#define`、`#define_s`、`#macro`、`#expand` 的正文时，跳过名称后的前导空白（` `、`\t`、`\n`），不区分引号一直采集至下一个未转义的 `#` 或文件末尾（在正文体中写 `##` 以产生字面 `#`，包括引号内），将换行替换为空格并裁去末尾空格与制表符；正文内的条件编译指令按前述规则即时求值。未选中的分支内，`##` 不会输出 `#`。`#property` 与 `#command` 声明到下一个 `#` 为止，其中不支持 `##` 转义，也不能写条件编译指令；`str` 默认值中的 `#` 须通过替换得到，例如 `#define HSH ##`。
- **匹配与优先级**：替换在**词法切分之前直接按字符流匹配**（包括双引号字符串内部）。`#replace` 插入替换文本后直接跳过插入段继续向后扫描（**不重扫**插入结果）；`#define` 与 `#define_s` 插入文本后从插入起点**重新扫描**。同一张前缀树始终选择最长的匹配名；当普通定义与宏参数同时匹配前缀时，**字典序更大者胜出，长度与名字完全相同时宏参数胜出**。
- **宏形参与调用**：无参宏定义时不得加空 `()`（即省略形参列表）；有参宏末尾省略且具备非空默认值的参数使用默认值，默认值正文不可包含 `\t` 或 `\n` 且于首个 `)` 终止。调用宏时实参列表紧接在宏名后的括号内，单独写 `@name` 或 `@name()` 均表示传入 0 个实参；分隔实参使用括号深度 0 且位于引号外的 `,`，不允许空实参（如 `@m(a,,b)`）或过多实参。
- **宏展开顺序与重名参数**：调用宏时先分别展开传入实参或默认参数文本，再以参数替换集展开宏正文体；若宏定义中出现同名重复参数，则所有同名参数绑定均取其**第一个**形参的值，其余位置仍参与调用实参数量与默认值的解析校验；宏体展开完毕后扫描指针跳过本次展开结果继续向后。
- **延迟注册与展开上限**：`#expand` 立即展开文本并将展开结果原地插回作为后续声明流继续解析；`#replace`/`#define`/`#define_s`/`#macro` 收集后立即生效，而 `#property` 与 `#command` 原文暂存至本 Include/全局收集 Pass 1 完成后（Pass 2）再执行替换展开，且同一文件内先全部注册 `#property` 再注册 `#command`。宏调用深度上限为 **128** 层；文本展开或 `#expand` 循环连续超过 **10,000** 步未能将剩余文本长度压低至新的严格最小值时报错中止。

#### `#property` 与 `#command` 签名规则

- `#property` 缺省表单为 `int`，禁止声明为 `void`。仅 `intlist` 与 `strlist` 可附加 `[decimal]`（无符号十进制长度）。**仅档案 `12`** 允许空的全局 `#property` 声明以保留名为 `U+0000` 的 `int` 属性槽位。
- `#command` 缺省返回表单为 `int`。无参数时省略参数括号。形参列表仅写表单名与可选默认值（不能写形参名），且从第一个带默认值的形参起其后所有形参均须带默认值。`int` 默认值支持可选 `+`/`-` 正负号后紧跟十进制数字，`str` 默认值使用双引号字面量。**调用规则注意**：编译器仅在缺少实参时为 `int` 形参自动压入默认整数；对于声明了默认值的 `str` 形参，调用点若省略仍无法补全而须显式传参。

### 7.4 场景语法（Scene Grammar）

```text
scene          ::= { statement }
statement      ::= label-target | command-def | property-def | jump | return-stmt
                 | if-stmt | for-stmt | while-stmt | "continue" | "break"
                 | switch-stmt | element-expr [assign-op expr]
                 | "【" string-token "】" | string-token

command-def    ::= "command" identifier [ "(" [property-def {"," property-def}] ")" ] [":" form] block
property-def   ::= "property" identifier [":" form]
form           ::= form-name ["[" expr "]"]
block          ::= "{" { statement } "}"
jump           ::= "goto" label-target | ("gosub" | "gosubstr") [args] label-target
label-target   ::= label | z-label
return-stmt    ::= "return" ["(" expr ")"]

if-stmt        ::= "if" "(" expr ")" block {"elseif" "(" expr ")" block} ["else" block]
for-stmt       ::= "for" "(" {statement} "," expr "," {statement} ")" block
while-stmt     ::= "while" "(" expr ")" block
switch-stmt    ::= "switch" "(" expr ")" "{" {case-clause | default-clause} "}"
case-clause    ::= "case" "(" expr ")" {statement}
default-clause ::= "default" {statement}

expr           ::= unary {binary-op unary}
unary          ::= {"+" | "-" | "~"} primary
primary        ::= "(" expr ")" | "[" expr {"," expr} "]" | jump
                 | integer | character-literal | string-token | label | element-expr
element-expr   ::= element {"." element | "[" expr "]"}
element        ::= identifier [args]
args           ::= "(" [arg {"," arg}] ")"
arg            ::= [identifier "="] expr
```

#### 运算符优先级与列表字面量

二元运算符全部为**左结合**，优先级沿下表自上而下递增；一元前缀运算符（`+`、`-`、`~`）优先级高于所有二元运算符。档案 `4`、`6`、`14` 将 `&&` 与 `||` 同置于第 `1` 级。**注意：`&&` 与 `||` 两侧操作数总是同时求值（不短路）**。非空列表字面量 `[expr, ...]` 的表单为 `list`；在实参位置加括号会保留列表形态与元素长度信息（如 `wipe(option=([1,2]))`）。

| 优先级 | 运算符 |
| :---: | :--- |
| `1` | `\|\|` |
| `2` | `&&`（档案 `4`、`6`、`14` 并入优先级 `1`） |
| `3` | `\|` |
| `4` | `^` |
| `5` | `&` |
| `6` | `==`、`!=` |
| `7` | `>`、`>=`、`<`、`<=` |
| `8` | `<<`、`>>`、`>>>` |
| `9` | `+`、`-` |
| `10` | `*`, `/`, `%` |

赋值运算符（`=` 及 11 种复合赋值）：

```text
=  +=  -=  *=  /=  %=  &=  |=  ^=  <<=  >>=  >>>=
```

### 7.5 表单系统、作用域解析与语义规则

- **作用域链**：无限定标识符从内向外依次在 **`call`（形参及调用局部 `property`）→ `scene`（场景局部 Include 声明及场景自定义 `command`）→ `global`（全局 `.inc` 声明及引擎内建成员）** 中解析；`.` 后成员在左侧表达式的表单上下文中解析；`[expr]` 下标查找当前表单的 `array` 成员，且下标表达式须为 `int` 或 `intref`。
- **隐式字符串标识符与标签引用**：表达式位置中无法解析的单个无参标识符，若名称中不含 `@` 与 `$`，会自动折叠为小写的字符串字面量（表单 `str`）。作为操作数单独出现的普通标签具有表单 `label`（字节码层面以标签编号 `int` 入栈）。
- **引用自动提升与语句约束**：以 `int`、`str`、`intlist`、`strlist` 类型属性结尾的元素链自动具备对应的引用表单 `intref`、`strref`、`intlistref`、`strlistref`（在需要值时自动发出 `CD_PROPERTY` 解引用）。未带赋值的独立元素链语句必须以命令结尾。

#### 运算符类型检查与赋值语义

| 左操作数 | 右操作数 | 允许的运算符与结果表单 |
| :--- | :--- | :--- |
| （一元前缀）`int` 或 `intref` | — | `+`、`-`、`~` → `int` |
| `int` / `intref` | `int` / `intref` | 优先级表全部 19 种二元运算符 → `int` |
| `str` / `strref` | `str` / `strref` | `+` → `str`；`==`、`!=`、`>`、`>=`、`<`、`<=` → `int` |
| `str` / `strref` | `int` / `intref` | `*` → `str` |

- **赋值规则**：左值不得为纯值或 `void`（须为引用或可赋值对象表单）。向 `intref` 或 `strref` 执行普通 `=` 赋值时接受对应的值或引用；其他可赋值表单要求两侧表单完全一致。复合赋值先用对应二元运算符核对并求值，再赋回左值（例如 `s[0] *= 3` 就地将 `s[0]` 重复 3 次）。（关于 `s[0] * 3` 与官方字节码的差异见 [第 6 节](#6-与官方工具的刻意差异与兼容性说明)。）

#### 声明与命令调用语义

- 局部 `property` 的表单与 `command` 的返回表单默认均为 `int`。局部 `property` 允许声明为 `void`，`#property` 指令禁止使用 `void`。命令形参可显式使用 `intref`、`strref`、`intlistref` 或 `strlistref`。
- 仅档案 `4`、`6`、`11`、`14`、`15` 和 `18` 允许在 `command` 外声明 `call` 局部 `property`。编译器每次解析完 `command` 定义体，都会退出命令上下文并清空 `call` 作用域。嵌套命令定义也遵循这一规则。
- 声明属性或命令形参中的 `[expr]` 大小表达式必须具有 `int` 表单；对 `intlist` / `strlist` 省略大小时压入默认值 `0`。命令返回值类型仅由表单名决定（忽略索引）。
- 命令定义分 3 种情况：全局 `.inc` 声明的 `#command` 在整个编译目录内必须**恰有 1 处实现定义**（即使未被调用），且返回表单、参数个数及逐位表单须与声明严格一致；场景内 `#inc_start`..`#inc_end` 声明的局部 `#command` 须在**同一场景内**有实现定义，调用按声明的签名检查，编译器不核对定义与声明的签名是否一致；未在全局或场景头声明而直接定义 `command` 时，自动按自身签名注册到当前 `scene` 作用域。
- 标识符后可以带实参列表。如果标识符解析为属性，编译器只检查实参列表的语法，跳过实参的语义检查和求值。例如，`a(foo())[1]` 读取 `a[1]`，不会调用 `foo()`。
- 调用命令时按重载签名先后匹配位置实参与命名实参（位置实参重排在全部命名实参之前，组内保持相对顺序）：普通值形参（`int` / `str`）与 `__args` 接受自动解引用传入 `intref` / `strref` 标量引用；显式引用形参与 `__argsref` 须传入引用（在语义阶段 `__argsref` 会将标量值表单记为对应引用表单，但字节码生成阶段对字面量、运算符表达式、跳转和列表报错要求引用）；档案 `15` 保留 `wipe(key_skip=...)` 与 `mask_wipe(key_skip=...)` 的 `intref`。
- 调用点看到的是命令声明的返回表单；编译器仅检查 `return(expr)` 中表达式自身合法性，不强制要求其返回表单与命令签名声明完全一致。

#### 控制流、选择命令限制与对话标记

- `if`、`elseif`、`for`、`while` 的条件须为 `int` 或 `intref`。`for` 的三段用逗号 `,` 分隔。
- `break` 和 `continue` 的目标由源码中最内层的 `for` 或 `while` 决定。没有包围它们的循环时，编译器会报错。`break` 跳到循环之后。`continue` 在 `while` 中跳到条件判断处，在 `for` 中跳到更新段开头。
- `for` 的初始化段和更新段也可以使用 `break` 和 `continue`。若更新段只有 `continue`，一旦进入该段就会反复跳回自身，无法重新判断循环条件。
- 在循环内定义 `command` 时，命令体内的 `break` 和 `continue` 仍以定义处的循环为目标，除非它们位于命令体内更深一层的循环中。跳到命令体外会绕过命令的返回指令。
- `switch` 最多允许一个 `default` 分支，位置不限。含 `case` 的 `switch` 要求条件为整数或字符串，每个 `case` 值须与条件同为整数或同为字符串。运行时只对条件求值一次，按顺序比对各个 `case`，执行首个匹配分支。若均不匹配，则执行可选的 `default` 分支。分支执行完即退出 `switch`（**不穿透**）。
- 跳转指令在表达式中对应的表单分别为：`goto` → `void`、`gosub` → `int`、`gosubstr` → `str`。若输出需要兼容反汇编与反编译，调用 `gosub` / `gosubstr` 时应单独传递标量整数或字符串参数。
- 除档案 `4`、`6`、`14`、`15` 和 `18` 外，所选档案中的选择命令家族（`sel`、`sel_cancel`、`selmsg`、`selmsg_cancel`、`sel_image`）**禁止**出现在条件表达式、`case` 值、命令实参、独立语句形式的 `gosub` / `gosubstr` 实参以及下标 `[expr]` 中。
- 独立 `string-token` 语句生成 `CD_TEXT`，分配从 0 递增的已读标记并记录当前源码行号。`【 string-token 】` 生成 `CD_NAME`。除档案 `18` 外，两种语句都先插入消息块。调试表 `namae_list` 依据字符串存储顺序判断名称是否重复。字符串乱序后，表中的说话人名称可能重复或遗漏，不影响 `CD_NAME` 显示的名称。系统命令的消息块插入和已读标记分配也由[当前档案](#4-引擎常量配置档案--const-profile)决定。
- 语法嵌套深度超过 `64` 或表达式树高度超过 `128` 时，编译器与 LSP 会发出警告并继续编译。

### 7.6 完整语法示例

`names.inc` 声明全局文本替换（`#define`）与带整数默认参数的命令：

```text
#define title "ABC"
#command repeat_name(int(3)) : void
```

`main.ss` 在 `#z00` 入口调用并实现该命令：

```text
#z00
repeat_name()

command repeat_name(property count : int) : void {
    s[0] = title
    s[0] *= count
    set_namae(s[0])
}
```

---

## 8. 典型工作流

### 1. 完整脚本本地化路线（内嵌源码或反编译源码）

```bash
# 1) 解包原版 Scene.pck，生成 work/output_YYYYMMDD_HHMMSS_nnnnnnnnn
#    （若无内嵌 OS 源码，可改用 --decompile 并匹配对应 --const-profile，源码位于其下 decompiled/）
siglus-ssu -x Scene.pck work --angou SiglusEngine.exe

# 2) 如需恢复 Gameexe.ini（原包未内嵌源码时）
siglus-ssu -x --gei Gameexe.dat work/output_20260101_120000_000000000 --angou SiglusEngine.exe

# 3) 编辑完 .ss / .inc / Gameexe.ini 后先做全量编译与全局命令检查
siglus-ssu -c --check work/output_20260101_120000_000000000

# 4) 编译生成 SceneZH.pck 与 Gameexe.dat（若配合 cjk-path 需将 Gameexe.dat 更名为 GameexeZH.dat）
siglus-ssu -c work/output_20260101_120000_000000000 out/SceneZH.pck

# 5) 对 SiglusEngine.exe 打上中文字符集与独立路径可逆补丁
siglus-ssu -p --lang cjk-path SiglusEngine.exe
```

### 2. 轻量 Textmap 文本替换路线（不重编译 `.ss`）

```bash
# 1) 解包出明文 .dat（及同目录 .inc 与密钥文件）
siglus-ssu -x Scene.pck work --angou SiglusEngine.exe

# 2) 递归导出所有场景 .dat.csv
siglus-ssu -m work/output_20260101_120000_000000000

# 3) 在 .dat.csv 中填写 replacement 列后原子写回 .dat
siglus-ssu -m --apply work/output_20260101_120000_000000000

# 4) 使用 --dat-repack 重打包为 Scene.pck（需保留同目录 .inc 与密钥）
siglus-ssu -c --dat-repack work/output_20260101_120000_000000000 out/Scene.pck
```

---

## 9. 许可证

- [源代码许可](LICENSE)允许你在 Unlicense 和 BSD Zero Clause License（`0BSD`）之间任选其一。
- 源自 Unicode Character Database 18.0.0 的内置固定字符表遵循 [Unicode License（`Unicode-3.0`）](LICENSE-UNICODE)。
