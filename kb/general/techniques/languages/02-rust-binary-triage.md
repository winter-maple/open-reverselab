---
id: "general/languages/02-rust-binary-triage"
title: "Rust 二进制初筛与符号还原"
title_en: "Rust Binary Triage and Symbol Recovery"
summary: >
  从 Rust 编译产物里快速恢复版本、依赖与函数名：识别 Rust 编译特征（panic 字符串、
  mangled symbol、core/alloc/std 痕迹）、解析 cargo-auditable 的 .dep-v0 段、
  用 rustfilt 还原 demangle 后的符号、以及 release 构建下符号被剥离后的替代路径。
summary_en: >
  Recovering version, dependencies and function names from Rust build artifacts:
  recognizing Rust fingerprints (panic strings, mangled symbols, core/alloc/std traces),
  parsing the cargo-auditable .dep-v0 section, demangling with rustfilt, and fallback
  paths when a release build has stripped symbols.
board: "general"
category: "languages"
signals:
  - "rust"
  - "cargo"
  - "cargo-auditable"
  - "rustc"
  - "dep-v0"
  - "rust binary"
  - "rust demangle"
  - "rustfilt"
  - "panic string"
  - "rust symbol"
  - "crates.io"
  - "rust dependencies"
keywords:
  - "Rust binary"
  - "cargo-auditable"
  - ".dep-v0"
  - "rustc version"
  - "rustfilt demangle"
  - "panic location"
  - "crate dependency"
  - "stripped Rust binary"
  - "tokio"
  - "serde"
mcp_tools:
  - "die_scan"
  - "rizin_strings"
  - "rizin_imports"
  - "ghidra_headless_analyze"
  - "hash_file"
  - "workspace_write_text"
difficulty: "intermediate"
tags: ["rust", "binary-analysis", "triage", "symbols", "cargo"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# Rust 二进制初筛与符号还原

## 场景

拿到一个 Rust 编译的可执行文件（常见于 CLI 工具、恶意软件、区块链节点、嵌入式服务）。需要在不开 Ghidra 的前提下快速回答：用的哪个 rustc 版本、依赖了哪些 crate、有没有保留符号、入口在哪。

**Rust 二进制比 Go 更好认，但符号更难还原**。Go 的 `pclntab` 几乎总是保留；Rust 的 release 构建默认 strip，符号表可能完全为空。

## 输入信号

| 信号 | 指向 |
|---|---|
| 字符串里有 `rust_begin_unwind` / `core::panicking` | Rust 编译 |
| 字符串里有 `.rs` 源文件路径（如 `src/main.rs:42`） | panic location 保留 |
| 符号表有 `_ZN...17h<hash>E` 形态 | Rust legacy mangling |
| 符号表有 `_R...` 形态 | Rust v0 mangling |
| 段名有 `.dep-v0` | cargo-auditable 构建，依赖清单可直接读 |
| 导入 `GetModuleHandleW` 但无 MSVC CRT 痕迹 | Rust 静态链接 MSVC |
| 二进制体积大且无明显依赖 | 静态链接了 std |

## 1. 确认是 Rust

```bash
# 最直接的判据：panic 相关的符号或字符串
strings -n 8 target.exe | grep -E "rust_begin_unwind|core::panicking|rust_panic" | head

# panic location（保留时）
strings -n 6 target.exe | grep -E "\.rs:[0-9]+" | head -20

# 段名
readelf -S target | grep -i dep
# 或
objdump -h target.exe | grep -i dep
```

Rust 的 panic 信息会带上源文件与行号：

```text
thread 'main' panicked at src/main.rs:42:5:
called `Result::unwrap()` on an `Err` value: ...
```

即使 strip 了符号，这些字符串通常还在 —— 它们要用于运行时输出。

## 2. cargo-auditable（最好情况）

若构建时用了 `cargo auditable build`，二进制里会有 `.dep-v0` 段，内容是 zlib 压缩的 JSON 依赖清单。

```bash
# 用官方工具
cargo auditable info target

# 输出示例
# Package: myapp 1.2.3
# Dependencies:
#   serde 1.0.203
#   tokio 1.38.0
#   reqwest 0.12.4
```

```python
# 手动解析：找 .dep-v0 段并解压
import zlib, json, subprocess

# 用 objcopy 导出段
subprocess.run(["objcopy", "--dump-section", ".dep-v0=dep.bin", "target", "/dev/null"])
raw = open("dep.bin", "rb").read()
data = json.loads(zlib.decompress(raw))
print(json.dumps(data, indent=2)[:2000])
```

**判据**：能列出 crate 名称与版本 → 依赖分析完成。这比逆向导入表精确得多。

**边界**：`.dep-v0` 只记录依赖，不记录源码逻辑；默认 `cargo build` 不会生成，需要显式开启。

## 3. 符号还原

### 有符号时

```bash
# 查看 mangled 符号
nm -C target | head -30        # -C 自动 demangle（GNU binutils）
# 或
objdump -t target | head -30

# 用 rustfilt 精确还原
nm target | rustfilt | head -30
```

两种 mangling 形态：

```text
legacy:  _ZN4core3fmt5write17h1234567890abcdefE
         _ZN <len><name> ... 17h<hash> E

v0:      _RNvCs1234_7mycrate4main
         _R <path> <crate> <item>
```

`rustfilt` 两种都支持。`nm -C` 对 legacy 有效，对 v0 支持取决于 binutils 版本。

### 剥离后

```bash
# 确认是否 strip
file target
# "not stripped" / "stripped"

nm target 2>&1 | head
# "no symbols" 说明剥离了
```

剥离后的替代路径：

| 方法 | 效果 |
|---|---|
| panic 字符串里的 `.rs` 路径 | 能还原模块结构（`src/foo/bar.rs`） |
| 字符串里的 crate 名 | 部分依赖仍可见 |
| Ghidra 的 Rust 分析器 | 识别 `Result`/`Option` 的判别式布局 |
| 与已知版本的同 crate 二进制比对 | 函数对齐 |
| 动态分析（Frida/x64dbg） | 从调用点反推功能 |

## 4. 运行时特征

Rust 的运行时结构有固定模式，有助于在无符号时定位。

### Result / Option 布局

```text
Option<T>   判别式 + payload（判别式通常 1 字节 + 对齐填充）
Result<T,E> 判别式 + T 或 E
```

在 Ghidra 里表现为「先比较某字节是否等于 0/1，再走不同分支」。

### panic 路径

```text
rust_begin_unwind → core::panicking::panic_fmt → abort
```

在二进制里表现为：错误分支调用一个固定函数，该函数最终调用 `abort` 或 `_exit`。找到它就能标出所有 panic 点。

### 字符串处理

Rust 的 `String` / `&str` 是「指针 + 长度」，不是 NUL 结尾。逆向时看到成对出现的 `(ptr, len)` 参数，大概率是 Rust 字符串。

## 5. 攻击链 / 工作流

```text
拿到二进制
  → strings 找 panic / .rs 路径 → 确认 Rust
  → 查 .dep-v0
      ├─ 有 → cargo auditable info → 依赖清单
      └─ 无 → 继续
  → nm / objdump 看符号
      ├─ 有 → rustfilt demangle → 函数名
      └─ 无 → 剥离，走替代路径
  → Ghidra 分析
      → 用 panic 字符串定位错误处理
      → 用 (ptr, len) 模式识别字符串
      → 用 Result 判别式识别分支
  → 需要动态验证时转 Frida/x64dbg
```

## 6. 证据与验证闭环

**观察到的**：

- `strings` 里的 panic 字符串与 `.rs` 路径
- `.dep-v0` 解压后的 JSON
- `nm` / `rustfilt` 的符号列表
- `file` 的 stripped 状态
- Ghidra 分析出的函数数量与命名

**推断的**（标注待验证）：

- 「这是 Rust 写的」—— panic 字符串是强证据，但 C++ 也可能有类似文本
- 「用了 tokio」—— 依赖清单里有才算，字符串命中不算
- 「这是入口函数」—— 需要看 `main` 的调用链

**未覆盖的**：

- 源码级逻辑（Rust 的泛型单态化会让反编译结果膨胀）
- 内联后的函数边界（release 构建大量内联）
- 混淆过的 Rust 二进制（少见但存在）
- 与 C/C++ 混合链接的场景

## 7. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 文件类型识别 | `die_scan` | 判断编译器与链接方式 |
| 完整性记录 | `hash_file` | 原始二进制 |
| panic 字符串 | `rizin_strings` | 找 `.rs` 路径与 crate 名 |
| 导入表 | `rizin_imports` | 判断静态/动态链接 |
| 静态分析 | `ghidra_headless_analyze` | 剥离后的主路径 |
| 证据落盘 | `workspace_write_text` | 依赖清单、符号列表 |

## 8. 常见误判

| 误判 | 实际 |
|---|---|
| 有 `.rs` 字符串就一定是 Rust | C++ 项目也可能有 `.rs` 扩展名文件，但 panic 字符串组合是强判据 |
| `nm` 无输出就是加壳 | 多数 Rust release 构建默认 strip，是正常现象 |
| 依赖清单能还原业务逻辑 | 只给 crate 名和版本，不给代码 |
| demangle 后就能看懂 | 泛型单态化会产生大量 `foo::<T>` 变体，可读性差 |
| Rust 二进制一定很大 | 静态链接 std 时大；`#![no_std]` 或动态链接时可很小 |
| 找不到 `main` 就是入口被隐藏 | Rust 的 `main` 会先调 `lang_start`，入口在 `_start` |
