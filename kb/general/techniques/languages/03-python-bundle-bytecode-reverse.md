---
id: "general/languages/03-python-bundle-bytecode-reverse"
title: "Python 打包产物与字节码安全静态逆向"
title_en: "Python Bundle and Bytecode Safe Static Reversing"
summary: >
  在不执行目标代码的前提下静态拆解 PyInstaller CArchive/PYZ、独立 .pyc 字节码与
  Nuitka/Cython 编译特征：提取 Python 版本、入口脚本、模块目录、加密密钥标志与字节码常量，
  避免直接调用 marshal.loads 带来的反序列化代码执行风险。
summary_en: >
  Statically inspect PyInstaller CArchive/PYZ archives, standalone .pyc bytecode, and
  Nuitka/Cython artifacts without executing target code: recover Python version, entry
  scripts, module tables, crypto key markers, and bytecode constants safely.
board: "general"
category: "languages"
signals:
  - "python"
  - "pyinstaller"
  - "pyc"
  - "pyz"
  - "carchive"
  - "bytecode"
  - "nuitka"
  - "cython"
  - "marshal"
  - "pyimod00_crypto_key"
  - "Python 打包"
  - "字节码逆向"
keywords:
  - "PyInstaller CArchive"
  - "PYZ archive"
  - ".pyc header"
  - "safe marshal parser"
  - "Nuitka fingerprint"
  - "Cython binary"
  - "pyimod00_crypto_key"
  - "Python bytecode constants"
mcp_tools:
  - "inspect_python_bundle"
  - "hash_file"
  - "inspect_analysis_view"
  - "re_autopilot_run"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["python", "pyinstaller", "pyc", "bytecode", "static-analysis"]
language: "zh-CN"
last_updated: "2026-12-23"
related_articles: []
---
# Python 打包产物与字节码安全静态逆向

## 场景

拿到一个用 PyInstaller、cx_Freeze、Nuitka、Cython 打包的可执行文件（Windows PE / Linux ELF / macOS Mach-O），或单独提取出来的 `.pyc` / `.pyz` 文件。需要快速确认打包方式、Python 主版本、入口脚本、模块清单、是否存在字节码加密（`pyimod00_crypto_key`），以及常量表里的 URL、命令与配置线索。

## 输入信号

| 信号 | 指向 |
|---|---|
| 文件尾部存在 `MEI\x0c\x0b\x0a\x0b\x0e` cookie | PyInstaller v2.1+ CArchive |
| CArchive TOC 中出现 `PYZ-00.pyz` 或 `.pyz` 项 | 打包的 Python 模块归档 |
| CArchive TOC 中出现 `pyimod00_crypto_key` | 开启了 `--key` AES/CFB 字节码加密 |
| 文件头前 4 字节匹配 `<magic>\r\n`（16 字节 PEP 552 头） | 独立 `.pyc` 字节码文件 |
| 字符串包含 `nuitka` / `__nuitka_binary_dir` | Nuitka 编译产物（原生机器码） |
| 字符串包含 `cython` / `__pyx_pf_` | Cython 扩展或编译模块 |

## 1. 零依赖安全静态初筛

直接使用 `open-reverselab inspect` 或 MCP 工具 `inspect_python_bundle`，全程不加载、不执行目标代码，也不调用存在风险的 `marshal.loads()`：

```bash
# CLI 一键静态分析（PyInstaller / .pyc / .pyz / Nuitka / Cython）
open-reverselab inspect samples/general/app.exe --json

# 纳入自治逆向闭环并导出 Case 报告
open-reverselab auto samples/general/app.exe --case py-bundle-demo
```

也可以在 Python 中直接调用零依赖引擎查看结构化结果：

```python
from pathlib import Path
from reverselab_core.python_bundle_inspect import inspect_python_bundle

report = inspect_python_bundle(Path("samples/general/app.exe"))
print("bundle_type:", report["bundle_type"])
if report.get("pyinstaller"):
    pyi = report["pyinstaller"]
    print("python_version:", pyi["python_version"])
    print("entry_scripts:", pyi["entry_scripts"])
    print("has_crypto_key:", pyi["has_crypto_key"])
```

## 2. PyInstaller 加密字节码与 .pyc 处理

当 `has_crypto_key` 为 `True` 时，先从 CArchive 中提取 `pyimod00_crypto_key` 条目（通常是 zlib 压缩的常量对象），再解密 `PYZ-00.pyz` 里的压缩模块：

```python
import struct
import zlib
from pathlib import Path

blob = Path("samples/general/app.exe").read_bytes()
magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
cookie_pos = blob.rfind(magic)
assert cookie_pos != -1, "PyInstaller cookie not found"
pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">IIII", blob, cookie_pos + 8)
print(f"pkg_len={pkg_len} toc_off={toc_off} toc_len={toc_len} pyver={pyver}")

# CArchive 起始偏移 = cookie_end - pkg_len（部分版本 cookie 长 88 字节）
archive_start = (cookie_pos + 88) - pkg_len
print(f"archive_start=0x{archive_start:x}")
```

提取出单个 `.pyc` 后，先按 Python 版本确认反编译工具匹配关系：

- Python 3.6–3.8：`uncompyle6` / `decompyle3`
- Python 3.9–3.13：`pycdc`（C++ 字节码反编译器）或 `dis` 分段检查字节码指令
- 遇到 Nuitka / Cython：直接走原生 PE/ELF/Mach-O 静态反编译路径（IDA / Ghidra）

## 3. 攻击链 / 工作流

```text
拿到疑似 Python 打包样本
  → hash_file 记录 SHA-256
  → inspect_python_bundle / open-reverselab inspect
      ├─ .pyc → 检查安全解析的 const_strings 与 names
      ├─ PyInstaller → 查 python_version、entry_scripts、PYZ TOC
      │     ├─ has_crypto_key=True → 先定位 pyimod00_crypto_key 解密 PYZ
      │     └─ has_crypto_key=False → 提取目标 .pyc → pycdc / uncompyle6 还原逻辑
      └─ Nuitka / Cython → 归类为原生二进制，转交 static_headless_analyze
  → case_attach_evidence 固定证据 ID 与未解 unknowns
```

## 4. 证据与验证闭环

**观察到的**：

- 原始样本 MD5/SHA-256 与文件大小
- PyInstaller cookie 偏移、`python_version`、`entry_scripts`、TOC 模块清单与 `has_crypto_key`
- `.pyc` 头部魔数、安全解析出的字符串常量（`const_strings`）与符号名（`names`）
- `evidence_id` 与落盘路径

**推断的**（需进一步验证）：

- 仅凭 `pyinstaller` 模块清单推断业务功能（需提取对应 `.pyc` 并核对反编译逻辑）
- 未解密前的加密 `PYZ` 内容（必须标注为 `unknown` 等待密钥提取）

**验证标准**：

- 提取出的模块名与 `PYZ` 偏移可被 `inspect_analysis_view` 或独立脚本重放复现
- 解密后的 `.pyc` 头部魔数与 `python_version` 一致，反编译无语法截断

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 记录样本哈希 | `hash_file` | 固定原始样本完整性 |
| 静态识别与解包规划 | `inspect_python_bundle` | 解析 CArchive/PYZ TOC、安全 `.pyc` 常量与 Nuitka/Cython 特征 |
| 大型 TOC 分页查看 | `inspect_analysis_view` | 传入 `evidence_id` 切片读取 `pyinstaller` / `pyc` 字段 |
| 一键自治闭环 | `re_autopilot_run` | 自动串联适配、KB 路由、Case 落盘与溯源报告 |
| 证据挂载 | `case_attach_evidence` | 把 `evidence_id` 与伴随 `unknowns` 写入 `ai_manifest.json` |
