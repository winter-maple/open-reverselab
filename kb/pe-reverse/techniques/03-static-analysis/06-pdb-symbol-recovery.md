---
id: "pe-reverse/03-static-analysis/06-pdb-symbol-recovery"
title: "PDB 符号恢复与公开符号导入"
title_en: "PDB Symbol Recovery and Public Symbol Import"
summary: >
  给无符号 PE 补上函数名与类型：判断二进制是否带 PDB 引用、从符号服务器拉取公开
  PDB、用 GUID/Age 精确匹配、在 Ghidra/IDA/x64dbg 中加载，以及 PDB 缺失时用
  Export/Import/调试信息残留做替代恢复。含符号错配的判定与验证方法。
summary_en: >
  Restoring function names and types on a stripped PE: detect PDB references, fetch
  public PDBs from symbol servers, match by GUID/Age, load into Ghidra/IDA/x64dbg,
  and fall back to exports, imports, and debug-info remnants when no PDB exists.
  Includes how to detect and verify a symbol mismatch.
board: "pe-reverse"
category: "03-static-analysis"
signals:
  - "pdb"
  - "pdb symbol"
  - "symbol server"
  - "debug symbol"
  - "symbol recovery"
  - "guid age"
  - "rsds"
  - "codeview"
  - "stripped binary"
  - "public symbols"
  - "ntdll symbols"
  - "kernel32 symbols"
  - "symsrv"
  - "符号恢复"
  - "调试符号"
keywords:
  - "PDB"
  - "symbol server"
  - "symsrv.dll"
  - "RSDS"
  - "CodeView"
  - "GUID Age"
  - "public symbol"
  - "Ghidra PDB import"
  - "x64dbg symbols"
  - "ntdll export"
  - "stripped PE"
mcp_tools:
  - "ghidra_headless_analyze"
  - "ghidra_summary_functions"
  - "ghidra_summary_imports"
  - "rizin_imports"
  - "rizin_strings"
  - "hash_file"
  - "workspace_write_text"
difficulty: "intermediate"
tags:
  - "pdb"
  - "symbols"
  - "debug-info"
  - "ghidra"
  - "x64dbg"
  - "windows"
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# PDB 符号恢复与公开符号导入

## 场景

拿到一个 stripped PE：Ghidra 里全是 `FUN_140001000`，导入表只有几十个 API，看不出它在干什么。如果它是微软系统组件、或者厂商发布过公开符号，可以直接把函数名补回来。

**先判断值不值得**：PDB 只恢复**名字**，不恢复逻辑。名字能把「这 200 个函数里哪个是 `CryptEncrypt` 的封装」这个问题从几小时压到几分钟。

## 输入信号

| 信号 | 指向 |
|---|---|
| `.pdb` 字符串出现在二进制里 | 有 PDB 引用，可查 GUID/Age |
| Debug Directory 里有 `RSDS` | CodeView 调试信息存在 |
| 文件路径像 `C:\...\xxx.pdb` | 编译机路径泄露，可能含项目名 |
| 微软系统 DLL（`ntdll.dll`、`kernel32.dll`） | 公开符号服务器有 |
| 厂商 SDK 附带 `.pdb` | 直接可用 |
| 导入表里有 `DbgHelp` / `SymInitialize` | 程序自己在用符号 |

## 1. 确认是否带 PDB 引用

### 找 Debug Directory

```bash
# 用 PE-bear / CFF Explorer 看 Debug 目录
# 或 objdump
objdump -p target.exe | grep -A5 "Debug"

# 或用 Python pefile
python - <<'EOF'
import pefile
pe = pefile.PE("target.exe")
if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
    for d in pe.DIRECTORY_ENTRY_DEBUG:
        print("type:", d.struct.Type, "size:", d.struct.SizeOfData)
        if d.struct.Type == 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
            data = pe.get_data(d.struct.AddressOfRawData, d.struct.SizeOfData)
            print(data[:4])  # b'RSDS' or b'NB10'
            print(data[4:24].hex())   # GUID
            print(int.from_bytes(data[24:28], "little"))  # Age
            print(data[24:].split(b"\x00")[0])  # PDB path
EOF
```

### RSDS 结构

```c
struct CV_INFO_PDB70 {
    DWORD  CvSignature;   // 'RSDS' = 0x53445352
    GUID   Signature;     // 16 字节
    DWORD  Age;           // 递增版本号
    BYTE   PdbFileName[]; // 变长，NUL 结尾
};
```

**GUID + Age 是精确匹配的键**。同一个 PDB 文件名可能对应多个版本，只有 GUID/Age 一致才是同一个二进制。

老格式是 `NB10`（PDB 2.0），只有时间戳 + Age，没有 GUID，匹配精度低。

## 2. 从符号服务器拉取

### 微软公开符号

```bash
# 用 symchk（Windows SDK 自带）
symchk /r target.dll /s srv*C:\symbols*https://msdl.microsoft.com/download/symbols

# 或直接按 URL 规则构造
# https://msdl.microsoft.com/download/symbols/<pdbname>/<GUID><Age>/<pdbname>
# GUID 去掉连字符，Age 用大写十六进制
```

```python
# 手动构造 URL 并下载
import urllib.request

pdb_name = "ntdll.pdb"
guid = "a1b2c3d4e5f6..."   # 16 字节，去掉连字符，小写
age = "1"

url = f"https://msdl.microsoft.com/download/symbols/{pdb_name}/{guid}{age}/{pdb_name}"
urllib.request.urlretrieve(url, pdb_name)
```

### 其他公开源

| 源 | 说明 |
|---|---|
| `msdl.microsoft.com` | 微软系统组件 |
| 厂商官方符号包 | NVIDIA、AMD、部分游戏引擎 |
| `symbolsource.org`（已停） | 历史 NuGet 包符号 |
| 项目 GitHub Release | 部分开源项目附 PDB |

### 验证匹配

```bash
# 用 DIA/llvm-pdbutil 检查 PDB 的 GUID
llvm-pdbutil dump --summary target.pdb | head -20
# 对比 PE 里的 GUID/Age

# 或用 cvdump
cvdump -p target.pdb | head
```

**不匹配的 PDB 会让 Ghidra 把错误的函数名贴到错误地址上**，比无符号更危险。加载前必须核对。

## 3. 加载到工具

### Ghidra

```text
File → Configure → 检查 PDB 分析器已启用
然后在 CodeBrowser 里：
  File → Add To Program → 选 PDB 文件
  （Ghidra 11+ 支持 PDB 直接导入，按 GUID 校验）
```

无头模式：

```bash
analyzeHeadless /path/to/project proj -import target.exe \
  -postScript PdbUniversalAnalyzer.java \
  -scriptPath /path/to/scripts \
  -processor x86:LE:64:default
```

### IDA

```text
File → Load File → PDB File
# 或放在同目录，IDA 会自动提示加载
```

### x64dbg

```text
符号路径设置：Options → Preferences → Symbols
添加：srv*C:\symbols*https://msdl.microsoft.com/download/symbols
然后在 Symbols 标签页加载
```

```bash
# 命令行方式（用 symchk 预下载）
symchk /r C:\Windows\System32\ntdll.dll /s srv*C:\symbols*https://msdl.microsoft.com/download/symbols
```

### WinDbg

```text
.sympath srv*C:\symbols*https://msdl.microsoft.com/download/symbols
.reload /f
lm        # 列出模块与符号状态
x ntdll!* # 查符号
```

## 4. 没有 PDB 时的替代恢复

### 导出表

```bash
# 有导出名的函数直接可用
objdump -p target.dll | sed -n '/Export/,/^$/p'
# 或
rizin -qc "iE" target.dll
```

### 导入表推断

```bash
# 看它调用了什么，推断自身功能
rizin -qc "ii" target.exe
```

一个函数如果只调用 `CryptEncrypt` 和 `CryptGenRandom`，大概率是加密封装 —— 这种推断比无符号乱猜强。

### 调试信息残留

```bash
# 断言字符串常含源文件名与行号
strings -n 6 target.exe | grep -E "\.(c|cpp|h):" | head -20

# 未 strip 的 RTTI（C++）
# 类名在 .data 段，可用类恢复工具
```

```bash
# RTTI 扫描（Ghidra 有 RTTI 分析器；或手动）
rizin -qc "/ RTTI" target.exe
```

### 函数签名匹配（FLIRT / 签名库）

```text
IDA FLIRT 签名、Ghidra 的 FID 数据库
对静态链接的 CRT、常见开源库有效
对自研代码无效
```

### 顺序推断

```bash
# 有符号的相邻版本可以作为参照
# 比如同一软件 v1.0 有 PDB，v1.1 没有
# 用 BinDiff / Diaphora 做函数对齐，把 v1.0 的名字迁移过来
```

## 5. 攻击链 / 工作流

```text
拿到 stripped PE
  → 查 Debug Directory
      ├─ 有 RSDS + GUID/Age
      │    → 构造符号服务器 URL 或 symchk
      │    → 下载 PDB
      │    → 校验 GUID/Age 匹配
      │    → 加载到 Ghidra/IDA/x64dbg
      └─ 无调试信息
           → 导出表 / 导入表推断
           → 断言字符串 + RTTI
           → FLIRT/FID 签名匹配
           → 有符号的相邻版本 → BinDiff 迁移
  → 记录：哪些函数有名字、哪些仍是 FUN_xxx
```

## 6. 证据与验证闭环

**观察到的**：

- Debug Directory 的原始字节（RSDS、GUID、Age、PDB 路径）
- 下载的 PDB 的 `llvm-pdbutil dump --summary` 输出
- 加载后 Ghidra/IDA 里的函数名列表
- 符号服务器返回的 HTTP 状态（200 / 404）

**推断的**（标注待验证）：

- 「这个 PDB 是匹配的」—— 必须核对 GUID/Age，不能只看文件名
- 「这个函数是 CryptEncrypt 封装」—— 导入表推断，需结合调用点验证
- 「这是同一软件的旧版本」—— 需要版本号/哈希佐证

**未覆盖的**：

- PDB 不包含源码，只有类型和函数名
- 私有 PDB（未公开）无法获取
- 混淆后的二进制即使有 PDB 也可能函数名无意义
- 内核驱动需要对应的内核符号（`ntoskrnl.pdb`），版本必须精确匹配

## 7. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 样本哈希 | `hash_file` | 记录原始二进制与 PDB 的对应关系 |
| Ghidra 分析（加载 PDB 后） | `ghidra_headless_analyze` | 符号恢复后重新分析 |
| 按名字查函数 | `ghidra_summary_functions` | 确认符号是否生效 |
| 导入表推断 | `ghidra_summary_imports` / `rizin_imports` | 无 PDB 时的功能推断 |
| 断言字符串 | `rizin_strings` | 找源文件路径 |
| 证据落盘 | `workspace_write_text` | GUID/Age、下载记录、符号清单 |

## 8. 常见误判

| 误判 | 实际 |
|---|---|
| 文件名相同就是同一个 PDB | 必须核对 GUID/Age，同名不同版本很常见 |
| 有 PDB 就能看懂逻辑 | PDB 只给名字和类型，不给控制流 |
| 符号服务器 404 就是没有 | 可能是 GUID 构造错（连字符、大小写、Age 格式） |
| 加载了 PDB 函数名就是对的 | 错配的 PDB 会静默贴错名字，比无符号更危险 |
| 微软符号能恢复全部函数 | 公开 PDB 常被裁剪，私有函数可能不在里面 |
| 导入表推断等于确认 | 只调用某 API 不代表它就是那个功能 |
