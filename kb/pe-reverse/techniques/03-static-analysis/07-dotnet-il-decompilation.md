---
id: "pe-reverse/03-static-analysis/07-dotnet-il-decompilation"
title: ".NET 托管程序集分析：CLR 元数据与 IL 反编译"
title_en: ".NET Managed Assembly Analysis: CLR Metadata and IL Decompilation"
summary: >
  识别与分析 Windows .NET 托管 PE 程序集：零依赖解析 COM Descriptor、CLR/BSJB
  元数据版本与流表，结合 ilspycmd / dnSpy 反编译 C# 源码与类型结构，并衔接 RVA
  到文件偏移换算及副本字节补丁流程。
summary_en: >
  Identify and reverse Windows .NET managed PE assemblies: parse COM Descriptor and
  CLR/BSJB metadata streams with zero dependencies, decompile C# types via ilspycmd
  or dnSpy, and bridge into RVA-to-offset mapping and copy-on-write byte patching.
board: "pe-reverse"
category: "03-static-analysis"
signals:
  - ".net"
  - "dotnet"
  - "c#"
  - "clr"
  - "bsjb"
  - "dnspy"
  - "ilspycmd"
  - "msil"
  - "cil"
  - "confuserex"
  - "p/invoke"
  - "托管程序集"
  - ".NET 逆向"
keywords:
  - ".NET PE32+"
  - "CLR header"
  - "BSJB metadata"
  - "ilspycmd decompile"
  - "dnSpy debugging"
  - "ConfuserEx packer"
  - "P/Invoke native bridge"
mcp_tools:
  - "dotnet_metadata"
  - "dotnet_list_types"
  - "dotnet_decompile_type"
  - "triage_pe"
  - "pe_address_to_offset"
  - "patch_pe_bytes"
  - "re_autopilot_run"
difficulty: "beginner"
tags: ["dotnet", "csharp", "clr", "ilspy", "pe-reverse"]
language: "zh-CN"
last_updated: "2026-12-29"
related_articles: []
---
# .NET 托管程序集分析：CLR 元数据与 IL 反编译

## 场景

拿到一个包含 CLR 托管头（Data Directory 14）的 Windows `.exe` / `.dll`（常见于 C# / VB.NET 客户端、授权验证器、红队后渗透工具或恶意 Loader）。相比纯原生 C/C++ 二进制，托管程序集保留了丰富的类型、方法、字段和字符串元数据，应优先走 .NET 元数据与 IL 反编译路线，而不是直接丢进原生反汇编器盲看。

## 输入信号

| 信号 | 指向 |
|---|---|
| PE Optional Header Data Directory 14（COM Descriptor）非零 | .NET 托管程序集 |
| 指向的元数据区域以 `BSJB` 开头，含 `v4.0.30319` 等版本串 | 标准 CLR 元数据与 `#~`/`#Strings` 流 |
| 出现 `mscorlib`、`System.Reflection`、`DllImport` | 反射加载或 P/Invoke 调原生 DLL |
| 存在混乱 Unicode 名称、反篡改或动态方法解密 | 疑似 ConfuserEx / .NET Reactor 等混淆器 |
| 嵌入高熵资源或同时出现 x64 `syscall` stub | 混合模式（Mixed-Mode）或托管外衣加载器 |

## 1. 零依赖 CLR 与 ECMA-335 元数据初筛

无需安装 `ilspycmd` 或 dnSpy，即可确认是否托管程序集、CLR 版本、流表，并零依赖解析 ECMA-335 `#~`/`#-` 元数据表（`Assembly`、`AssemblyRef`、`TypeDef`、`MethodDef`、`ImplMap` P/Invoke 原生调用表）、`#US` UTF-16LE 用户字符串堆及常见混淆器特征（ConfuserEx / Costura.Fody / SmartAssembly / .NET Reactor）：

```bash
# 零依赖 PE + CLR BSJB + ECMA-335 元数据检查
open-reverselab inspect samples/windows/managed_app.exe --json

# 自动闭环并路由 .NET / 反调试 KB 指导
open-reverselab auto samples/windows/managed_app.exe --case dotnet-demo
```

Python 脚本快速读取 CLR 信息、ECMA-335 类型/P/Invoke 与 `#US` 用户字符串：

```python
from pathlib import Path
from reverselab_core.pe_inspect import inspect_pe

info = inspect_pe(Path("samples/windows/managed_app.exe"))
dn = info.get("dotnet") or {}
print("is_managed:", info["is_managed"], "clr_version:", info["clr_version"])
print("assembly:", dn.get("assembly"), "type_count:", dn.get("type_count"))
print("pinvoke_imports:", dn.get("pinvoke_imports"))
print("user_strings:", (dn.get("user_strings") or [])[:10])
print("obfuscators:", dn.get("obfuscators"))
```

## 2. 类型枚举、IL 反编译与补丁定位

如果本机已安装 `ilspycmd`，可直接枚举类型并反编译目标类：

```bash
# 列出托管程序集中的类型与命名空间
ilspycmd -l c samples/windows/managed_app.exe

# 反编译指定类型到标准输出
ilspycmd -t "MyApp.LicenseChecker" samples/windows/managed_app.exe
```

定位到关键分支或混合模式原生 stub 后：

1. 使用 `pe_address_to_offset` 将目标 RVA / VA 换算为精确文件偏移
2. 先复制副本再通过 `patch_pe_bytes` 修改分支字节（例如条件跳转改 NOP），保留原始样本不变
3. 若发现 ConfuserEx / 动态程序集加载，先在 dnSpy 断点 `Assembly.Load` / `VirtualProtect` dump 解密后的真实程序集，再重新运行 `dotnet_metadata` 与 `dotnet_list_types`

## 3. 攻击链 / 工作流

```text
拿到 Windows PE 样本
  → triage_pe / open-reverselab inspect
      ├─ is_managed=False → 走原生 IDA/Ghidra 静态分析路径
      └─ is_managed=True → dotnet_metadata 核验 CLR/BSJB 流表
            → dotnet_list_types 枚举命名空间与关键类
            → dotnet_decompile_type 还原授权/加密/C2 逻辑
                ├─ 存在混淆/加壳 → dnSpy 动态 dump 解密程序集 → 回头重跑
                ├─ 存在 P/Invoke → 提取原生 DLL 走原生逆向路径
                └─ 需修改校验分支 → pe_address_to_offset → patch_pe_bytes（副本）
```

## 4. 证据与验证闭环

**观察到的**：

- 样本 SHA-256、PE 位数、`is_managed`、`clr_version`、`clr_streams` 与 `clr_entry_point_token`
- `dotnet_list_types` 输出的完整类型清单
- 目标类型的反编译 C# 源码片段或 IL 字节偏移
- 副本补丁前后文件偏移、原始字节、新字节与哈希对比

**推断的**（需进一步验证）：

- 仅凭 `System.Reflection` 推断动态载荷行为（需配合运行时 dump 或 dnSpy 断点证实）
- 混合模式中的原生函数逻辑（需对对应原生段或外部 DLL 做静态反编译）

**验证标准**：

- 反编译输出包含目标入口方法与明确分支条件
- 补丁后的副本在隔离环境中行为符合预期且原始样本 SHA-256 未变

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| PE 与 CLR 初筛 | `triage_pe` | 含零依赖 PE/CLR 回退，输出节区/导入/反调试特征 |
| CLR 元数据读取 | `dotnet_metadata` | 零依赖解析 `BSJB` 版本、ECMA-335 `#~` 表、`ImplMap` P/Invoke 与 `#US` 用户字符串 |
| 类型清单枚举 | `dotnet_list_types` | 优先调用 `ilspycmd`，缺引擎时自动回退零依赖 ECMA-335 `TypeDef` 枚举 |
| 单类型反编译 | `dotnet_decompile_type` | 依赖 `ilspycmd` 还原 C# 源码 |
| 地址换算 | `pe_address_to_offset` | 将目标 VA/RVA 换算为文件偏移 |
| 副本字节补丁 | `patch_pe_bytes` | 在样本副本上执行精确字节修改 |
| 一键自治闭环 | `re_autopilot_run` | 自动识别 PE/.NET、路由 KB 并写入 Case 证据账本 |
