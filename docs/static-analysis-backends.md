# Static Analysis Backends (IDA-first + Ghidra Fallback)

ReverseLab 支持 **IDA Pro (`idat`/`ida`)** 与 **Ghidra (`analyzeHeadless`)** 两种无头静态分析后端，
导出同构的 JSON 摘要契约（`reverselab-ida-summary-v1` / `reverselab-ghidra-summary-v2`），供下游
`ghidra_summary_*`、`extract_iocs_from_summary`、`make_yara_stub`、`make_sigma_stub`、
`triage_to_notes` 与 `sample_full_workup` 无缝复用。

## 选择策略

- `static_backend_status()`：只读发现本地 IDA 与 Ghidra 可执行文件，不启动任何进程。
- `static_headless_analyze(path, backend="")`：
  - 默认 `backend=""` 读取环境变量 `REVERSELAB_STATIC_BACKEND`（默认 `auto`）。
  - `auto` 按 `["ida", "ghidra"]` 顺序执行：优先调用 IDA；若未安装或执行失败，自动记录失败证据到 `attempts` 并显式回落至 Ghidra（`fallback_used=True`）。
  - 可传 `backend="ida"` 或 `backend="ghidra"` 强制指定单后端。
- `ida_headless_analyze` / `ghidra_headless_analyze`：直接调用指定后端。

## 环境变量（均可选，不写入仓库）

| 变量 | 说明 |
|---|---|
| `REVERSELAB_STATIC_BACKEND` | 默认路由策略：`auto`（默认）/ `ida` / `ghidra` |
| `REVERSELAB_IDA_EXE` | 显式指定 `idat` / `idat64` / `ida` 绝对路径（优先级最高，无效时不静默回落其他安装） |
| `IDA_HOME` | IDA 安装目录（按 `idat` 优先查找） |

## 摘要防串写与隔离保证

- **IDA 每次独立数据库**：样本复制到 `projects/windows/ida-headless/<name>-<run_id>/input/`，不污染原始样本目录；导出至私有目录验证 `run_id` 与目标 `SHA-256` 后再原子发布到 `exports/windows/ida/`。
- **Ghidra 摘要校验**：`ReverseLabExportSummary.java` 接收 `run_id` 与 `target_sha256`，导出前校验 `currentProgram.getExecutableSHA256()`，写入 `analysis_complete`，先写 `.tmp` 再 `ATOMIC_MOVE`；`ghidra_headless_analyze` 再次核对 `run_id` 与 `target_sha256`。
- **统一消费**：`paths.resolve_summary()` 同时认可 `exports/windows/ghidra/` 与 `exports/windows/ida/`，拒绝目录穿越。

## 可选原生格式适配器

除 PE/ELF/Mach-O 静态后端外，仓库提供以下可选格式适配器（缺工具时返回结构化 `missing_engine` 信封）：

- **`.NET`**：`dotnet_metadata`（零依赖 PE/CLI `BSJB` 解析）、`dotnet_list_types`、`dotnet_decompile_type`（`ilspycmd` / `ILSPYCMD_COMMAND`）
- **`PCAP`**：`pcap_summary`、`pcap_extract_http`（`tshark` / `capinfos` / `TSHARK_COMMAND` / `CAPINFOS_COMMAND`）
- **`WASM`**：`wasm_info`（`wasm-objdump` / `wasm2wat` / `WASM_OBJDUMP` / `WASM2WAT`）
- **`APK`（纯静态零依赖）**：`triage_apk`（Binary AXML Manifest、权限与导出组件、加固壳/框架指纹、DEX 样本类与字符串、Native `.so` ABI 与 JNI 提示）
- **`ELF`（纯静态零依赖）**：`triage_elf`（ELF32/64 头与 `checksec`：RELRO / Canary / NX / PIE / FORTIFY / 高熵节 / 符号 + GDB 断点脚本生成）
- **`Python 打包样本`（纯静态零依赖）**：`inspect_python_bundle`（PyInstaller CArchive/PYZ TOC、非执行安全 `.pyc` 字节码常量/导入解析、Nuitka/Cython 识别）
- **跨版本/补丁差分（纯静态零依赖）**：`diff_static_summaries`（对比任意两份同构 IDA/Ghidra JSON 摘要，输出函数增删改、导入/字符串变更与安全补丁相关度评分）
- **`Mach-O / Universal Fat / iOS IPA`（纯静态零依赖）**：`triage_macho`（Mach-O 32/64、Fat 切片与 `.ipa` 包解析、PIE/ASLR/Restrict 加固、ObjC/Swift 节、FairPlay 加密检测与代码签名 Entitlements 提取）
- **`Rust` 二进制（纯静态零依赖）**：`inspect_rust_binary`（跨 PE/ELF/Mach-O 恢复 `rustc` 版本、Cargo crate 依赖与版本、密码/异步 crate 与本地 `.rs` panic 源码路径）
- **`PE` 二进制（纯静态零依赖）**：`reverselab_core.pe_inspect`（PE32/PE32+ 头、缓解标志、Rich Header、节区香农熵与 RWX/壳节识别、IAT/EAT/imphash、TLS Callback、RSDS PDB、Authenticode、Overlay 与 `.NET` CLR `BSJB` 元数据），已作为内置 `pe` 适配器接入 `open-reverselab auto` / `re_autopilot_run`，并在 `triage_pe` 缺少 `diec` 或 `rz-bin` 时自动零依赖回退
- **固件镜像（纯静态零依赖 binwalk-lite）**：`inspect_firmware_image`（扫描 U-Boot uImage、Android Boot、DTB/FIT、SquashFS/CramFS/UBIFS/RomFS、压缩流与 PEM 证书，并输出分块香农熵图与疑似加密区告警）
- **Java 字节码与 JAR/WAR/Spring Boot（纯静态零依赖）**：`inspect_java_archive`（解析 JVMS §4 `.class` 常量池/版本/方法/SourceFile、高危 API 调用面（命令执行/反序列化/JNDI/动态类加载/加密/JNI）、`META-INF/MANIFEST.MF` 与 Java Agent、Spring Boot/WAR 嵌套依赖坐标及混淆特征）
- **初始投递载体与恶意文档（纯静态零依赖）**：`inspect_delivery_artifact`（解析 Windows `.lnk` MS-SHLLINK 命令行/LOLBins/TrackerDataBlock 机器名与 MAC 溯源、Office OOXML 远程模板注入/DDE/`vbaProject.bin` 宏钩子、MS-CFB OLE2/MSI 复合文档目录流与 PDF `/JavaScript`/`/OpenAction`/`/Launch`/`/EmbeddedFile`/`/URI` 动作）

可用 `python scripts/misc/verify_engines.py` 一键查看全部后端与可选引擎可用状态。
