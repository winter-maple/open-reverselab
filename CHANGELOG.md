# Changelog

All notable changes to the open-reverselab project will be documented in this file.

## [3.14.0] - 2027-01-02

第 18 个零依赖静态引擎原始 Shellcode / PIC 机器码分析器（[reverselab_core/adapters/shellcode.py](reverselab_core/adapters/shellcode.py) 与第 145 个 MCP 工具 `inspect_shellcode`）、零依赖离线 YARA-lite 规则解析/验证/匹配闭环（[reverselab_core/yara_eval.py](reverselab_core/yara_eval.py)、第 16 个零克隆 CLI 子命令 `open-reverselab yara`、`open-reverselab ioc --verify-yara` 与第 146 个 MCP 工具 `verify_yara_rule`）、工业标准 STIX 2.1 Bundle 与 SARIF 2.1.0 导出器（[reverselab_core/standards_export.py](reverselab_core/standards_export.py)）、223 篇可执行知识库与 37 题 `ReverseLab-Bench v1`（`full_reverselab` 37/37、平均工具面 56.0/146 缩减 61.6%，含 2 题纯 CLI 隔离盲测 100% 评分与 6 项摩擦驱动修复）版本。

### Added — Zero-Dependency Shellcode / PIC Static Analyzer (`shellcode` / `inspect_shellcode`)

- `feat(core,mcp,kb)`：新增第 **18** 个内置零依赖静态适配器 [reverselab_core/adapters/shellcode.py](reverselab_core/adapters/shellcode.py)（兼容垫片 [reverselab_core/shellcode_inspect.py](reverselab_core/shellcode_inspect.py)）：
  - **x86 / x64 / ARM64 PIC 静态特征识别**：检测 PEB/TEB 遍历（`gs:[0x60]` / `fs:[0x30]`）、GetPC（`call $+5; pop`、`fnstenv`、`jmp/call/pop`）、直接系统调用（x64 `mov r10, rcx; mov eax, ssn; syscall`、`int 0x80`、`sysenter`、`int 0x2e`、ARM64 `svc #0`）、WoW64 Heaven's Gate、Egg-hunter 与 NOP sled
  - **内置约 150 个 WinAPI Hash 静态反查表**：支持 `ror13_msf`（Metasploit / Stephen Fewer / Cobalt Strike 复合 DLL UTF-16LE + API ASCII 哈希）、裸 `ror13`、`djb2`、`crc32` 与 `fnv1a`，自动扫描立即数指令与哈希表还原无导入表调用（如 `LoadLibraryA` / `VirtualAlloc` / `WinHttpOpen` / `WinHttpSendRequest`）
  - **解密桩还原与配置提取**：识别单字节/DWORD XOR/ADD/SUB 解密循环并有界解码尾部载荷，串联 `extract_obfuscated_strings_bytes()` 提取栈字符串、C2 URL 与去重后的嵌入 JSON/KV 配置，附带显式 `shellcode_emulation` 覆盖未知项与确定性 `ev_sc_*`
  - 全链路接入 `plugins.py`（`.sc`/`.shellcode`/`.bin`/`.raw` 与原始字节自动探测）、`re_loop`、`ioc.py` 与 `binary_diff.py`；注册第 **145** 个 MCP 工具 `inspect_shellcode`（`PE_AND_GENERAL`）；新增第 **222** 篇 KB 文章 [kb/pe-reverse/techniques/05-crypto-unpack/06-shellcode-static-analysis-and-api-hashing.md](kb/pe-reverse/techniques/05-crypto-unpack/06-shellcode-static-analysis-and-api-hashing.md)

### Added — Zero-Dependency Offline YARA-Lite Verifier (`open-reverselab yara` / `verify_yara_rule`)

- `feat(core,cli,mcp,kb)`：新增纯 Python 零依赖 YARA 规则解析/验证/匹配引擎 [reverselab_core/yara_eval.py](reverselab_core/yara_eval.py)（无 `eval()` 递归下降 AST 求值，含深度与正则/通配跳跃安全边界）：
  - 支持多规则 `.yar`、注释、`meta:`、文本字符串（`ascii`/`wide`/`nocase`/`fullword`/`xor`/`xor(lo-hi)`）、十六进制模式（`??`/`?A`/`A?`/`[N]`/`[min-max]`）、有界正则、`filesize`、`uint8/16/32/be`、`$s`/`#s`/`@s`/`!s`/`at`/`in`、量词（`all/any/none/N of them / ($s*) / ($a, $b)`）以及基于 `inspect_pe_bytes()` 的原生 **`pe` 模块**（`pe.imports(dll, func)` / `pe.imports(dll)` / `pe.imphash()` / `pe.number_of_sections` / `pe.is_dll()` / `pe.is_64bit()`）
  - 支持防 NTFS Junction 穿透单文件与目录扫描、显式 `yara_unsupported_module` / `yara_condition_eval` 覆盖未知项与确定性 `ev_yara_*`
  - 新增第 **16** 个零克隆 CLI 子命令 `open-reverselab yara <rule.yar> <target>` 与 `open-reverselab ioc --verify-yara` 一键自验闭环；注册第 **146** 个 MCP 工具 `verify_yara_rule`（`PE_CORE`，接线直连 `make_yara_stub.rule_path -> verify_yara_rule.rule_path`，全图扩至 **56 节点 / 124 条边**；9 档 Profile 严格递增：`core 10 < ctf 29 < ops 30 < pe 62 < general 65 < android 66 < pe-full 75 < android-full 87 < all 146`，6 档主力均裁剪 ≥54.8%）

### Added — STIX 2.1 Bundle & SARIF 2.1.0 Standard Exporters

- `feat(core,cli,mcp,kb)`：新增工业标准 CTI/CI 导出器 [reverselab_core/standards_export.py](reverselab_core/standards_export.py)：
  - `export_stix_bundle(ioc_payload)`：将 `reverselab-ioc-v1` 导出为确定性 UUIDv5 的 **STIX 2.1 Bundle**（`identity`、`malware`、`indicator` + 转义 STIX Patterning + SHA-256、`indicates` `relationship`、`note` 证据溯源，过滤 `note_only`、局域网地址与标准 Windows 系统 DLL）
  - `export_sarif_log(manifest)`：将 Case 调查账本导出为规范 **SARIF 2.1.0**（`RLAB-HYP-CONFIRMED` / `RLAB-CLAIM-QUARANTINED` / `RLAB-HYP-OPEN` / `RLAB-UNK-OPEN`、`invocations[0].executionSuccessful` 与宿主机绝对路径剥离）
  - 全链路接入 CLI（`ioc --stix`、`scan --stix`、`strings --stix`、`case --report-sarif [path]` / `--report-sarif-out <path>`）与 MCP（`scan_sample_directory(..., write_stix=True)`、`case_export_report(..., include_sarif=True)`）；新增第 **223** 篇 KB 文章 [kb/pe-reverse/techniques/06-ioc-extraction/04-offline-yara-verification-and-stix-sarif-export.md](kb/pe-reverse/techniques/06-ioc-extraction/04-offline-yara-verification-and-stix-sarif-export.md)

### Added & Fixed — 37-Task ReverseLab-Bench, Pure-CLI Blind Eval & Friction Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **37 题**（44 份合成样本），新增 `shellcode_pic_api_hash_and_decoder_stub`（L3）与 `yara_offline_self_verify_and_stix_sarif_export`（L3）：`full_reverselab` **37/37 (100.0%)**、平均工具面 **56.0/146**（缩减 **61.6%**，约省 **23,400** Schema Token/任务）、0 违规；新增 [tests/core/test_shellcode_yara_and_standards.py](tests/core/test_shellcode_yara_and_standards.py) 并扩充全 18 适配器对抗测试矩阵
- `fix(core,cli)`：依据独立纯 CLI 隔离盲测（`Antigravity-Blind-v3.14`：**2/2 (100.0%)**、18/18 检查项全满、0 违规、平均 62.0/146 工具）摩擦日志完成 6 项精准修复：
  1. 在 [reverselab_core/adapters/shellcode.py](reverselab_core/adapters/shellcode.py) 合并解码尾部 `recovered_configs` 时按规范 `(format, fields)` 去重，消除冗余的 `static_ascii` 重复项
  2. 在 [reverselab_core/ioc.py](reverselab_core/ioc.py) `render_yara_stub()` 与 [reverselab_core/standards_export.py](reverselab_core/standards_export.py) `export_stix_bundle()` 中过滤标准 Windows 系统 DLL（`_COMMON_DLLS`，如 `kernel32.dll` / `winhttp.dll`），避免 YARA `2 of ($s*)` 误报及 STIX `malicious-activity` 污染
  3. 在 [reverselab_core/strings_extract.py](reverselab_core/strings_extract.py) 将 `.sc`/`.shellcode` 识别为 `shellcode_raw` 而非 `unknown`
  4. 丰富人类可读 `open-reverselab inspect`（shellcode 打印 `hash_algorithms`、`resolved_apis`、解密桩 `op:key@offset`、URL 与配置）、`yara`（打印 `pe_imports=[...]` 并在 `--help` 注明 `0=match, 1=no match, 2=error` 退出码）及 `ioc`/`scan`/`strings --stix`（输出 `stix_summary` 计数）
  5. 增强 `open-reverselab ioc --verify-yara`：返回 `evaluated_pe_imports` 与 `matched_strings`，且在同时指定 `--case` 时自动将 `ev_yara_*` 一并挂载至 Case 调查账本
  6. 改进 [reverselab_core/standards_export.py](reverselab_core/standards_export.py) `export_sarif_log()` 优先采用 Case `target` 样本基名作为 `artifactLocation.uri`，避免指向旁路 `.json`/`.yar` 产物文件

## [3.13.1] - 2027-01-02

面向 `v3.12–v3.13` 全部新增核心与 MCP 模块的三线并行对抗式代码安全审查加固，并完成全量 **35/35 题（L1–L4）**纯 CLI 零泄露盲测校准（**35/35 (100.0%)**、均分 **1.0000**、0 幻觉违规、平均工具面 **54.5/144** 缩减 **62.2%**）与摩擦驱动修复版本。

### Security & Hardening — Parsers, Strings, Binary Diff, IOC, HTML Report, CLI & MCP

- `fix(core)` — **二进制与 Windows DFIR 解析器边界加固**：
  - 修复 [reverselab_core/adapters/win_dfir.py](reverselab_core/adapters/win_dfir.py) `[MS-XCA]` XPRESS Huffman 解压器跨 65,536 字节分块边界的 LZ77 匹配截断缺陷（经 Windows `ntdll.dll!RtlCompressBuffer` 122 组多块跨尺寸 fuzz 双向验证 100% 逐字节一致），并收紧 `regf`/BinXML 递归与单元大小边界及凭据脱敏
  - 加固 [reverselab_core/adapters/apk.py](reverselab_core/adapters/apk.py)（累计 ZIP 解压总预算上限与 `_read_zip_bounded` 显式错误返回）、[reverselab_core/adapters/il2cpp.py](reverselab_core/adapters/il2cpp.py)（表头边界校验与截断前凭据脱敏）、[reverselab_core/adapters/macho.py](reverselab_core/adapters/macho.py)（有界 IPA 成员解压与 Entitlements 归一化）及 [reverselab_core/_binary.py](reverselab_core/_binary.py)
- `fix(core)` — **混淆字符串 O(N) 性能、ReDoS、PE 导入差分与 IOC 防凭据泄露**：
  - 重写 [reverselab_core/strings_extract.py](reverselab_core/strings_extract.py) 单字节 XOR 与 ADD 扫描为**平移不变差分搜索**（含纯 Python SWAR 大整数字节减法），将大文件扫描由 255× 全缓冲区遍历优化为单趟 O(N)（加速数百倍）；消除 `_KV_CONFIG_RE` 回溯 ReDoS 风险，脱敏配置敏感字段（`password`/`api_key`/`token`/`secret` 等）与解码命中凭据时的 `source_preview`，并在超 16 MiB 截断文件上基于全文件 SHA-256 重算确定性 `evidence_id`
  - 修复 [reverselab_core/binary_diff.py](reverselab_core/binary_diff.py) `_collect_pe_imports()` 仅处理 `list` 而忽略 `inspect_pe()` 真实 `dict[str, list[str]]` 导入表的缺陷，新增 256 MiB 哈希前大小上限，并在安全加固提升或净移除 IOC 时准确输出 `risk_delta = "decreased"`
  - 修复 [reverselab_core/ioc.py](reverselab_core/ioc.py) `_scan_text_sources()` 在 `EMAIL_RE` 之前未脱敏 URL 凭据导致 `user:pass@host` 泄漏至 `emails` 的高危缺陷；新增域名 253 字节长度与纯数字 TLD 校验、全控制字符（`<0x20`/`0x7F`）YARA 转义、PE dict 导入回退、`include_obfuscated=True` 导入计数保留及 Sigma `lolbins` 去重；加固 [reverselab_core/batch_scan.py](reverselab_core/batch_scan.py) 与 [reverselab_core/kb_search.py](reverselab_core/kb_search.py)（同时保留原始连字符词元与分词并限制查询长度至 512 字符）
- `fix(core,cli,mcp)` — **HTML 报告、并发锁与路径边界纵深防御**：
  - 修复 [reverselab_core/_case_html.py](reverselab_core/_case_html.py) 隔离告警横幅读取错误字段 `issue` 而非 `reason` 的缺陷，将 `_dom_id` 升级为带 SHA-256 后缀的单射 DOM ID 防冲突，移除内联 `style=` 并强化 CSP（`base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'`）
  - 加固 [reverselab_core/manifest.py](reverselab_core/manifest.py)：为 `load_manifest`/`save_manifest`/`manifest_lock` 增补符号链接/重解析点拒绝、线程可重入守卫防自死锁、仅对锁竞争错误重试及 Windows 空闲 `.lock` 残余清理
  - 加固 [reverselab_core/cli/\_\_init\_\_.py](reverselab_core/cli/__init__.py) 与 [reverselab_core/cli/_commands.py](reverselab_core/cli/_commands.py)：校验 `case --board` 阻断路径穿越、支持非贪婪 `case --report-html <slug>` 与显式 `--report-html-out <path>`、在 `_atomic_write_text` 增补祖先重解析点检查与 `ai_manifest.json` 防覆盖保护，并收紧 `--max-items` 与空白 `--set`/`--profile` 校验
  - 加固 [reverselab_mcp/tools/case_ledger.py](reverselab_mcp/tools/case_ledger.py) 与 [reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)：阻断 `case_export_report` 覆盖 `ai_manifest.json` 与穿透符号链接子目录，全量接入 `check_not_protected_ledger_or_audit` 与祖先重解析点校验，并为全部 MCP `case_*` 读写工具套上 `manifest_lock` 防止并发丢更新

### Fixed — Full 35-Task Pure-CLI Blind Calibration Friction Fixes & Tests

- `fix(core,cli,docs,test)`：依据完整 **35/35 题纯 CLI 隔离盲测**（`Antigravity-Blind-v3.13.1-Full35`，详见 [docs/reverselab-bench.md](docs/reverselab-bench.md)）摩擦日志落地 4 项改进，并新增 [tests/core/test_review_v3_13_hardening.py](tests/core/test_review_v3_13_hardening.py) 与 [tests/mcp_server/test_review_v3_13_mcp_hardening.py](tests/mcp_server/test_review_v3_13_mcp_hardening.py)：
  1. `open-reverselab kb` 输出确定性 `evidence_id`（`ev_kb_<hash>`），补齐纯 CLI 100% 证据接地闭环
  2. `ioc.py` `render_sigma_stub()` 对 `artifact_format == "campaign"` 不再将目录名误生成为 Windows `Image|endswith` 进程锚点
  3. `adapters/pe/inspector.py` 将延迟加载导入纳入导入计数避免合法延迟加载 PE 误报 `pe_imports` 壳告警；`re_loop/_signals.py` 仅在 `trailing_padding_bytes > 0` 时提示审计证书尾部填充
  4. 全面增强人类可读 `open-reverselab inspect`（PE/ELF/APK/Mach-O/Python/Electron/WASM/PCAP/Firmware/Rust/OOXML，且非托管 PE 不再打印空 `clr_version`）与 `diff`（打印新增函数与导入）输出

## [3.13.0] - 2027-01-02

第 16 个零依赖静态引擎 Unity IL2CPP `global-metadata.dat` 与 Flutter Dart AOT Snapshot 解析器（[reverselab_core/adapters/il2cpp.py](reverselab_core/adapters/il2cpp.py)、APK/XAPK/IPA 自动内嵌提取与第 143 个 MCP 工具 `inspect_il2cpp_metadata`）、第 17 个零依赖静态引擎 Windows DFIR 二进制取证载体解析器（[reverselab_core/adapters/win_dfir.py](reverselab_core/adapters/win_dfir.py)，覆盖注册表 `regf` 持久化/ROT13 `UserAssist`/BAM、`.evtx` BinXML 与 Windows 10/11 `MAM\x04` XPRESS Huffman 纯 Python 解压 Prefetch 及第 144 个 MCP 工具 `inspect_windows_dfir`）、单文件离线交互式 HTML Case 溯源报告（[reverselab_core/_case_html.py](reverselab_core/_case_html.py)、`open-reverselab case --report-html` 与 `case_export_report(include_html=True)`）、221 篇可执行知识库与 35 题 `ReverseLab-Bench v1`（引入首个 **L4** 多阶段事件响应复合链路题，`full_reverselab` 35/35、工具面缩减 62.2%，含 3 题纯 CLI 隔离盲测 100% 评分与 6 项摩擦驱动修复）版本。

### Added — Unity IL2CPP `global-metadata.dat` & Flutter Dart AOT Snapshot Engine (`il2cpp` / `inspect_il2cpp_metadata`)

- `feat(core,mcp,kb)`：新增第 **16** 个内置零依赖适配器 [reverselab_core/adapters/il2cpp.py](reverselab_core/adapters/il2cpp.py)（兼容垫片 [reverselab_core/il2cpp_inspect.py](reverselab_core/il2cpp_inspect.py)）：
  - **Unity IL2CPP `global-metadata.dat`（v16–v31）**：校验 `0xFAB11BAF` 魔数与版本号，对不匹配标准魔数的 `global-metadata.dat` 输出 `encrypted_or_obfuscated=True`、熵值与 `il2cpp_metadata` 覆盖缺口；自适应识别 `Il2CppStringLiteral` 字段顺序并解析用户程序集（`user_assemblies`）、类型定义（`Il2CppTypeDefinition`）与全限定安全相关方法（`Namespace.Type::Method`）及 URL/密钥字面量
  - **Flutter Dart AOT Snapshot（`libapp.so` / `App`）**：定位 `0xF5F5DCDC` 快照头、提取快照类型（`FullAOT`）、32 位十六进制版本哈希、运行时特性标志（`product`/`null-safety`/`compressed-pointers`）、分离后的用户 `package:` Dart URI 与 BoringSSL TLS 校验线索
  - 自动集成至 [apk.py](reverselab_core/adapters/apk.py)（APK/XAPK 内嵌 `global-metadata.dat` 与 `libapp.so`）和 [macho.py](reverselab_core/adapters/macho.py)（iOS `.ipa` 内嵌 `global-metadata.dat` 与 `App.framework/App`），并在 `re_loop` 对含 Dart 快照的 `libapp.so` 自动叠加二次分析；注册第 **143** 个 MCP 工具 `inspect_il2cpp_metadata`（`ANDROID_CORE`，`android` Profile 维持 66/144 = 54.2% 裁剪）；新增第 **220** 篇 KB 文章 [kb/apk-reverse/techniques/02-native/08-il2cpp-global-metadata-and-flutter-snapshot.md](kb/apk-reverse/techniques/02-native/08-il2cpp-global-metadata-and-flutter-snapshot.md)

### Added — Windows DFIR Binary Forensic Artifact Engine (`win_dfir` / `inspect_windows_dfir`)

- `feat(core,mcp,kb)`：新增第 **17** 个内置零依赖适配器 [reverselab_core/adapters/win_dfir.py](reverselab_core/adapters/win_dfir.py)（兼容垫片 [reverselab_core/win_dfir_inspect.py](reverselab_core/win_dfir_inspect.py)）：
  - **Windows 注册表配置单元（`regf`）**：解析基础头序列号与脏状态（`dirty_hive`），有界防环遍历 `hbin` 单元树（`nk`/`vk`/`lf`/`lh`/`li`/`ri`/`db`），自动提取 `Run`/`RunOnce`/`Services`/`IFEO`/`Winlogon`/`AutoRun`/`InprocServer32` 持久化键与 ROT13 解码 `UserAssist`（含运行次数与末次运行时间）、`BAM`/`DAM` 及 `TypedPaths`/`RunMRU` 执行证据
  - **Windows 事件日志（`ElfFile\x00` `.evtx`）**：解析 64 KiB `ElfChnk\x00` 分块与 `0x00002A2A` 记录头，纯 Python BinXML 解析器兼容 `TemplateInstance` + `SubstitutionArray` 与内联 BinXML 元素，自动关联 `7045`/`4697`/`4104`/`4688`/`1102`/`104`/Sysmon 高危事件及 LOLBin/URL IOC
  - **Windows Prefetch（`.pf` 原始 `SCCA` v17–v31 与 Win10/11 压缩 `MAM\x04`）**：实现经 Windows `ntdll.dll!RtlCompressBuffer` / `RtlDecompressBufferEx` 双向实测一致的纯 Python `[MS-XCA]` XPRESS Huffman 解压器（16 MiB 有界防护），提取程序名、Prefetch 哈希、运行次数、最多 8 个末次执行时间及可疑用户目录引用路径
  - 全链路接入 `plugins.py`、`re_loop`、`ioc.py`（含 `il2cpp`/`regf`/`evtx` 格式感知 YARA 魔数）与 `binary_diff.py`；注册第 **144** 个 MCP 工具 `inspect_windows_dfir`（`PE_CORE`，`pe` Profile 维持 60/144 = 58.3% 裁剪，全图扩至 **54 节点 / 119 条边**）；新增第 **221** 篇 KB 文章 [kb/windows/techniques/windows-dfir-artifacts.md](kb/windows/techniques/windows-dfir-artifacts.md)

### Added — Interactive Single-File Offline HTML Case Report (`_case_html.py`)

- `feat(core,cli,mcp)`：新增零外部依赖单文件离线 HTML 调查报告渲染器 [reverselab_core/_case_html.py](reverselab_core/_case_html.py)（`render_case_report_html()`）：内置严格 `Content-Security-Policy`（`default-src 'none'`）与全字段 HTML 转义（防 XSS）、反幻觉完整性状态徽章与隔离告警横幅、KPI 摘要卡片、点击证据 ID 锚点跳转高亮、前端实时搜索/来源过滤、深浅主题切换与打印样式；CLI 扩展 `open-reverselab case <slug> --report-html [path]`（支持原子落盘与 `--json` 输出），MCP `case_export_report` 新增可选参数 `include_html: bool = False` 同步落盘 `.html` 报告

### Added & Fixed — 35-Task ReverseLab-Bench (First L4 Chain), Blind CLI Eval & Friction Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **35 题**（41 份合成样本），新增 `il2cpp_metadata_c2_and_methods`（L3）、`win_dfir_regf_evtx_prefetch_triage`（L3）及首个 **L4** 多阶段事件响应复合链路题 `l4_multistage_delivery_to_case_html_report`（LNK → Minidump XOR/zlib 雕刻 → 注册表 `regf` + `MAM\x04` Prefetch → 跨文件关联 → Case 反幻觉拦截与离线 HTML 报告）：`full_reverselab` **35/35 (100.0%)**、平均工具面 **54.5/144**（缩减 **62.2%**，约省 **23,270** Schema Token/任务）、0 违规；新增 [tests/core/test_il2cpp_win_dfir_and_case_html.py](tests/core/test_il2cpp_win_dfir_and_case_html.py)
- `fix(core,cli)`：依据独立纯 CLI 隔离盲测（`Antigravity-Blind-v3.13`：**3/3 (100.0%)**、26/26 检查项全满、0 违规、含首个 L4 复合链路题）摩擦日志完成 6 项精准修复：
  1. `open-reverselab inspect` 自动生成确定性 `evidence_id`（`ev_inspect_<adapter>_<hash>`）并新增 `--case` / `--root` 直接挂载至 Case 调查账本
  2. 丰富人类可读 `open-reverselab inspect` 输出：`regf` 打印持久化键值与 ROT13 解码执行项、`.evtx` 打印可疑事件摘要、`lnk` 打印 `show_command`/`target_path`/`arguments`/`tracker`、`minidump` 打印 `high_signal_strings`
  3. 修正 [reverselab_core/cli/_commands.py](reverselab_core/cli/_commands.py) `_atomic_write_text` 统一以二进制 UTF-8（LF）写盘，使 Windows 下 `html_bytes` 与磁盘实际字节数 100% 精确一致
  4. 丰富人类可读 `open-reverselab case <slug>` 输出，直接展示已证实/待验证假设、未解未知项与违规计数
  5. 在 [reverselab_core/batch_scan.py](reverselab_core/batch_scan.py) 将非系统 `file_artifacts`（排除常见系统 DLL/LOLBin）纳入跨文件 IOC 关联，使目录扫描自动串联 `ntuser.hiv` 与 `STAGE_LOADER.pf` 共享的 `stage_loader.exe`
  6. 在 L4 基准参考求解器中严格接入 `preset.enable_ledger_guard` 消融开关，精确量化未启用反幻觉守卫时的违规泄漏

## [3.12.0] - 2027-01-02

零依赖混淆字符串与嵌入 C2 配置提取引擎（FLOSS-lite：[reverselab_core/strings_extract.py](reverselab_core/strings_extract.py)、第 15 个零克隆 CLI 子命令 `open-reverselab strings`、`open-reverselab ioc --obfuscated` 与第 141 个 MCP 工具 `extract_obfuscated_strings`）、零依赖原生二进制直接结构差分引擎（[reverselab_core/binary_diff.py](reverselab_core/binary_diff.py)、升级 `open-reverselab diff` 自动支持原始样本对比与第 142 个 MCP 工具 `diff_binary_artifacts`）、`pe` / `pe-full` MCP Profile 分层瘦身（`pe` 由 70/140 50.0% 红线压降至 **59/142 58.5% 裁剪**，接线图扩至 52 节点 / 115 条边）、219 篇可执行知识库与 32 题 `ReverseLab-Bench v1` 基准（`full_reverselab` 32/32、平均工具面降至 53.2 / 缩减 62.5%，含 2 题纯 CLI 隔离盲测 100% 评分与 5 项摩擦驱动修复）版本。

### Added — Zero-Dependency Obfuscated Strings & C2 Config Extractor (`open-reverselab strings`)

- `feat(core,cli,mcp,kb)`：新增纯 Python 零依赖混淆字符串与嵌入配置提取引擎 [reverselab_core/strings_extract.py](reverselab_core/strings_extract.py)：支持信号排序明文 ASCII/UTF-16LE、真实 x86/x64 栈构造字符串（`mov [rbp/rsp+disp], imm8/16/32`、`movabs + mov` 与 `push imm32` 并抑制纯 ASCII `0x68` 误报）、C 级 `bytes.find` 单字节 XOR（含 UTF-16LE NUL 频次盲恢复）/ ADD / ROL、基于差分不变量的 2–16 字节循环密钥 XOR（`xor_rolling`）密钥与明文恢复、内联 Base64/Hex 解码、JSON/KV C2 配置结构化解析（自动凭据脱敏与防零填充污染）及 `reverselab-ioc-v1` 桥接（`build_ioc_payload_from_strings_result()`）；新增第 **15** 个零克隆 CLI 子命令 `open-reverselab strings`、扩展 `open-reverselab ioc --obfuscated` 与 strings JSON 直入，并注册第 **141** 个 MCP 工具 `extract_obfuscated_strings`（[reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)，接线 5 条边直连 `inspect_analysis_view`/`case_attach_evidence`/`refine_ioc_sources`/`make_yara_stub`/`make_sigma_stub`）；新增第 **218** 篇 KB 文章 [kb/pe-reverse/techniques/05-crypto-unpack/05-obfuscated-strings-and-config-extraction.md](kb/pe-reverse/techniques/05-crypto-unpack/05-obfuscated-strings-and-config-extraction.md)

### Added — Zero-Dependency Native Binary Direct Structural Diff (`open-reverselab diff` / `diff_binary_artifacts`)

- `feat(core,cli,mcp,kb)`：新增纯 Python 零依赖原生二进制直接结构差分引擎 [reverselab_core/binary_diff.py](reverselab_core/binary_diff.py)（`diff_binary_artifacts()`、`render_binary_diff_markdown()`）：无需 IDA/Ghidra 摘要即可直接对比全 15 类内置适配器样本（PE/.NET/资源伪装/UAC/Authenticode 剥离与填充膨胀/RWX 节区、ELF Checksec 安全退化、APK 权限与导出组件扩张、Mach-O Entitlements、Java Sink、Minidump RWX/可疑模块、Maldoc/Script LOLBins 与归一化 IOC 增量），输出排序 `highlights`、`risk_delta`、`unknowns`（`function_body_diff` / `cross_adapter_comparison`）与确定性 `ev_bdiff_*`；升级 `open-reverselab diff` 自动区分静态摘要 JSON 与原始二进制（新增 `--mode auto|summary|binary`、`--adapter`、`--report`、`--no-plugins`），并注册第 **142** 个 MCP 工具 `diff_binary_artifacts`（接线 3 条边，全图扩至 **52 节点 / 115 条边**）；新增第 **219** 篇 KB 文章 [kb/general/techniques/methodology/03-native-binary-structural-diff.md](kb/general/techniques/methodology/03-native-binary-structural-diff.md)

### Changed — `pe` / `pe-full` MCP Profile Slimming

- `refactor(mcp)`：对齐 `android` / `android-full` 分层模型，在 [reverselab_mcp/profiles.py](reverselab_mcp/profiles.py) 新增 `pe-full`（别名 `windows-full`/`pe-reverse-full`）及 `PE_CORE` / `PE_FULL_ONLY` 预设：将底层二进制/PE 补丁（`SHARED_PATCHING` 8 工具 + `patch_pe_bytes`/`pe_address_to_offset`）与宿主机实时 Procmon 抓取三件套（`procmon_start_capture`/`procmon_stop_capture`/`procmon_export_csv`）收口至 `pe-full`（72 工具）；日常主力 `pe` Profile 瘦身至 **59/142（58.5% 裁剪）**，9 档视图严格递增 `core (10) < ctf (29) < ops (30) < pe (59) < general (64) < android (65) < pe-full (72) < android-full (86) < all (142)`，全部 6 档日常主力 Profile 裁剪率 ≥ 54.2%

### Added & Fixed — 32-Task ReverseLab-Bench, Pure-CLI Blind Eval & Friction Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **32 题**（33 份零依赖合成样本），新增 `obfuscated_strings_stack_xor_config` 与 `native_binary_structural_patch_diff`，并将 `pe_dotnet_branch_patch` 标注为 `pe-full`：`full_reverselab` **32/32 (100.0%)**、平均工具面由 56.9 降至 **53.2/142**（缩减率提升至 **62.5%**，约省 **23,088** Schema Token/任务）；新增 [tests/core/test_obfuscated_strings_and_binary_diff.py](tests/core/test_obfuscated_strings_and_binary_diff.py)
- `fix(core,cli,kb)`：依据独立纯 CLI 隔离盲测（`Antigravity-Blind-v3.12`：**2/2 (100.0%)**、16/16 检查项全满、0 违规、平均 59.0/142 工具）摩擦日志完成 5 项精准修复：
  1. 在 `strings_extract.py` 识别 PE `RT_VERSION`（`FileVersion`/`ProductVersion`/`AssemblyVersion`）相邻四元组版本号（如 `3.1.4.159`）避免误报为 IPv4 IOC，且仅在实际检出非良性网络 IOC 或 `c2_config` 时附加 `network` 行为标签（消除 XML 命名空间引发的误报 `network` 标签）
  2. 在 `ioc.py` `extract_iocs_from_artifact(..., include_obfuscated=True)` 中改为单样本原位合并，保留原 `source_schema` 与细粒度 `obfuscated_string` 来源（不再错标 `reverselab.campaign.v1` / `merged_sample_count=2`）
  3. 增强人类可读 `open-reverselab diff`（binary 模式）输出节区增删改明细、PE 资源/Authenticode 与 ELF Checksec 变化、`behavior_tags` 增量及 `unknowns` 作用域
  4. 增强人类可读 `open-reverselab strings` 输出 `static=<N>` 计数、无 Python repr 噪声的 `methods:` 列表、`xor_rolling` ASCII 密钥展示以及纯明文样本的 Top Static Strings 预览
  5. 在 [reverselab_core/kb_search.py](reverselab_core/kb_search.py) 支持 `-` / `/` 分隔归一化检索（如 `"obfuscated-strings/C2-config"` 直命中 Top-1 `obfuscated-strings-config`），同时兼容精确带连字符信号

## [3.11.1] - 2027-01-01

全仓深度对抗式安全审查（`v3.8–v3.11` 全线 + 核心/MCP 安全边界）三波全量收敛加固版本，修复全部 4 项 Critical、28 项 High 与 21 项 Medium 缺陷，并新增 21 组覆盖全部复现场景的 Core + MCP 对抗性回归测试。

### Security & Anti-Hallucination Hardening

- `fix(mcp)`：修复侧文件缓冲区沙箱越界（[unpack_intake/_buffers.py](reverselab_mcp/tools/unpack_intake/_buffers.py) 拒绝 `EXPORTS_ROOT` 自身作为 `frida_run.output_path` 并以 `ensure_child_path` + `is_reparse_point` 限制 `data_file`）；抽取共享 `check_not_protected_ledger_or_audit()`（[paths.py](reverselab_mcp/paths.py)）接入 `workspace_write_text` / `workspace_copy_artifact` / `workspace_move_artifact` / `workspace_delete_artifact` 与 `delete_generated_artifact`，禁止伪造或删除审计日志与证据账本
- `fix(core,mcp)`：修复 Case 反幻觉双绕过（[case_ledger.py](reverselab_core/case_ledger.py) & [_case_report.py](reverselab_core/_case_report.py)）：自动入账的 `open` 未知项以独立 `origin_evidence_ids` 记录缺口来源，标记 `resolved` 必须绑定新登记的解决证据；`summarize_case_ledger()` 与 `render_case_report()` 复核全部声明并隔离未落地/畸形声明至 `invariant_violations`
- `fix(core,mcp)`：抽取严格 fail-closed `validate_export_schema()`（[paths.py](reverselab_mcp/paths.py)），在全部结构化产物消费者（`ghidra_summary`、`diff_static_summaries`、`inspect_analysis_view`、`ioc_extract`、`yara_stub`、`sigma_stub`、`unpack_intake`、`workflow/_autopilot` 与核心 `ioc.py`/`summary_diff.py`）中仅对缺失键映射 `"legacy"`，拒绝非字符串/空值/未知 schema 并补齐摘要大小上限
- `fix(core,mcp)`：加固 Copy-on-Write 补丁与路径安全（[patch.py](reverselab_core/patch.py)、[mutations.py](reverselab_mcp/tools/mutations.py)、[rizin_write.py](reverselab_mcp/tools/rizin_write.py)、[winlinks.py](reverselab_core/winlinks.py)、[batch_scan.py](reverselab_core/batch_scan.py)）：使用 `os.path.samefile` + 剥离 `\\?\` 前缀阻止原地覆盖原样本、以 `copyfile + chmod` 解决只读样本崩溃与 `.tmp` 泄漏、校验多字节 RVA/VA 不跨出 PE 节 `SizeOfRawData`；`scan_directory` 默认拒绝符号链接/Junction 根目录，`has_reparse_ancestor` 锚定相对路径并兼容 `\\?\`；`_safe_resolve` 统一包装 NUL 路径为 `ToolError`

### Fixed — DoS / OOM / ReDoS & Binary / Script / Crypto Accuracy

- `fix(core)`：彻底消除多项 ReDoS/OOM/崩溃隐患：重写 [script_stager.py](reverselab_core/adapters/script_stager.py) `_SHELL_B64_RE`（消除 $O(N^3)$ 回溯）与线性 `<script>`/有界 Batch 变量展开，修复偶数长度 UTF-8/XOR Base64 误判 UTF-16LE 乱码、孤立代理对崩溃、`MZ=` 脚本误判及非法端口 URL/预览凭据脱敏；修复 [ioc.py](reverselab_core/ioc.py) `DLL_RE`/`EMAIL_RE` ReDoS；修复 [pe/dotnet.py](reverselab_core/adapters/pe/dotnet.py) `#Strings` 缺 NUL 无界切片与 32× 流复制放大、解除 200k 行硬中止并支持 `#-` 指针表与 `#US` 容错恢复
- `fix(core)`：加固 [carve.py](reverselab_core/carve.py)（惰性魔数扫描、zlib 按头预算防 `78 9c` 饿死 `78 da`、64 MiB 解压上限、ZIP64 与 `0x4000` XOR 窗口、`--skip-self` 全扫描器生效）、[minidump.py](reverselab_core/adapters/minidump.py)（`mmap` + 优先扫描 `unbacked_exec`/`rwx` 区域防止系统 DLL 耗尽配额 + `MEM_MAPPED` 检出）、[pe/inspector.py](reverselab_core/adapters/pe/inspector.py) / [tables.py](reverselab_core/adapters/pe/tables.py) / [resources.py](reverselab_core/adapters/pe/resources.py) / [authenticode.py](reverselab_core/adapters/pe/authenticode.py)（`opt_size` 越界守卫、`DataDirectory.Size==0` TLS/IAT 抗绕过、ET 优先 XML 防注释欺骗、`VS_VERSIONINFO` 空键修复、OID VLQ 上限与 X.690 `2.x`/BER 不定长解析、FileAlignment 零填充误报修复）
- `fix(core,mcp)`：修复 [crypto_solve.py](reverselab_core/crypto_solve.py) 与 [unpack_intake/_solver.py](reverselab_mcp/tools/unpack_intake/_solver.py)（哈希索引消除 $O(N^4)$ DoS、补齐 AES 双向加解密与 AES-CTR/ChaCha20/纯 Python RC4、修正非 `noise` 优先排序、透传 `stage` 并生成可执行 `pycryptodome` 回放脚本）

### Fixed — End-to-End Wiring, Core/MCP Parity & Contracts

- `fix(mcp)`：修复 `android_crypto_unpack_recipe` 落盘顶层 `frida_run` 与下游消费工具字段错配（[unpack_intake/_common.py](reverselab_mcp/tools/unpack_intake/_common.py) & [_buffers.py](reverselab_mcp/tools/unpack_intake/_buffers.py)）；修复 `carve_payloads_from_dump` 未登记 `evidence_ledger` 导致的两条接线图边失效（[_carve.py](reverselab_mcp/tools/unpack_intake/_carve.py) & [artifact_edges.py](reverselab_mcp/artifact_edges.py)）
- `fix(core,mcp,cli)`：收敛 MCP `ioc_extract` / `yara_stub` / `sigma_stub` 至核心 `reverselab_core/ioc.py` 单一规则源（修复 Sigma YAML 控制字符/Unicode 换行符转义、YARA 128B 规则名上限/非 PE 魔数/P-Invoke 转换与空规则 `false` 守卫、`scan_sample_directory` 静态来源分类、双 `with_suffix()` 覆盖含点样本名、非 PE/活动级 Sigma 规则生成）；统一全 CLI 子命令 `--json` 错误契约、Windows 编码回落、防 `-o` 覆写输入、跨平台 `manifest_lock` 并发锁、`re_loop` 显式 slug 拒绝穿越，以及 Android/dotnet/pcap/profiles/metadata/autopilot/ghidra 契约校验
- `test(core,mcp)`：新增 [tests/core/test_review_v3_11_hardening.py](tests/core/test_review_v3_11_hardening.py) 与 [tests/mcp_server/test_review_v3_11_mcp_hardening.py](tests/mcp_server/test_review_v3_11_mcp_hardening.py)（21 组全覆盖对抗性回归测试）

## [3.11.0] - 2026-12-29

PE 资源目录（`.rsrc`：`RT_VERSION` 伪装检测、`RT_MANIFEST` UAC 提权、`RT_RCDATA` 高熵/内嵌载荷）与纯 Python Authenticode PKCS#7 ASN.1 DER 签名取证（含证书表尾部填充膨胀异常检出）、零依赖通用载荷提取引擎（[reverselab_core/carve.py](reverselab_core/carve.py) 与第 14 个零克隆 CLI 子命令 `open-reverselab carve`，支持原始 `PE`/`ELF`/`DEX`/`Mach-O`/`ZIP` + `zlib`/`gzip` 防炸弹解压 + 零误报单字节 XOR 还原，并升级 MCP `carve_payloads_from_dump` 接入 50 节点 / 107 边接线图）、第 15 个零依赖内置适配器 Windows Minidump（`MDMP` 内存/崩溃取证与 RWX/无模块可执行区检测）、217 篇可执行知识库与 30 题里程碑 `ReverseLab-Bench v1` 基准（含 2 题纯 CLI 隔离盲测 100% 评分与 3 项摩擦驱动修复）版本。

### Added — PE `.rsrc` Resource Directory & Pure-Python Authenticode PKCS#7 DER Parser

- `feat(core)`：新增纯 Python 零依赖 PE 资源目录解析器 [reverselab_core/adapters/pe/resources.py](reverselab_core/adapters/pe/resources.py)（带防环/深度边界的 3 级资源树遍历、`RT_VERSION` `VS_FIXEDFILEINFO` + UTF-16LE `StringFileInfo` 解析与 `OriginalFilename` 磁盘文件名伪装检出、`RT_MANIFEST` 安全 XML 解析 `execution_level`/`uiAccess`/`autoElevate`、`RT_RCDATA` 及自定义资源高熵与魔数嗅探）与 Authenticode 安全目录解析器 [reverselab_core/adapters/pe/authenticode.py](reverselab_core/adapters/pe/authenticode.py)（`WIN_CERTIFICATE` + 纯 Python ASN.1 DER TLV 遍历，提取 X.509 叶子签名者 `CN`/`O`、摘要算法与时间戳 OID，检出 `cert_table_padding_bloat`、`malformed_der`、`non_pkcs7_cert_type`、`weak_digest_sha1` 与 `truncated_security_dir`，并经真实 Windows `cmd.exe` / 签名 `python.exe` 验证）；全链路接入 `inspect_pe`、`triage_pe`、`re_loop` 与 `ioc`

### Added — Universal Zero-Dep Payload Carver (`open-reverselab carve`) & 15th Built-in Adapter (`minidump`)

- `feat(core,cli,mcp)`：新增零依赖通用二进制载荷提取引擎 [reverselab_core/carve.py](reverselab_core/carve.py)（支持原始 `PE`/`ELF`/`DEX`/`Mach-O`/`ZIP`、`zlib`/`gzip` 压缩载荷防炸弹解压、基于 `PE\x00\x00^k` + `MZ^k` + `e_lfanew` 关联校验的 C 级快速单字节 XOR 零误报恢复、`--skip-self`、Copy-on-Write 写盘、`--inspect` 自动复检与确定性 `ev_carve_*`），接入第 **14** 个零克隆 CLI 子命令 `open-reverselab carve`；升级 MCP `carve_payloads_from_dump`（[reverselab_mcp/tools/unpack_intake/_carve.py](reverselab_mcp/tools/unpack_intake/_carve.py)）复用核心引擎并新增 `decode_xor`/`decompress_zlib`/`kinds`/`evidence_id` 与 `MDMP` 自动元数据分析，同时将其接入 [artifact_edges.py](reverselab_mcp/artifact_edges.py)（保持 **140** 个 MCP 工具与 8 档 Profile ≥50.0% 裁剪不变量，接线图扩至 **50 节点 / 107 条边**）
- `feat(core,kb)`：新增第 **15** 个纯 Python 零依赖原生静态适配器 Windows Minidump (`MDMP`) 内存与崩溃取证引擎 [reverselab_core/adapters/minidump.py](reverselab_core/adapters/minidump.py)（含兼容垫片 [reverselab_core/minidump_inspect.py](reverselab_core/minidump_inspect.py)）：解析 `SystemInfoStream`、`MiscInfoStream`（PID）、`ExceptionStream`、`ModuleListStream` / `UnloadedModuleListStream`（检出 `\Users\Public\` / `\Temp\` / `\AppData\` 可疑模块）、`ThreadListStream`、`MemoryInfoListStream`（检出 `PAGE_EXECUTE_READWRITE` RWX 与无模块映射 `MEM_PRIVATE` 可执行区）与 `MemoryList`/`Memory64List` 内存自动 Carve（按模块区间标注 `is_unbacked_injection`）；注册至 `plugins.py`、`re_loop`、`ioc.py`（支持 `MDMP` YARA 魔数）与 `batch_scan.py`；新增第 **216–217** 篇 KB 文章 [03-pe-resources-authenticode.md](kb/pe-reverse/techniques/02-pe-structure/03-pe-resources-authenticode.md) 与 [04-minidump-forensics-and-carving.md](kb/pe-reverse/techniques/05-crypto-unpack/04-minidump-forensics-and-carving.md) 并同步 `_bundled_kb/` 索引

### Added & Fixed — 30-Task ReverseLab-Bench Milestone, Pure-CLI Blind Eval & Friction Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **30 题**里程碑（30 份零依赖合成样本），新增 `pe_resources_authenticode_masquerade` 与 `minidump_rwx_and_xor_zlib_carving`（`full_reverselab` **30/30 (100.0%)**、平均工具面 **56.9/140**、缩减 **59.4%**、约省 **21,606** Schema Token/任务）；新增 [tests/core/test_pe_resources_authenticode_minidump_carve.py](tests/core/test_pe_resources_authenticode_minidump_carve.py) 并扩充全 15 适配器 + Carver 对抗性畸形输入矩阵
- `fix(core,cli)`：根据纯 CLI 隔离盲测（`Antigravity-Blind-v3.11`：**2/2 (100.0%)**、20/20 检查项全满、0 违规，见 [docs/reverselab-bench.md](docs/reverselab-bench.md)）摩擦日志完成 3 项质量修复：在 `ioc.py` 过滤标准 XML 命名空间主机（`schemas.microsoft.com`、`schemas.openxmlformats.org`、`www.w3.org` 等）及 `version="x.y.z.w"` 版本四元组以消除 PE `RT_MANIFEST` 误报 IOC；增强人类可读 `open-reverselab inspect` 展示 PE `auto_elevate` / `suspicious_resources` 明细与 Minidump `suspicious_modules` / `carved_payloads` 摘要；在 `carve.py` `--inspect` PE 摘要中补齐 `delay_import_count`

## [3.10.0] - 2026-12-29

全 14 类原生样本直出 `reverselab-ioc-v1` 与格式感知 YARA/Sigma、防 NTFS Junction 穿透目录级多载体批量初筛与跨样本 IOC 活动关联（`open-reverselab scan` 与第 140 个 MCP 工具 `scan_sample_directory`，接线图扩至 49 节点 / 105 条边）、零依赖 Frida JSON/JSONL 加密轨迹求解与独立回放 CLI（`open-reverselab crypto`，CLI 扩至 13 子命令并实现 100% 基准纯 CLI 覆盖）、215 篇可执行知识库与 28 题 `ReverseLab-Bench v1` 基准（含 2 题纯 CLI 盲测 100% 评分与 3 项摩擦驱动质量修复）版本。

### Added — Universal Direct-Artifact IOC Extraction, Junction-Safe Batch Campaign Scanner & Zero-Dep Crypto CLI

- `feat(core,cli)`：扩展 [reverselab_core/ioc.py](reverselab_core/ioc.py) 新增 `extract_iocs_from_adapter_findings()`、`extract_iocs_from_artifact()` 与 `merge_ioc_payloads()`，支持直接从全部 14 个零依赖原生适配器、原始样本（PE/.NET ECMA-335、脚本 Stager、LNK/OOXML/OLE2/PDF、PCAPNG、JAR、APK、ELF 等）及 `inspect --json` 结果抽取统一 `reverselab-ioc-v1`，并升级 `render_yara_stub()`（按格式选择 PE/ELF/ZIP/LNK/OLE2/PDF/WASM 魔数或脚本大小条件）与 `render_sigma_stub()`（新增 LOLBin `process_creation` 规则）
- `feat(core,cli,mcp,kb)`：新增防符号链接与 NTFS Junction 穿透（基于 `reverselab_core/winlinks.py`）的目录级批量扫描与跨样本 IOC 关联引擎 [reverselab_core/batch_scan.py](reverselab_core/batch_scan.py)（`scan_directory()`、`render_campaign_markdown()`），接入 CLI `open-reverselab scan` 与第 **140** 个 MCP 工具 `scan_sample_directory`（[reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)，8 档 Profile 保持 `10 < 29 < 30 < 62 < 63 < 70 < 84 < 140` 且每档裁剪 ≥50.0%；[artifact_edges.py](reverselab_mcp/artifact_edges.py) 新增 5 条边直连 `inspect_analysis_view` / `case_attach_evidence` / `refine_ioc_sources` / `make_yara_stub` / `make_sigma_stub`，接线图扩至 **49 节点 / 105 条边**）；新增第 **215** 篇 KB 文章 [kb/pe-reverse/techniques/06-ioc-extraction/03-multi-artifact-campaign-correlation.md](kb/pe-reverse/techniques/06-ioc-extraction/03-multi-artifact-campaign-correlation.md) 并同步 `_bundled_kb/` 索引
- `feat(core,cli)`：新增零依赖 Frida JSON/JSONL 加密轨迹求解与独立 Python 回放脚本生成器 [reverselab_core/crypto_solve.py](reverselab_core/crypto_solve.py)（纯标准库覆盖 MD5/SHA1/SHA256/SHA384/SHA512、HMAC-*、单/重复键 XOR、RC4，装有 `pycryptodome` 时渐进增强 AES-ECB/CBC/GCM 与 ChaCha20；内置 `noise` 降权与 `algorithm_hint` 优先排序），接入 CLI `open-reverselab crypto`（`open-reverselab` 扩至 **13 个子命令**）

### Added & Fixed — 28-Task ReverseLab-Bench, Pure-CLI Blind Eval & Signal-Quality Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **28 题**（28 份零依赖合成样本），新增 `campaign_multi_artifact_correlation` 与 `artifact_direct_ioc_and_crypto_cli`（`full_reverselab` **28/28 (100.0%)**、平均工具面 **55.9/140**、缩减 **60.1%**、约省 **21,866** Schema Token/任务）；新增 [tests/core/test_campaign_scan_direct_ioc_and_crypto_cli.py](tests/core/test_campaign_scan_direct_ioc_and_crypto_cli.py) 覆盖目录防穿透、MCP `scan_sample_directory` → `refine_ioc_sources` → YARA/Sigma 端到端链路与生成回放脚本子进程实跑校验
- `fix(core,cli)`：根据纯 CLI 隔离盲测（`Antigravity-Blind-v3.10`：**2/2 (100.0%)**、16/16 检查项全满、0 违规，见 [docs/reverselab-bench.md](docs/reverselab-bench.md)）摩擦日志完成 3 项质量修复：在 `script_stager.py` 与 `ioc.py` 过滤格式化模板占位符 URL/域名（如 `https://{0}/...` 与 `{0}`，同时保留 `[REDACTED]@` 脱敏 URL）；在 `ioc.py` `_COMMON_DLLS` 补齐 `winhttp.dll`/`wininet.dll`/`ws2_32.dll` 等系统 DLL 以消除 Sigma `image_load` 噪音（保留非标准嵌入 DLL）；优化 `ioc`、`scan`、`crypto` 人类可读输出展示 `top_imports`、`adapters_used`、`Related File Pairs`、`matches` 计数与 `input_hex`

## [3.9.0] - 2026-12-29

零执行多阶段混淆脚本 Stager 去混淆引擎（第 14 个内置适配器 `script_stager` / 第 139 个 MCP 工具 `inspect_script_artifact`，接线图扩至 48 节点 / 100 条边）、纯 Python `.NET` ECMA-335 `#~` 元数据表 / `ImplMap` P/Invoke / `#US` UTF-16LE 用户字符串解析与 `dotnet_list_types` 零依赖自动回退、214 篇可执行知识库与 26 题 `ReverseLab-Bench v1` 基准（含 2 题纯 CLI 隔离盲测 100% 评分与 4 项摩擦驱动修复）版本。

### Added — Zero-Execution Multi-Stage Script Stager Deobfuscation Engine (`script_stager`)

- `feat(core,mcp,kb)`：新增第 **14** 个纯 Python 零依赖原生静态适配器 [reverselab_core/adapters/script_stager.py](reverselab_core/adapters/script_stager.py)（含兼容垫片 [reverselab_core/script_stager_inspect.py](reverselab_core/script_stager_inspect.py)）：全程零执行、有界防解压炸弹，覆盖 PowerShell（`.ps1`/`.psm1`/`.psd1`：`-EncodedCommand` UTF-16LE Base64、`FromBase64String`、GZip/Deflate、反引号清理、拼接、`-f` 格式化、`[char[]]`/`[byte[]]` 与 `-bxor`）、Windows Batch（`.bat`/`.cmd`：`^` 转义剥离与 `%var:~start,len%` 静态环境变量切片求值）、HTA/VBScript（`.hta`/`.vbs`/`.wsf`：`<hta:application>`/`<script>` 块、`Chr()`/`ChrW()`、`StrReverse()`、COM 对象）、JScript（`.js`：`String.fromCharCode`、`\xHH`/`\uHHHH`、`ActiveXObject`）与 Shell（`.sh`/`.bash`：`base64 -d`、`curl|sh`、`/dev/tcp/` 反弹 shell），自动提取多阶段解码层、内嵌 PE/ELF/ZIP 载荷、8 类行为信号、网络/注册表/路径/LOLBins IOC（含凭据脱敏）与显式 `unknowns`；注册至 `plugins.py`、`re_loop` 与第 **139** 个 MCP 工具 `inspect_script_artifact`（[reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)，接线图扩至 **48 节点 / 100 条边**，调整 `analyze_electron_app` 归属 `GENERAL_ONLY` 保持 8 档 Profile 严格递增且每档裁剪 ≥50.4%）；新增第 **214** 篇 KB 文章 [kb/windows/techniques/script-stager-deobfuscation.md](kb/windows/techniques/script-stager-deobfuscation.md) 并同步 `_bundled_kb/` 索引

### Added — Zero-Dependency `.NET` ECMA-335 Metadata Parser & `dotnet_list_types` Fallback

- `feat(core,mcp,kb)`：新增纯 Python 零依赖 ECMA-335 元数据表与堆解析器 [reverselab_core/adapters/pe/dotnet.py](reverselab_core/adapters/pe/dotnet.py)，精确解析 BSJB 流头、`#~`/`#-` 压缩元数据表（`Module`、`TypeRef`、`TypeDef` 类/接口/结构体/枚举/委托分类、`MethodDef`、`ModuleRef`、`ImplMap` P/Invoke 原生 DLL 导入、`Assembly`、`AssemblyRef`、`ManifestResource`）、`#US` UTF-16LE 用户字符串堆与 8 类常见 `.NET` 混淆/打包器标记（经真实 Windows `.NET Framework 4.0` `System.Net.Http.dll` / `System.Security.dll` / `mscorlib.dll` 实测校验）；集成至 `inspect_pe_bytes()`（将可疑 P/Invoke 传播至 `suspicious_imports` 且不影响标准 `imphash`）、`inspect_dotnet_metadata_bytes()`、`re_loop` 与 MCP `dotnet_metadata` / `dotnet_list_types`（缺 `ilspycmd` 且未显式指定非法 `ILSPYCMD_COMMAND` 时自动零依赖回退至 ECMA-335 `TypeDef` 枚举，返回 `fallback_used=True`）

### Added & Fixed — 26-Task ReverseLab-Bench, Pure-CLI Blind Eval & Friction Fixes

- `feat(bench,test)`：将 `ReverseLab-Bench v1` 扩充至 **26 题**（25 份零依赖合成样本），新增 `script_stager_multilayer_deobf`（AV-safe 3 阶段 Batch→PowerShell→GZip 合成样本）与 `dotnet_ecma335_pinvoke_us_audit`（`full_reverselab` **26/26 (100.0%)**、平均工具面 **54.1/139**、缩减 **61.1%**、约省 **22,074** Schema Token/任务）；扩充全 14 适配器对抗性畸形输入与解压炸弹回归矩阵
- `fix(core,cli,re_loop)`：根据纯 CLI 隔离盲测（`Antigravity-Blind-v3.9`：**2/2 (100.0%)**、17/17 检查项全满、0 违规，见 [docs/reverselab-bench.md](docs/reverselab-bench.md)）摩擦日志完成 4 项修复：修复 `script_stager.py` BFS 深度号二次递增导致 `decoded_layers` 从 `depth=1` 跳至 `depth=3` 的缺陷；增强人类可读 `open-reverselab inspect` 展示 `.NET` ECMA-335 摘要、`script_stager` IP/注册表/COM 及具体 `unknowns` 作用域；增强人类可读 `auto`/`case` 直接输出 `evidence_ids` 与 `kb_hits`，并在 `re_loop` 补齐脚本持久化与 `.NET` 混淆器二级 KB 路由

## [3.8.0] - 2026-12-25

四类结构化 MCP 产物版本契约全面收口与零克隆全链路 CLI 闭环版本：为 IOC 产物（`reverselab-ioc-v1` / `reverselab-ioc-refined-v1`）、工作流总控 Manifest（`reverselab-workup-manifest-v1`）与 Frida 加解密结果（`reverselab-frida-crypto-v1`）补齐显式 `export_schema` 与 fail-closed 消费校验，并在 `validate_metadata_consistency()` 中强制校验产物边格式自洽；新增纯 Python 零依赖 IOC/YARA/Sigma 引擎（`reverselab_core/ioc.py`）与 Copy-on-Write 二进制/PE 补丁引擎（`reverselab_core/patch.py`），将 `open-reverselab` CLI 扩充至 11 个子命令（新增 `ioc` / `patch`，增强 `diff --case` 确定性 `ev_diff_*` 入账与 `case` 结构化 `--json` 错误及 `--report --json`），并消除 Windows 实时防病毒对合成 LNK 夹具的误报阻断。

### Added — Versioned Non-Ghidra Artifact Contracts & Edge Format Validation

- `feat(mcp)`：在 [reverselab_mcp/artifact_edges.py](reverselab_mcp/artifact_edges.py) 新增 `IOC_SCHEMA_V1`、`IOC_REFINED_SCHEMA_V1`、`IOC_ACCEPTED_FORMATS`、`WORKUP_MANIFEST_SCHEMA_V1`、`WORKUP_MANIFEST_ACCEPTED_FORMATS`、`FRIDA_CRYPTO_RESULT_SCHEMA_V1`、`FRIDA_CRYPTO_ACCEPTED_FORMATS` 并标注全部 IOC、Workup 与 Frida Crypto 产物边；在 [reverselab_mcp/contracts/metadata.py](reverselab_mcp/contracts/metadata.py) `validate_metadata_consistency()` 中新增 `incompatible_edge_formats` 契约一致性检查；在 `ioc_extract.py`、`yara_stub.py`、`sigma_stub.py`、`workflow/_workup.py`、`workflow/_autopilot.py`、`android_mumu/_frida_runtime.py`、`android_mumu/_recipes.py` 与 `unpack_intake/_common.py` 中实现 `export_schema` 写入、向后兼容 `"legacy"` 与未知未来 schema 的 fail-closed `ToolError` 拦截，并更新 [docs/mcp-metadata-layer.md](docs/mcp-metadata-layer.md)（commit `e3ebb2e`）

### Added — Zero-Dependency IOC/YARA/Sigma, Copy-on-Write Patch & Complete 11-Subcommand CLI Loop

- `feat(core,cli)`：新增纯 Python 零依赖核心模块 [reverselab_core/ioc.py](reverselab_core/ioc.py)（输出 `reverselab-ioc-v1` JSON + 确定性 `ev_ioc_*` + YARA/Sigma 规则草案渲染，兼容 RFC 5737 合成测试地址）与 [reverselab_core/patch.py](reverselab_core/patch.py)（严格 Copy-on-Write 副本补丁引擎，支持 `--offset`/`--rva`/`--va`、`--verify-orig` 原始字节验真、`--dry-run` 流式哈希预览、原子替换写入、拒绝原地覆盖并复核 `original_untouched=True` 与确定性 `ev_patch_*`）；扩展 [reverselab_core/cli/](reverselab_core/cli/__init__.py) 新增 `open-reverselab ioc` 与 `open-reverselab patch` 子命令（共 11 个子命令），为 `open-reverselab diff` 增加确定性 `ev_diff_*` 与 `--case`/`--root` 直接入账能力（commit `e3ebb2e`）

### Fixed — Case CLI JSON UX & Windows AV-Safe Synthetic LNK Fixture

- `fix(cli,core)`：改进 `open-reverselab case` CLI：传入 `--json` 时校验/反幻觉错误统一输出结构化 `{"error": ...}` JSON（退出码 2），支持 `--report --json` 返回含 `report_markdown` 与 `counts` 的完整 JSON，并在 [reverselab_core/case_ledger.py](reverselab_core/case_ledger.py) 未登记 `evidence_id` 提示中同时列出 `case_attach_evidence` 与 `'open-reverselab case --attach-evidence'`；将 [reverselab_core/bench/_fixtures_bundles.py](reverselab_core/bench/_fixtures_bundles.py) `build_lnk_delivery_fixture()` 参数改为无害合成 RFC 2606 命令行，消除 Windows 实时防病毒在 `%TEMP%` 拦截测试夹具导致的 `Errno 22` 失败（commit `e3ebb2e`）

## [3.7.0] - 2026-12-25

零依赖初始投递载体与恶意文档引擎（第 13 个内置适配器 `maldoc`：覆盖 Windows LNK、Office OOXML、MS-CFB OLE2/MSI 与 PDF）、138 个 MCP 工具（47 节点 / 98 条产物边）、完整 `open-reverselab case` 命令行反幻觉账本闭环、213 篇可执行知识库与 24 题离线基准（含 3 题纯 CLI 隔离盲测 100% 验证与摩擦修复）版本。

### Added — Zero-Dep Delivery/Maldoc Adapter, Full Case CLI Lifecycle, 213-Article KB & 24-Task Bench

- `feat(core,mcp,kb)`：新增第 **13** 个纯 Python 零依赖原生格式适配器 [reverselab_core/adapters/maldoc.py](reverselab_core/adapters/maldoc.py)（含兼容垫片 [reverselab_core/maldoc_inspect.py](reverselab_core/maldoc_inspect.py) 与 `_binary.py` `LNK_HEADER_PREFIX`/`OLE2_MAGIC`/`PDF_MAGIC`/`is_lnk_magic()`）：覆盖 Windows `.lnk`（MS-SHLLINK 头、`SW_SHOWMINNOACTIVE`、`LinkInfo`、`StringData`、`EnvironmentVariableDataBlock`、`TrackerDataBlock` 主机名与 UUIDv1 MAC 溯源、LOLBins 与 URL）、Office OOXML（`*.rels` `TargetMode="External"` 远程模板注入、`vbaProject.bin` 宏、DDE、ActiveX 与嵌入对象）、MS-CFB OLE2/MSI（带循环链保护的 FAT/目录扇区遍历与 VBA 自动执行/可疑 API 检出）及 PDF（`/JavaScript`/`/OpenAction`/`/Launch`/`/EmbeddedFile`/`/URI`/`/ObjStm`/`/Encrypt`）；注册至 `plugins.py`、`re_loop`（路由至 `windows` 板块）与第 **138** 个 MCP 工具 `inspect_delivery_artifact`（[reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)，归属 `SHARED_BINARY_ANALYSIS`，接线图扩至 **47 节点 / 98 条边**）；扩充 `kb/windows/` 至 6 篇（新增 [lnk-shortcut-delivery.md](kb/windows/techniques/lnk-shortcut-delivery.md) 与 [office-ole-ooxml-maldoc.md](kb/windows/techniques/office-ole-ooxml-maldoc.md)，全仓 KB 达 **213 篇**）并同步 `_bundled_kb/` 索引（commit `f637710`）
- `feat(cli,bench)`：为 `open-reverselab case` 补齐 `--attach-evidence`、`--add-claim`、`--update-claim` 完整命令行反幻觉调查账本闭环；将 `ReverseLab-Bench v1` 扩充至 **24 题**（23 份零依赖合成样本），新增 `lnk_tracker_lolbin_triage` 与 `ooxml_macro_template_injection_audit`（`full_reverselab` **24/24 (100.0%)**、平均工具面 **52.5/138**、缩减 **62.0%**、约省 **22,230** Schema Token/任务）（commit `f637710`）

### Fixed — Pure-CLI Blind-Eval Friction Fixes

- `fix(cli,re_loop,docs)`：针对 3 题纯 CLI 隔离盲测（`Antigravity-Blind-v3.7`：**3/3 (100.0%)**、20/20 检查项全满、0 违规）反馈，为 `open-reverselab case --update-claim` 增加自动推断 `--kind unknown` 能力、补充 `--scope` 与 `--resolution` 选项避免覆盖原 `question`，在 [reverselab_core/re_loop/_runner.py](reverselab_core/re_loop/_runner.py) 中填充 `evidence[].artifact_path` 为实际分析样本路径，并将实测基线记入 [docs/reverselab-bench.md](docs/reverselab-bench.md)（commit `28b3ba7`）

## [3.6.0] - 2026-12-25

零依赖 JVM `.class`/JAR/WAR/Spring Boot 静态分析引擎（第 12 个内置适配器）、137 个 MCP 工具（46 节点 / 96 条产物边）、211 篇可执行知识库与 22 题离线基准（含 22/22 隔离盲测外部 Agent 基线及盲测摩擦日志驱动的 5 项核心缺陷修复）版本。

### Added — Zero-Dep JVM/JAR Adapter, 137th MCP Tool, 211-Article KB & 22-Task Bench

- `feat(core,mcp,kb)`：新增第 **12** 个纯 Python 零依赖原生格式适配器 [reverselab_core/adapters/java_jar.py](reverselab_core/adapters/java_jar.py)（含兼容垫片 [reverselab_core/java_jar_inspect.py](reverselab_core/java_jar_inspect.py) 与 `_binary.py` `is_java_class_magic()` 魔数无歧义区分 `0xCAFEBABE` Java `.class` vs Mach-O Universal Fat）：支持 JVMS §4 常量池全标签解析（含 Long/Double 双槽）、方法/字段/`SourceFile`、7 大高危 API 调用面（命令执行/反序列化/JNDI/动态类加载/JNI/加密/网络）、脱敏高信号字符串、防 ZIP 炸弹 JAR/WAR/EAR/Spring Boot Fat JAR 归档解析、入口类优先调度（实测 24,522 类 `jadx-1.5.7-all.jar` 约 600ms 命中 `Main-Class`）、Java Agent (`Premain-Class`/`Agent-Class`)、签名证书、16 类高风险依赖坐标与短类名混淆检出；注册至 `plugins.py`、`cli`、`re_loop` 与第 **137** 个 MCP 工具 `inspect_java_archive`（[reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py)，归属 `GENERAL_AND_ANDROID`），补齐 `inspect_java_archive` 与 `triage_pe` 产物接线（接线图扩至 **46 节点 / 96 条边**）；新增第 **211** 篇 KB 指南 [kb/general/techniques/languages/04-java-jar-bytecode-reverse.md](kb/general/techniques/languages/04-java-jar-bytecode-reverse.md) 并同步仓库与内置 `_bundled_kb/` 索引（commit `591b71d`）
- `feat(bench,docs)`：将 `ReverseLab-Bench v1` 扩充至 **22 题**（21 份零依赖合成样本），新增 `java_jar_spring_bytecode_audit` 与 `pe_delay_import_nb10_triage`（`full_reverselab` **22/22 (100.0%)**、平均工具面 **50.7/137**、缩减 **63.0%**、约省 **22,438** Schema Token/任务）；完成隔离零泄露 22 题外部盲测评估（`Antigravity-Blind-v3.6`：**22/22 (100.0%)**、均分 **1.0000**、100% 证据落地、0 幻觉违规）并记入 [docs/reverselab-bench.md](docs/reverselab-bench.md)

### Fixed — Blind-Evaluation Friction Fixes (RE Loop, Rust, CLI KB, Crypto Solver & PE Syscall)

- `fix(core,mcp,cli)`：修复 [reverselab_core/re_loop/_runner.py](reverselab_core/re_loop/_runner.py) 默认 auto case slug 丢扩展名导致同名异格式样本（如 `bench_app.apk` vs `bench_app.asar`）串写同一清单的缺陷，并为 `open-reverselab auto` 新增 `--include-findings`；修复 [reverselab_core/adapters/rust.py](reverselab_core/adapters/rust.py) `local_sources` 误匹配 Cargo registry 与 rustc stdlib 内部 `src/` 路径的问题；修复 [reverselab_core/cli/_commands.py](reverselab_core/cli/_commands.py) `open-reverselab kb` 排序丢失 `-priority` 决胜键的问题；增强 [reverselab_mcp/tools/unpack_intake/_solver.py](reverselab_mcp/tools/unpack_intake/_solver.py) `solve_crypto_from_evidence` 按 `algorithm_hint` 匹配度与非 `noise` 阶段优先排序并保留 `source_stage`/`source_api`；放宽 [reverselab_core/adapters/pe/inspector.py](reverselab_core/adapters/pe/inspector.py) x64 syscall stub 检测以覆盖真实 Windows `ntdll` 带 WoW64/`KUSER_SHARED_DATA` 检查间隔的 stub（commit `591b71d`）

## [3.5.0] - 2026-12-25

210 篇可执行知识库与 20 题离线基准里程碑版本：补齐 Flutter/Dart AOT 与 WebView/JSBridge/DeepLink 两篇 Android 实战指南并同步接入 `re_loop` 框架与 DEX 信号路由，将 `ReverseLab-Bench v1` 扩展至 20 题（19 份合成样本，`full_reverselab` **20/20 (100.0%)**、工具面缩减 **63.9%**、约省 **22,594** Schema Token/任务），为 Android Frida 模板补齐 `GCMParameterSpec` nonce 抓取与 `flutter_boringssl_unpin`，并统一 PE 延迟加载导入零依赖回退及 Go 1.27 / MCP 工具链安全边界。

### Added — 210-Article KB, APK Framework Routing, 20-Task Bench & Android Frida Templates

- `feat(kb,core,mcp)`：新增 [kb/apk-reverse/techniques/02-native/07-flutter-dart-aot-reverse.md](kb/apk-reverse/techniques/02-native/07-flutter-dart-aot-reverse.md)（`flutter-dart-aot`）与 [kb/apk-reverse/techniques/01-dex-java/02-webview-jsbridge-deeplink-audit.md](kb/apk-reverse/techniques/01-dex-java/02-webview-jsbridge-deeplink-audit.md)（`webview-jsbridge`），将知识库扩充至 **210 篇**（`apk-reverse` 26 篇）；在 [reverselab_core/re_loop/_signals.py](reverselab_core/re_loop/_signals.py) 接入 Flutter / Unity / React Native / Cordova / Xamarin 框架与 DEX WebView 信号路由；为 [reverselab_mcp/tools/unpack_intake/_buffers.py](reverselab_mcp/tools/unpack_intake/_buffers.py) 增加 128 MiB sidecar 上限与布尔守卫，在 [_parser.py](reverselab_mcp/tools/unpack_intake/_parser.py) 支持 `GCMParameterSpec` / `crypto_nonce` / `nonce_hex`（commit `6adb777`）
- `feat(bench,mcp)`：将 [reverselab_core/bench/](reverselab_core/bench/__init__.py) `ReverseLab-Bench v1` 从 18 题扩充至 **20 题**（19 份零依赖合成样本），新增 `xapk_flutter_split_bundle` 与 `sectionless_elf_pt_dynamic`（`full_reverselab` **20/20 (100.0%)**、均分 **1.0000**、工具缩减 **63.9%**、约省 **22,594** Schema Token/任务）；在 [reverselab_mcp/tools/android_mumu/_frida_template_catalog.py](reverselab_mcp/tools/android_mumu/_frida_template_catalog.py) 为 `crypto_key_iv` 补充 `GCMParameterSpec` nonce 抓取并新增 `flutter_boringssl_unpin` 模板；在 [reverselab_mcp/tools/android_mumu/_recipes.py](reverselab_mcp/tools/android_mumu/_recipes.py) 为全部 5 个 recipe 增加整数/布尔参数守卫与微秒时间戳（commit `84633bd`）

### Fixed — Unified PE Delay-Import Fallback, Analysis Notes/Rizin Guards & Go 1.27 Runtime Filter

- `fix(core,mcp)`：在 [reverselab_mcp/tools/debug_scripts.py](reverselab_mcp/tools/debug_scripts.py)、[procmon_filters.py](reverselab_mcp/tools/procmon_filters.py) 与 [crypto_unpack.py](reverselab_mcp/tools/crypto_unpack.py) 统一 `resolve_file()` 前置边界校验与零依赖 `inspect_pe()` + `delay_imports` 回退；修复 [analysis_notes.py](reverselab_mcp/tools/analysis_notes.py) 跨 schema `counts`/`address`/`size`、`libname=None`、布尔守卫及 Markdown 表格转义；加固 [rizin_write.py](reverselab_mcp/tools/rizin_write.py) 目录覆盖拒绝与超时/偏移守卫；优化 [reverselab_core/adapters/go.py](reverselab_core/adapters/go.py) Go 1.27 运行时符号过滤（`runtime/`、`_.`、`crypto/internal/`、`crypto/fips140`）并消除 [apk.py](reverselab_core/adapters/apk.py) 冗余 `str()` 类型警告（commit `128060a`）

## [3.4.1] - 2026-12-24

安全加固与精度修复补丁版本：增强 PyInstaller 防解压炸弹与签名样本解析、扩展加密求解与回放脚手架（`AES-GCM` / `ChaCha20` / `SHA-384`）及 ELF/DLL 内存雕刻，修复 Go `buildinfo`/`pclntab`/WASM 检测、跨后端十六进制地址 Diff、Ghidra 函数精确匹配、紧凑 AOB 匹配、Sigma YAML 数字字符串引号、Patch 报告转义与 Autopilot 清单安全边界，并将 PE 延迟加载导入表同步传播至 IOC 与零依赖初筛回退。

### Added & Fixed — Unpack/Crypto Intake, Payload Carving & Replay Parity

- `feat(core,mcp)`：为 [reverselab_core/adapters/python_bundle.py](reverselab_core/adapters/python_bundle.py) 新增 32 MiB 有界 PYZ zlib 解压炸弹防护（`_MAX_PYZ_DECOMPRESSED_BYTES`）与带签名校验的 88B v2.1+ / 24B v2.0 PyInstaller cookie 回退（兼容 >=64B 尾部 Authenticode 签名）；为 [reverselab_mcp/tools/unpack_intake/_solver.py](reverselab_mcp/tools/unpack_intake/_solver.py) 新增 `AES-GCM`/`AES-GCM-tag`、`ChaCha20` 与 `sha384`/`hmac-sha384` 求解，并跳过对 `<128B` 摘要输出的无意义 `carve_payloads_from_dump()`（commit `f2008ce`）
- `feat(mcp)`：为 [reverselab_mcp/tools/unpack_intake/_carve.py](reverselab_mcp/tools/unpack_intake/_carve.py) 收紧 PE `section_count <= 96`、补充 `.dll` 后缀识别（`is_dll`）并新增 ELF 内存雕刻（`.elf`）及零依赖 `inspect_elf()` 初筛；将 [reverselab_mcp/tools/unpack_intake/_replay.py](reverselab_mcp/tools/unpack_intake/_replay.py) 与求解器对齐（`AES-GCM`、`ChaCha20`、`sha384`/`sha512`、`hmac-md5`/`384`/`512`）；修复 [reverselab_mcp/tools/_ioc_engine.py](reverselab_mcp/tools/_ioc_engine.py) `wss://`/`ftp://` URL 提取、`libname=None` 字面量 `"None"` 问题并合并 PE `delay_imports`（commit `7a10159`）

### Fixed — Go/Diff Core, Ghidra/Evidence/Autopilot Safety, AOB & Sigma/Report Hardening

- `fix(mcp)`：为 [reverselab_mcp/tools/ghidra_summary.py](reverselab_mcp/tools/ghidra_summary.py) 增加 128 MiB 文件大小上限与 `JSONDecodeError -> ToolError` 保护，调整 `ghidra_summary_function_detail()` 优先精确函数名匹配并兼容 `decompile`/`decompile_preview` 字符串字段截断；为 [reverselab_mcp/tools/mutations.py](reverselab_mcp/tools/mutations.py) 支持紧凑偶数长度 AOB 模式（如 `"488B??90"`）与 `max_matches` 布尔守卫；为 [reverselab_mcp/tools/patch_reports.py](reverselab_mcp/tools/patch_reports.py) 增加 Markdown 表格单元格转义；为 [reverselab_mcp/tools/_sigma_rules.py](reverselab_mcp/tools/_sigma_rules.py) 对形如数字的字符串（如 `"0123"`、`"0x10"`、`"1.5"`）强制 YAML 引号包裹（commit `b0f2882`）
- `fix(core,mcp)`：增强 [reverselab_core/adapters/go.py](reverselab_core/adapters/go.py) 多命中抗诱饵 `parse_go_buildinfo()`、`pclntab` `pad == 0` 与头部越界校验、WebAssembly 容器识别（`format="wasm"`、`arch="wasm32"`）及 Go 汇编辅助函数/`math/` 运行时过滤；为 [reverselab_core/summary_diff.py](reverselab_core/summary_diff.py) 增加跨后端十六进制地址归一化（IDA `"0x401000"` == Ghidra `"00401000"`）、`removed_strings` 补丁相关性评分及布尔参数守卫；为 [reverselab_mcp/evidence_ledger.py](reverselab_mcp/evidence_ledger.py) 增加 128 MiB summary 上限；为 [reverselab_mcp/tools/_triage_format.py](reverselab_mcp/tools/_triage_format.py) 合并去重 PE `delay_imports`（标记 `delay_load=True`）；为 [reverselab_mcp/tools/workflow/_autopilot.py](reverselab_mcp/tools/workflow/_autopilot.py) 增加 32 MiB 清单上限、`JSONDecodeError -> ToolError`、布尔 `max_actions` 守卫、微秒时间戳与报告原子写入（commit `39687e2`）

## [3.4.0] - 2026-12-24

零依赖原生二进制适配器能力跃升版本：新增 Android `.xapk` 分包聚合解析与混淆 AXML 资源 ID 回退、PE 延迟加载导入表与 `NB10` PDB、Mach-O `CodeDirectory` 签名姿态与 upward/lazy dylib、无节表 ELF `PT_DYNAMIC` 回退，并将全部新信号接入自治逆向闭环 `re_loop`。

### Added — XAPK Split Bundles, AXML Resilience, PE Delay-Load, Mach-O CodeDirectory & Sectionless ELF

- `feat(core)`：为 [reverselab_core/adapters/apk.py](reverselab_core/adapters/apk.py) 实现有界 `.xapk` 分包（`manifest.json` + `base.apk` + ABI split APKs）聚合解析（`format="xapk"`、`split_apks`），同步扩展 [reverselab_core/plugins.py](reverselab_core/plugins.py) 无后缀分包魔数自动识别与 [reverselab_mcp/tools/native_formats.py](reverselab_mcp/tools/native_formats.py) `triage_apk()` 协议封装（commit `7c8193e`）
- `feat(core)`：为 [reverselab_core/adapters/_axml.py](reverselab_core/adapters/_axml.py) 新增 `RES_XML_RESOURCE_MAP_TYPE`（`0x0180`）标准资源 ID 属性名回退（抵御 AndResGuard 等属性名混淆）及纯文本 Manifest 安全属性解析补齐
- `feat(core)`：为 [reverselab_core/adapters/pe/tables.py](reverselab_core/adapters/pe/tables.py) 与 [reverselab_core/adapters/pe/inspector.py](reverselab_core/adapters/pe/inspector.py) 新增 `DataDirectory[13]` 延迟加载导入表解析（`delay_imports` / `delay_import_count`，兼容 RVA 与遗留 VA 描述符，不影响标准 `imphash`，同步合并可疑 API / 反调试标记）及遗留 `NB10` CodeView PDB 路径提取（已在真实 Windows System32 `notepad.exe`/`cmd.exe`/`reg.exe` 实测，commit `f80eaab`）
- `feat(core)`：为 [reverselab_core/adapters/macho.py](reverselab_core/adapters/macho.py) 新增 `CSMAGIC_CODEDIRECTORY`（`0xFADE0C02`）签名标识/标志（`signing_id` / `adhoc_signed` / `hardened_runtime` / `linker_signed`）、DER Entitlements 检测（`0xFADE7172`）与 `LC_LOAD_UPWARD_DYLIB`/`LC_LAZY_LOAD_DYLIB` 解析（已在真实 Go `darwin/arm64` 二进制实测）
- `feat(core)`：为 [reverselab_core/adapters/elf.py](reverselab_core/adapters/elf.py) 新增无节表（`e_shnum == 0`）场景下的 `PT_DYNAMIC` + `DT_STRTAB`/`DT_STRSZ` 程序头回退，保留完整 `FULL RELRO`/`PIE`/`needed_libs`/`runpath` 检测
- `feat(re_loop,docs)`：在 [reverselab_core/re_loop/_signals.py](reverselab_core/re_loop/_signals.py) 集成 XAPK 分包数、Mach-O CodeDirectory 签名姿态与 PE 延迟加载导入信号；在 [docs/reverselab-bench.md](docs/reverselab-bench.md) 记录修复后 2 题独立盲测子代理复测结果（**2/2 (100.0%)**、均分 **1.0000**、0 幻觉违规，commit `2fba4d4`）

## [3.3.2] - 2026-12-24

基于真实多平台编译器（`go 1.27.4`、`rustc`、`tshark 5.0.1`）与真实大型主机二进制（`uv` / `rg` / `ruff` / `fd` / `cargo` / `rustc` / `gh`）压力测试驱动的补丁版本：消除 ELF/PE/WASM DWARF 调试节高熵误报、修复 >2 MiB 原生二进制工具链规划盲区与 Rust 自定义 `CARGO_HOME`/`panic_unwind` 判定、补齐 PCAP IPv6 扩展头解析、固件已知分区覆盖与 Electron 压缩布尔识别，并修复 CLI `diff` 崩溃与 KB 路径/信号路由缺陷。

### Fixed — Real-World Binary Adapters & Planner Accuracy

- `fix(core)`：修复 [reverselab_core/adapters/elf.py](reverselab_core/adapters/elf.py)、[reverselab_core/adapters/pe/inspector.py](reverselab_core/adapters/pe/inspector.py) 与 [reverselab_core/adapters/wasm.py](reverselab_core/adapters/wasm.py) 将高熵 DWARF 调试节（`.debug_*` / `.zdebug_*`）误列入 `high_entropy_sections` 并误报加壳告警的问题（`sections[]` 仍保留精确熵值）
- `fix(core)`：为 [reverselab_core/adapters/pe/](reverselab_core/adapters/pe/address.py) 补齐 COFF 字符串表长节名解析（`/N` → `.debug_info` / `.eh_frame` 等），并在 [reverselab_core/re_loop/_signals.py](reverselab_core/re_loop/_signals.py) 中为含 `go` 运行时特征的 WebAssembly 模块路由 `go-binary` 知识库条目
- `fix(core)`：在 [reverselab_core/_binary.py](reverselab_core/_binary.py) 新增有界流式扫描 `probe_toolchain_markers()`（head/tail 快速路径 + 4 MiB 分块与 256B 重叠，上限 64 MiB）并接入 [reverselab_core/re_loop/_planner.py](reverselab_core/re_loop/_planner.py)，修复 >2 MiB 真实 Rust/Go 二进制的规划盲区（`uv`/`rg`/`ruff`/`fd`/`cargo`/`rustc`/`gh` **7/7** 命中，耗时 18–213ms）
- `fix(core)`：扩展 [reverselab_core/adapters/rust.py](reverselab_core/adapters/rust.py) `_CARGO_REGISTRY_RE` 与 `_CARGO_GIT_RE` 以兼容自定义 `CARGO_HOME` 目录（如 `cargo-home`），并将 `panic_unwind` 纳入 `strip_posture` 判定（区分 `panic_unwind` 与 `panic_abort` 构建）
- `fix(core)`：在 [reverselab_core/adapters/_pcap_protocols.py](reverselab_core/adapters/_pcap_protocols.py) 中实现 IPv6 扩展头遍历（Hop-by-Hop `0`、Routing `43`、DestOpts `60`、AH `51`、Fragment `44` 非首片短路）与 `payload_len` 切片（已与真实 `tshark 5.0.1` 对比校验）
- `fix(core)`：将 [reverselab_core/adapters/firmware.py](reverselab_core/adapters/firmware.py) 的高熵未解释区块判定升级为跨度感知（覆盖已知 `bytes_used` 的 SquashFS / uImage 分区，仅告警分区外真实高熵未知块）；修复 [reverselab_core/adapters/electron.py](reverselab_core/adapters/electron.py) 未识别压缩布尔 `!0`/`!1` 及 `"node_modules" in rel` 子串误跳的问题

### Fixed — CLI, KB Routing & Documentation

- `fix(cli)`：修复 [reverselab_core/cli/_commands.py](reverselab_core/cli/_commands.py) `open-reverselab diff` 人类可读输出读取不存在键 `score` 导致的 `KeyError`（改为 `relevance_score`），并为 `inspect` 人类摘要补充 Go/Rust/WASM/PCAP/Firmware/Electron 关键字段
- `fix(kb)`：让 [reverselab_core/boards.py](reverselab_core/boards.py) `resolve_kb_board_dirs(None)` 在仓库内优先使用真实 `kb/` 目录；让 [reverselab_core/kb_search.py](reverselab_core/kb_search.py) 在回落 `_bundled_kb/` 时投影规范相对路径 `kb/<board>/techniques/...` 而非不存在的物理文件；补齐 5 篇高频技术文档 frontmatter `signals` 并同步 `_bundled_kb/`（`PCAP 流量分析`、`CRC32 哈希`、`WebAssembly wasm`、`绕过 SSL 证书校验`、`so 逆向 JNI_OnLoad 动态注册` 均提升至 Top-1）
- `docs(arch)`：在 [docs/architecture.md](docs/architecture.md) 记录 `mcp>=1.2.0,<2` 兼容性锁定依据（`mcp 2.4.1` 移除 `fastmcp` 与 `ToolManager`，升级需协同迁移 `registry.py`、`input_guard.py` 与 `ExaPoolMCP`）

## [3.3.1] - 2026-12-24

真实宿主机多引擎端到端联调与 `ReverseLab-Bench v1` 盲测外部 AI Agent 评估驱动的补丁版本：修复无 Cargo 依赖 `rustc 1.100.1` PE 识别、`rva_to_file_offset()` 字典兼容、`.pyc` 复数/`TYPE_NULL`/PyInstaller 误判，为 `unpack_intake` 新增原生 JSONL Frida 轨迹解析，补充 Ghidra JDK 版本不兼容告警，并修正 `apk-reverse` SSL Pinning 检索路由。

### Added & Fixed — Real-Host E2E & Blind Agent Evaluation Improvements

- `fix(core)`：补齐 [reverselab_core/_binary.py](reverselab_core/_binary.py) `RUST_QUICK_MARKERS` 标准库特征（`fatal runtime error:`、`/rustc/`、`\\rustc\\` 等），修复零 Cargo 依赖的真实 `rustc 1.100.1` PE 二进制未被 `re_loop` 路由至 `rust` 适配器的问题；让 [reverselab_core/adapters/pe/address.py](reverselab_core/adapters/pe/address.py) `rva_to_file_offset()` 同时兼容 `pe_info()`（`size_of_raw_data`/`pointer_to_raw_data`）与 `inspect_pe()`（`raw_size`/`raw_offset`）节表字典（commit `7046465`）
- `feat(mcp)`：为 [reverselab_mcp/tools/unpack_intake/](reverselab_mcp/tools/unpack_intake/_common.py) 增加行分隔 JSONL（`.jsonl`/`.ndjson`）与扁平 Frida 事件字段（`algorithm_hint`、`key_hex`、`iv_hex`、`input_hex`/`plaintext_hex`、`output_hex`/`ciphertext_hex`/`digest_hex`）直接解析支持（保留畸形行 fail-closed）
- `feat(mcp)`：为 [reverselab_mcp/tools/ghidra_headless.py](reverselab_mcp/tools/ghidra_headless.py) 与 [reverselab_mcp/tools/static_analysis.py](reverselab_mcp/tools/static_analysis.py) 增加 `application.java.min` 解析、`static_backend_status()["ghidra"]["java_min"]` 提示与非交互 `LaunchSupport` JDK 版本不兼容的可操作诊断信息
- `fix(kb,bench)`：为 `kb/apk-reverse/techniques/05-network/03-tls-pinning-unpinning.md` 补齐 `SSL pinning` / `Frida SSL pinning` 检索信号并同步 `_bundled_kb/` 索引；在 [docs/reverselab-bench.md](docs/reverselab-bench.md) 记录盲测外部 AI Agent 基线成绩（`17/18 (94.4%)`、均分 `0.9815`、100% 证据落地与 0 幻觉违规）
- `feat(scripts)`：在 [scripts/misc/verify_engines.py](scripts/misc/verify_engines.py)（新增 `host_java_major`、`java_compatible` 与 `[WARN]` 输出）和 [scripts/misc/env_snapshot.py](scripts/misc/env_snapshot.py) 中直接提示 Ghidra `application.java.min` 与宿主机 JDK 版本不兼容告警
- `fix(core)`：修复 [reverselab_core/adapters/_safe_marshal.py](reverselab_core/adapters/_safe_marshal.py) 缺少复数字节码标记（`'x'`/`'y'`）与混淆 `TYPE_NULL`（`'0'`）/`None`（`'N'`）导致含 `{None: ...}` 字典或复数字面量的 `.pyc` 提前截断失步的缺陷；修复 [reverselab_core/adapters/python_bundle.py](reverselab_core/adapters/python_bundle.py) 将字节常量含 PyInstaller cookie 的合法独立 `.pyc` 误判为损坏 `pyinstaller` 包的问题（全量扫描仓库 162 个真实 Python 3.13 `.pyc` 由 4 项误报清零至 **0**）

## [3.3.0] - 2026-12-24

零依赖 WASM/PCAP 适配器扩充（共 11 个内置引擎）、18 题 `ReverseLab-Bench` 基准、136 个 MCP 工具 `@_tool(effects=, profiles=)` 单一事实来源重构、独立 `.dex` 初筛、`open-reverselab kb` 零克隆检索子命令、架构导览 [docs/architecture.md](docs/architecture.md)、全仓边界/安全性集中加固及本机 NTFS Junction / Windows CP936 环境快照修复版本。

### Fixed — Host NTFS Junction Path Preservation & Windows `env_snapshot` Decoding

- `fix(toolchain,scripts)`：修复 [reverselab_core/toolchain/_registry.py](reverselab_core/toolchain/_registry.py) `resolve_registry_path()` 对仓库内相对路径调用 `.resolve()` 穿透 NTFS Junction（导致 `tools/bin/*.bat` 的 `%~dp0` 指向仓库外失效）的缺陷；同步加固 [scripts/misc/ai_toolcheck.py](scripts/misc/ai_toolcheck.py) `sanitize_text()` 词法相对路径脱敏，避免泄露 Junction 目标盘符路径
- `fix(scripts)`：修复 [scripts/misc/env_snapshot.py](scripts/misc/env_snapshot.py) 在中文 Windows CP936 下强制 UTF-8 解码导致 `apktool` 等工具输出乱码的缺陷（新增 `_decode_output()` 按 UTF-8 → locale 编码 → replace 回退），并补充 `JAVA_HOME/bin/java` 探测回退（恢复本机 `java`/`jadx`/`apktool` 探测与 `ai_toolcheck --board misc` 全绿）

### Added & Refactored — Zero-Dep WASM & PCAP Adapters + `.NET` PE Parser Deduplication

- `feat(core,mcp)`：新增零重依赖纯 Python WebAssembly 解析引擎 [reverselab_core/adapters/wasm.py](reverselab_core/adapters/wasm.py) 与 PCAP/PCAPNG 流量解析引擎 [reverselab_core/adapters/pcap.py](reverselab_core/adapters/pcap.py)（支持经典 PCAP LE/BE、PCAPNG SHB/IDB/EPB/SPB、Ethernet/VLAN/Loopback/Raw IP/SLL/SLL2、IPv4/IPv6、TCP/UDP HTTP 请求响应、DNS 查询与 TLS ClientHello SNI，默认脱敏 `Authorization` 凭据），内置零依赖适配器扩充为 **11 个**，接入 `reverselab_core/plugins.py` 自动识别、`reverselab_core/re_loop/` KB 信号路由，并为 MCP `wasm_info` / `pcap_summary` / `pcap_extract_http` 增加缺外部工具（WABT / Wireshark）时的零依赖自动回退（保留显式非法环境变量覆写的 fail-closed `missing_engine`）
- `refactor(core,mcp)`：抽离 `reverselab_core.adapters.pe.pe_info_bytes()` 与 `inspect_dotnet_metadata_bytes()`（复用 `_parse_clr_streams()`），移除 `reverselab_mcp/tools/dotnet.py` 中遗留的第三份手写 PE/RVA/CLI 解析器，全面收敛至单一规范实现

### Added & Docs — 18-Task `ReverseLab-Bench`, Fast Gate Mode & Architecture Guide

- `feat(bench)`：将 `ReverseLab-Bench` v1 从 15 题扩充至 **18 题**（17 个确定性合成样本，全部使用 RFC 2606 `.invalid` / RFC 5737 测试地址），新增 `pe_rich_iat_tls_overlay`、`wasm_sections_imports_exports`、`pcapng_http_dns_tls_sni` 三题，并将 `_inspect_pe_dotnet_minimal()` 收敛至 `reverselab_core.adapters.pe`（`full_reverselab` **18/18**、平均工具面缩减 **63.5%**）
- `feat(ci,dev)`：为 [scripts/misc/prepush_check.py](scripts/misc/prepush_check.py) 新增 `--fast` 快速开发模式（运行 `pytest -m "not slow"`，保留全部静态审计 / ruff / pyrefly / `mcp metadata` 检查并跳过 live MCP 套与 VitePress 构建）
- `docs(arch)`：新增 [docs/architecture.md](docs/architecture.md) 架构导览，并同步更新 [docs/reverselab-bench.md](docs/reverselab-bench.md)、`README.md`、`README.zh.md` 与 `scripts/misc/README.md`

### Refactored — MCP 136-Tool Single Source of Truth (`@_tool(effects=, profiles=)`)

- `refactor(mcp)`：将全部 136 个 MCP 工具的 `effects=` 与 `profiles=` 内联迁移至各自 46 个工具文件中的 `@_tool(...)` 装饰器处（单一事实来源）；[reverselab_mcp/effects.py](reverselab_mcp/effects.py) 与 [reverselab_mcp/profiles.py](reverselab_mcp/profiles.py) 移除约 500 行手工集中字典，改为经 `load_inline_effects()` / `load_inline_profiles()` 从 AST 机械汇总导出，并在 [tests/mcp_server/test_mcp_tool_effects.py](tests/mcp_server/test_mcp_tool_effects.py) 新增 AST 全覆盖与运行期一致回归门禁

### Hardened — Canonical Adapter Imports & 11-Adapter Adversarial Suite

- `refactor(core,mcp)`：将 `native_formats.py`、`rea_bridge.py`、`triage.py`、`scripts/electron/inspect_electron.py` 与 `scripts/general/go_inspect.py` 的内部导入统一收敛至规范入口 `reverselab_core.adapters`（保留 `reverselab_core/*_inspect.py` 兼容垫片与原有 JSON `engine` 字符串）
- `fix(core)`：修复 [reverselab_core/adapters/electron.py](reverselab_core/adapters/electron.py) `AsarArchive.load()` 在 ASAR 头部为合法非对象 JSON（如 `[]`）时抛出未捕获 `AttributeError` 的缺陷，收紧为 `ValueError`
- `test(core)`：新增全 11 个零依赖适配器对抗性畸形输入回归套 [tests/core/test_adapters_adversarial.py](tests/core/test_adapters_adversarial.py)（覆盖空/截断/越界魔数、WASM LEB128 溢出、PCAP/PCAPNG 非法块长与 DNS 指针环、PE/CLR 越界与虚尾 RVA、ELF/Mach-O/APK 无限循环防卫、深嵌套 `.pyc` 防递归爆栈、ASAR 与 Go 异常载荷）

### Added — Zero-Clone `kb` CLI Subcommand & Walkthrough Chain F

- `feat(cli)`：为 `open-reverselab` 新增零克隆 `kb` 子命令（`--list-boards`、`--board`、`--limit`、`--root`、`--json`），支持跨 5 大板块检索并在无本地 `kb/` 目录时自动回落至内置 `_bundled_kb/` 索引
- `feat(demo)`：清理 [scripts/misc/demo_walkthrough.py](scripts/misc/demo_walkthrough.py) 中的重复 `sys.path` 代码，并新增第 7 条端到端链路 `autonomous_re_loop_and_fallbacks`（演示 `re_autopilot_run` 处理 WASM/PCAPNG、Evidence Ledger `exports` 分面切片，以及缺外部引擎时的零依赖回退）

### Added — Standalone Android DEX Triage & Modular Core/MCP Helpers

- `feat(core,mcp)`：为 `apk` 适配器新增独立 `.dex` 静态分析支持（`inspect_dex()` / `inspect_dex_bytes()`、`dex\n` 魔数自动识别、`triage_apk` 动态 `format="dex"` 与 `re_loop` 的 `dex-java` / `crypto` 信号路由），并抽离 [reverselab_core/adapters/_axml.py](reverselab_core/adapters/_axml.py) 二进制 XML 解析器
- `refactor(core,mcp)`：将 `reverselab_mcp/cli_smoke.py` 22 个顶层工具导入改为全按需延迟导入；拆分 `reverselab_core/_case_report.py`、`_procmon_presets.py`、`_ghidra_scoring.py`、`_sigma_rules.py`、`_yara_rules.py` 与 `_win_job.py`，解除工具模块间的静态配置交叉导入
- `fix(mcp)`：修复 `sigma_stub` 的 `_rule_for_image()` 与 `_rule_for_process()` 未按 Windows basename 过滤通用 DLL / 自身完整路径及重复条目的缺陷，并补充回归测试

### Fixed & Hardened — Cross-Backend Summary Diff, Safe Marshal & Adapter Resilience

- `fix(core)`：修复 [reverselab_core/summary_diff.py](reverselab_core/summary_diff.py) 与真实 IDA v1 / Ghidra v2 导出 schema 的 4 处字段错配（支持 `body_size`、合并 `import_refs` 调用变更、正确提取字典形态 `decompile.preview` 消除跨后端误报、识别 `namespace`/`libname` 导入前缀）
- `fix(core)`：抽离 [reverselab_core/adapters/_safe_marshal.py](reverselab_core/adapters/_safe_marshal.py) 并修复畸形 `.pyc` 含不可哈希 dict key 或非序列 `co_names`/`co_consts` 时的 `TypeError` 崩溃；修复 `elf.py` 畸形 `SHT_DYNAMIC` `sh_entsize` 导致的 `struct.error`；为 `go.py` 补充 Mach-O / Universal Fat 架构识别与有界 `pclntab` 提取；抽离 [reverselab_core/adapters/_pcap_protocols.py](reverselab_core/adapters/_pcap_protocols.py)
- `refactor(mcp)`：抽离 `_ioc_engine.py` 与 `_api_presets.py` 解除跨工具导入，并修复 IOC 提取中 URL 内 IPv4/IPv6 字面量污染 `domains` 与重复 `(source_type, source_ref)` 溯源项的缺陷

### Hardened — Solver/Carver/Rizin Safety, Analysis Notes & Zero Path-Join Exceptions

- `fix(core,mcp)`：修复 [reverselab_mcp/tools/mcp_update.py](reverselab_mcp/tools/mcp_update.py) `_parse_latest_tag()` 字典序版本比较与 `uvx --from` 解析；为 [reverselab_core/adapters/pe/tables.py](reverselab_core/adapters/pe/tables.py) 导出表补齐 forwarded export 检测与纯序数导出支持；抽离 [reverselab_mcp/tools/_triage_format.py](reverselab_mcp/tools/_triage_format.py)
- `fix(mcp)`：修复 [reverselab_mcp/tools/analysis_notes.py](reverselab_mcp/tools/analysis_notes.py) 全数字十六进制地址被按十进制误解析及 `max_imports`/`max_strings` 上限未生效的缺陷；加固 [reverselab_mcp/tools/patch_reports.py](reverselab_mcp/tools/patch_reports.py) 偏移解析；抽离 [reverselab_mcp/tools/_crypto_unpack_templates.py](reverselab_mcp/tools/_crypto_unpack_templates.py) 并清零 [tests/mcp_server/test_mcp_path_join_boundaries.py](tests/mcp_server/test_mcp_path_join_boundaries.py) 的路径拼接豁免表
- `fix(mcp)`：为 `unpack_intake` 补齐零依赖重复密钥 XOR、`AES-CTR`、2-key `3DES`（修复 `adjust_key_parity` 返回值丢弃）与 `algorithm_hint` 候选优先级调度；过滤 `_parser.py`/`_replay.py` 非法截断 hex 与空角色项；收紧 `_carve.py` DEX 魔数校验并自动执行零依赖 `inspect_dex` 初筛；为 [reverselab_mcp/tools/rizin_write.py](reverselab_mcp/tools/rizin_write.py) 增加原子临时副本回滚与 `arch`/`cpu`/`syntax`/`bits` 参数注入防护

### Hardened — Core Unknowns Normalization, ZIP-Bomb Bounds, Atomic Patching & Web CTF CRLF

- `fix(mcp)`：修复 [reverselab_mcp/tools/web_ctf/_ctf.py](reverselab_mcp/tools/web_ctf/_ctf.py) Windows 文本模式写入 raw HTTP request 产生 `\r\r\n` 双回车与保留设备名冲突缺陷；为 `http_probe`、`run_sqlmap_request` 与 `run_ctf_tool` 补齐超时/目录校验及 `HTTPError` 指纹字段保留；将 `mutations.patch_bytes` 与 `workflow` 报告/manifest 升级为原子临时副本落盘并修正 `Detection Drafts` 跳过项误报为 `error`；修复 [reverselab_mcp/tools/case_ledger.py](reverselab_mcp/tools/case_ledger.py) 导出报告在 `.resolve()` 前检查符号链接/联接点并支持独立 `DATA_ROOT`
- `fix(core)`：修复 [reverselab_core/adapters/wasm.py](reverselab_core/adapters/wasm.py) 与 [reverselab_core/adapters/pcap.py](reverselab_core/adapters/pcap.py) 的 `unknowns` 字段名（`"reason" → "detail"`）并在 [reverselab_core/case_ledger.py](reverselab_core/case_ledger.py) 增加 `"reason"` 兜底与 Windows 保留设备名拒绝，彻底消除自治闭环静默丢弃 WASM/PCAP 未知项的问题；为 `macho.py`/`apk.py` 增加防欺骗解压流界定读、严格 DEX 魔数校验与 Universal Fat 部分切片容错恢复；强化 `re_loop` 多切片信号聚合与失败态防误判 `DONE`，以及 `open-reverselab` CLI 异常输入的 exit code `2` 收口

### Hardened — Android/Frida & Evidence Ledger Guards, x64dbg `function_limit=0`, Procmon/Dotnet & ExaPool

- `fix(mcp)`：加固 `android_mumu` 链条（`android_frida_processes` 在拼接宿主 Python 代码前拦截非整数/bool `limit`、`android_frida_status` 改用 `grep '[f]rida-server'` 避免自匹配、`android_pull_package_apk` 与 `android_pull_file` 净化远端文件名与后缀并去重 split APK、补齐 `package_name` 合法性校验与 `_snapshot_package_subdirs` 单次探测）；修复 [reverselab_mcp/evidence_ledger.py](reverselab_mcp/evidence_ledger.py) `list_evidence(limit=0)`、损坏/非对象记录跳过、bool 参数校验与 `filter_query` 的 `default=str` 序列化
- `fix(mcp)`：修复 [reverselab_mcp/tools/debug_scripts.py](reverselab_mcp/tools/debug_scripts.py) `function_limit=0` 反成不限量倾倒全部函数的缺陷，补齐 `address`/`entry` 兼容回退与 `api_names` 命令注入防护；加固 `dotnet_decompile_type`、`toolbox`（Procmon 符号链接/目录/超时校验）与 `python_re_tools`（优先 `importlib.metadata.version` 并过滤非字符串 `.version`）；为 [ExaPoolMCP](tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py) 补齐重复 key 去重、bool 参数校验与非字典上游结果容错

### Hardened — Cross-Schema Ghidra Summary, Toolchain Version Sorting & Proxy/MITM/CVE Pipelines

- `fix(mcp)`：修复 [reverselab_mcp/tools/ghidra_summary.py](reverselab_mcp/tools/ghidra_summary.py) 与 `_ghidra_scoring.py` 跨 IDA/Ghidra 摘要字段兼容（`counts.*` 总数回退、`entry`/`address`、`body_size`/`size`、`namespace`/`libname`/`library` 与缺省字符串长度计算）；在 `triage_macho` 聚合 Universal Fat 全切片 `dangerous_entitlements`，并为 `pcap_summary` / `pcap_extract_http` / `wasm_info` / `diff_static_summaries` / `audit` 补齐 `bool`/范围与控制字符防护
- `fix(core,tools,ctf)`：在 [reverselab_core/toolchain/](reverselab_core/toolchain/_common.py) 为 Ghidra / Cutter / Rizin / IDA 发现与等时间戳注册表通配解析引入自然版本号排序（修复 `v9 > v10` 字典序错选）并容错损坏/非对象 `ai-tool-registry.json`；加固 [tools/proxy_pool/](tools/proxy_pool/_pool_models.py) 显式端口边界/控制字符校验与 API/状态文件畸形条目容错、[tools/mitmproxy_capture/](tools/mitmproxy_capture/_mitm_http.py) 裸 IPv6 括号化与负 `max_body` 截断、以及 `cve_graph.py` / `cve_chain_planner.py` 字符串引用兼容与 Mermaid 标签转义

### Hardened — URL/Path Safety, Atomic Script Writes & MCP Tool Input Guards

- `fix(core,mcp,scripts)`：加固 [reverselab_core/http_safety.py](reverselab_core/http_safety.py) 控制字符与非法端口校验（含 `SafeRedirectHandler` 跳转前原始 URL 校验）；在 [reverselab_mcp/paths.py](reverselab_mcp/paths.py) `ensure_child_path()` 拒绝 NUL 字节、冒号（盘符/ADS）与 Windows 保留设备名；为 `ai_finding.py` / `ai_tool.py` / `new_task.py` / `triage_target.py` / `repair_dex_header.py` 补齐原子落盘、负 `--limit` 截断、HTTP 4xx/5xx 指纹头保留、空目标与保留名/预检防护以及严格 `dex\nNNN\x00` 魔数校验
- `fix(mcp,scripts)`：为 `kb_read_file` / `kb_catalog` / `sample_crud` / `workspace_crud` / `static_headless_analyze` / `ghidra_headless_analyze` / `ida_headless_analyze` 补齐 `bool`/NUL 字节/损坏索引项防护与异常包装，统一 `ida_headless_analyze` 大小写无关 `summary_sha256`/`target_sha256` 校验与唯一临时文件清理；加固 `ai_context.py` 负 `limit` 切片与非字符串渲染、以及 `switch_mcp_profile.py` 原子更新 `.mcp.json` 与非对象 JSON 容错

### Hardened — Zero-Dep PE Fallbacks, Workspace Env Normalization & Proxy/CTF Resilience

- `fix(mcp)`：修复 [reverselab_mcp/tools/triage.py](reverselab_mcp/tools/triage.py) `_probe_optional()` 仅捕获 `FileNotFoundError` 却未捕获 `check_tool()` 所抛 `ToolError` 导致缺少 `diec` 时崩溃而非回退 `inspect_pe_core` 的缺陷；为 `procmon_filters.py` 与 `crypto_unpack.py` 补齐缺 `rz-bin` 时的零依赖 `inspect_pe_core` 回退，修复 `max_path_hints=0` 越界切片与 `focus_limit=0` 强制为 1、`crypto_unpack._x64dbg_script` 的 `address` 字段回退、`_yara_rules._collect_imports` `libname=None` 兜底，并将 `yara_stub`/`sigma_stub`/`ioc_extract` 的 `JSONDecodeError` 包装为 `ToolError` 及补齐多模块 `bool` 参数防护
- `fix(core,mcp,proxy,ctf)`：在 [reverselab_core/workspace.py](reverselab_core/workspace.py) 与 [reverselab_mcp/config.py](reverselab_mcp/config.py) 对 `REVERSELAB_ROOT` 执行 `.strip()` 与 `.expanduser()` 并修正 `REVERSE_ROOT_OVERRIDDEN = bool(_env_root)`；在 [reverselab_mcp/error_projection.py](reverselab_mcp/error_projection.py) 将保留设备名错误归类为 `invalid_input`；加固 `tools/proxy_pool/{test_proxy,merge_sources}.py`、`tools/proxy-pipeline/pipeline.py` 与 `scripts/ctf-website/{ctf_ai_next,ctf_loop_status}.py` 的端口/超时/控制字符校验、畸形配置容错、原子落盘与 ASCII `->` 输出

### Hardened — Toolcheck/First-Run/KB-Sync, Firmware/Rust Adapters & MCP Runtime/Audit Gates

- `fix(core,scripts)`：加固 [scripts/misc/ai_toolcheck.py](scripts/misc/ai_toolcheck.py)（修复 `one_line(limit<=3)`、`timeout_ms` 拒绝 `0`/`bool`、GUI 跳过条目补齐完整元数据键、Markdown 表格换行折叠与原子落盘）、[scripts/misc/first_run_check.py](scripts/misc/first_run_check.py)（非对象 `.mcp.json`/非法 `command`/`args` 容错与原子落盘）、[reverselab_core/kb_index_sync.py](reverselab_core/kb_index_sync.py)（标量 frontmatter `signals`/`keywords` 不再按字符拆分并补齐非对象索引校验与原子写）、以及 `shellcode-encrypt.py`（空密钥防 `ZeroDivisionError`、预校验层名避免残留 `_sbox.bin` 与 ASCII `->`）/ `shellcode-patch.py`（`density` 区间与 `NaN`/`bool` 校验）；修复 [reverselab_core/adapters/firmware.py](reverselab_core/adapters/firmware.py) 超过 4 MiB 镜像熵图截断盲区，并为 [reverselab_core/adapters/rust.py](reverselab_core/adapters/rust.py) 补齐 `.cargo`/Windows `\rustc\` 路径提取及 Java `.class` 魔数区分
- `fix(mcp,scripts,cli)`：修复 [reverselab_mcp/utils.py](reverselab_mcp/utils.py) `read_text(max_chars<=0)` 负切片返回全文与 `clip_response(limit<=0)` 负切片泄露缺陷；加固 [reverselab_mcp/input_guard.py](reverselab_mcp/input_guard.py)（非字典参数容错与完整 Pydantic v2 `[type=` 识别）与 [reverselab_mcp/runner.py](reverselab_mcp/runner.py)（空参数、`timeout<=0`/`bool` 与负 `max_output_bytes` 拦截）；修复 `kb_doc_audit.py` 空白链接 `IndexError` 与标量 frontmatter 列表字段校验、`public_release_check.py` POSIX 下 Windows 盘符私有根切分及 `.mcp.json`/`--paths-from` 容错、`lab_healthcheck.py` JSON 根对象检查、`check_doc_counts.py` 原子写、`workspace_audit.py` 负 `limit` 截断，以及 `open-reverselab profile --root` 同进程准确读取目标工作区 profile

### Hardened — CTF Pipeline/Probe Guards, Evasion Detection & Maintenance Scripts

- `fix(ctf,windows)`：修复 [scripts/windows/detect_evasion_indicators.py](scripts/windows/detect_evasion_indicators.py) `MAC_RE` 未匹配 `shellcode-obfuscate.py` 所输出的冒号分隔 MAC、收紧 `IPV4_RE` 八位段（`0..255`）并处理缺失样本退出码 `2`；加固 `http_probe.py`（有限正 `timeout` 与 `[A-Z]+` 方法名拦截 CR/LF 注入）、`ctf_intake.py` 与 `ctf_attack_executor.py`（`urljoin` 前校验控制字符/非法协议与空 host、`CON` 等保留名加 `case-` 前缀、`max_body<0` 防无界读、负 `limit` 截断与全部 JSON 产物原子写）、`ctf_autopilot.py`（畸形 manifest 字段归一化与原子模板写）、`cve_lookup.py`（JSON 对象校验、畸形 NVD/EPSS/KEV 容错与原子写）及 `payment_lost_update_probe.py`（`quota_delta` 排除 `bool` 与参数/URL 校验）
- `fix(scripts)`：修复 [scripts/misc/archive_and_prune.py](scripts/misc/archive_and_prune.py) 传入单文件时静默生成空 ZIP 并误报 `PASS` 的缺陷（强制校验目录并改为原子 ZIP 落盘）；加固 [scripts/ctf-website/fingerprint_cve_pipeline.py](scripts/ctf-website/fingerprint_cve_pipeline.py)（`timeout`/JSON 根对象/非列表 `fingerprints` 与空白项过滤、负 `max_cves` 截断、Markdown 转义与原子写）、`av_deletion_watch.py`（排除 `bool` 计数与畸形基线条目容错）、`seo_audit.py`（非对象 JSON 与非零空失败静默放行防护及原子写）、`setup_unattended_ctf_runner.py`（标量 `allow`/`deny`/`enabledMcpjsonServers` 容错与原子写）及 `verify_engines.py`（环境变量裸命令名支持 `PATH` 解析）

### Hardened — Bench Grader/Manifest/Plugins, KB Search, Junctions & Maintenance Scripts

- `fix(core,scripts)`：修复 [reverselab_core/bench/tasks.py](reverselab_core/bench/tasks.py) 整数真值校验未排除 `bool` 导致 `True == 1` 绕过评分的缺陷，并在 `bench/runner.py` 拒绝非对象 `submissions_payload` 与改用原子写；在 [reverselab_core/manifest.py](reverselab_core/manifest.py) 拒绝空白/NUL 路径与目录形态 manifest，在 [reverselab_core/plugins.py](reverselab_core/plugins.py) 拦截 `bool` 优先级与非序列 `formats`；加固 [scripts/misc/gen_mcp_tool_catalog.py](scripts/misc/gen_mcp_tool_catalog.py)（非对象配置容错、过滤 `bool` JSON-RPC id、校验 server 名防路径穿越与原子写）、`generate_llms_txt.py`（仅剥离尾部 `.md` 后缀与原子写）、`env_snapshot.py`（拒绝超前 5 分钟以上的未来时间戳与空命令）及 `install_git_hooks.py`（原子写 hook）
- `fix(core,scripts)`：修复 [reverselab_core/kb_search.py](reverselab_core/kb_search.py) 标量 `signals`/`files` 按字符拆解误匹配及非数值/`bool`/`NaN` 优先级排序崩溃；加固 [scripts/misc/setup_junctions.py](scripts/misc/setup_junctions.py)（校验清单数组与字典条目、缺键/非字符串字段转 `ValueError` 避免崩溃与原子落盘）、`configure_codex_model_instructions.py`（用 `tomllib` 解析行内 `#` 注释与原子写）、`run_bench.py`（同步 18 题说明、`--grade` 畸形输入返回退出码 `2` 与原子报告落盘）、`add_frontmatter.py`（标量列表字段防护、Windows 路径分隔符归一与原子写）、[scripts/misc/mcp_smoke_check.py](scripts/misc/mcp_smoke_check.py)（`.mcp.json` 与工具非 JSON/非对象返回容错、`bool` 安全校验与原子写）及 `sync_generated_docs.py`（捕获侧边栏生成器异常与缺失产物）

## [3.2.0] - 2026-12-23

零依赖 PE 静态分析引擎、知识库信号闭环、零克隆 wheel 打包收口与 Phase 1–5 渐进式架构重构版本：将 `reverselab_mcp/` 提升为顶层包、抽离 `reverselab_core/adapters/` 并统一双份 PE 解析器、启用 MCP 工具自动发现与统一元数据门面、模块化脚本与独立代理工具、并按 5 大领域重组 1019 条测试套件。

### Added & Fixed — Zero-Dep PE Adapter, KB Signal Closure & Zero-Clone Wheel Packaging

- `feat(core,mcp)`：新增零重依赖纯 Python PE32/PE32+ 静态分析引擎 [reverselab_core/adapters/pe/](reverselab_core/adapters/pe/__init__.py)（保留兼容垫片 [reverselab_core/pe_inspect.py](reverselab_core/pe_inspect.py)；涵盖头与缓解标志、Rich Header、节区香农熵/RWX/壳节识别、IAT/EAT/`imphash`、TLS Callback、RSDS PDB、Authenticode、Overlay、`.NET` CLR `BSJB` 元数据、x64 `syscall` stub 与反调试特征），注册为第 9 个内置适配器 `pe` 替代 `reverselab_core/re_loop/` 中的 `pe_dotnet_lite` 兜底，并为 MCP `triage_pe` 增加缺失 `diec`/`rz-bin` 时的零依赖自动回退（新增 `fallback_used`、`missing_external_tools`、`pe_inspect` 字段）
- `docs(kb)`：补齐 `reverselab_core/re_loop/` 信号路由的 4 篇缺失知识库文档（Python 打包/字节码、Mach-O/iOS IPA、Linux ELF `checksec`/GDB、`.NET` CLR/IL 反编译），同步更新 `kb-index.json`（总计 `204 → 208` 篇）并在 `tests/core/test_re_loop.py` 增加回归门禁验证全部 9 个内置适配器的信号查询在仓库与内置索引中均有命中
- `fix(packaging,cli)`：修复零克隆 wheel 分发断链 —— 根 `pyproject.toml` 显式打包 `reverselab_mcp`（新增 `reverselab_mcp/server.py` 入口，并修正 `reverselab_mcp/__init__.py` 顶层 `parents[1]` 回退路径）、将 `kb-index.json` 自动镜像至 `reverselab_core/_bundled_kb/` 并经 `resolve_kb_board_dirs()` 兜底、为 `open-reverselab mcp` 增加 `--root` 参数与独立 `--list-profiles` 支持、强化 `config._discover_root()` 的 `cwd` 双标记探测（保留 fail-closed 安全边界），并扩展 `.github/workflows/publish-pypi.yml` 隔离 wheel 冒烟测试覆盖 `plugins`、`bench`、`mcp --list-profiles` 与 `auto`

### Refactored — Progressive Architecture, Core/MCP Modularization & Domain Test Suite (Phases 1–5)

- `refactor(packaging,config)`：将 `reverselab_mcp/` 提升为仓库顶层包，新增 [reverselab_core/workspace.py](reverselab_core/workspace.py)（`WorkspacePaths`、`discover_workspace_root`、`is_linked_worktree`），并清理 42 个测试模块中的 `sys.path` 样板代码
- `refactor(core)`：抽离 [reverselab_core/adapters/](reverselab_core/adapters/__init__.py)（9 个内置零重依赖适配器）与 `reverselab_core/_binary.py`，以 `reverselab_core.adapters.pe.address` 统一双份 PE 解析器（`reverselab_mcp/pe.py` 收敛为薄门面），并将 `toolchain/`、`re_loop/`、`cli/`、`bench/` 拆分为职责清晰的子模块，同时保留 `*_inspect.py` 兼容垫片
- `refactor(mcp,cli)`：以 `reverselab_mcp/tools/__init__.py` 的 `pkgutil` 自动发现替代 `reverselab_mcp/server.py` 中的 30 模块手工导入列表；扩展 `@_tool(..., effects=, profiles=)` 并新增统一元数据门面 [reverselab_mcp/contracts/metadata.py](reverselab_mcp/contracts/metadata.py)；拆分超长 MCP 工具模块（`web_ctf/`、`workflow/`、`toolbox/`、`android_mumu/`、`evidence_views.py`）；新增 `open-reverselab profile` CLI 子命令
- `refactor(scripts,tools,core)`：移除 5 个零引用孤立脚本；统一 `reverselab_core/stdio.py`、`reverselab_core/kb_index_sync.py`、`reverselab_core/http_safety.py` 与 `reverselab_core/boards.py` 中的双向板块映射；模块化 `tools/proxy_pool/`、`tools/mitmproxy_capture/` 与 `tools/proxy-pipeline/`
- `refactor(tests,ci)`：按 5 大领域重组测试套件（`tests/core/`、`tests/mcp_server/`、`tests/ctf/`、`tests/kb_and_site/`、`tests/ops_and_release/`；92 个测试模块、1019 条用例），将 5 个超大批次测试文件拆分为聚焦模块，并在 `pytest.ini` 中注册 `slow` / `mcp_live` 标记

## [3.1.0] - 2026-12-23

跨平台零重依赖原生适配器扩展与通用二进制自治逆向闭环版本：新增 Mach-O/IPA、Rust 与固件零依赖引擎、通用二进制自治逆向闭环（`re_autopilot_run` / `open-reverselab auto`）、15 题 `ReverseLab-Bench` 基准与可选 PyPI OIDC Trusted Publishing 工作流。

### Added — Universal Binary Autonomous RE Loop & Cross-Platform Adapters (v3.1)

- `feat(core,mcp,cli)`：新增零重依赖通用二进制自治逆向闭环（[reverselab_core/re_loop/](reverselab_core/re_loop/) `reverselab.re_loop.v1`、CLI `open-reverselab auto <sample>` 与 MCP 工具 `re_autopilot_run`），自动串联容器与多层工具链识别（如 ELF + Rust、APK、Mach-O/IPA、Firmware、Electron、Python、Go、PE/.NET）、信号挖掘、4 板块 KB 攻击网路由、Evidence Ledger 与 Case 证据账本落盘、断点续跑与 Markdown 溯源报告导出（MCP 工具 `135 → 136`，接线节点 `43 → 44`、边 `88 → 93`）
- `feat(core,mcp)`：新增 3 个零重依赖原生格式引擎与对应 MCP 工具（[reverselab_core/macho_inspect.py](reverselab_core/macho_inspect.py) → `triage_macho`、[reverselab_core/rust_inspect.py](reverselab_core/rust_inspect.py) → `inspect_rust_binary`、[reverselab_core/firmware_inspect.py](reverselab_core/firmware_inspect.py) → `inspect_firmware_image`），并同步接入 `reverselab_core/plugins.py` 内置适配器自动探测（内置零依赖适配器 `5 → 8` 个）、`evidence_ledger` 证据账本与 VitePress 交互式工具接线图
- `feat(bench)`：将 `ReverseLab-Bench` v1 从 12 题扩充至 **15 题**，新增 `macho_entitlements_fairplay`、`rust_crate_panic_recovery`、`firmware_uimage_squashfs_entropy` 三道合成基准任务与消融覆盖
- `ci(packaging)`：新增 opt-in PyPI OIDC Trusted Publishing 工作流（[.github/workflows/publish-pypi.yml](.github/workflows/publish-pypi.yml)，默认由 `ENABLE_PYPI_PUBLISH=true` 门控并支持 `workflow_dispatch` 手动发布至 PyPI / TestPyPI）并清理 `AGENTS.md` / `tools/skills/mcp/README.md` 中的历史外部 `rea` 挂载说明

## [3.0.0] - 2026-12-22

里程碑版本 `v3.0.0`：整合跨会话反幻觉调查账本、零重依赖原生格式适配器与补丁差分、`ReverseLab-Bench` v1 离线评测消融框架、`entry_points` 插件体系、`uvx`/PyPI 零克隆 CLI 分发与 VitePress 交互式 MCP 工具接线图。

### Added — Zero-Clone CLI, `entry_points` Plugin Architecture & Interactive MCP Tool Graph

- `feat(core,packaging)`：新增标准 Python `importlib.metadata.entry_points` 插件机制（[reverselab_core/plugins.py](reverselab_core/plugins.py)：`reverselab.adapters` 故障隔离格式适配器发现 + 显式 opt-in 的 `reverselab.mcp_tools` 扩展点）、零克隆统一 CLI 入口（[reverselab_core/cli/](reverselab_core/cli/)：`open-reverselab` / `reverselab`，支持 `inspect` / `diff` / `bench` / `plugins` / `case` / `mcp`）及 [pyproject.toml](pyproject.toml) `uvx`/PyPI 打包元数据与 `mcp` optional extra；同步更新 [ReverseLabToolsMCP/uv.lock](tools/skills/mcp/ReverseLabToolsMCP/uv.lock) 与 [docs/plugins-and-distribution.md](docs/plugins-and-distribution.md)
- `feat(site)`：`gen_vitepress_sidebar.py` 新增 `site/.vitepress/mcp-tool-graph.json` 导出（40 个接线节点、82 条产物传递边），并在 VitePress 站点 [McpToolsPage.vue](site/.vitepress/theme/McpToolsPage.vue) / [McpToolGraph.vue](site/.vitepress/theme/McpToolGraph.vue) 中落地支持按 Profile 实时裁剪、上下游 1-hop 溯源高亮、键盘节点索引与语义化明细表的交互式 MCP 工具接线图
- `ci(release)`：[release.yml](.github/workflows/release.yml) 在只读 `verify` 发版门禁中纳入 `ReverseLab-Bench --ablation` 回归与 `uv build` Wheel/SDist 打包校验，同时保持写权限 `publish-release` 最小权限边界

### Added — ReverseLab-Bench v1 Offline Benchmark & Ablation Harness

- `feat(bench)`：新增零重依赖离线合成逆向基准测试与消融框架 **ReverseLab-Bench v1**（[reverselab_core/bench/](reverselab_core/bench/__init__.py)、[scripts/misc/run_bench.py](scripts/misc/run_bench.py)、[docs/reverselab-bench.md](docs/reverselab-bench.md) 与 [tests/core/test_reverselab_bench.py](tests/core/test_reverselab_bench.py)），内置 12 个跨模态确定性合成任务（PE/.NET、ELF64×2、APK/AXML/DEX/JNI、Python `.pyc`/PyInstaller、Electron ASAR、跨后端补丁差分、IOC/YARA/Sigma、Frida HMAC、4 板块 KB 路由、Case Ledger 反幻觉），提供 5 组对照消融预设（`full_reverselab`、`no_native_adapters`、`no_kb`、`no_ledger_guard`、`unprofiled_all_tools`）以及面向外部 LLM/MCP Agent 的 `--export-tasks` / `--grade` 客观自动判分协议

### Added — Case Investigation Ledger & Zero-Dependency Native Format Adapters

- `feat(core,mcp)`：新增跨会话 **Case Investigation Ledger**（[reverselab_core/case_ledger.py](reverselab_core/case_ledger.py) 与 `reverselab_mcp/tools/case_ledger.py`：`case_state`、`case_attach_evidence`、`case_record_claim`、`case_export_report`），在 `ai_manifest.json` 基础上扩展 `unknowns[]` 与反幻觉硬约束（`confirmed` 假设和 `resolved` 未知项必须绑定已登记 `evidence_id`），支持直接输出带证据溯源表的 Markdown 调查报告并纳入 `demo_walkthrough.py` 6 条端到端链路
- `feat(core,mcp)`：新增 4 个零重依赖原生格式适配器与跨版本静态差分引擎（[reverselab_core/apk_inspect.py](reverselab_core/apk_inspect.py)、[reverselab_core/elf_inspect.py](reverselab_core/elf_inspect.py)、[reverselab_core/python_bundle_inspect.py](reverselab_core/python_bundle_inspect.py)、[reverselab_core/summary_diff.py](reverselab_core/summary_diff.py) 及 `reverselab_mcp/tools/native_formats.py`：`triage_apk`、`triage_elf`、`inspect_python_bundle`、`diff_static_summaries`），全部返回 `reverselab.envelope.v1` 并落盘至 `evidence_ledger` 以支持 `inspect_analysis_view` 分页与 `case_attach_evidence` 直连（MCP 工具 `124 → 132`）

## [2.0.1] - 2026-12-18

独立仓库品牌收口与上游完全脱钩补丁版本（基于 `v2.0.0`）。

### Changed & Removed — 上游完全脱钩与独立部署收口

- `chore(repo)`：将仓库内所有运行期 GitHub 链接（README、VitePress 导航、MCP 更新默认源、`CONTRIBUTING` 等）由原上游切换至 `winter-maple/open-reverselab`，在 `README.md` / `README.zh.md` 保留 GPL-3.0 上游致谢声明
- `chore(site,ci)`：移除 `.github/workflows/deploy-site.yml` 中的原上游仓库硬编码判断，改为由仓库变量 `ENABLE_SITE_DEPLOY=true`（GitHub Pages）与 `ENABLE_CLOUDFLARE_DEPLOY=true`（Cloudflare Pages）显式开关控制；站点默认 canonical 域名统一为 `https://winter-maple.github.io/open-reverselab`（同步更新 `config.mts`、`robots.txt`、`verify-links.mjs`、`generate_llms_txt.py`、`seo_audit.py` 与社交预览图 `assets/social-preview.{svg,png}` / `site/public/assets/social-preview.png`）
- `chore(sponsors)`：移除原上游 Sentry 赞助横幅、联系邮箱、`SPONSORS.md` 与 `assets/sponsors/sentry-wordmark-{dark,light}.svg`

## [2.0.0] - 2026-12-18

单一 release 标签 `v2.0.0`（Pure Agent-First 架构里程碑版本；含移除 `desktop/` 的 Breaking Change）。

### Architecture Consolidation, P2/Low Quality & Zero Audit Allowlist

- `refactor(arch)`：将分散的工具发现逻辑统一收敛至零依赖核心 [reverselab_core/toolchain/](reverselab_core/toolchain/)（IDA / Ghidra / Cutter / Rizin / DiE / PE-bear / x64dbg / Android `platform-tools` & `adb` / 注册表查找，`find_rizin_exe` 改用 junction-safe `safe_walk`）；`reverselab_mcp/config.py` 与各工具模块全部改为 PEP 562 懒加载（导入期 0 磁盘扫描）；淘汰历史垫片 `scripts/misc/_winlinks.py` 并收口 `reverselab_mcp` 的 `sys.path` 兜底；为剩余 8 个写盘/改设备 MCP 工具补齐 `@_tool(audit=True)` 并彻底清零 `tests/test_mcp_audit_coverage.py` 中的 `EXPLICIT_UNAUDITED_ALLOWLIST`（38 → 0）
- `refactor(p2)`：通过 `[tool.uv.sources]` 声明本地 editable `open-reverselab` 依赖；统一 `reverselab_core/frontmatter.py`（BOM/CRLF/行锚定）与 `reverselab_core/manifest.py`（`new_task.py` / `ctf_intake.py` 同构 `ai_manifest.json` 骨架）；新增 `scripts/misc/sync_generated_docs.py` 与 AST 计数的 `check_doc_counts.py --fix`；未知 MCP Profile 收紧为 fail-closed 回退 `core`；代理与重放脚本默认启用 TLS 校验；VitePress 站点补齐逐页动态 OG/Canonical SEO、搜索 HTML 转义与 `McpToolsPage` WAI-ARIA 键盘导航；`kb_doc_audit.py` 升级双向 `frontmatter.mcp_tools <-> 正文` 校验并同步 25 篇 KB；`ruff.toml` 启用 Bandit `S` 安全子集并加固 `.gitignore` / `.gitattributes`
- `chore(low,ci)`：微调 `effects.py`（`analyze_electron_app` / `rizin_assemble_bytes` / `mcp_update_audit`）、修复 `sigma_stub` 空容器 YAML 与 `debug_scripts` 整型 `image_base` 解析、重构 `scripts/windows/av-evasion/*.py` 为 `argparse` + UTF-8、移除重复空骨架目录并统一文档措辞；修复干净 CI Runner 无 `rz-bin` 测试隔离、Linux 平台 `ai_toolcheck` 测试隔离与 GitHub Actions `deploy-site.yml` VitePress 4 GB 堆内存配置

### Added & Hardened — IDA-first 静态后端、格式适配器、Profile 瘦身、Demo Walkthrough 与 P0/P1 加固

- `feat(static,formats)`：引入 **IDA-first + Ghidra fallback** 双后端无头静态分析架构（`scripts/_shared/ida/export_summary.py`、`static_config.py`、`static_backend_status`、`ida_headless_analyze`、`static_headless_analyze`），缺失或失败时自动回落 Ghidra 并输出同构 `reverselab-ghidra-summary-v2` 摘要；新增 `.NET`（`dotnet_metadata` / `dotnet_list_types` / `dotnet_decompile_type`）、`PCAP`（`pcap_summary` / `pcap_extract_http`）与 `WASM`（`wasm_info`）原生 MCP 适配器、统一 `reverselab.envelope.v1` 响应契约、`verify_engines.py`、`detect_evasion_indicators.py` 与 VitePress 构建后校验 `verify-links.mjs`（MCP 工具 115 → 124、接线边扩展至 60 条）
- `refactor(mcp)`：MCP Profile 瘦身与职责分层 —— `core` 精简为 10 个核心工具、将 20 个运维/写入管理类工具隔离至 `ops` profile、将 Android 拆分为轻量 `android`（50 工具）与全量 `android-full`（71 工具），单会话工具面最高缩减 92%，并为 `switch_mcp_profile.py --list` 与 `McpToolsPage.vue` 补齐 profile 描述与计数
- `feat(onboarding)`：新增零重依赖 1 秒端到端演练脚本 `scripts/misc/demo_walkthrough.py` 与回归测试 `tests/test_demo_walkthrough.py`，在隔离临时目录内无需 IDA/Ghidra/MuMu 即可实测 5 条完整链路（KB 路由、.NET PE 补丁与静态免杀检测、Electron ASAR + Evidence Ledger 分页、Summary → IOC → YARA/Sigma、Frida HMAC-SHA256 求解）
- `fix(p0,p1)`：集中完成 P0/P1 安全、可靠性与 CI 加固 —— `winlinks` 仅将 `WinError 2/3` 视为缺失并新增 `has_reparse_ancestor`/`safe_walk`/`safe_rmtree` 防 NTFS Junction 穿透；拦截 Windows `.bat`/`.cmd` BatBadBut 双引号与 `cmd /c` 注入；映射 `reverselab.envelope.v1` 错误类别至 `error_projection`；收口 CTF `SafeRedirectHandler` 与 `execute=false` 约束、重写 `pipeline.py` 中继与 SOCKS5 校验；GitHub Actions 全部固定 40 位 SHA 并收敛 PR 权限，`release-check.yml` 启用 `PSNativeCommandUseErrorActionPreference = $true`；`install_git_hooks.py` 同时支持 `pre-commit` 与 `pre-push` 完整 CI 门禁并默认 fail-closed

### Security, Reliability & Architecture Audit Fixes

- `fix(mcp-security)`：加固核心边界与子进程执行：`paths.is_root_itself` 覆盖 `DATA_ROOT` 映射根阻断根目录删除绕过；`runner` 与 `ghidra_headless` / `toolbox` / `ai_tool` 拒绝 Windows `.bat`/`.cmd` 路径上的 `cmd.exe` 元字符并封禁 `cutter`/`procmon` 危险参数；`mcp_update` 校验 Git URL 防选项注入与 `^{}` tag 过滤；`android_mumu` 收紧 Frida `load-bridge` 白名单并消除拒绝时的 `.wait()` 死锁、改经 `python -` stdin 传入辅助脚本（绕过 Windows 32 KiB argv 上限且零临时文件）、校验 `subdirs_csv` 与 `install_frida_server.ps1` 参数及缓存目录边界
- `fix(mcp-tools)`：`schemas.py` 为全部 15 个工具级 `TypedDict` 补齐 `clip_response` 截断/溢出落盘字段，避免 FastMCP `structuredContent` 裁空；`effects.py` 拆分 `MUTATES_ARTIFACT_COPY` / `MUTATES_ARTIFACT_COPY_WITH_PROCESS` 并将 `destructiveHint` 收敛至 `destroys_device_state`；`pe.py` 修复 `SizeOfHeaders` 头部空隙 RVA 映射；`ghidra_summary` 新增文件签名缓存与精确十六进制地址匹配、`triage` 拆分独立 `_HASH_CACHE`、`android_device_info` 改用单次批量 `getprop`；`workspace_crud` / `sample_crud` 改为临时文件原子写与覆盖前备份；`input_guard` 修复多字段 Pydantic 校验复数正则；`error_projection` 修正 `not found:` / `refusing to` 规则优先级；`registry._safe_call` 对 dict 错误返回记录 `status="error"`；`kb_search` 增加中英混合分词回退与缓存锁；修复 `yara_stub` / `sigma_stub` / `workflow` / `web_ctf` / `crypto_unpack` / `debug_scripts` / `ioc_extract` / `procmon_filters` / `rizin_write` / `mutations` / `evidence_ledger` / `audit` 路径锚定与边界缺陷
- `fix(tools)`：修复 `ExaPoolMCP` 锁覆盖与多 key 重试上限；修复 `mitmproxy_capture` 模板双花括号、JSON 注入、`modify` 顺序与默认 `127.0.0.1` 监听；修复 `proxy_pool` HTTP/HTTPS 代理映射、SOCKS 防宿主机直连泄露、raw 文本解析与原子持久化；`scan-re-tools.ps1` 改由 `$repoRoot` 派生候选工具路径
- `fix(ctf-scripts)`：`ctf_autopilot` 用 `reverselab_core.toolchain.discover_data_root` 替换硬编码盘符并增加微秒级 `round_id`；`ctf_attack_executor` / `ctf_intake` 限制 `http`/`https` 协议与同源 JS 探测；`ctf_loop_status` 纳入 `rejected`/`confirmed` 并排除已拒绝假旗标；`ctf_ai_next` 不再将 `skipped` 视作已完成；`env_snapshot` 修复 `rz-bin` 发现、非零退出码判定与 `adb devices` 解析；`mcp_smoke_check` 固定 `REVERSELAB_MCP_PROFILE=all`；`triage_target` 支持独立 `.dex` 初筛与有界读取；`inspect_electron` 校验负 ASAR 偏移/大小并复用句柄；收口脚本对 `reverselab_core` 与 `profiles.py` 的共享调用
- `fix(site)`：修复 `gen-en-kb-stubs.mjs` `@include: @/kb/...` 语法解决全部 233 篇英文 KB 空页问题并抽取英文 frontmatter；新增跨平台 `site/scripts/run-py.mjs` 与 `ensure-kb.mjs` 完整文件树比对；字体改为 `latin` 子集加载（`.woff2` 46 → 6）且本地搜索剔除代码块缩容；修复 VitePress 侧边栏路由前缀 `/kb/<board>/` 与 `/en/kb/<board>/` 映射、补充 `Windows` 导航、修复英文首页 `blurbOf` 与 `HomePage.vue` 真实 `ai_tool.py` 路由展示、补齐 `:root.dark` 深色主题令牌与无障碍属性、消除 `404.md` SSR hydration 偏差并修复 FAQ 篇数与 `.github/CONTRIBUTING.md` 链接
- `chore(ci,tests,docs)`：`tests/conftest.py` 隔离 MCP 审计与证据账本、消除测试向 `exports/` 泄漏、移除失效 GUI 跳过用例；`test_mcp_effects_match_implementation.py` 升级跨模块传递效应核验、`test_mcp_output_schemas.py` 增加 FastMCP 实时截断验证并新增回归测试 `tests/test_post_9ded50a_audit_fixes.py`；加固 `release-check.yml`（最小权限、live MCP 测试与 `lab_metadata_check`）、`deploy-site.yml`（PR 校验）、`prepush_check.py` 与 `pyrefly.toml`（纳入 `reverselab_core`）；同步 `README` / `USAGE` / `START` / `ReverseLabToolsMCP/README` / `docs/mcp-metadata-layer.md`
- `docs(readme)`：说明 README 布局现状（较 `v1.2.1` 历史条目更新）：当前默认以英文 `README.md` 为主、中文版位于 `README.zh.md`，根目录入口脚本为 `START_HERE.bat` 与 `START_HERE.sh`（无 `START_HERE.cmd`）

### Refactored — `reverselab_core` 共享内核与声明式 MCP Profile

- `refactor(core)`：抽离零依赖 `reverselab_core/`（`boards.py` / `kb_search.py` / `toolchain.py`）统一板块元数据、KB 检索打分与工具链/注册表加载；收口声明式 `reverselab_mcp/profiles.py`（`TOOL_PROFILES` 与 115 工具严格 1:1 校验）及 `cli_smoke.py` / `reverse_lab_tools_mcp.py` 入口
- `fix(kb)`：补齐 `kb/windows/techniques/attack-network.md` 与中文知识库技术条目索引同步

### Fixed — Codex 配置替换与校验脚本

- `fix(codex)`：`configure_codex_model_instructions.py` 的整行替换正则改为 `^\s*model_instructions_file\s*=[^\r\n]*`，旧值残留不再与新行拼接出非法 TOML；`verify_codex_ctf_profile.ps1` 以 UTF-8 读取 `.codex/*.toml` 与 `CODEX.md`，中文断言改用 `\uXXXX` 正则并在文件头加 BOM，兼容 PowerShell 5.1
- `test`：`tests/test_p2_audit_fixes.py` 增加 TOML 往返解析断言

### Removed — Desktop 桌面工作台（BREAKING）

- `chore(repo)!`：删除 `desktop/`（Tauri + React/Vite/LangGraph 自建客户端，约 1.85 万行）、`.github/workflows/desktop-check.yml`、`scripts/misc/gen_desktop_kb_catalog.py` 与 `tests/test_gen_desktop_kb_catalog.py`，仓库收敛为纯 Agent-First 架构
- 清理 `release-check.yml`、`prepush_check.py`、`check_doc_counts.py` 中的桌面目录生成与 TypeScript/构建门禁；`START.md` / `USAGE.md` 收敛为 AI Agent 工作区（Claude Code / Codex + MCP）与 CLI 直调两种用法

### Added & Changed — P2 长跑状态机、Profile 本地化与提示词瘦身

- `feat(workflows)`：`ctf-24h-round` 首轮读取 `loop_status`，DONE/EXHAUSTED 直接短路；`ctf-24h-fleet` 严格解析规划 JSON（非法回退确定性目标表）；`ctf-attack-router` 改 JSON 精确路由（非法回退 `recon`+`injection`）；命令统一 `python || python3` 跨平台回退
- `fix(ctf)`：`ctf_autopilot` 调子进程前先落盘 manifest（消除同轮 evidence 覆盖），每轮后按 `loop_status` 自动停机；`ctf_ai_next` 按历史执行记录与 `dead_ends` 去重并修正 `--from-dir`；`ctf_loop_status` 终止态攻击路径与空计划可判 EXHAUSTED；`ctf_attack_executor` 的 SQLi/SSRF/跳转/LFI/XSS 探针只使用同源链接，杜绝越界扫第三方站点
- `feat(mcp)`：`switch_mcp_profile.py` 默认写 gitignored 的 `.reverselab-local/mcp-profile` 实现无脏切换（`--write-mcp-json` 才改 `.mcp.json`）；新增 `general` profile，共享二进制/加解密工具对齐 Android/PE 侧，接线图按激活 profile 过滤（当前工具数：core 30 / ctf 39 / pe 74 / android 90 / general 58 / all 115）
- `feat(triage)`：`triage.py` 增加以 `(path, mtime_ns, size)` 为键的线程安全探测缓存（hashes / rz-bin / rz-strings / diec），命中后深拷贝返回
- `feat(env)`：新增 `scripts/misc/env_snapshot.py`：并行只读探测系统、开发/逆向工具链、Python 逆向库、ADB、脱敏环境变量与工作区，写 `~/.open-reverselab/env/env.md`（`protocol_version: 1`，7 天 TTL，支持 `--check` / `--force`）
- `docs(prompts)`：本机私有规则下沉 gitignored `LOCAL-WORKSPACE.md`；`CLAUDE.md` 改用 `@AGENTS.md` / `@AI-USAGE.md` 确定性加载；`CODEX.md` 去重瘦身为增量覆盖层；`setup_unattended_ctf_runner.py` 改为合并写入并补齐 `mcp__reverse_lab_tools__*`
- `chore`：`.gitignore` 忽略本机 `.vscode/`；`check_doc_counts.py` 管道输出强制 UTF-8，消除中文/破折号乱码
- `test`：新增 `tests/test_p2_audit_fixes.py`

### Added — P1 中文 KB 路由、kb_read_file 分页与初筛修正

- `feat(kb)`：`kb_router` CLI 与 MCP 双端支持中文信号 —— 单字 CJK 可查询、CJK 反向包含匹配、≥3 字复合词二元切分回退；`--board` 支持别名（web/ctf→ctf-website、android/apk→apk-reverse、pe→pe-reverse 等）
- `feat(kb)`：新增 `scripts/misc/sync_kb_index_signals.py`，从技术文档 frontmatter 与内置中文别名同步 `kb-index.json` 的 `signals`（`--check` 已纳入 prepush 与 release-check，管道输出强制 UTF-8），四个板块索引补齐中文信号与新增条目
- `feat(mcp)`：`kb_read_file` 支持 `offset` / `max_chars`（上限 64K）分段续读，返回 `size/lines/next_offset`，截断时自动附带文末「MCP 工具映射」小节
- `fix(triage)`：`triage_target.py` PE 解析改 `fast_load` 并只解析导入目录、结束 `close()`；`PK` 签名文件先按 `AndroidManifest.xml`/`.dex` 判 APK，普通 ZIP 归 `general`；容器目录 `isPrimary` 改按路径比较
- `fix(release)`：`public_release_check` 跳过 `_incoming` / `_archive` / `_templates` 等结构性骨架目录名
- `test`：新增 `tests/test_p1_audit_fixes.py`

### Fixed & Added — P0 数据安全、Shell 注入与门禁盲区

- `fix(mcp)`：`runner` 的 Windows Job Object 全部 API 显式声明 `argtypes/restype`，修复 64 位 HANDLE 经默认 int32 截断后 Assign/Terminate/Close 失效；子进程输出按 UTF-8 → 本地代码页 → replace 三级回退解码；异常路径统一 kill 回收
- `fix(mcp)`：`paths` 新增 `anchor_path`（相对路径统一锚定 `REVERSE_ROOT`，不再随启动目录漂移）与 `is_junction_path`；`workspace_crud` / `mutations` 拒绝直接覆盖/删除 junction·symlink 挂载点，copy/move 拒绝自身复制与目录落入自身子树，删除分支补齐文件/目录类型互换处理
- `fix(mcp)`：`input_guard` 参数别名提示改判 `right in missing`（原 `wrong in missing` 永不命中）；`workflow` battleplan manifest 限定 `reports/`；`registry.profile_summary` 合并 AST 扫描与静态名表
- `fix(android)`：`android_mumu` 的 `su -c` / `su 0 sh -c` / `su root -c` 统一 POSIX 单引号转义（`'` → `'\''`，覆盖 `$`/反引号）；包名与私有目录子路径增加白名单与 `..`/控制字符校验；Frida 模板占位符按 JSON 转义，`readUtf8String`/`readUtf16String` 与导出查找兼容新旧 Frida API；`GetProcAddress` 序数参数单独记录
- `fix(crypto)`：`unpack_intake` 侧文件查找扩展到 Frida 运行输出目录（限 `exports/`），crypto 证据优先读完整侧文件而非截断预览；回放脚本字段清洗换行与三引号
- `fix(web_ctf)`：`ctf_autopilot_round` 移除硬编码 `--budget-seconds 1`（此前每轮被强制 1 秒预算）；manifest 根放宽到 `REVERSELAB_DATA_ROOT`；`kb_read_file` 越界抛结构化 `ToolError`
- `fix(scripts)`：`public_release_check` 私有 case 名同时扫描文件路径（此前只查正文），git 输出加 `core.quotePath=false` 修复中文文件名漏检，JSON/YAML 凭据正则覆盖引号包裹值并排除占位符；`inspect_electron` 按 `8+payload_size` 校验 ASAR 头并收紧 Electron 判定；`check_doc_counts` 新增 README / 板块 README 计数口径校验
- `test`：新增 `tests/test_p0_audit_fixes.py`（289 行）

### Added — Desktop P1 移植：AI 规划、原生执行与流水线诊断

- `feat(desktop)`：按本地 LangGraph + MCP 架构移植上游 P1 能力（`4db1515` / `ea9eaba` / `5378991`）：
  - `engine/planner.ts`：AI 任务规划节点 —— LLM 输出严格 JSON 计划，按板块白名单校验工具；不可用或 JSON 非法时回退到确定性领域计划；计划进入画布与证据
  - `src-tauri/src/native.rs`：新增 `run_python_code`、`triage_target`、`read_kb_doc`、`save_analysis_report`；Python 子进程带超时与进程树清理，KB 读取限定 `kb/`，报告/脚本只写 `reports/` 与 `exports/`
  - `scripts/misc/triage_target.py`：真实 PE/APK/ELF/URL/容器目录初筛；目录自动盘点样本并解析主二进制；目标不存在时返回 `error`，不再虚构架构、能力或哈希
  - `harnessGraph.ts`：接入容器目录发现、规划节点、验证脚本真实执行与报告落盘；每个阶段发出 `StageDiagnostic`
  - `DiagnosticsPanel.tsx`：新增“流水线阶段”分组，展示每阶段耗时、指标与失败原因
- `test`：新增 `tests/test_triage_target.py`（3 项）与 `native.rs` 4 项单测（路径边界、超时钳制、Python 真实执行）

### Added & Synced — 上游合规门禁同步与 Desktop 交互工作台移植

- `chore(sync)`：同步上游安全披露策略 `SECURITY.md`、免责声明增补条款（检测工程 / 隔离许可研究 / 最小负载 DoS 韧性测试 / `GPL-3.0-only` / 滥用举报）、移除停用的 Discord 社区入口，并在 `public_release_check.py` 豁免 GitHub Web 端合并提交（`noreply` committer）的外部 PR 作者邮箱拦截（#22）
- `feat(desktop)`：将上游 Desktop 四项核心交互特性无损移植至本地 MCP 直连架构，并消除窄视口横向溢出：
  - 应用内 KB 正文阅读器（`KbNavigator.tsx` + `MarkdownViewer.tsx`）：Master-Detail 双栏布局，Tauri 下经 `mcpService.callTool("kb_read_file")` 实时读取正文，解析 YAML frontmatter 头卡、GFM 表格与一键复制代码块
  - 流式多轮对话视图（`AgentChatView.tsx` + `llmService.streamComplete`）：支持 OpenAI 兼容 SSE 流式 Token / Reasoning 增量输出、可折叠工具调用胶囊（`ToolCallPill`，支持一键跳回对应 KB 文档）与多轮历史上下文传递
  - 目录级目标样本发现（`harnessGraph.ts`）：当 `target` 指向 `samples/` 目录时自动经 `list_samples` 发现并优选主二进制样本进入初筛链路
  - 会话归档/删除与零位移拖拽（`Sidebar.tsx` / `PromptConsole.tsx` / `CanvasGraph.tsx`）：侧边栏新增活跃/归档分组与会话归档/恢复/删除；`PromptConsole` 接入 Tauri 原生文件拖拽与零布局抖动遮罩，浮动停靠底部并统一各滚动面板底部留白；小屏（390px）自动折叠为图标侧栏，消除横向溢出与胶囊竖排折行

### Added & Fixed — MCP 加固、Profile 切分与 Desktop Harness 升级

- `feat(mcp)`：新增 `--list-profiles` 与 `scripts/misc/switch_mcp_profile.py`，支持按任务面切换 `core`（30）/ `ctf`（39）/ `pe`（74）/ `android`（90）/ `general`（58）/ `all`（115）工具集，最高裁剪 73.9% 上下文开销（数字随 P2 Profile 重组刷新）
- `fix(mcp)`：集中修复 15 项路径边界、并发与工具链执行隐患（配套 `tests/test_bugfix_regressions.py` 19 项回归单测）：
  - `paths.is_relative_to` 与 `sample_crud` 兼容 NTFS Junction（`REVERSELAB_DATA_ROOT`）及非 Windows 空配置，消除外部数据目录越界误判
  - `workspace_crud` 拒绝删除 `ARTIFACT_ROOTS` 根自身并保护核心脚本目录免受写/删覆盖
  - `android_mumu` 修复 MuMu shell fallback 的 `as_root` 反转、Frida 子脚本 `destination` 缺失、`_INSTALL_JOBS` 写锁竞争及远端传输引号转义（分块提升至 32 KB）
  - `runner.run` 超时 kill 后追加有界 `communicate(timeout=3)` 防管道死锁；`audit.append_audit` 加互斥锁；`evidence_ledger` 临时文件补充随机后缀防并发碰撞
  - `mutations.search_pattern` 改为正则字节搜索（支持重叠命中与 `??` 通配）；`kb_router` 增加索引缓存与多词分词打分（CLI 与 MCP 双端对齐）；`web_ctf._split_args` 兼顾 Windows 反斜杠与转义双引号；`triage_pe` 线程池并发提速；`go_inspect.py` 补齐 Go 1.2–1.20+ `pclntab` 解析；`inspect_electron.py` 改为按需流式读取 ASAR 并拦截目录穿越
- `feat(desktop)`：Tauri 后端与 Harness 状态机升级：
  - `src-tauri/src/{lib.rs,mcp.rs}`：抽出 `Arc<Mutex<mcp::Shared>>` 免阻塞读取连接状态，增加 `connect_lock` 双重检查锁串行化按需建连，`mcp_disconnect` 异步化，识别带 `error_detail` 的错误信封并在写失败时清理 `pending`
  - `harnessGraph.ts` / `HarnessContext.tsx`：接入 `AbortSignal` 支持随时中止执行，按样本类型（PE / APK·DEX / Electron ASAR / Go）分派静态初筛与字节码特征搜索，会话维度隔离保存 `steps` 与 `deliverables`
  - `llmService.ts` / `SettingsModal.tsx`：支持本地免密模型网关（`127.0.0.1` / `localhost`）与 `/v1/models` 动态拉取，隔离弹窗草稿态避免未保存写入 `localStorage`；`vite.config.ts` 配置 Rolldown vendor 分包消除超大 chunk 告警

### Changed — android_mumu 拆包

- `refactor(mcp)`：`reverselab_mcp/tools/android_mumu.py`（约 3060 行）拆为 `android_mumu/` 包 —— 9 个按主题的子模块（mumu-cli 执行器 / serial 发现 / adb·shell·root 方言 / 输出路径 / 远端传输 / Frida 模板库 / Frida 运行时 / 设备与包工具 / 编排 recipe）+ 再导出全部名字的门面 `__init__.py`，`from reverselab_mcp.tools import android_mumu` 的既有用法不变
  - 各子模块保持原文件内符号顺序（常量先于依赖它的 def，求值顺序不变）；子模块依赖是单向 DAG；后台作业状态（`_INSTALL_JOBS` 表 + 锁 + 历史上限）与唯一读写它的两个工具同住 `_frida_runtime`
  - 测试 monkeypatch 迁移：原「patch 单模块命名空间即影响全部调用方」的语义由 `conftest.patch_android_everywhere` 全量重绑定复刻 —— 同名绑定散在定义方与各 import 方，漏掉任何一个 patch 就会静默失效（本机碰巧通过、CI 才红）
  - AST 门禁不降级：效应交叉校验按「模块 = 包内子模块拼接源码」展开，调用图深度与单文件时一致；路径拼接回归改为扫包目录

### Changed — MCP 工具注册并源

- `refactor(mcp)`：115 个工具的广告契约（签名 / docstring / 返回 TypedDict / audit 标志）从入口文件的手写转发 wrapper 下沉到 `reverselab_mcp/tools/*.py` 的实现函数上，`@_tool()` 装饰器即注册；契约单源维护，广告面与实现不再有双源漂移
  - 新增 `reverselab_mcp/registry.py`：注册落账唯一入口 —— profile 过滤、`_safe_call`（错误投影 + 响应裁剪 + 审计）包装、FastMCP 延迟实例化（`build_mcp()`）；mcp SDK 只在 server 入口需要，测试走系统 Python 不受影响
  - 装饰器返回原函数：模块内互调（recipe → android_install_apk 等）不经错误投影，异常语义与重构前一致
  - `reverse_lab_tools_mcp.py` 从 2174 行缩至约 630 行，只保留工具模块 import（触发注册）、`build_mcp()` 实例化、CLI 自检与 `mcp.run()`；`mcp_tool_graph` / `project_skills_status` 实现迁入 `mcp_update.py`
  - 6 个 AST 扫描测试与 `scripts/misc/check_doc_counts.py` 改经 `effects.registered_tool_defs()` 扫描 tools 包，不再解析入口脚本
  - 验证：`mcps/` 目录快照 115 个工具逐字节零漂移；`lab_metadata_check.py` 全项 PASS；全量 pytest 通过

## [1.2.1] - 2026-09-07

单一 release 标签 `v1.2.1`。本版本为纯文档 / 品牌变更，无分平台产物差异，也不需要重新下载工具链。

### Changed — README 重设计

- `docs(readme)`：重写 `README.md` 与 `README.zh.md`，对用户 / 赞助者 / 维护者三类受众都更友好：
  - 顶部居中 hero + 一句话定位 + 5 个浅色徽章（Docs / Discord / DeepWiki / License / Sponsor）
  - **新增「Sponsored by Sentry」赞助位**，紧跟 hero，使用 `<picture>` 暗 / 亮双 wordmark 显著展示
  - 新增「What is ReverseLab / 这是什么」「Who is this for / 适合谁」定位与受众说明
  - 「快速开始」按角色拆分为「For humans / 给真人」与「For AI Agents / 面向 AI Agent」两段，长命令用 `<details>` 折叠
  - 知识库统计改为「180+ 篇文章」口径，避免每次新增文章都要改单元格
  - 链接到 `reverselab.int0.cc` 文档站作为权威信息源（站点是每次部署重新生成的）
  - 「Sponsors」独立区块，二次露出 Sentry 并附赞助入口（`SPONSORS.md` + 邮箱）
- `feat(assets)`：新增 `assets/sponsors/sentry-wordmark-light.svg` 与 `sentry-wordmark-dark.svg`（Sentry 品牌色 `#362D59` + 自适配暗色）
- `docs(readme)`：**中文改为默认语言** —— `README.md` 现为中文版，英文版移至 `README.en.md`，原 `README.zh.md` 移除（与 v1.2.0「后续以中文为主 + EN/ZH 双版并存」的方向一致）；两版顶部均加语言切换行（`简体中文 · English`）
- `docs(sponsors)`：赞助方表格由 markdown 表格改为 `<table width="100%">` HTML 表格并新增 Logo 列（Sentry wordmark 直接入表），解决宽屏下表格不撑满、内容单薄的问题；`README.md` / `README.en.md` / `SPONSORS.md` 三处同步
- `docs(sponsors)`：更新原上游赞助联系邮箱（已于 `v2.0.1` 独立仓库收口时连同 `SPONSORS.md` 一并移除）

### Fixed

- README 中所有引用文件均已对照 git 索引（`START.md` / `START_HERE.bat` / `START_HERE.cmd` / `START_HERE.sh` / `.github/CONTRIBUTING.md` / `.github/CODE_OF_CONDUCT.md` / `SPONSORS.md`），不再有指向不存在文件的链接

## [1.2.0] - 2026-09-06

单一 release 标签 `v1.2.0`（本版本无分平台产物差异）。

### Added — 文档站点与知识库

**VitePress 站点上线（Cloudflare Pages）**
- `feat(site)`：站点部署至 `reverselab.int0.cc`，含工具页、FAQ、自定义 404 与社交预览图
- CI 自动部署（`deploy-site.yml`）；social preview 生成脚本跨平台化，PNG 直接入库
- 板块徽章移除 emoji，改用色点标识

**知识库扩充**
- `feat(kb)`：新增 VMP 虚拟化与反虚拟化技术覆盖
- 新增 license-keygen 技术分类（10 分类 / 31 篇）
- 集成 reverse-skills workflows

**项目文档**
- English README 设为默认、中文版移至 `README.zh.md`（后续以中文为主 + EN/ZH 双版并存）
- 新增 DeepWiki badge、`SPONSORS.md`（Sentry 致谢）、Contributor Covenant Code of Conduct、非商业声明
- AI 环境快照协议（首次运行 `env.md` 探测）
- Discord 风格 22 主题渐变切换器
- 清理：移除 QQ 群、仅保留 Discord 邀请链接；修复死链并恢复 JSHookLocal 上游
- prompts：平台感知的 AI 安装提示，并忽略嵌套项目

### Fixed — Windows CI / 中文输出

- 全局设置 `PYTHONIOENCODING=utf-8`；`ai_context` / `ai_toolcheck` 强制 UTF-8 stdout（修复 CJK 上下文 JSON 异常）
- `kb_router` 返回 POSIX 风格路径（Windows CI 测试修复）
- toolcheck 失败详情截断上限提升至 1500 字符（便于 CI 排障）
- 处理 Windows 首次运行 UX 建议（issue #13）
- 忽略本地 `.reasonix` 目录与生成的社交预览图

### Notes

- 英文站点（`site/en`）工作仍在进行中，未纳入本版本。

## [1.1.0] - 2026-07-08

分平台 release 标签：

- `v1.1.0-macos-linux` — POSIX 核心版（macOS 与 Linux 共用）
- `v1.1.0-windows` — Windows 完整工具链版

### Added — macOS/Linux core release (`v1.1.0-macos-linux`)

**POSIX 入口与 wrapper**
- `START_HERE.sh` — macOS/Linux 首次运行检查入口
- `scripts/misc/bootstrap.sh` — 生成 `tools/bin/ai_*` shell wrapper
- `tools/bin/ai_context` / `ai_tool` / `ai_finding` / `ai_toolcheck` — 无扩展名 POSIX wrapper

**跨平台工具路由**
- `ai_tool.py` / `ai_toolcheck.py` — 注册表反斜杠路径归一化、`.bat/.cmd` POSIX fallback、`python` → 当前解释器 fallback
- `tools/ai-tool-registry.json` — `path_bootstrap_unix`、Windows GUI 工具 `platforms: ["windows"]`
- MCP：`config.py` / `toolbox.py` / `web_ctf.py` / `android_mumu.py` — Ghidra/Rizin/adb/CTF 工具平台感知；Windows-only 工具链明确降级

**文档**
- README / README.zh / tools/bin / scripts/misc — macOS/Linux quick start 与分平台 release 说明

### Release notes

- **macOS/Linux**（`v1.1.0-macos-linux`）：clone 后运行 `./START_HERE.sh`，再执行 `./scripts/misc/bootstrap.sh` 并 `export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"`。本 release 聚焦 Python/MCP core、shell wrapper 与 PATH 中已安装的 native CLI 工具。
- **Windows**（`v1.1.0-windows`）：双击 `START_HERE.bat`，运行 `scripts/misc/bootstrap.ps1` 与 `scripts/misc/install_tools.ps1` 安装完整 GUI/PE 工具链。

## [1.0.0] - 2026-06-25

### Added — 首次公开发布

**知识库（Knowledge Base）**
- 197 篇逆向工程技术文章，覆盖 5 个板块
  - CTF Website: 23 分类 97 篇 — Web 攻击全表面（JWT/SQLi/SSRF/XSS/CSRF/CORS/OAuth/CVE/DoS/Payment/签名攻击/Paywall 绕过等）
  - APK Reverse: 8 分类 17 篇 — DEX/Java、Native（IL2CPP/UE4）、加密破解、网络协议、动态 Hook、脱壳、重打包
  - PE Reverse: 8 分类 18 篇 — Triage、PE 结构、静态分析（Ghidra）、动态分析（x64dbg/Frida）、加密脱壳、IOC 提取、YARA/Sigma、Patch、免杀
  - General: 12 篇 — Linux 内核利用、加密算法识别、PRNG 破解、游戏作弊/反作弊、协议逆向、Protobuf、方法论
  - Windows: 1 篇 — notepad++ 配置注入
- 每篇文章包含：场景→输入信号→方法→攻击链→MCP 工具映射
- 4 个 attack-network.md Mermaid 攻击图谱
- CTF Website checklist（攻击矩阵、证据收集、30 分钟速查）

**MCP 工具生态（100+ MCP 工具）**
- CTF/Web 工具族: `http_probe`, `run_ctf_tool`, `kb_router`, `kb_read_file`, `kb_catalog`
- Android 工具族: `android_app_baseline`, `android_crypto_unpack_recipe`, `android_frida_*`, `android_http_observation_recipe`, `android_package_*`, `android_adb_*`
- PE/Windows 工具族: `triage_pe`, `ghidra_headless_analyze`, `ghidra_summary_*`, `make_x64dbg_breakpoint_script`, `make_pe_crypto_unpack_plan`, `sample_full_workup`
- 通用工具族: `die_scan`, `rizin_*`, `solve_crypto_from_evidence`, `make_crypto_replay_scaffold`, `python_re_tool_*`
- 运维工具: `copy_sample`, `patch_bytes`, `quarantine_sample`, `hash_file`, `search_pattern`, `carve_payloads_from_dump`

**自动化工作流**
- CTF 全链路流水线: 资产发现 → DoS 攻击面评估 → 全面漏洞挖掘 → 漏洞逐条验证 → 综合报告
- 样本全流程分析: triage → Ghidra 无头分析 → IOC/YARA/Sigma → patch → 免杀
- CI/CD: `release-check.yml` — 发布前隐私扫描、健康检查、工具状态、KB 文档审计、pytest

**框架与约定**
- 目录即约定的项目结构（samples/exports/patches/notes/reports/scripts/projects/templates/kb/tools/cases）
- 5 板块路由架构: ctf-website / apk-reverse / pe-reverse / general / windows
- Agent 原生上下文链: CLAUDE.md → CODEX.md (Codex) → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
- 公开/私有边界约定: `PUBLICATION.md`
- 代码贡献指南: `.github/CONTRIBUTING.md`
- 安全策略: `SECURITY.md`
- GPL-3.0-only 许可证
