"""工具之间的产物接线声明。

**问题**：路径链本身是通的 —— `extract_iocs_from_summary` 返回 `json_path`，
`refine_ioc_sources` 接受 `ioc_json_path`，agent 把前者填进后者就能跑。但两边
的描述都不提对方，agent 只能靠字段名猜"这两个是不是一回事"。

早期初版实测（2026-10-13，110 个工具，现已扩至 124 个工具）里**没有一个**描述提到上下游。猜错的代价是
一次失败的调用 + 一轮排查。

**做法**：在这里声明每条边的两端。测试强制每条声明的边都真实存在 ——
producer 真的返回那个键、consumer 真的有那个参数、参数真的能吃路径。
描述里不提也算过（描述是给人看的），但声明表本身就是机器可读的接线图，
会出现在 `mcps/` 的 catalog 快照里。

字段：

  from_tool / from_key   producer 与它返回里那个可引用的键
  to_tool   / to_param   consumer 与它接受该引用的参数
  note                   这条边什么时候成立（可选值、前置条件）
  format                 产物格式标识；空串表示「只是路径，无格式要求」
  accepted_formats       consumer 接受的格式集合；空集表示不做格式校验

`format` 与 `accepted_formats` 的关系：producer 声明的 format 必须落在
consumer 的 accepted_formats 里，否则测试与 `validate_metadata_consistency()`
均会拦截。四类结构化产物带有显式 `export_schema` 版本契约（均向后兼容缺失字段的
`"legacy"`）：
- 静态分析摘要：`reverselab-ghidra-summary-v1/v2`、`reverselab-ida-summary-v1`
- IOC 产物：`reverselab-ioc-v1`、`reverselab-ioc-refined-v1`
- 工作流总控 Manifest：`reverselab-workup-manifest-v1`
- Frida 加解密/脱壳运行结果：`reverselab-frida-crypto-v1`
其余产物是普通路径（文本、脚本、笔记、evidence_id），无版本语义。
"""

from __future__ import annotations

from typing import NamedTuple


class ArtifactEdge(NamedTuple):
    """一条「A 产出的路径可以喂给 B」的接线。"""

    from_tool: str
    from_key: str
    to_tool: str
    to_param: str
    note: str = ""
    format: str = ""
    accepted_formats: frozenset[str] = frozenset()


SUMMARY_ACCEPTED_FORMATS: frozenset[str] = frozenset(
    {
        "reverselab-ghidra-summary-v1",
        "reverselab-ghidra-summary-v2",
        "reverselab-ida-summary-v1",
        "legacy",
    }
)

IOC_SCHEMA_V1 = "reverselab-ioc-v1"
IOC_REFINED_SCHEMA_V1 = "reverselab-ioc-refined-v1"
IOC_ACCEPTED_FORMATS: frozenset[str] = frozenset(
    {
        IOC_SCHEMA_V1,
        IOC_REFINED_SCHEMA_V1,
        "legacy",
    }
)

WORKUP_MANIFEST_SCHEMA_V1 = "reverselab-workup-manifest-v1"
WORKUP_MANIFEST_ACCEPTED_FORMATS: frozenset[str] = frozenset(
    {
        WORKUP_MANIFEST_SCHEMA_V1,
        "legacy",
    }
)

FRIDA_CRYPTO_RESULT_SCHEMA_V1 = "reverselab-frida-crypto-v1"
FRIDA_CRYPTO_ACCEPTED_FORMATS: frozenset[str] = frozenset(
    {
        FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        "legacy",
    }
)

# 静态分析摘要（IDA / Ghidra 同构）的共享下游消费者：(to_tool, to_param, note)
SUMMARY_CONSUMERS: tuple[tuple[str, str, str], ...] = (
    (
        "inspect_analysis_view",
        "source_ref",
        "把静态分析导出的 summary 路径直接喂给切片工具分页读取，避免一次性加载过大 JSON",
    ),
    (
        "ghidra_summary_overview",
        "summary_path",
        "静态分析摘要（IDA/Ghidra 同构）→ 总体概览读取",
    ),
    (
        "ghidra_summary_function_detail",
        "summary_path",
        "静态分析摘要 → 按函数名/地址查单函数细节与反编译预览",
    ),
    (
        "ghidra_summary_functions",
        "summary_path",
        "静态分析摘要 → 按函数名/签名/地址过滤函数列表",
    ),
    (
        "ghidra_summary_imports",
        "summary_path",
        "静态分析摘要 → 按 API/库/引用数过滤导入表",
    ),
    (
        "ghidra_summary_strings",
        "summary_path",
        "静态分析摘要 → 按内容/地址/长度过滤字符串",
    ),
    (
        "ghidra_summary_call_focus",
        "summary_path",
        "静态分析摘要 → 基于 xrefs/calls/decompile 排序重点函数",
    ),
    (
        "extract_iocs_from_summary",
        "summary_path",
        "IOC 提取的主输入",
    ),
    (
        "triage_to_notes",
        "summary_path",
        "将静态摘要与 triage 合并写入标准分析笔记",
    ),
    (
        "make_yara_stub",
        "summary_path",
        "可选，用于补充字符串/导入特征",
    ),
    (
        "make_sigma_stub",
        "summary_path",
        "可选，用于补充行为与检测线索",
    ),
    (
        "make_x64dbg_breakpoint_script",
        "summary_path",
        "summary_path 可选；省略则只按样本导入表选断点",
    ),
    (
        "make_procmon_filters",
        "summary_path",
        "可选，结合导入与字符串证据细化 Procmon 过滤计划",
    ),
    (
        "make_pe_crypto_unpack_plan",
        "summary_path",
        "结合静态函数与导入交叉引用生成加解密/脱壳计划",
    ),
    (
        "diff_static_summaries",
        "before_summary_path",
        "静态分析摘要（旧版本）→ 跨版本/补丁差分基准输入",
    ),
    (
        "diff_static_summaries",
        "after_summary_path",
        "静态分析摘要（新版本）→ 跨版本/补丁差分目标输入",
    ),
)


def _summary_edges(from_tool: str, *, fmt: str = "") -> tuple[ArtifactEdge, ...]:
    return tuple(
        ArtifactEdge(
            from_tool,
            "summary_path",
            to_tool,
            to_param,
            note,
            format=fmt,
            accepted_formats=SUMMARY_ACCEPTED_FORMATS,
        )
        for to_tool, to_param, note in SUMMARY_CONSUMERS
    )


# 只声明**已验证可用**的边：producer 确实返回该键，consumer 确实接受该参数。
# 新增边时先在真实链路里跑通，再写进来 —— 测试会校验两端存在，但校验不了
# 「语义上真的匹配」（比如 summary 的 v1 和 v2 格式差异）。
ARTIFACT_EDGES: tuple[ArtifactEdge, ...] = (
    # ── Evidence Ledger & View Slicing 接线 ──
    ArtifactEdge(
        "inspect_go_binary", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 对 Go 静态初筛结果（如 user_functions）进行分页切片读取",
    ),
    ArtifactEdge(
        "analyze_electron_app", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 对 Electron 架构分析（如 ipc_channels）进行分页切片读取",
    ),
    ArtifactEdge(
        "inspect_go_binary", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Go 二进制静态初筛证据直接挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "analyze_electron_app", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Electron 应用静态分析证据直接挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "case_state", "case",
        "case_attach_evidence", "case",
        "初始化或打开 Case 后向账本挂载证据",
    ),
    ArtifactEdge(
        "case_attach_evidence", "case",
        "case_record_claim", "case",
        "挂载证据后在对应 Case 下登记/证实假设或解决未知项",
    ),
    ArtifactEdge(
        "case_attach_evidence", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过已挂载的 evidence_id 按分面切片查看原始分析负载",
    ),
    ArtifactEdge(
        "case_record_claim", "case",
        "case_export_report", "case",
        "完成假设验证与未知项收敛后导出带证据溯源表的 Markdown 报告",
    ),
    ArtifactEdge(
        "case_export_report", "report_path",
        "workspace_read_text", "path",
        "读取导出的 Case 调查报告全文",
    ),
    ArtifactEdge(
        "re_autopilot_run", "evidence_ref",
        "inspect_analysis_view", "source_ref",
        "通过自治逆向闭环主适配器的 evidence_ref 分页切片查看原始静态负载",
    ),
    ArtifactEdge(
        "re_autopilot_run", "case",
        "case_state", "case",
        "查看自治逆向闭环写入的 Case 证据账本状态与待解未知项",
    ),
    ArtifactEdge(
        "re_autopilot_run", "case",
        "case_record_claim", "case",
        "基于自治逆向闭环登记的 evidence_ids 补充或收敛假设与未知项",
    ),
    ArtifactEdge(
        "re_autopilot_run", "case",
        "case_export_report", "case",
        "在后续分析完成后重新导出带完整证据溯源表的 Case Markdown 报告",
    ),
    ArtifactEdge(
        "re_autopilot_run", "report_path",
        "workspace_read_text", "path",
        "读取自治逆向闭环生成的 Markdown 溯源报告与 KB 攻击网推荐",
    ),
    # ── 零依赖格式适配器 & 跨版本差分接线 ──
    ArtifactEdge(
        "triage_apk", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 按分面切片查看 APK 的 dex_files / native_libs / manifest",
    ),
    ArtifactEdge(
        "triage_apk", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将纯静态 APK 初筛结果挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "triage_elf", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 按分面切片查看 ELF 导入表、节表与定义符号",
    ),
    ArtifactEdge(
        "triage_elf", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 ELF 初筛与 checksec 证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "triage_elf", "gdb_script_path",
        "workspace_read_text", "path",
        "write_gdb_script=True 时读取生成的 GDB/pwndbg 断点脚本",
    ),
    ArtifactEdge(
        "inspect_python_bundle", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 按分面切片查看 PyInstaller TOC 或 .pyc 常量与名称",
    ),
    ArtifactEdge(
        "inspect_python_bundle", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Python 打包/字节码分析证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "diff_static_summaries", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览跨版本差分变更函数列表（modified_functions）",
    ),
    ArtifactEdge(
        "diff_static_summaries", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将跨版本补丁差分证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "triage_macho", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 按分面切片查看 Mach-O/IPA 的 slices、segments 与 dylibs",
    ),
    ArtifactEdge(
        "triage_macho", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Mach-O/IPA 加固、FairPlay 与 Entitlements 证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_rust_binary", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览 Rust 二进制恢复的 crates 与本地源码 panic 路径",
    ),
    ArtifactEdge(
        "inspect_rust_binary", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Rust crate 依赖与工具链恢复证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_firmware_image", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页查看固件魔数命中列表（signatures）与分块熵图（entropy_blocks）",
    ),
    ArtifactEdge(
        "inspect_firmware_image", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将固件镜像文件系统头与高熵加密分区证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_java_archive", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览 Java/JAR 常量池危险调用（sinks）、类清单与依赖坐标",
    ),
    ArtifactEdge(
        "inspect_java_archive", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 JVM .class / JAR / WAR / Spring Boot 静态分析证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_delivery_artifact", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览 LNK/OOXML/OLE2/MSI/PDF 投递载体的 indicators、external_relations 与 ole_streams",
    ),
    ArtifactEdge(
        "inspect_delivery_artifact", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 LNK/Office/OLE2/PDF 初始投递载体静态分析证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_script_artifact", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览脚本 Stager 的 decoded_layers、embedded_payloads 与 indicators",
    ),
    ArtifactEdge(
        "inspect_script_artifact", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 PowerShell/Batch/VBScript/HTA/JScript/Shell 脚本去混淆与行为证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "scan_sample_directory", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览目录级批量初筛的 artifacts、shared_indicators 与 related_file_pairs",
    ),
    ArtifactEdge(
        "scan_sample_directory", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将多样本目录批量初筛与跨文件 IOC 关联证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "scan_sample_directory", "ioc_json_path",
        "refine_ioc_sources", "ioc_json_path",
        "目录级合并 IOC（reverselab-ioc-v1）→ 按来源置信度分层",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "scan_sample_directory", "ioc_json_path",
        "make_yara_stub", "ioc_json_path",
        "目录级合并 IOC（reverselab-ioc-v1）→ 生成团伙/活动级 YARA 规则草案",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "scan_sample_directory", "ioc_json_path",
        "make_sigma_stub", "ioc_json_path",
        "目录级合并 IOC（reverselab-ioc-v1）→ 生成团伙/活动级 Sigma 规则草案",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "extract_obfuscated_strings", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览提取的 obfuscated_strings、stack_strings、encoded_strings 与 recovered_configs",
    ),
    ArtifactEdge(
        "extract_obfuscated_strings", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将混淆字符串与嵌入 C2 配置提取证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "extract_obfuscated_strings", "ioc_json_path",
        "refine_ioc_sources", "ioc_json_path",
        "write_ioc_json=True 时将混淆字符串提取的 reverselab-ioc-v1 送入 IOC 分层去噪",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "extract_obfuscated_strings", "ioc_json_path",
        "make_yara_stub", "ioc_json_path",
        "write_ioc_json=True 时将混淆字符串 IOC 生成 YARA 检测规则草案",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "extract_obfuscated_strings", "ioc_json_path",
        "make_sigma_stub", "ioc_json_path",
        "write_ioc_json=True 时将混淆字符串 IOC 生成 Sigma 检测规则草案",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "diff_binary_artifacts", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览原生二进制结构差分的 highlights、structural_diff 与 ioc_diff",
    ),
    ArtifactEdge(
        "diff_binary_artifacts", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将原生二进制结构差分与安全退化证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "diff_binary_artifacts", "report_path",
        "workspace_read_text", "path",
        "write_report=True 时读取原生二进制结构差分 Markdown 报告",
    ),
    ArtifactEdge(
        "inspect_il2cpp_metadata", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览 Unity IL2CPP 类型/方法/字符串字面量或 Flutter Dart AOT 快照包列表",
    ),
    ArtifactEdge(
        "inspect_il2cpp_metadata", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Unity IL2CPP 元数据或 Flutter Dart AOT 快照分析证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "inspect_windows_dfir", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览 Windows 注册表持久化、EVTX 可疑事件或 Prefetch 引用文件清单",
    ),
    ArtifactEdge(
        "inspect_windows_dfir", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Windows DFIR (regf/evtx/prefetch) 取证分析证据挂载至 Case 调查账本",
    ),
    ArtifactEdge(
        "triage_pe", "markdown_path",
        "workspace_read_text", "path",
        "write_markdown=True 时读取落盘的 PE 初筛 Markdown 报告",
    ),

    # ── 静态分析摘要主线（IDA-first / Ghidra 同构摘要 → 全套下游消费者）──
    *_summary_edges("static_headless_analyze", fmt=""),
    *_summary_edges("ida_headless_analyze", fmt="reverselab-ida-summary-v1"),
    *_summary_edges("ghidra_headless_analyze", fmt="reverselab-ghidra-summary-v2"),

    # ── IOC 线 ──
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "refine_ioc_sources", "ioc_json_path",
        "IOC 提取 → 按 static_confirmed/mixed/note_only 分层",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "make_yara_stub", "ioc_json_path",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "make_sigma_stub", "ioc_json_path",
        format=IOC_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "triage_to_notes", "note_path",
        "extract_iocs_from_summary", "note_path",
        "分析笔记作为 IOC 提取的补充来源（可选）",
    ),
    ArtifactEdge(
        "refine_ioc_sources", "json_path",
        "make_yara_stub", "ioc_json_path",
        "分层后的 IOC 比原始更精确，优先用这个",
        format=IOC_REFINED_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "refine_ioc_sources", "json_path",
        "make_sigma_stub", "ioc_json_path",
        format=IOC_REFINED_SCHEMA_V1,
        accepted_formats=IOC_ACCEPTED_FORMATS,
    ),

    # ── Frida / crypto 线 ──
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "parse_android_crypto_unpack_result", "result_json_path",
        "Frida 运行结果 → 解析 key/iv/crypto op",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "extract_frida_buffers", "result_json_path",
        "Frida 运行结果 → 提取 data_hex 缓冲区",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "solve_crypto_from_evidence", "result_json_path",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "make_crypto_replay_scaffold", "result_json_path",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "postprocess_frida_crypto_result", "result_json_path",
        "一步跑完 parse/solve/replay/carve",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_crypto_unpack_recipe", "output_path",
        "parse_android_crypto_unpack_result", "result_json_path",
        "recipe 已内置 frida 运行，output_path 就是可解析的结果 JSON",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "android_crypto_unpack_recipe", "output_path",
        "postprocess_frida_crypto_result", "result_json_path",
        format=FRIDA_CRYPTO_RESULT_SCHEMA_V1,
        accepted_formats=FRIDA_CRYPTO_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "carve_payloads_from_dump", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页浏览内存 dump / Minidump carve 出的候选载荷与 RWX 区域清单",
    ),
    ArtifactEdge(
        "carve_payloads_from_dump", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 carve 证据 ID 挂接到案件调查账本",
    ),
    ArtifactEdge(
        "inspect_shellcode", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 分页切片查看裸机器码反查出的 WinAPI 哈希、PIC 特征与解密桩",
    ),
    ArtifactEdge(
        "inspect_shellcode", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将 Shellcode 静态分析证据 ID 直接挂接到案件调查账本",
    ),
    ArtifactEdge(
        "make_yara_stub", "rule_path",
        "verify_yara_rule", "rule_path",
        "将刚生成的 YARA 规则草案送入离线自验引擎，确认规则真实命中目标样本",
    ),
    ArtifactEdge(
        "verify_yara_rule", "evidence_id",
        "inspect_analysis_view", "source_ref",
        "通过 evidence_id 查看离线 YARA 匹配命中的字符串偏移与规则评估明细",
    ),
    ArtifactEdge(
        "verify_yara_rule", "evidence_id",
        "case_attach_evidence", "evidence_id",
        "将离线 YARA 规则自验证据挂接到案件调查账本",
    ),

    # ── 工作流编排线 ──
    ArtifactEdge(
        "sample_full_workup", "manifest_path",
        "sample_autopilot_round", "manifest_path",
        "总控 manifest 同样可作为轮次输入",
        format=WORKUP_MANIFEST_SCHEMA_V1,
        accepted_formats=WORKUP_MANIFEST_ACCEPTED_FORMATS,
    ),
    ArtifactEdge(
        "sample_full_workup", "summary_path",
        "make_x64dbg_breakpoint_script", "summary_path",
        "工作流内部已产 IDA/Ghidra 同构 summary，可直接复用而不重跑静态分析",
        format="",
        accepted_formats=SUMMARY_ACCEPTED_FORMATS,
    ),

    # ── CTF 线 ──
    ArtifactEdge(
        "ctf_save_request", "path",
        "run_sqlmap_request", "request_path",
        "保存的 raw HTTP request → sqlmap -r",
    ),
)


def edges_from(tool: str) -> tuple[ArtifactEdge, ...]:
    """该工具产出的、可被下游消费的路径。"""
    return tuple(e for e in ARTIFACT_EDGES if e.from_tool == tool)


def edges_to(tool: str) -> tuple[ArtifactEdge, ...]:
    """该工具接受的、可能来自上游的路径。"""
    return tuple(e for e in ARTIFACT_EDGES if e.to_tool == tool)


def describe_edges(tool: str) -> str:
    """生成一段可拼进工具描述的单行说明；没有接线时返回空串。

    直接拼进 docstring 会在 124 个工具上重复同一句话，所以只在
    `sample_full_workup` 这类编排工具上用；其余场景由 catalog 快照承载。
    """
    upstream = edges_to(tool)
    downstream = edges_from(tool)
    parts = []
    if upstream:
        refs = ", ".join(f"{e.from_tool} -> {e.to_param}" for e in upstream)
        parts.append(f"输入来源: {refs}")
    if downstream:
        refs = ", ".join(f"{e.from_key} -> {e.to_tool}" for e in downstream)
        parts.append(f"输出去向: {refs}")
    return "; ".join(parts)
