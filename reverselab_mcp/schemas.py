"""高频工具的返回结构声明。

之前所有工具都标 `-> dict[str, Any]`，FastMCP 只能推导出
`{"type": "object", "additionalProperties": true}` —— 对调用方零信息量。
agent 得靠猜字段名，宿主也没法做结构化校验。

这里用 TypedDict 声明真实返回的键，FastMCP 会自动广告成 `outputSchema`。
只覆盖高频工具；低频工具保持 `dict[str, Any]` 也不影响，广告出的宽松
object schema 依然是合法契约。

约定（**不要改成 `total=False`**）：

  * 本模块**不能**加 `from __future__ import annotations` —— PEP 563 把注解
    变成字符串，`TypedDict` 的 `__required_keys__` 就会把所有字段算成必填，
    `NotRequired` 静默失效（实测：加了 future import 后 optional 集合为空）。
  * 用 `TypedDict` + `NotRequired[T | None]`，不用 `total=False`。
    mcp 1.28.0 的 `_create_model_from_typeddict` 对可选字段设 `default=None`，
    但生成的 JSON schema 只写 `{"type": "string"}`，模型与 schema 不一致 ——
    结果是**任何调用都失败**，报 `Output validation error: None is not of type
    'string'`。写成 `NotRequired[str | None]` 才会生成
    `{"anyOf": [{"type": "string"}, {"type": "null"}], "default": null}`，
    两边自洽。tests/test_mcp_output_schemas.py 有一条专门的回归测试。
  * 每个工具级 TypedDict 继承 `_ToolResultEnvelope`，自动携带 `error` /
    `error_detail` 及 `clip_response` 溢出落盘键 —— 避免 15 处手写复制漂移。
  * 未声明的键不会被拒绝（Pydantic 默认忽略额外字段），所以这里列的是
    "已知键"而不是白名单；键名与实现里 `return {...}` 逐字一致，由
    tests/test_mcp_output_schemas.py 对照实现做静态校验。
"""

from typing import Any, NotRequired, TypedDict


class _ToolResultEnvelope(TypedDict):
    """所有工具级返回结构共享的错误投影与响应溢出信封字段。"""

    error: NotRequired[str | None]
    # 结构化错误：分类 + 修复建议。见 reverselab_mcp/error_projection.py
    error_detail: NotRequired[dict[str, Any] | None]
    # 响应截断/溢出落盘字段。见 reverselab_mcp/utils.py::clip_response
    complete_response_path: NotRequired[str | None]
    truncation_note: NotRequired[str | None]
    truncated: NotRequired[bool | None]
    original_chars: NotRequired[int | None]
    reason: NotRequired[str | None]
    preview: NotRequired[str | None]


class _RizinEnvelope(_ToolResultEnvelope):
    """rz-bin 系列工具共享的外部 CLI 输出信封。"""

    tool: NotRequired[str | None]
    option: NotRequired[str | None]
    returncode: NotRequired[int | None]
    stdout: NotRequired[Any | None]
    stderr: NotRequired[str | None]


class HashFileResult(_ToolResultEnvelope):
    """`hash_file` —— 文件摘要。"""

    path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    md5: NotRequired[str | None]
    sha1: NotRequired[str | None]
    sha256: NotRequired[str | None]


class ExternalToolResult(_RizinEnvelope):
    """外部 CLI 的原始输出信封（diec / rz-bin 等）。"""

    args: NotRequired[list[str] | None]


class RizinBinInfoResult(_RizinEnvelope):
    """`rizin_bin_info` —— rz-bin -I 的 JSON。"""


class RizinSectionsResult(_RizinEnvelope):
    """`rizin_sections` —— rz-bin -S 的 JSON。"""


class RizinImportsResult(_RizinEnvelope):
    """`rizin_imports` —— rz-bin -i 的信封。

    导入表在 `stdout` 里（rz-bin 的 JSON 原文），不在顶层。实现走
    `rz_bin_json()`，返回形状是 `{tool, option, returncode, stdout, stderr}`。
    顶层 `imports` / `imports_total` 是早期版本声明的幽灵字段 —— 运行时不
    存在，agent 按 schema 读会拿到 None。
    """


class RizinStringsResult(_RizinEnvelope):
    """`rizin_strings` —— rz-bin -zz 的信封。

    字符串在 `stdout.strings` 里（实现走 `rz_strings_text()`，把文本行包成
    `{"strings": [...], "strings_total": N, "format": "rz-bin text lines"}`）。
    顶层 `strings` / `strings_returned` 是幽灵字段。
    """


class PatternMatchItem(TypedDict):
    """`search_pattern` 的单条匹配。"""

    offset: NotRequired[int | None]
    offset_hex: NotRequired[str | None]
    matched_bytes_hex: NotRequired[str | None]


class SampleItem(TypedDict):
    """`list_samples` 的单个样本条目。"""

    path: NotRequired[str | None]
    relative_path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    mtime: NotRequired[float | None]
    sha256: NotRequired[str | None]


class GhidraSummaryItem(TypedDict):
    """`ghidra_summary_list` 的单个 summary 条目。"""

    path: NotRequired[str | None]
    name: NotRequired[str | None]
    size: NotRequired[int | None]
    mtime: NotRequired[float | None]


class SearchPatternResult(_ToolResultEnvelope):
    """`search_pattern` —— 十六进制 pattern 匹配。"""

    path: NotRequired[str | None]
    pattern: NotRequired[str | None]
    pattern_length: NotRequired[int | None]
    start_offset: NotRequired[int | None]
    matches: NotRequired[list[PatternMatchItem] | None]
    matches_returned: NotRequired[int | None]
    # 没有 matches_total —— 实现达到 max_matches 即 break，从不统计全量匹配数


class PeAddressToOffsetResult(_ToolResultEnvelope):
    """`pe_address_to_offset` —— 地址换算结果。"""

    path: NotRequired[str | None]
    address: NotRequired[Any | None]
    address_type: NotRequired[str | None]
    file_offset: NotRequired[int | None]
    file_offset_hex: NotRequired[str | None]
    # rva 只在 address_type 能推出 RVA 时出现；rva_hex 在无 rva 时是空串
    rva: NotRequired[int | None]
    rva_hex: NotRequired[str | None]
    image_base: NotRequired[int | None]
    image_base_hex: NotRequired[str | None]
    section: NotRequired[str | None]
    # 没有 address_hex —— 实现只产出 file_offset_hex / rva_hex / image_base_hex


class ListSamplesResult(_ToolResultEnvelope):
    """`list_samples` —— 样本清单。"""

    root: NotRequired[str | None]
    samples: NotRequired[list[SampleItem] | None]
    samples_returned: NotRequired[int | None]


class AndroidDeviceInfoResult(_ToolResultEnvelope):
    """`android_device_info` —— 设备属性。"""

    serial: NotRequired[str | None]
    properties: NotRequired[dict[str, str] | None]
    root_available: NotRequired[bool | None]
    root_id: NotRequired[str | None]
    shell_id: NotRequired[str | None]


class AndroidListPackagesResult(_ToolResultEnvelope):
    """`android_list_packages` —— 设备上的包名。"""

    serial: NotRequired[str | None]
    query: NotRequired[str | None]
    packages: NotRequired[list[str] | None]
    packages_returned: NotRequired[int | None]


class KbRouterResult(_ToolResultEnvelope):
    """`kb_router` —— 知识库路由结果。"""

    query: NotRequired[str | None]
    boards_searched: NotRequired[list[str] | None]
    unavailable: NotRequired[dict[str, str] | None]
    by_board: NotRequired[dict[str, Any] | None]
    top: NotRequired[list[Any] | None]
    total: NotRequired[int | None]


class GhidraSummaryListResult(_ToolResultEnvelope):
    """`ghidra_summary_list` —— 已导出的 summary 清单。"""

    summaries: NotRequired[list[GhidraSummaryItem] | None]
    summaries_total: NotRequired[int | None]


class TriagePeResult(_ToolResultEnvelope):
    """`triage_pe` —— 组合初筛。

    路径在 `hashes.path` 里，顶层没有 `path` 键。各子项都是外部 CLI 的
    信封（`{tool, option, returncode, stdout, stderr}`），真正的数据在各自的
    `stdout` 下；当本机缺失 `diec` 或 `rz-bin` 时，自动回落至零依赖
    `reverselab_core.pe_inspect` 并在 `fallback_used` / `pe_inspect` 中标明。
    """

    hashes: NotRequired[dict[str, Any] | None]
    die_scan: NotRequired[dict[str, Any] | None]
    die_entropy: NotRequired[dict[str, Any] | None]
    rizin_info: NotRequired[dict[str, Any] | None]
    sections: NotRequired[dict[str, Any] | None]
    imports: NotRequired[dict[str, Any] | None]
    strings: NotRequired[dict[str, Any] | None]
    fallback_used: NotRequired[bool | None]
    missing_external_tools: NotRequired[list[str] | None]
    pe_inspect: NotRequired[dict[str, Any] | None]
    markdown_path: NotRequired[str | None]


class ToolGraphResult(_ToolResultEnvelope):
    """`mcp_tool_graph` —— 工具接线图。"""

    tools: NotRequired[list[str] | None]
    edges: NotRequired[list[Any] | None]
    counts: NotRequired[dict[str, Any] | None]
    query: NotRequired[str | None]


class _EnvelopeV1Result(_ToolResultEnvelope):
    """`reverselab.envelope.v1` 共享结构字段（避开 Pydantic BaseModel.schema 保留名告警）。"""

    envelope_schema: NotRequired[str | None]
    ok: NotRequired[bool | None]
    operation: NotRequired[str | None]
    engine: NotRequired[str | None]
    target: NotRequired[dict[str, Any] | None]
    findings: NotRequired[Any | None]
    evidence_ref: NotRequired[str | None]
    coverage: NotRequired[dict[str, Any] | None]
    unknowns: NotRequired[list[Any] | None]
    metadata: NotRequired[dict[str, Any] | None]


class CaseStateResult(_EnvelopeV1Result):
    """`case_state` —— Case 调查账本状态摘要。"""

    case: NotRequired[str | None]
    manifest_path: NotRequired[str | None]
    created: NotRequired[bool | None]
    counts: NotRequired[dict[str, Any] | None]


class CaseAttachEvidenceResult(_EnvelopeV1Result):
    """`case_attach_evidence` —— 挂载证据至 Case 账本。"""

    case: NotRequired[str | None]
    manifest_path: NotRequired[str | None]
    evidence_id: NotRequired[str | None]
    created: NotRequired[bool | None]
    added_unknowns: NotRequired[list[Any] | None]


class CaseRecordClaimResult(_EnvelopeV1Result):
    """`case_record_claim` —— 新增或更新假设与未知项。"""

    case: NotRequired[str | None]
    manifest_path: NotRequired[str | None]
    claim_id: NotRequired[str | None]
    kind: NotRequired[str | None]
    status: NotRequired[str | None]
    claim: NotRequired[dict[str, Any] | None]


class CaseExportReportResult(_EnvelopeV1Result):
    """`case_export_report` —— 导出带证据溯源的 Markdown（及可选离线 HTML / SARIF 2.1.0）调查报告。"""

    case: NotRequired[str | None]
    manifest_path: NotRequired[str | None]
    report_path: NotRequired[str | None]
    html_report_path: NotRequired[str | None]
    sarif_report_path: NotRequired[str | None]
    counts: NotRequired[dict[str, Any] | None]


class TriageApkResult(_EnvelopeV1Result):
    """`triage_apk` —— 零依赖纯静态 APK 初筛结果。"""

    evidence_id: NotRequired[str | None]
    package: NotRequired[str | None]
    packers: NotRequired[list[Any] | None]
    abis: NotRequired[list[str] | None]


class TriageElfResult(_EnvelopeV1Result):
    """`triage_elf` —— 零依赖纯静态 ELF 与 checksec 结果。"""

    evidence_id: NotRequired[str | None]
    arch: NotRequired[str | None]
    checksec: NotRequired[dict[str, Any] | None]
    gdb_script_path: NotRequired[str | None]


class InspectPythonBundleResult(_EnvelopeV1Result):
    """`inspect_python_bundle` —— PyInstaller / .pyc / Nuitka / Cython 静态分析结果。"""

    evidence_id: NotRequired[str | None]
    is_python_bundle: NotRequired[bool | None]
    bundle_type: NotRequired[str | None]


class DiffStaticSummariesResult(_EnvelopeV1Result):
    """`diff_static_summaries` —— 跨版本 / 补丁静态摘要差分结果。"""

    evidence_id: NotRequired[str | None]
    counts: NotRequired[dict[str, Any] | None]
    before_summary_path: NotRequired[str | None]
    after_summary_path: NotRequired[str | None]


class TriageMachoResult(_EnvelopeV1Result):
    """`triage_macho` —— 零依赖纯静态 Mach-O / Universal Fat / iOS IPA 初筛结果。"""

    evidence_id: NotRequired[str | None]
    format: NotRequired[str | None]
    archs: NotRequired[list[str] | None]
    hardening: NotRequired[dict[str, Any] | None]
    dangerous_entitlements: NotRequired[list[str] | None]


class InspectRustBinaryResult(_EnvelopeV1Result):
    """`inspect_rust_binary` —— 零依赖纯静态 Rust 工具链、crate 依赖与 panic 路径恢复结果。"""

    evidence_id: NotRequired[str | None]
    is_rust: NotRequired[bool | None]
    rustc_version: NotRequired[str | None]
    crate_count: NotRequired[int | None]
    crypto_crates: NotRequired[list[str] | None]


class InspectFirmwareImageResult(_EnvelopeV1Result):
    """`inspect_firmware_image` —— 零依赖纯静态固件魔数扫描、文件系统头与分块熵图结果。"""

    evidence_id: NotRequired[str | None]
    overall_entropy: NotRequired[float | None]
    signature_count: NotRequired[int | None]
    filesystems: NotRequired[list[str] | None]
    bootloaders: NotRequired[list[str] | None]


class InspectJavaArchiveResult(_EnvelopeV1Result):
    """`inspect_java_archive` —— 零依赖纯静态 Java .class / JAR / WAR / Spring Boot 字节码分析结果。"""

    evidence_id: NotRequired[str | None]
    is_java: NotRequired[bool | None]
    format: NotRequired[str | None]
    main_class: NotRequired[str | None]
    is_spring_boot: NotRequired[bool | None]
    is_java_agent: NotRequired[bool | None]
    class_count: NotRequired[int | None]
    sink_categories: NotRequired[list[str] | None]
    notable_dependencies: NotRequired[list[Any] | None]


class InspectDeliveryArtifactResult(_EnvelopeV1Result):
    """`inspect_delivery_artifact` —— 零依赖纯静态 Windows LNK / Office OOXML / OLE2 / MSI / PDF 投递载体分析结果。"""

    evidence_id: NotRequired[str | None]
    is_delivery_artifact: NotRequired[bool | None]
    format: NotRequired[str | None]
    risk_level: NotRequired[str | None]
    has_macros: NotRequired[bool | None]
    lolbins: NotRequired[list[str] | None]
    urls: NotRequired[list[str] | None]
    indicators: NotRequired[list[str] | None]


class InspectScriptArtifactResult(_EnvelopeV1Result):
    """`inspect_script_artifact` —— 零依赖纯静态 PowerShell/Batch/VBScript/HTA/JScript/Shell 去混淆与 Stager 分析结果。"""

    evidence_id: NotRequired[str | None]
    is_script_artifact: NotRequired[bool | None]
    language: NotRequired[str | None]
    risk_level: NotRequired[str | None]
    decoded_layer_count: NotRequired[int | None]
    obfuscation_techniques: NotRequired[list[str] | None]
    behavior_categories: NotRequired[list[str] | None]
    lolbins: NotRequired[list[str] | None]
    urls: NotRequired[list[str] | None]
    indicators: NotRequired[list[str] | None]


class ScanSampleDirectoryResult(_EnvelopeV1Result):
    """`scan_sample_directory` —— 零依赖防 Junction 穿透目录级批量初筛与跨样本 IOC 关联结果。"""

    evidence_id: NotRequired[str | None]
    campaign: NotRequired[str | None]
    counts: NotRequired[dict[str, Any] | None]
    shared_indicators: NotRequired[list[Any] | None]
    ioc_json_path: NotRequired[str | None]
    stix_json_path: NotRequired[str | None]
    report_path: NotRequired[str | None]


class ExtractObfuscatedStringsResult(_EnvelopeV1Result):
    """`extract_obfuscated_strings` —— 零依赖纯静态混淆/栈/XOR/ADD/ROL/Base64/Hex 字符串与 C2 配置提取结果。"""

    evidence_id: NotRequired[str | None]
    artifact_format: NotRequired[str | None]
    counts: NotRequired[dict[str, Any] | None]
    method_counts: NotRequired[dict[str, int] | None]
    recovered_configs: NotRequired[list[Any] | None]
    ioc_json_path: NotRequired[str | None]


class DiffBinaryArtifactsResult(_EnvelopeV1Result):
    """`diff_binary_artifacts` —— 零依赖纯静态原生二进制直接结构差分与风险变化评估结果。"""

    evidence_id: NotRequired[str | None]
    identical_bytes: NotRequired[bool | None]
    risk_delta: NotRequired[str | None]
    counts: NotRequired[dict[str, Any] | None]
    highlights: NotRequired[list[Any] | None]
    before_path: NotRequired[str | None]
    after_path: NotRequired[str | None]
    report_path: NotRequired[str | None]


class InspectIl2cppMetadataResult(_EnvelopeV1Result):
    """`inspect_il2cpp_metadata` —— 零依赖纯静态 Unity IL2CPP global-metadata.dat 与 Flutter Dart AOT Snapshot 分析结果。"""

    evidence_id: NotRequired[str | None]
    format: NotRequired[str | None]
    is_il2cpp_metadata: NotRequired[bool | None]
    is_flutter_snapshot: NotRequired[bool | None]
    encrypted_or_obfuscated: NotRequired[bool | None]
    metadata_version: NotRequired[int | None]
    counts: NotRequired[dict[str, Any] | None]
    user_assemblies: NotRequired[list[str] | None]
    suspicious_methods: NotRequired[list[str] | None]
    urls: NotRequired[list[str] | None]


class InspectWindowsDfirResult(_EnvelopeV1Result):
    """`inspect_windows_dfir` —— 零依赖纯静态 Windows 注册表 Hive (regf)、事件日志 (.evtx) 与 Prefetch (.pf / MAM) 取证分析结果。"""

    evidence_id: NotRequired[str | None]
    is_windows_dfir: NotRequired[bool | None]
    artifact_type: NotRequired[str | None]
    risk_level: NotRequired[str | None]
    persistence_entries: NotRequired[list[Any] | None]
    execution_artifacts: NotRequired[list[Any] | None]
    suspicious_events: NotRequired[list[Any] | None]
    urls: NotRequired[list[str] | None]
    lolbins: NotRequired[list[str] | None]


class InspectShellcodeResult(_EnvelopeV1Result):
    """`inspect_shellcode` —— 零依赖纯静态 x86/x64/ARM64 裸机器码 PIC 模式、WinAPI 哈希反查与解密桩分析结果。"""

    evidence_id: NotRequired[str | None]
    is_shellcode: NotRequired[bool | None]
    arch: NotRequired[str | None]
    confidence: NotRequired[str | None]
    risk_level: NotRequired[str | None]
    techniques: NotRequired[list[str] | None]
    resolved_api_names: NotRequired[list[str] | None]
    hash_algorithms: NotRequired[list[str] | None]
    decoder_stubs: NotRequired[list[Any] | None]
    urls: NotRequired[list[str] | None]


class VerifyYaraRuleResult(_EnvelopeV1Result):
    """`verify_yara_rule` —— 零依赖离线 YARA 语法校验与单文件/目录规则自验匹配结果。"""

    evidence_id: NotRequired[str | None]
    syntax_valid: NotRequired[bool | None]
    matched: NotRequired[bool | None]
    rule_count: NotRequired[int | None]
    targets_scanned: NotRequired[int | None]
    matched_targets: NotRequired[int | None]
    matched_rules: NotRequired[list[str] | None]
    rule_path: NotRequired[str | None]
    target_path: NotRequired[str | None]


class ReAutopilotRunResult(_EnvelopeV1Result):
    """`re_autopilot_run` —— 零依赖通用二进制自治逆向闭环结果。"""

    case: NotRequired[str | None]
    board: NotRequired[str | None]
    status: NotRequired[str | None]
    round_id: NotRequired[str | None]
    manifest_path: NotRequired[str | None]
    report_path: NotRequired[str | None]
    planned_adapters: NotRequired[list[str] | None]
    evidence_ids: NotRequired[list[str] | None]
    kb_hits: NotRequired[list[Any] | None]
    next_actions: NotRequired[list[str] | None]
    ledger_counts: NotRequired[dict[str, Any] | None]
