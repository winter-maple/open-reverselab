"""工具之间的产物接线声明。

**问题**：路径链本身是通的 —— `extract_iocs_from_summary` 返回 `json_path`，
`refine_ioc_sources` 接受 `ioc_json_path`，agent 把前者填进后者就能跑。但两边
的描述都不提对方，agent 只能靠字段名猜"这两个是不是一回事"。

实测（2026-10-13）：110 个工具里**没有一个**描述提到上下游。猜错的代价是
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
consumer 的 accepted_formats 里，否则测试失败。Ghidra summary 是唯一有真实
版本约束的产物 —— Java 导出器写 `export_schema`，`load_summary()` 据此拒绝
未知格式。其余产物是普通路径（JSON 文本、脚本、笔记），无版本语义。
"""

from __future__ import annotations

from typing import Any, NamedTuple


class ArtifactEdge(NamedTuple):
    """一条「A 产出的路径可以喂给 B」的接线。"""

    from_tool: str
    from_key: str
    to_tool: str
    to_param: str
    note: str = ""
    format: str = ""
    accepted_formats: frozenset[str] = frozenset()


# 只声明**已验证可用**的边：producer 确实返回该键，consumer 确实接受该参数。
# 新增边时先在真实链路里跑通，再写进来 —— 测试会校验两端存在，但校验不了
# 「语义上真的匹配」（比如 summary 的 v1 和 v2 格式差异）。
ARTIFACT_EDGES: tuple[ArtifactEdge, ...] = (
    # ── Ghidra summary 主线 ──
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
        "ghidra_headless_analyze", "summary_path",
        "inspect_analysis_view", "source_ref",
        "把 Ghidra 导出的 summary 路径直接喂给切片工具分页读取，避免一次性加载过大 JSON",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "ghidra_summary_overview", "summary_path",
        "Ghidra 分析产出 → 所有 ghidra_summary_* 读取工具",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "ghidra_summary_call_focus", "summary_path",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "make_x64dbg_breakpoint_script", "summary_path",
        "summary_path 可选；省略则只按样本导入表选断点",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "make_procmon_filters", "summary_path",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "triage_to_notes", "summary_path",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "extract_iocs_from_summary", "summary_path",
        "IOC 提取的主输入",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "make_pe_crypto_unpack_plan", "summary_path",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "make_yara_stub", "summary_path",
        "可选，用于补充字符串/导入特征",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),
    ArtifactEdge(
        "ghidra_headless_analyze", "summary_path",
        "make_sigma_stub", "summary_path",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
    ),

    # ── IOC 线 ──
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "refine_ioc_sources", "ioc_json_path",
        "IOC 提取 → 按 static_confirmed/mixed/note_only 分层",
    ),
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "make_yara_stub", "ioc_json_path",
    ),
    ArtifactEdge(
        "extract_iocs_from_summary", "json_path",
        "make_sigma_stub", "ioc_json_path",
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
    ),
    ArtifactEdge(
        "refine_ioc_sources", "json_path",
        "make_sigma_stub", "ioc_json_path",
    ),

    # ── Frida / crypto 线 ──
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "parse_android_crypto_unpack_result", "result_json_path",
        "Frida 运行结果 → 解析 key/iv/crypto op",
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "extract_frida_buffers", "result_json_path",
        "Frida 运行结果 → 提取 data_hex 缓冲区",
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "solve_crypto_from_evidence", "result_json_path",
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "make_crypto_replay_scaffold", "result_json_path",
    ),
    ArtifactEdge(
        "android_frida_run_script", "output_path",
        "postprocess_frida_crypto_result", "result_json_path",
        "一步跑完 parse/solve/replay/carve",
    ),
    ArtifactEdge(
        "android_crypto_unpack_recipe", "output_path",
        "parse_android_crypto_unpack_result", "result_json_path",
        "recipe 已内置 frida 运行，output_path 就是可解析的结果 JSON",
    ),
    ArtifactEdge(
        "android_crypto_unpack_recipe", "output_path",
        "postprocess_frida_crypto_result", "result_json_path",
    ),

    # ── 工作流编排线 ──
    ArtifactEdge(
        "sample_full_workup", "manifest_path",
        "sample_autopilot_round", "manifest_path",
        "总控 manifest 同样可作为轮次输入",
    ),
    ArtifactEdge(
        "sample_full_workup", "summary_path",
        "make_x64dbg_breakpoint_script", "summary_path",
        "工作流内部已产 summary，可直接复用而不重跑 Ghidra",
        format="reverselab-ghidra-summary-v2",
        accepted_formats=frozenset({"reverselab-ghidra-summary-v1", "reverselab-ghidra-summary-v2", "legacy"}),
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

    直接拼进 docstring 会在 110 个工具上重复同一句话，所以只在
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


def graph(tool: str = "") -> dict[str, Any]:
    """完整的工具接线图，或单个工具的相关边。

    给 agent 一次调用拿到全景，不必逐个工具读 `_meta`。只读，不执行任何工具。

    返回结构：

      tools  涉及的产者/消费者工具名（排序）
      edges  边列表，每条含 from/key、to/param、可选的 format
      counts 边数统计
    """
    selected = (
        [e for e in ARTIFACT_EDGES if e.from_tool == tool or e.to_tool == tool]
        if tool.strip()
        else list(ARTIFACT_EDGES)
    )

    edges: list[dict[str, Any]] = []
    for e in selected:
        row: dict[str, Any] = {
            "from": e.from_tool,
            "key": e.from_key,
            "to": e.to_tool,
            "param": e.to_param,
        }
        if e.note:
            row["note"] = e.note
        if e.format:
            row["format"] = e.format
            row["accepted_formats"] = sorted(e.accepted_formats)
        edges.append(row)

    tools = sorted({e.from_tool for e in selected} | {e.to_tool for e in selected})
    return {
        "tools": tools,
        "edges": edges,
        "counts": {
            "edges": len(edges),
            "tools": len(tools),
            "with_format": sum(1 for e in selected if e.format),
        },
        "query": tool,
    }
