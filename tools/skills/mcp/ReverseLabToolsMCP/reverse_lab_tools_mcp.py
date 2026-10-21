# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "mcp>=1.2.0,<2",
#     "pycryptodome>=3.20.0,<4",
# ]
# ///

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from reverselab_mcp.audit import append_audit
from reverselab_mcp.config import REVERSE_ROOT, SERVER_NAME, linked_worktree_notice
from reverselab_mcp import artifact_edges
from reverselab_mcp.artifact_edges import edges_from, edges_to
from reverselab_mcp.effects import annotations_for
from reverselab_mcp.schemas import (
    AndroidDeviceInfoResult,
    AndroidListPackagesResult,
    ExternalToolResult,
    GhidraSummaryListResult,
    HashFileResult,
    KbRouterResult,
    ListSamplesResult,
    PeAddressToOffsetResult,
    RizinBinInfoResult,
    RizinImportsResult,
    RizinSectionsResult,
    RizinStringsResult,
    SearchPatternResult,
    TriagePeResult,
    ToolGraphResult,
)
from reverselab_mcp.errors import error_response
from reverselab_mcp.input_guard import make_structured_error_tool_manager
from reverselab_mcp.paths import resolve_file
from reverselab_mcp.utils import clip_response
from reverselab_mcp.tools import (
    android_mumu,
    analysis_notes,
    crypto_unpack,
    debug_scripts,
    ghidra_headless,
    ghidra_summary,
    ioc_extract,
    mcp_update,
    mutations,
    patch_reports,
    procmon_filters,
    python_re_tools,
    rea_bridge,
    rizin_write,
    sample_crud,
    sigma_stub,
    toolbox,
    triage,
    unpack_intake,
    web_ctf,
    workflow,
    workspace_crud,
    yara_stub,
)


mcp = FastMCP(SERVER_NAME)

# 参数校验失败也走结构化错误（见 reverselab_mcp/input_guard.py）。
# 校验发生在 Tool.run() 内部、wrapper 函数之前，只有覆盖 ToolManager 能拦到。
mcp._tool_manager = make_structured_error_tool_manager()()

def _active_profile() -> str:
    env_profile = os.environ.get("REVERSELAB_MCP_PROFILE", "").strip().lower()
    if env_profile:
        return env_profile
    for i, arg in enumerate(sys.argv):
        if arg == "--profile" and i + 1 < len(sys.argv):
            return sys.argv[i + 1].strip().lower()
        if arg.startswith("--profile="):
            return arg.split("=", 1)[1].strip().lower()
    return "all"


_ACTIVE_PROFILE = _active_profile()


def _is_tool_in_profile(tool_name: str, profile: str) -> bool:
    if profile in {"", "all", "full"}:
        return True

    is_common = not (
        tool_name.startswith("android_")
        or tool_name.startswith("ctf_")
        or tool_name.startswith("run_ctf")
        or tool_name.startswith("run_sqlmap")
        or tool_name.startswith("http_probe")
        or tool_name.startswith("burp_")
        or any(
            tool_name.startswith(p)
            for p in [
                "ghidra_",
                "rizin_",
                "triage_",
                "die_",
                "search_pattern",
                "patch_bytes",
                "patch_pattern",
                "patch_pe",
                "pe_",
                "make_x64dbg",
                "make_procmon",
                "make_pe",
                "procmon_",
                "make_yara",
                "make_sigma",
                "sample_",
                "extract_iocs",
                "refine_ioc",
                "extract_frida",
                "postprocess_frida",
                "solve_crypto",
                "carve_payloads",
                "make_crypto",
            ]
        )
    )

    if profile in {"minimal", "core"}:
        return is_common

    if profile in {"android", "apk", "apk-reverse"}:
        return is_common or tool_name.startswith("android_") or "android" in tool_name

    if profile in {"pe", "pe-reverse", "windows"}:
        return is_common or any(
            tool_name.startswith(p)
            for p in [
                "ghidra_",
                "rizin_",
                "triage_",
                "die_",
                "search_pattern",
                "patch_bytes",
                "patch_pattern",
                "patch_pe",
                "pe_",
                "make_x64dbg",
                "make_procmon",
                "make_pe",
                "procmon_",
                "make_yara",
                "make_sigma",
                "sample_",
                "extract_iocs",
                "refine_ioc",
                "extract_frida",
                "postprocess_frida",
                "solve_crypto",
                "carve_payloads",
                "make_crypto",
            ]
        )

    if profile in {"ctf", "web", "ctf-website"}:
        return (
            is_common
            or tool_name.startswith("ctf_")
            or tool_name.startswith("run_ctf")
            or tool_name.startswith("run_sqlmap")
            or tool_name.startswith("http_probe")
            or tool_name.startswith("burp_")
        )

    return True


# 工具注册的唯一入口：注解从 effects.EFFECTS 按函数名机械派生，不手写。
# 缺条目的工具在这里 KeyError，服务起不来 —— 这是刻意的，注解是宿主 agent
# 判断「能不能自动批」的唯一依据，缺失比报错更危险。
#
# meta 里带 `x-artifact-edges`：这个工具产出的哪个键可以喂给谁。路径链本身是通的
# （producer 返回路径，consumer 接受路径），但两边描述都不提对方，agent 只能靠
# 字段名猜。接线图放进 meta 后随 tools/list 一起送到客户端，每条边约 60 字节。
def _tool(
    name: str = "",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """注册一个 MCP 工具；名字省略时用函数名。

    显式名字用于「公开工具名与 Python 函数名不一致」的场景 —— 工具名是公开
    API 契约，函数名是实现细节，重命名任一侧不该要求同步改另一侧。

    效应表、输出 schema、接线图、审计覆盖的 AST 扫描器统一用
    `effects.tool_name_from_ast()` 解析装饰器，所以两边名字不一致时各扫描器
    不会各解析各的。
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = name or func.__name__
        if not _is_tool_in_profile(tool_name, _ACTIVE_PROFILE):
            return func
        meta = tool_meta(tool_name)
        return mcp.tool(
            name=tool_name,
            annotations=annotations_for(tool_name),
            meta=meta or None,
        )(func)

    return decorate


def tool_meta(name: str) -> dict[str, Any]:
    """该工具的接线图；没有上下游时返回空 dict（不塞空对象进 meta）。"""
    upstream = edges_to(name)
    downstream = edges_from(name)
    edges: dict[str, Any] = {}
    if upstream:
        edges["consumes"] = [
            {"key": e.to_param, "from": e.from_tool, "produces": e.from_key}
            for e in upstream
        ]
    if downstream:
        edges["produces"] = [
            {
                "key": e.from_key,
                "to": e.to_tool,
                "param": e.to_param,
                # 有格式约束的产物把标识带上；无约束的省略，省字节
                **({"format": e.format} if e.format else {}),
            }
            for e in downstream
        ]
    return {"x-artifact-edges": edges} if edges else {}


# linked worktree 里白名单会静默指向空目录：把提示挂到「缺文件 / 越界」类错误上，
# 否则调用方只看到 not found，容易把「worktree 没有样本」当成「样本不存在」。
# 响应统一在这里做尺寸上限：过大响应会让服务端阻塞在 stdio 管道写操作上。
#
# audit=True 用于「会落盘产物」的工具（ghidra / unpack / ioc / yara / sigma /
# notes / workflow …）。破坏性操作（样本增删、patch）各自在实现里写审计，覆盖的
# 是"动了什么"；这里覆盖的是"生成了什么"——两类都需要可追溯，此前只有前者有账。
def _safe_call(
    func: Callable[..., dict[str, Any]],
    *args: Any,
    audit: bool = False,
    **kwargs: Any,
) -> Any:
    """调用实现函数并把异常投影成结构化错误。

    返回 `Any` 而非 `dict[str, Any]`：成功路径返回实现自己的结构（可能是
    声明了 outputSchema 的 TypedDict），失败路径返回错误信封，两者不是同一
    类型。返回类型契约由各工具函数的 `-> XxxResult` 声明承担，pyrefly 据此
    生成 outputSchema 校验；这里若标 `dict[str, Any]`，每个声明了 TypedDict
    返回类型的工具都会报 bad-return。
    """
    try:
        result = func(*args, **kwargs)
    except Exception as exc:
        response = clip_response(error_response(exc))
        if audit:
            _audit_tool_call(func, args, kwargs, response, status="error")
        return response
    response = clip_response(result)
    if audit:
        _audit_tool_call(func, args, kwargs, response, status="ok")
    return response


def _audit_tool_call(
    func: Callable[..., dict[str, Any]],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    response: dict[str, Any],
    status: str,
) -> None:
    """Record a file-producing tool call. Never raises — an audit failure must
    not turn a successful analysis into a tool error."""
    try:
        # 只记路径类字段，不记整个响应：响应可能含样本内容或大段反编译输出。
        artifacts = {
            key: value
            for key, value in response.items()
            if key.endswith("_path") or key in {"path", "output_path", "report_path", "note_path", "manifest_path"}
            and isinstance(value, str)
        }
        append_audit(
            {
                "action": func.__name__,
                "module": func.__module__.rsplit(".", 1)[-1],
                "status": status,
                "artifacts": artifacts,
                "error": response.get("error", "") if status == "error" else "",
            }
        )
    except Exception:
        pass


@_tool()
def hash_file(path: str) -> HashFileResult:
    """计算文件 MD5/SHA1/SHA256 和大小。"""
    return _safe_call(triage.hash_file, path)


@_tool()
def die_scan(path: str, deep: bool = False, heuristic: bool = False, entropy: bool = False) -> ExternalToolResult:
    """使用 DiE/diec 扫描文件类型、编译器、packer/signature。默认 JSON 输出。"""
    return _safe_call(triage.die_scan, path, deep, heuristic, entropy)


@_tool()
def rizin_bin_info(path: str) -> RizinBinInfoResult:
    """使用 rz-bin -j -I 输出二进制基础信息。"""
    return _safe_call(triage.rizin_bin_info, path)


@_tool()
def rizin_sections(path: str) -> RizinSectionsResult:
    """使用 rz-bin -j -S 输出节区信息。"""
    return _safe_call(triage.rizin_sections, path)


@_tool()
def rizin_imports(path: str, limit: int = 300) -> RizinImportsResult:
    """使用 rz-bin -j -i 输出导入表，可限制返回数量。"""
    return _safe_call(triage.rizin_imports, path, limit)


@_tool()
def rizin_strings(path: str, limit: int = 300) -> RizinStringsResult:
    """使用 rz-bin -zz 输出 raw strings 文本行，可限制返回数量。"""
    return _safe_call(triage.rizin_strings, path, limit)


@_tool()
def triage_pe(path: str, write_markdown: bool = False) -> TriagePeResult:
    """组合 hash、DiE、rz-bin info/sections/imports/strings，生成只读初筛结果。"""
    return _safe_call(triage.triage_pe, path, write_markdown, audit=True)

@_tool()
def inspect_go_binary(path: str, max_user_funcs: int = 100) -> dict[str, Any]:
    """纯静态分析 Go 二进制，提取版本、module 依赖与 pclntab 函数符号。"""
    return _safe_call(rea_bridge.inspect_go_binary, path, max_user_funcs)


@_tool()
def analyze_electron_app(path: str, extract_to: str = "") -> dict[str, Any]:
    """静态分析 Electron ASAR 包或解包应用目录，提取配置、安全项与 IPC 映射。"""
    return _safe_call(rea_bridge.analyze_electron_app, path, extract_to)


@_tool()
def inspect_analysis_view(
    source_ref: str,
    facet: str = "summary",
    offset: int = 0,
    limit: int = 50,
    filter_query: str = "",
) -> dict[str, Any]:
    """对分析结果或 Ghidra summary 进行分面切片与按需分页读取，防止上下文超限。"""
    return _safe_call(
        rea_bridge.inspect_analysis_view,
        source_ref,
        facet,
        offset,
        limit,
        filter_query,
    )


@_tool()
def list_evidence_records(limit: int = 30) -> dict[str, Any]:
    """列出当前工作区会话保留的分析证据记录清单。"""
    return _safe_call(rea_bridge.list_evidence_records, limit)


@_tool()
def ghidra_headless_analyze(
    path: str,
    project_name: str = "",
    overwrite: bool = True,
    analysis_timeout_seconds: int = 600,
    process_timeout_seconds: int = 1800,
    function_limit: int = 300,
    string_limit: int = 300,
    import_limit: int = 300,
) -> dict[str, Any]:
    """调用 Ghidra analyzeHeadless 导入并自动分析样本，导出 JSON 摘要；不执行样本。"""
    return _safe_call(
        ghidra_headless.ghidra_headless_analyze,
        path,
        project_name,
        overwrite,
        analysis_timeout_seconds,
        process_timeout_seconds,
        function_limit,
        string_limit,
        import_limit,
        audit=True,
    )


@_tool()
def ghidra_summary_list(limit: int = 20) -> GhidraSummaryListResult:
    """列出 exports\\windows\\ghidra 下已导出的 Ghidra summary JSON。"""
    return _safe_call(ghidra_summary.ghidra_summary_list, limit)


@_tool()
def ghidra_summary_overview(summary_path: str = "") -> dict[str, Any]:
    """读取 Ghidra summary 的总体信息，不返回完整 functions/imports/strings。"""
    return _safe_call(ghidra_summary.ghidra_summary_overview, summary_path)


@_tool()
def ghidra_summary_functions(summary_path: str = "", query: str = "", address: str = "", limit: int = 50) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按函数名、signature 或地址过滤 functions。"""
    return _safe_call(ghidra_summary.ghidra_summary_functions, summary_path, query, address, limit)


@_tool()
def ghidra_summary_function_detail(
    summary_path: str = "",
    address: str = "",
    name: str = "",
    include_decompile: bool = True,
    max_decompile_chars: int = 12000,
) -> dict[str, Any]:
    """按地址或函数名读取单个 Ghidra 函数的 callers/callees/import_refs/string_refs/decompile 证据。"""
    return _safe_call(ghidra_summary.ghidra_summary_function_detail, summary_path, address, name, include_decompile, max_decompile_chars)


@_tool()
def ghidra_summary_imports(
    summary_path: str = "",
    query: str = "",
    library: str = "",
    min_refs: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按 API 名、namespace/library、引用数过滤 imports。"""
    return _safe_call(ghidra_summary.ghidra_summary_imports, summary_path, query, library, min_refs, limit)


@_tool()
def ghidra_summary_strings(
    summary_path: str = "",
    query: str = "",
    min_length: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """从已导出的 Ghidra summary 中按字符串内容、地址、最小长度过滤 strings。"""
    return _safe_call(ghidra_summary.ghidra_summary_strings, summary_path, query, min_length, limit)


@_tool()
def ghidra_summary_call_focus(
    summary_path: str = "",
    query: str = "",
    behavior: str = "",
    min_body_size: int = 32,
    limit: int = 12,
) -> dict[str, Any]:
    """基于 Ghidra xrefs/calls/decompile/imports/strings 给出函数阅读优先级；兼容 legacy summary。"""
    return _safe_call(ghidra_summary.ghidra_summary_call_focus, summary_path, query, behavior, min_body_size, limit)


@_tool()
def copy_sample_to_patches(path: str, case_name: str = "", output_name: str = "", overwrite: bool = False) -> dict[str, Any]:
    """复制样本到 patches 目录，原始样本不变，并写入 audit log。"""
    return _safe_call(mutations.copy_sample_to_patches, path, case_name, output_name, overwrite)


@_tool()
def patch_bytes(
    path: str,
    offset: int,
    new_bytes_hex: str,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """复制输入文件到 patches 后修改指定 offset 的字节；不原地修改样本。

**原样本一个字节都不动** —— 先把输入复制到 patches/<case>/ 下的副本，再在副本上写字节。
offset 是文件偏移（不是 RVA/VA），越界即报错。new_bytes_hex 是十六进制串，长度不限。
副本名可复现，重复调用会按 overwrite 决定是否覆盖既有副本。
改动写入 mutation audit log，可用 generate_patch_report 汇总。"""
    return _safe_call(mutations.patch_bytes, path, offset, new_bytes_hex, output_path, case_name, overwrite)


@_tool()
def pe_address_to_offset(path: str, address: str, address_type: str = "auto") -> PeAddressToOffsetResult:
    """将 PE 的 file offset/RVA/VA 映射为文件偏移。"""
    return _safe_call(mutations.pe_address_to_offset, path, address, address_type)


@_tool()
def patch_pe_bytes(
    path: str,
    address: str,
    new_bytes_hex: str,
    address_type: str = "auto",
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """按 PE file offset/RVA/VA 定位后 patch 副本字节；不原地修改样本。

**原样本一个字节都不动** —— 复制到 patches/ 后在副本上改。address_type 决定 address 怎么解释：
"auto" 按取值猜，"file" / "rva" / "va" 强制指定。VA 需要读 PE 的 ImageBase 才能换算，
所以对已映射/未映射的地址语义不同 —— 拿不准时先用 pe_address_to_offset 验证换算结果。
改动写入 mutation audit log。"""
    return _safe_call(mutations.patch_pe_bytes, path, address, new_bytes_hex, address_type, output_path, case_name, overwrite)


@_tool()
def search_pattern(path: str, pattern: str, start_offset: int = 0, max_matches: int = 50) -> SearchPatternResult:
    """按十六进制 pattern 搜索文件，支持 ?? 通配。"""
    return _safe_call(mutations.search_pattern, path, pattern, start_offset, max_matches)


@_tool()
def patch_pattern(
    path: str,
    pattern: str,
    new_bytes_hex: str,
    occurrence: int = 0,
    require_unique: bool = False,
    start_offset: int = 0,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
) -> dict[str, Any]:
    """按十六进制 pattern 定位后 patch 副本字节；pattern 支持 ?? 通配。"""
    return _safe_call(
        mutations.patch_pattern,
        path,
        pattern,
        new_bytes_hex,
        occurrence,
        require_unique,
        start_offset,
        output_path,
        case_name,
        overwrite,
    )


@_tool()
def generate_patch_report(
    output_path: str = "",
    source_contains: str = "",
    destination_contains: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """从 mutation audit log 生成 Markdown patch report。"""
    return _safe_call(patch_reports.generate_patch_report, output_path, source_contains, destination_contains, limit, audit=True)


@_tool()
def list_generated_artifacts(root: str = "patches", limit: int = 100) -> dict[str, Any]:
    """列出 exports/patches/projects/reports 中的工具生成物。"""
    return _safe_call(mutations.list_generated_artifacts, root, limit)


@_tool()
def delete_generated_artifact(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除工具生成目录内的文件/目录；默认 dry_run=True。

dry_run=True（默认）只报告将要删除什么。传 dry_run=False 才真删 ——
**exports/patches/projects/reports 下的产物会被移除，无法从本工具恢复**。
只允许删除工具生成目录内的路径，越界拒绝。删除动作写入 audit log。
若要保留某次分析的产物，先复制到 notes/ 或别处再删。"""
    return _safe_call(mutations.delete_generated_artifact, path, dry_run)


@_tool()
def mutation_audit_tail(limit: int = 50) -> dict[str, Any]:
    """读取 mutation audit log 尾部记录。"""
    return _safe_call(mutations.audit_tail, limit)


@_tool()
def android_mumu_instance_info(serial: str = "") -> dict[str, Any]:
    """读取 MuMu 当前实例状态、候选 serial 和 adb 可达性。"""
    return _safe_call(android_mumu.android_mumu_instance_info, serial)


@_tool()
def android_adb_connect(serial: str = "") -> dict[str, Any]:
    """连接 MuMu/Android ADB 端点；默认使用 MuMu 当前实例 serial。"""
    return _safe_call(android_mumu.android_adb_connect, serial)


@_tool()
def android_adb_devices() -> dict[str, Any]:
    """列出当前 adb devices -l。"""
    return _safe_call(android_mumu.android_adb_devices)


@_tool()
def android_device_info(serial: str = "") -> AndroidDeviceInfoResult:
    """读取 Android 设备的 model/sdk/abi/fingerprint/root 状态。"""
    return _safe_call(android_mumu.android_device_info, serial)


@_tool()
def android_list_packages(serial: str = "", query: str = "", limit: int = 200) -> AndroidListPackagesResult:
    """列出 Android 包名，可按 query 过滤。"""
    return _safe_call(android_mumu.android_list_packages, serial, query, limit)


@_tool()
def android_install_apk(apk_path: str, serial: str = "", reinstall: bool = True, grant_permissions: bool = False) -> dict[str, Any]:
    """通过 adb install 把 APK 装进 MuMu/Android 设备。

装的是**设备上**的包，不是本地文件 —— 会覆盖同包名的既有安装（reinstall=True 时），
该包在设备上的数据随之丢失。grant_permissions=True 会把 manifest 声明的运行时权限
一次性授予，跳过系统弹窗。不改动本地 APK 文件。失败时 adb 的原始输出在 stdout/stderr 里。"""
    return _safe_call(android_mumu.android_install_apk, apk_path, serial, reinstall, grant_permissions)


@_tool()
def android_uninstall_package(package_name: str, serial: str = "", keep_data: bool = False) -> dict[str, Any]:
    """卸载 Android 包。

从**设备上**移除该包。keep_data=False（默认）连同应用数据一起删除，设备上无法恢复；
keep_data=True 保留 /data/data/<pkg> 下的数据。包不存在时 adb 报错并原样返回。
只影响指定的 serial，不触碰其他设备。"""
    return _safe_call(android_mumu.android_uninstall_package, package_name, serial, keep_data)


@_tool()
def android_start_package(package_name: str, activity: str = "", serial: str = "") -> dict[str, Any]:
    """启动 Android app；未指定 activity 时走 monkey 启动默认入口。"""
    return _safe_call(android_mumu.android_start_package, package_name, activity, serial)


@_tool()
def android_force_stop(package_name: str, serial: str = "") -> dict[str, Any]:
    """强制停止 Android app。

等价于 `am force-stop`：终止该包的所有进程，等同于用户在设置里点"强行停止"。
未保存的应用内状态丢失；不会卸载、不清数据、不影响其他包。
包未在运行时静默成功（幂等）。"""
    return _safe_call(android_mumu.android_force_stop, package_name, serial)


@_tool()
def android_logcat_dump(serial: str = "", output_path: str = "", clear_before: bool = False, max_lines: int = 2000) -> dict[str, Any]:
    """导出当前设备 logcat 到 exports\\android。"""
    return _safe_call(android_mumu.android_logcat_dump, serial, output_path, clear_before, max_lines)


@_tool()
def android_clear_logcat(serial: str = "") -> dict[str, Any]:
    """清空当前设备 logcat 缓冲区。

`adb logcat -c`。清掉的是**整个设备**的环形缓冲区，不只是本工具的会话 ——
其他工具/进程此前写入的日志一并丢失，无法恢复。清空后立刻开始记录才能拿到完整启动日志；
若要先清再复现，用 android_logcat_dump 的 clear_before=True 一步完成。"""
    return _safe_call(android_mumu.android_clear_logcat, serial)


@_tool()
def android_push_file(local_path: str, remote_path: str, serial: str = "") -> dict[str, Any]:
    """把本地文件推送到 Android 设备。"""
    return _safe_call(android_mumu.android_push_file, local_path, remote_path, serial)


@_tool()
def android_pull_file(remote_path: str, serial: str = "", output_path: str = "") -> dict[str, Any]:
    """从 Android 设备拉取文件到 exports\\android。"""
    return _safe_call(android_mumu.android_pull_file, remote_path, serial, output_path)


@_tool()
def android_current_activity(serial: str = "") -> dict[str, Any]:
    """读取当前前台 Activity。"""
    return _safe_call(android_mumu.android_current_activity, serial)


@_tool()
def android_package_paths(package_name: str, serial: str = "") -> dict[str, Any]:
    """读取包对应的 base.apk / split APK 路径。"""
    return _safe_call(android_mumu.android_package_paths, package_name, serial)


@_tool()
def android_pull_package_apk(package_name: str, serial: str = "") -> dict[str, Any]:
    """把设备上的包 APK 拉回 exports\\android\\packages。"""
    return _safe_call(android_mumu.android_pull_package_apk, package_name, serial)


@_tool()
def android_capture_screenshot(serial: str = "", output_path: str = "") -> dict[str, Any]:
    """抓取当前设备屏幕截图。"""
    return _safe_call(android_mumu.android_capture_screenshot, serial, output_path)


@_tool()
def android_package_info(package_name: str, serial: str = "", output_path: str = "") -> dict[str, Any]:
    """导出 dumpsys package 结果，便于分析权限、组件和安装状态。"""
    return _safe_call(android_mumu.android_package_info, package_name, serial, output_path)


@_tool()
def android_frida_ensure_server(
    serial: str = "", version: str = "", arch: str = "android-x86_64", wait_seconds: int = 25, force: bool = False
) -> dict[str, Any]:
    """在 MuMu/Android root 设备上部署并启动 frida-server。

    version 留空 = 用实现里的默认值（必须与 host frida client 的 major.minor 一致）。
    这里刻意不再复制一份版本号：曾出现包装层停留在 17.9.8 而实现已升到 17.17.0，
    不显式传版本时会部署旧版并握手失败。

    部署在后台线程里跑：wait_seconds 内完成就直接返回结果，否则返回 job_id，
    用 android_frida_install_status 轮询。这样不会撞上 MCP 客户端 30s 超时。
    force=True 强制整份重推 frida-server（默认按设备端 sha256 一致则跳过）。
    """
    resolved = version or android_mumu.DEFAULT_FRIDA_VERSION
    return _safe_call(
        android_mumu.android_frida_ensure_server, serial, resolved, arch, wait_seconds, force
    )


@_tool()
def android_frida_install_status(job_id: str = "") -> dict[str, Any]:
    """查询 frida-server 部署作业状态；不传 job_id 时列出最近的作业。"""
    return _safe_call(android_mumu.android_frida_install_status, job_id)


@_tool()
def android_frida_status(serial: str = "") -> dict[str, Any]:
    """检查 frida-server 进程和桌面端 Frida 是否能枚举该设备。"""
    return _safe_call(android_mumu.android_frida_status, serial)


@_tool()
def android_frida_processes(serial: str = "", query: str = "", limit: int = 50) -> dict[str, Any]:
    """通过桌面端 Frida 枚举 Android 设备进程。"""
    return _safe_call(android_mumu.android_frida_processes, serial, query, limit)


@_tool()
def android_frida_run_script(
    target: str,
    script_source: str,
    serial: str = "",
    mode: str = "attach",
    duration_seconds: int = 10,
    output_path: str = "",
) -> dict[str, Any]:
    """对指定进程/包运行一次性 Frida JS 脚本，收集 send() 消息并导出 JSON。

**执行调用方提供的 JavaScript** —— 脚本在目标进程内以该进程的权限运行，能读写其内存、
调用其函数、发起网络请求。脚本内容不做沙箱限制，不做静态审查。mode="attach" 附着到
已运行进程，mode="spawn" 先启动再附着（后者需要目标包可启动）。
duration_seconds 上限 120；到时自动 detach 并写结果 JSON 到 exports/android。
需要设备侧 frida-server 已就绪（见 android_frida_ensure_server）。"""
    return _safe_call(android_mumu.android_frida_run_script, target, script_source, serial, mode, duration_seconds, output_path)


@_tool()
def android_frida_template_library() -> dict[str, Any]:
    """列出可直接复用的 Frida JS 模板。"""
    return _safe_call(android_mumu.android_frida_template_library)


@_tool()
def android_frida_render_template(template_id: str, substitutions_json: str = "") -> dict[str, Any]:
    """渲染 Frida 模板为可直接运行的 JS 源码。"""
    return _safe_call(android_mumu.android_frida_render_template, template_id, substitutions_json)


@_tool()
def android_app_baseline(
    package_name: str = "",
    apk_path: str = "",
    serial: str = "",
    reinstall: bool = False,
    grant_permissions: bool = False,
    launch: bool = True,
    clear_logcat_first: bool = True,
    logcat_lines: int = 400,
    output_path: str = "",
) -> dict[str, Any]:
    """安装/启动 APK 或已装包，收集 Activity、APK 路径、package info、logcat、Frida 进程基线。"""
    return _safe_call(
        android_mumu.android_app_baseline,
        package_name,
        apk_path,
        serial,
        reinstall,
        grant_permissions,
        launch,
        clear_logcat_first,
        logcat_lines,
        output_path,
    )


@_tool()
def android_pull_artifact_recipe(
    package_name: str,
    serial: str = "",
    include_apk: bool = True,
    include_screenshot: bool = True,
    include_package_info: bool = True,
    include_logcat: bool = True,
    max_logcat_lines: int = 400,
    output_path: str = "",
) -> dict[str, Any]:
    """按包名回拉 APK、截图、包信息、logcat，并写出一份 artifact manifest。"""
    return _safe_call(
        android_mumu.android_pull_artifact_recipe,
        package_name,
        serial,
        include_apk,
        include_screenshot,
        include_package_info,
        include_logcat,
        max_logcat_lines,
        output_path,
    )


@_tool()
def android_package_fs_recipe(
    package_name: str,
    serial: str = "",
    include_archives: bool = True,
    subdirs_csv: str = "shared_prefs,databases,files",
    max_depth: int = 2,
    max_entries: int = 200,
    output_path: str = "",
) -> dict[str, Any]:
    """按包名取证私有目录，列结构并按需回拉 shared_prefs/databases/files 归档。"""
    return _safe_call(
        android_mumu.android_package_fs_recipe,
        package_name,
        serial,
        include_archives,
        subdirs_csv,
        max_depth,
        max_entries,
        output_path,
    )


@_tool()
def android_runtime_file_watch_recipe(
    package_name: str,
    serial: str = "",
    launch: bool = True,
    observe_seconds: int = 3,
    subdirs_csv: str = "shared_prefs,databases,files",
    max_depth: int = 2,
    max_entries: int = 200,
    output_path: str = "",
) -> dict[str, Any]:
    """对包目录做运行前后快照，输出 shared_prefs/databases/files 的差异清单。"""
    return _safe_call(
        android_mumu.android_runtime_file_watch_recipe,
        package_name,
        serial,
        launch,
        observe_seconds,
        subdirs_csv,
        max_depth,
        max_entries,
        output_path,
    )


@_tool()
def android_http_observation_recipe(
    package_name: str,
    serial: str = "",
    target_process: str = "",
    launch: bool = False,
    observe_seconds: int = 8,
    clear_logcat_first: bool = False,
    logcat_lines: int = 800,
    template_ids_csv: str = "webview_navigation,webview_js_bridge,okhttp_newcall,okhttp_response",
    output_path: str = "",
) -> dict[str, Any]:
    """对已登录/已安装 Android 包做 HTTP/WebView/OkHttp 运行时观察，输出 Frida + logcat 证据汇总。"""
    return _safe_call(
        android_mumu.android_http_observation_recipe,
        package_name,
        serial,
        target_process,
        launch,
        observe_seconds,
        clear_logcat_first,
        logcat_lines,
        template_ids_csv,
        output_path,
    )


@_tool()
def android_crypto_unpack_recipe(
    package_name: str,
    serial: str = "",
    target_process: str = "",
    launch: bool = False,
    observe_seconds: int = 10,
    clear_logcat_first: bool = False,
    logcat_lines: int = 1000,
    template_ids_csv: str = android_mumu.ANDROID_CRYPTO_UNPACK_TEMPLATES,
    output_path: str = "",
) -> dict[str, Any]:
    """Android 解密/去壳 runtime recipe：Frida 抓 Cipher/key/iv/hash/dex loader/dlopen/mmap/RegisterNatives。"""
    return _safe_call(
        android_mumu.android_crypto_unpack_recipe,
        package_name,
        serial,
        target_process,
        launch,
        observe_seconds,
        clear_logcat_first,
        logcat_lines,
        template_ids_csv,
        output_path,
    )


@_tool()
def import_sample(
    source_path: str,
    destination_name: str = "",
    destination_subdir: str = "",
    overwrite: bool = False,
    move_source: bool = False,
) -> dict[str, Any]:
    """导入文件到 samples，可选 move；适合把外部样本纳入工作台。"""
    return _safe_call(sample_crud.import_sample, source_path, destination_name, destination_subdir, overwrite, move_source)


@_tool()
def list_samples(limit: int = 200, subdir: str = "") -> ListSamplesResult:
    """列出 samples 下样本，可按子目录过滤。"""
    return _safe_call(sample_crud.list_samples, limit, subdir)


@_tool()
def rename_sample(path: str, new_name: str, overwrite: bool = False) -> dict[str, Any]:
    """重命名 samples 下的样本文件。"""
    return _safe_call(sample_crud.rename_sample, path, new_name, overwrite)


@_tool()
def copy_sample(path: str, destination_name: str = "", destination_subdir: str = "", overwrite: bool = False) -> dict[str, Any]:
    """复制 samples 下的样本到另一个 samples 位置。"""
    return _safe_call(sample_crud.copy_sample, path, destination_name, destination_subdir, overwrite)


@_tool()
def move_sample(path: str, destination_name: str = "", destination_subdir: str = "", overwrite: bool = False) -> dict[str, Any]:
    """移动或整理 samples 下的样本。"""
    return _safe_call(sample_crud.move_sample, path, destination_name, destination_subdir, overwrite)


@_tool()
def quarantine_sample(path: str, overwrite: bool = False) -> dict[str, Any]:
    """把 samples 下样本移入 samples\\_quarantine。"""
    return _safe_call(sample_crud.quarantine_sample, path, overwrite)


@_tool()
def delete_sample(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除 samples 下样本；默认 dry_run=True。

    dry_run=True（默认）只报告将要删除什么，不动任何文件。传 dry_run=False 才真删 ——
    **文件从磁盘移除，无法从本工具恢复**（仓库外的备份不算）。删除动作写入 mutation audit log。
    删除前如需保留证据，先用 quarantine_sample 移入 samples/_quarantine。"""
    return _safe_call(sample_crud.delete_sample, path, dry_run)


@_tool()
def workspace_read_text(path: str, max_chars: int = 12000, offset: int = 0) -> dict[str, Any]:
    """读取 notes/reports/scripts/exports 下的文本文件内容，适合 AI 后续处理。

    只读，不修改任何文件。单次返回上限由 max_chars 控制（默认 12000 字符）。
    文件更长时用 offset 分段续读 —— 响应里的 next_offset 就是下一次的 offset，
    读到底时为 null。这主要是给 clip_response 溢出落盘的完整响应用的
    （exports/misc/spill/response-*.json，常有几百 KB）。
    路径必须落在白名单目录内，扩展名必须是文本类，越界或二进制拒绝。"""
    return _safe_call(workspace_crud.workspace_read_text, path, max_chars, offset)


@_tool()
def workspace_write_text(
    path: str,
    content: str,
    mode: str = "replace",
    create_dirs: bool = True,
    overwrite: bool = True,
) -> dict[str, Any]:
    """在 notes/reports/scripts/exports 下创建或更新文本文件。"""
    return _safe_call(workspace_crud.workspace_write_text, path, content, mode, create_dirs, overwrite)


@_tool()
def workspace_copy_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """复制 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    return _safe_call(workspace_crud.workspace_copy_artifact, path, destination_path, overwrite)


@_tool()
def workspace_move_artifact(path: str, destination_path: str, overwrite: bool = False) -> dict[str, Any]:
    """移动或重命名 notes/reports/scripts/exports/patches/projects 下的文件或目录。"""
    return _safe_call(workspace_crud.workspace_move_artifact, path, destination_path, overwrite)


@_tool()
def workspace_delete_artifact(path: str, dry_run: bool = True) -> dict[str, Any]:
    """删除 notes/reports/scripts/exports/patches/projects 下的文件或目录；默认 dry_run=True。

dry_run=True（默认）只报告将要删除什么，不动任何文件。传 dry_run=False 才真删 ——
**手写的 notes/ 与 reports/ 同样在删除范围内，且无法从本工具恢复**。
这是本仓库唯一能删掉人工产物的工具；删除前确认目标不是唯一的分析记录。
越界路径拒绝；删除动作写入 audit log。"""
    return _safe_call(workspace_crud.workspace_delete_artifact, path, dry_run)


@_tool()
def toolbox_list() -> dict[str, Any]:
    """列出 ReverseLab allowlist 工具箱：DiE、Rizin/Cutter、Ghidra、PE-bear、Procmon、x64dbg。"""
    return _safe_call(toolbox.toolbox_list)


@_tool()
def toolbox_version(tool_id: str, timeout: int = 30) -> dict[str, Any]:
    """对 allowlist 中支持安全版本探测的 CLI 工具执行版本查询。"""
    return _safe_call(toolbox.toolbox_version, tool_id, timeout)


@_tool()
def toolbox_launch(tool_id: str, target_path: str = "", extra_args: str = "", visible: bool = True) -> dict[str, Any]:
    """启动 allowlist 中的 GUI/交互工具，可选打开目标文件；不提供任意 shell。

在**当前用户的桌面会话**里拉起外部程序（x64dbg / PE-bear / Ghidra / Cutter / Procmon 等），
可选把 target_path 作为参数传给它。visible=False 可无窗口启动。工具必须在 allowlist 里 ——
不接受任意命令，这是刻意的（对比 run_ctf_tool 的 args 透传）。
启动的进程不受本 MCP 管理，不会在会话结束时自动关闭。"""
    return _safe_call(toolbox.toolbox_launch, tool_id, target_path, extra_args, visible)


@_tool()
def procmon_start_capture(pml_path: str = "", quiet: bool = True) -> dict[str, Any]:
    """启动 Procmon64 capture，backing file 默认写入 exports\\procmon。"""
    return _safe_call(toolbox.procmon_start_capture, pml_path, quiet)


@_tool()
def procmon_stop_capture(timeout: int = 30) -> dict[str, Any]:
    """停止 Procmon capture。"""
    return _safe_call(toolbox.procmon_stop_capture, timeout)


@_tool()
def procmon_export_csv(
    pml_path: str,
    output_path: str = "",
    load_config_path: str = "",
    apply_filter: bool = False,
    terminate_when_done: bool = True,
    wait_timeout: int = 60,
) -> dict[str, Any]:
    """将 exports\\procmon 下的 PML 导出为 CSV，可选加载 Procmon 配置并应用当前过滤器。"""
    return _safe_call(
        toolbox.procmon_export_csv,
        pml_path,
        output_path,
        load_config_path,
        apply_filter,
        terminate_when_done,
        wait_timeout,
    )


@_tool()
def rizin_write_bytes(
    path: str,
    offset: int,
    new_bytes_hex: str,
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """使用 Rizin raw write 在 patches 副本上写入十六进制字节。"""
    return _safe_call(rizin_write.rizin_write_bytes, path, offset, new_bytes_hex, output_path, case_name, overwrite, timeout)


@_tool()
def rizin_assemble_bytes(
    assembly: str,
    arch: str = "x86",
    bits: int = 64,
    cpu: str = "",
    syntax: str = "",
) -> dict[str, Any]:
    """调用 rz-asm 把汇编文本转成机器码。"""
    return _safe_call(rizin_write.rizin_assemble_bytes, assembly, arch, bits, cpu, syntax)


@_tool()
def rizin_assemble_patch(
    path: str,
    offset: int,
    assembly: str,
    arch: str = "x86",
    bits: int = 64,
    cpu: str = "",
    syntax: str = "",
    output_path: str = "",
    case_name: str = "",
    overwrite: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """先用 rz-asm 汇编，再对 patches 副本做 patch。"""
    return _safe_call(
        rizin_write.rizin_assemble_patch,
        path,
        offset,
        assembly,
        arch,
        bits,
        cpu,
        syntax,
        output_path,
        case_name,
        overwrite,
        timeout,
    )


@_tool()
def make_x64dbg_breakpoint_script(
    sample_path: str = "",
    summary_path: str = "",
    output_path: str = "",
    presets: str = "",
    api_names: str = "",
    function_query: str = "",
    function_addresses: str = "",
    function_limit: int = 10,
) -> dict[str, Any]:
    """根据 triage/Ghidra summary 生成 x64dbg 断点脚本，写入 scripts\\debug。"""
    return _safe_call(
        debug_scripts.make_x64dbg_breakpoint_script,
        sample_path,
        summary_path,
        output_path,
        presets,
        api_names,
        function_query,
        function_addresses,
        function_limit,
        audit=True,
    )


@_tool()
def make_pe_crypto_unpack_plan(
    sample_path: str,
    summary_path: str = "",
    mode: str = "both",
    output_path: str = "",
    include_frida: bool = True,
    focus_limit: int = 12,
) -> dict[str, Any]:
    """生成 PE 解密/去壳动态分析包：x64dbg 断点脚本、Windows Frida hook、重点函数队列和 JSON plan。"""
    return _safe_call(crypto_unpack.make_pe_crypto_unpack_plan, sample_path, summary_path, mode, output_path, include_frida, focus_limit, audit=True)


@_tool()
def carve_payloads_from_dump(
    source_path: str,
    output_subdir: str = "",
    import_to_samples: bool = True,
    max_candidates: int = 20,
    min_size: int = 256,
    run_triage: bool = True,
) -> dict[str, Any]:
    """从 dump/decrypted buffer 中自动 carve PE/DEX payload，并可导入 samples\\unpacked 供下一轮分析。"""
    return _safe_call(
        unpack_intake.carve_payloads_from_dump,
        source_path,
        output_subdir,
        import_to_samples,
        max_candidates,
        min_size,
        run_triage,
        audit=True,
    )


@_tool()
def parse_android_crypto_unpack_result(result_json_path: str, output_path: str = "") -> dict[str, Any]:
    """解析 android_crypto_unpack_recipe/Frida JSON，提取 key/iv、crypto op、动态 dex、native loader、mmap/mprotect、RegisterNatives 证据。"""
    return _safe_call(unpack_intake.parse_android_crypto_unpack_result, result_json_path, output_path, audit=True)


@_tool()
def extract_frida_buffers(
    result_json_path: str,
    output_subdir: str = "",
    carve: bool = True,
    import_to_samples: bool = True,
    max_buffers: int = 50,
) -> dict[str, Any]:
    """从 Frida JSON 的 data_hex 消息中落盘二进制 buffer，并可自动 carve PE/DEX payload。"""
    return _safe_call(unpack_intake.extract_frida_buffers, result_json_path, output_subdir, carve, import_to_samples, max_buffers, audit=True)


@_tool()
def make_crypto_replay_scaffold(
    result_json_path: str,
    output_path: str = "",
    algorithm_hint: str = "",
) -> dict[str, Any]:
    """从 Frida crypto 证据生成可运行的 Python 解密/Hash/HMAC 复现脚本骨架。"""
    return _safe_call(unpack_intake.make_crypto_replay_scaffold, result_json_path, output_path, algorithm_hint, audit=True)


@_tool()
def solve_crypto_from_evidence(
    result_json_path: str,
    output_subdir: str = "",
    algorithm_hint: str = "",
    carve_matches: bool = True,
) -> dict[str, Any]:
    """从 Frida key/IV/input/output evidence 自动尝试常见解密/hash/HMAC，落盘命中结果并可继续 carve PE/DEX。"""
    return _safe_call(unpack_intake.solve_crypto_from_evidence, result_json_path, output_subdir, algorithm_hint, carve_matches, audit=True)


@_tool()
def postprocess_frida_crypto_result(
    result_json_path: str,
    output_subdir: str = "",
    algorithm_hint: str = "",
    include_replay: bool = True,
    extract_buffers: bool = True,
    carve: bool = True,
) -> dict[str, Any]:
    """对 Frida crypto/unpack JSON 一键执行 parse、solve、replay scaffold、buffer extract/carve，并输出总 manifest。"""
    return _safe_call(
        unpack_intake.postprocess_frida_crypto_result,
        result_json_path,
        output_subdir,
        algorithm_hint,
        include_replay,
        extract_buffers,
        carve,
        audit=True,
    )


@_tool()
def make_procmon_filters(
    sample_path: str = "",
    summary_path: str = "",
    output_path: str = "",
    presets: str = "",
    extra_path_contains: str = "",
    include_noise_excludes: bool = True,
    max_path_hints: int = 8,
) -> dict[str, Any]:
    """根据样本导入表和 Ghidra summary 生成 Procmon 过滤计划，写入 scripts\\procmon。"""
    return _safe_call(
        procmon_filters.make_procmon_filters,
        sample_path,
        summary_path,
        output_path,
        presets,
        extra_path_contains,
        include_noise_excludes,
        max_path_hints,
        audit=True,
    )


@_tool()
def triage_to_notes(
    sample_path: str,
    summary_path: str = "",
    output_path: str = "",
    overwrite: bool = False,
    max_functions: int = 15,
    max_imports: int = 20,
    max_strings: int = 20,
) -> dict[str, Any]:
    """根据 triage 和可选的 Ghidra summary 生成分析笔记骨架，写入 notes\\*.md。"""
    return _safe_call(
        analysis_notes.triage_to_notes,
        sample_path,
        summary_path,
        output_path,
        overwrite,
        max_functions,
        max_imports,
        max_strings,
        audit=True,
    )


@_tool()
def extract_iocs_from_summary(
    summary_path: str = "",
    sample_path: str = "",
    note_path: str = "",
    output_path: str = "",
) -> dict[str, Any]:
    """从 Ghidra summary、triage 字符串和分析笔记中提取 IOC 与行为线索，写入 exports\\iocs。"""
    return _safe_call(
        ioc_extract.extract_iocs_from_summary,
        summary_path,
        sample_path,
        note_path,
        output_path,
        audit=True,
    )


@_tool()
def refine_ioc_sources(ioc_json_path: str, output_path: str = "") -> dict[str, Any]:
    """将 IOC 条目按 static_confirmed / mixed / note_only 分层，便于后续 YARA / Sigma 精修。"""
    return _safe_call(ioc_extract.refine_ioc_sources, ioc_json_path, output_path, audit=True)


@_tool()
def make_yara_stub(
    sample_path: str = "",
    summary_path: str = "",
    ioc_json_path: str = "",
    rule_name: str = "",
    output_path: str = "",
    max_strings: int = 10,
    max_imports: int = 6,
) -> dict[str, Any]:
    """根据样本、Ghidra summary 和 IOC 产物生成可继续精修的 YARA 草案，写入 exports\\yara。"""
    return _safe_call(
        yara_stub.make_yara_stub,
        sample_path,
        summary_path,
        ioc_json_path,
        rule_name,
        output_path,
        max_strings,
        max_imports,
        audit=True,
    )


@_tool()
def make_sigma_stub(
    sample_path: str = "",
    summary_path: str = "",
    ioc_json_path: str = "",
    rule_name: str = "",
    output_path: str = "",
) -> dict[str, Any]:
    """根据样本、IOC 结果和可选 summary 生成可继续精修的 Sigma 草案，写入 exports\\sigma。"""
    return _safe_call(
        sigma_stub.make_sigma_stub,
        sample_path,
        summary_path,
        ioc_json_path,
        rule_name,
        output_path,
        audit=True,
    )


@_tool()
def python_re_tool_status() -> dict[str, Any]:
    """检查 LIEF/Frida/angr/capstone/keystone 等 Python 逆向库是否已安装。"""
    return _safe_call(python_re_tools.python_re_tool_status)


@_tool()
def python_re_tool_install(tool_id: str, version: str = "", user_scope: bool = True, timeout: int = 600) -> dict[str, Any]:
    """按 allowlist 安装 Python 逆向库，例如 lief、frida、angr。"""
    return _safe_call(python_re_tools.python_re_tool_install, tool_id, version, user_scope, timeout)


@_tool()
def python_re_tool_version(tool_id: str) -> dict[str, Any]:
    """查询指定 Python 逆向库的版本和模块路径。"""
    return _safe_call(python_re_tools.python_re_tool_version, tool_id)


@_tool()
def mcp_update_audit(include_global: bool = True, include_workspace: bool = True) -> dict[str, Any]:
    """审计工作区/全局 MCP 配置中的本地 Git、npm、PyPI/uvx 工具是否有上游更新或弃用风险。"""
    return _safe_call(mcp_update.mcp_update_audit, include_global, include_workspace)


@_tool()
def sample_full_workup(
    sample_path: str,
    summary_path: str = "",
    run_ghidra: bool = False,
    generate_rules: bool = True,
    overwrite_note: bool = True,
    report_path: str = "",
    ghidra_timeout_seconds: int = 1800,
) -> dict[str, Any]:
    """一键自动逆向工作流：triage、可选 Ghidra、重点函数队列、x64dbg/Procmon 计划、IOC、YARA/Sigma 草案和总控 manifest。

一次调用串起多个阶段，**在 exports/ 和 notes/ 下写出多份产物**，并在总控 manifest 里
记录各阶段结果与路径。run_ghidra=True 会真的拉起 Ghidra headless 分析（耗时以分钟计，
大样本可能超过默认超时）。overwrite_note=True（默认）会**覆盖同名的既有分析笔记** ——
对已有手工补充的笔记，先改成 False 或换样本名。任一步失败不中止整体，失败原因记进 manifest。"""
    return _safe_call(
        workflow.sample_full_workup,
        sample_path,
        summary_path,
        run_ghidra,
        generate_rules,
        overwrite_note,
        report_path,
        ghidra_timeout_seconds,
        audit=True,
    )


@_tool()
def sample_autopilot_round(
    manifest_path: str = "",
    max_actions: int = 4,
    execute: bool = False,
) -> dict[str, Any]:
    """从 battleplan manifest 自动规划/执行下一轮逆向动作：补 Ghidra、生成函数断点、行为断点、unpacking 断点和 Procmon 视图。

读取已有 battleplan manifest 并推进**一轮**，把新状态写回 manifest 与 exports/。
execute=False（默认）只规划、列出将要执行的动作，不产生副作用；execute=True 才真的执行
（含拉起 Ghidra、写脚本文件）。需要 manifest 已存在 —— 先用 sample_full_workup 生成第一份。
循环调用本工具即可多轮推进，每轮的动作数由 max_actions 限制。"""
    return _safe_call(workflow.sample_autopilot_round, manifest_path, max_actions, execute, audit=True)


# ── Web CTF tools ──

@_tool()
def http_probe(url: str, timeout: int = 15) -> dict[str, Any]:
    """对目标 URL 发起 GET 探测，收集 header/body/cookie/指纹。"""
    return _safe_call(web_ctf.http_probe, url, timeout)


@_tool()
def kb_router(query: str, board: str = "") -> KbRouterResult:
    """按攻击信号搜索知识库（支持所有板块），返回匹配的技术文件和路径。board 可选: ctf-website|apk-reverse|pe-reverse，不传则全部搜索。"""
    return _safe_call(web_ctf.kb_router, query, board)


@_tool()
def kb_read_file(technique_path: str, board: str = "") -> dict[str, Any]:
    """读取知识库技术文件内容。自动检测板块或通过 board 参数指定。路径格式如 '02-auth/jwt/01-alg-none.md'（ctf-website）或 '04-crypto/01-game-encryption-patterns.md'（apk-reverse）或 '01-triage/01-aob-signature-scan.md'（pe-reverse）。"""
    return _safe_call(web_ctf.kb_read_file, technique_path, board)


@_tool()
def kb_catalog(board: str = "") -> dict[str, Any]:
    """列出知识库所有板块、分类、条目数和文件数。board 可选: ctf-website|apk-reverse|pe-reverse，不传则列出全部板块。"""
    return _safe_call(web_ctf.kb_catalog, board)


@_tool()
def ctf_new_challenge(name: str, url: str = "") -> dict[str, Any]:
    """创建新的 CTF 题目 case 目录，从模板初始化。"""
    return _safe_call(web_ctf.ctf_new_challenge, name, url, audit=True)


@_tool()
def ctf_autopilot_round(
    manifest_path: str,
    max_actions: int = 4,
    execute: bool = False,
    allow_network_cve: bool = False,
    timeout: int = 600,
) -> dict[str, Any]:
    """读取 Web CTF ai_manifest.json，执行一轮带 checkpoint 的 autopilot 计划/allowlist 动作。"""
    return _safe_call(web_ctf.ctf_autopilot_round, manifest_path, max_actions, execute, allow_network_cve, timeout)


@_tool()
def run_ctf_tool(tool: str, args: str, timeout: int = 120) -> dict[str, Any]:
    """运行 CTF 工具。tool: sqlmap/dirsearch/jwt_tool/tplmap。args: 命令行参数。

**执行第三方安全工具**，args 按 shell 词法切分后作为真实 argv 传给目标脚本
（Windows 上走 cmd 回退分支时会拒绝含 cmd 元字符的参数）。
工具会对**调用方指定的目标**发起真实网络请求 —— sqlmap 的注入探测、dirsearch 的目录爆破
都是主动扫描流量。只对 lab 内网 / 自建靶机使用。timeout 默认 120s，到时终止子进程。
stdout/stderr 原样返回，可能很大（受全局响应上限裁剪）。"""
    return _safe_call(web_ctf.run_ctf_tool, tool, args, timeout)


@_tool()
def ctf_tool_status() -> dict[str, Any]:
    """检查 CTF 工具安装状态。"""
    return _safe_call(web_ctf.ctf_tool_status)


@_tool()
def ctf_save_request(raw_request: str, case_name: str = "default", filename: str = "request.txt") -> dict[str, Any]:
    """保存 raw HTTP request 到 exports/ctf-website/<case>/requests，供 Burp Repeater/Intruder 或 sqlmap -r 使用。"""
    return _safe_call(web_ctf.ctf_save_request, raw_request, case_name, filename, audit=True)


@_tool()
def run_sqlmap_request(request_path: str, extra_args: str = "--batch", timeout: int = 300) -> dict[str, Any]:
    """用 sqlmap -r 运行已保存的 raw HTTP request。"""
    return _safe_call(web_ctf.run_sqlmap_request, request_path, extra_args, timeout)


@_tool()
def burp_status() -> dict[str, Any]:
    """检查 Burp Suite JAR、wrapper 和默认代理状态；不启动 GUI。"""
    return _safe_call(web_ctf.burp_status)


@_tool()
def burp_launch(extra_args: str = "", launch: bool = False) -> dict[str, Any]:
    """生成或可选启动 Burp Suite。默认 launch=False，只返回命令，不弹 GUI。"""
    return _safe_call(web_ctf.burp_launch, extra_args, launch)


# ── 工具接线图 ──

@_tool()
def mcp_tool_graph(tool: str = "") -> ToolGraphResult:
    """返回工具之间的产物接线图：哪个工具产出的键可以喂给哪个工具的哪个参数。

    只读，不执行任何工具。不传 tool 时返回全图（27 条边）；传 tool 时只返回
    与该工具相关的边（上游 + 下游）。

    用途：agent 想知道「跑完 A 之后能接着跑什么」「这个 summary_path 参数该
    填谁产出的」，一次调用就能拿到，不必逐个工具读 _meta。

    每条边含 producer 的键、consumer 的参数、以及产物格式标识（有格式约束时）。
    格式标识对应产物的 `export_schema` 字段 —— 例如 Ghidra summary 是
    `reverselab-ghidra-summary-v2`，读取方会拒绝未知格式而不是尽力解析。
    """
    return _safe_call(artifact_edges.graph, tool)


# ── Skill / project setup ──

@_tool()
def project_skills_status() -> dict[str, Any]:
    """查看项目级 skills/MCP 安装状态和推荐安装命令。"""
    return _safe_call(_project_skills_status_impl)


def _project_skills_status_impl() -> dict[str, Any]:
    skills_dir = REVERSE_ROOT / "tools" / "skills" / "mcp"
    status = {
        "ghidra_mcp": {
            "path": str((skills_dir / "GhidraMCP" / "bridge_mcp_ghidra.py").relative_to(REVERSE_ROOT)),
            "installed": (skills_dir / "GhidraMCP" / "bridge_mcp_ghidra.py").exists(),
            "install": "git clone https://github.com/LaurieWired/GhidraMCP.git tools/skills/mcp/GhidraMCP",
        },
        "jshook": {
            "path": str((skills_dir / "JSHookLocal" / "dist" / "index.js").relative_to(REVERSE_ROOT)),
            "installed": (skills_dir / "JSHookLocal" / "dist" / "index.js").exists(),
            # 2026-07: 上游 GitHub 仓库 wuji1/jshook-reverse-tool 已删除 (404)，
            # 项目迁移至 npm：npm pack @ai-jshook/mcp + tar 解压即可恢复本目录结构。
            "install": "cd tools/skills/mcp/JSHookLocal && $t = npm pack @ai-jshook/mcp 2>$null | Select-Object -Last 1 && tar -xzf $t --strip-components=1 && Remove-Item $t",
        },
        "reverse_lab_tools": {
            "path": str((skills_dir / "ReverseLabToolsMCP" / "reverse_lab_tools_mcp.py").relative_to(REVERSE_ROOT)),
            "installed": (skills_dir / "ReverseLabToolsMCP" / "reverse_lab_tools_mcp.py").exists(),
            "install": "cd tools/skills/mcp/ReverseLabToolsMCP && uv sync",
        },
    }
    installed = sum(1 for s in status.values() if s["installed"])
    return {
        "skills": status,
        "installed": installed,
        "total": len(status),
        "project_root": str(REVERSE_ROOT),
        "next": (
            "All skills ready" if installed == len(status)
            else f"Run install commands above for missing skills ({len(status) - installed} remaining)"
        ),
    }


def _self_test(path: str) -> int:
    target = str(resolve_file(path))
    checks = {
        "hash_file": hash_file(target),
        "die_scan": die_scan(target),
        "rizin_bin_info": rizin_bin_info(target),
        "rizin_sections": rizin_sections(target),
        "rizin_imports": rizin_imports(target, limit=10),
        "rizin_strings": rizin_strings(target, limit=10),
        "triage_pe": triage_pe(target, write_markdown=True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _headless_test(path: str) -> int:
    target = str(resolve_file(path))
    result = ghidra_headless_analyze(
        target,
        project_name="mcp_headless_smoke",
        overwrite=True,
        analysis_timeout_seconds=600,
        process_timeout_seconds=1800,
        function_limit=30,
        string_limit=30,
        import_limit=30,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("returncode") == 0 and result.get("summary") else 1


def _summary_test(summary_path: str = "") -> int:
    checks = {
        "ghidra_summary_list": ghidra_summary_list(),
        "ghidra_summary_overview": ghidra_summary_overview(summary_path),
        "ghidra_summary_functions": ghidra_summary_functions(summary_path, query="entry", limit=5),
        "ghidra_summary_imports": ghidra_summary_imports(summary_path, query="Create", limit=5),
        "ghidra_summary_strings": ghidra_summary_strings(summary_path, query="dll", limit=5),
        "ghidra_summary_call_focus": ghidra_summary_call_focus(summary_path, query="Create\nhttp", behavior="network", limit=5),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _mutation_test(path: str) -> int:
    target = str(resolve_file(path))
    copied = copy_sample_to_patches(target, case_name="mcp_mutation_smoke", output_name="notepad_copy.exe", overwrite=True)
    patched = patch_bytes(target, offset=0, new_bytes_hex="5A", case_name="mcp_mutation_smoke", overwrite=True)
    delete_copy = copy_sample_to_patches(target, case_name="mcp_mutation_delete_smoke", output_name="delete_me.exe", overwrite=True)
    dry_delete = delete_generated_artifact(delete_copy.get("destination_path", ""), dry_run=True)
    real_delete = delete_generated_artifact(delete_copy.get("destination_path", ""), dry_run=False)
    checks = {
        "copy_sample_to_patches": copied,
        "patch_bytes": patched,
        "delete_generated_artifact_dry_run": dry_delete,
        "delete_generated_artifact": real_delete,
        "list_generated_artifacts": list_generated_artifacts("patches", limit=10),
        "mutation_audit_tail": mutation_audit_tail(limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _pe_patch_test(path: str) -> int:
    target = str(resolve_file(path))
    rva_mapping = pe_address_to_offset(target, "0x0", address_type="rva")
    image_base = rva_mapping.get("image_base", 0)
    va_mapping = pe_address_to_offset(target, f"0x{image_base:X}", address_type="va")
    patched = patch_pe_bytes(
        target,
        address="0x0",
        new_bytes_hex="5A",
        address_type="rva",
        case_name="mcp_pe_patch_smoke",
        overwrite=True,
    )
    checks = {
        "pe_address_to_offset_rva0": rva_mapping,
        "pe_address_to_offset_image_base": va_mapping,
        "patch_pe_bytes": patched,
        "mutation_audit_tail": mutation_audit_tail(limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _pattern_test(path: str) -> int:
    target = str(resolve_file(path))
    search = search_pattern(target, "4D 5A ?? 00 03 00 00 00", max_matches=3)
    patched = patch_pattern(
        target,
        pattern="4D 5A ?? 00 03 00 00 00",
        new_bytes_hex="5A 5A 90 00 03 00 00 00",
        occurrence=0,
        require_unique=True,
        case_name="mcp_pattern_patch_smoke",
        overwrite=True,
    )
    report = generate_patch_report(source_contains="notepad.exe", limit=20)
    checks = {
        "search_pattern": search,
        "patch_pattern": patched,
        "generate_patch_report": report,
        "mutation_audit_tail": mutation_audit_tail(limit=10),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _toolbox_test() -> int:
    listed = toolbox_list()
    checks = {
        "toolbox_list": listed,
        "toolbox_version_rz_bin": toolbox_version("rz_bin"),
        "toolbox_version_rz_hash": toolbox_version("rz_hash"),
        "toolbox_version_die_cli": toolbox_version("die_cli"),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _debug_script_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = make_x64dbg_breakpoint_script(
        sample_path=target,
        summary_path=summary_path,
        presets="loader,file,registry,network,crypto,antidebug",
        function_query="FUN_140001",
        function_limit=3,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _procmon_filter_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = make_procmon_filters(
        sample_path=target,
        summary_path=summary_path,
        presets="file,registry,process,network,image",
        include_noise_excludes=True,
        max_path_hints=6,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") and result.get("csv_path") else 1


def _triage_note_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    output = str((analysis_notes.NOTES_DIR / "notepad_generated_analysis.md").resolve()) if hasattr(analysis_notes, "NOTES_DIR") else ""
    result = triage_to_notes(
        sample_path=target,
        summary_path=summary_path,
        output_path=output,
        overwrite=True,
        max_functions=8,
        max_imports=12,
        max_strings=12,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _ioc_extract_test(path: str, summary_path: str = "", note_path: str = "") -> int:
    target = str(resolve_file(path))
    result = extract_iocs_from_summary(summary_path, target, note_path, "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("json_path") and result.get("markdown_path") else 1


def _yara_stub_test(path: str, summary_path: str = "", ioc_json_path: str = "") -> int:
    target = str(resolve_file(path))
    result = make_yara_stub(
        sample_path=target,
        summary_path=summary_path,
        ioc_json_path=ioc_json_path,
        rule_name="notepad_auto",
        max_strings=8,
        max_imports=4,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("rule_path") and result.get("manifest_path") else 1


def _pe_crypto_unpack_test(path: str, summary_path: str = "") -> int:
    target = str(resolve_file(path))
    result = make_pe_crypto_unpack_plan(
        sample_path=target,
        summary_path=summary_path,
        mode="both",
        include_frida=True,
        focus_limit=8,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("plan_path") and result.get("x64dbg_script_path") else 1


def _carve_payloads_test(path: str) -> int:
    target = str(resolve_file(path))
    result = carve_payloads_from_dump(target, "cli", True, 5, 128, False)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _android_crypto_parse_test(path: str) -> int:
    result = parse_android_crypto_unpack_result(path, "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _frida_buffer_extract_test(path: str) -> int:
    result = extract_frida_buffers(path, "cli", True, True, 10)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _crypto_replay_scaffold_test(path: str) -> int:
    result = make_crypto_replay_scaffold(path, "", "")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("script_path") else 1


def _crypto_solve_test(path: str) -> int:
    result = solve_crypto_from_evidence(path, "cli", "", True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _frida_crypto_postprocess_test(path: str) -> int:
    result = postprocess_frida_crypto_result(path, "cli", "", True, True, True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("manifest_path") else 1


def _sigma_stub_test(path: str, summary_path: str = "", ioc_json_path: str = "") -> int:
    target = str(resolve_file(path))
    result = make_sigma_stub(
        sample_path=target,
        summary_path=summary_path,
        ioc_json_path=ioc_json_path,
        rule_name="notepad_auto",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("yaml_path") and result.get("manifest_path") else 1


def _procmon_export_test(pml_path: str, config_path: str = "") -> int:
    result = procmon_export_csv(
        pml_path=pml_path,
        output_path="",
        load_config_path=config_path,
        apply_filter=False,
        terminate_when_done=True,
        wait_timeout=20,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("output_path") else 1


def _ioc_refine_test(ioc_json_path: str) -> int:
    result = refine_ioc_sources(ioc_json_path=ioc_json_path, output_path="")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("json_path") and result.get("markdown_path") else 1


def _workspace_crud_test() -> int:
    test_dir = REVERSE_ROOT
    base = str(test_dir / "notes" / "mcp_workspace_crud_test.md")
    copy_path = str(test_dir / "reports" / "mcp_workspace_crud_test_copy.md")
    moved_path = str(test_dir / "reports" / "mcp_workspace_crud_test_moved.md")
    checks = {
        "workspace_write_text_create": workspace_write_text(base, "# CRUD Test\n", mode="replace", create_dirs=True, overwrite=True),
        "workspace_write_text_append": workspace_write_text(base, "append line\n", mode="append", create_dirs=True, overwrite=True),
        "workspace_read_text": workspace_read_text(base, max_chars=2000),
        "workspace_copy_artifact": workspace_copy_artifact(base, copy_path, overwrite=True),
        "workspace_move_artifact": workspace_move_artifact(copy_path, moved_path, overwrite=True),
        "workspace_delete_artifact_dry_run": workspace_delete_artifact(moved_path, dry_run=True),
        "workspace_delete_artifact": workspace_delete_artifact(moved_path, dry_run=False),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _sample_crud_test(path: str) -> int:
    imported = import_sample(path, destination_name="notepad_sample.exe", destination_subdir="smoke", overwrite=True, move_source=False)
    sample_path = imported.get("destination_path", "")
    checks = {
        "import_sample": imported,
        "list_samples": list_samples(limit=20, subdir="smoke"),
        "copy_sample": copy_sample(sample_path, destination_name="notepad_copy.exe", destination_subdir="smoke\\copies", overwrite=True),
        "rename_sample": rename_sample(sample_path, new_name="notepad_renamed.exe", overwrite=True),
    }
    renamed_path = checks["rename_sample"].get("destination_path", "")
    checks["move_sample"] = move_sample(renamed_path, destination_name="notepad_moved.exe", destination_subdir="smoke\\moved", overwrite=True)
    moved_path = checks["move_sample"].get("destination_path", "")
    checks["quarantine_sample"] = quarantine_sample(moved_path, overwrite=True)
    quarantined_path = checks["quarantine_sample"].get("destination_path", "")
    checks["delete_sample_dry_run"] = delete_sample(quarantined_path, dry_run=True)
    checks["delete_sample"] = delete_sample(quarantined_path, dry_run=False)
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _rizin_write_test(path: str) -> int:
    target = str(resolve_file(path))
    checks = {
        "rizin_assemble_bytes": rizin_assemble_bytes("nop; ret", arch="x86", bits=64),
        "rizin_write_bytes": rizin_write_bytes(target, offset=0, new_bytes_hex="5A 5A", case_name="mcp_rizin_write_smoke", overwrite=True),
        "rizin_assemble_patch": rizin_assemble_patch(target, offset=0, assembly="nop", arch="x86", bits=64, case_name="mcp_rizin_asm_smoke", overwrite=True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _python_re_tools_test() -> int:
    checks = {
        "python_re_tool_status": python_re_tool_status(),
        "python_re_tool_version_lief": python_re_tool_version("lief"),
        "python_re_tool_version_frida": python_re_tool_version("frida"),
        "python_re_tool_version_angr": python_re_tool_version("angr"),
        "python_re_tool_version_capstone": python_re_tool_version("capstone"),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def _mcp_update_audit_test() -> int:
    checks = {
        "mcp_update_audit": mcp_update_audit(True, True),
    }
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if "error" not in checks["mcp_update_audit"] else 1


def _sample_full_workup_test(path: str, summary_path: str = "", run_ghidra: bool = False) -> int:
    result = sample_full_workup(path, summary_path, run_ghidra, True, True, "", 1800)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result and result.get("error_count", 0) == 0 else 1


def _sample_autopilot_round_test(manifest_path: str = "", execute: bool = False) -> int:
    result = sample_autopilot_round(manifest_path, 4, execute)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if "error" not in result else 1


def _android_mumu_test() -> int:
    checks = {
        "android_mumu_instance_info": android_mumu_instance_info(""),
        "android_adb_connect": android_adb_connect(""),
        "android_adb_devices": android_adb_devices(),
        "android_device_info": android_device_info(""),
        "android_list_packages_nemu": android_list_packages("", "nemu", 20),
        "android_current_activity": android_current_activity(""),
        "android_package_paths_systemui": android_package_paths("com.android.systemui", ""),
        "android_capture_screenshot": android_capture_screenshot(
            "",
            str(android_mumu._app_output_path("com.android.systemui", "screenshots", "mumu-screenshot", ".png")),
        ),
        "android_package_info_systemui": android_package_info(
            "com.android.systemui",
            "",
            str(android_mumu._app_output_path("com.android.systemui", "package-info", "package-info-com.android.systemui", ".txt")),
        ),
        "android_frida_status": android_frida_status(""),
        "android_frida_template_library": android_frida_template_library(),
        "android_frida_render_template": android_frida_render_template(
            "native_export_log",
            '{"library_name":"libandroid_runtime.so","export_name":"_ZN7android14AndroidRuntime5startEPKcS1_b"}',
        ),
        "android_app_baseline_systemui": android_app_baseline(
            package_name="com.android.systemui",
            apk_path="",
            serial="",
            reinstall=False,
            grant_permissions=False,
            launch=False,
            clear_logcat_first=False,
            logcat_lines=120,
            output_path="",
        ),
        "android_pull_artifact_recipe_systemui": android_pull_artifact_recipe(
            "com.android.systemui",
            "",
            False,
            True,
            True,
            True,
            120,
            "",
        ),
        "android_package_fs_recipe_systemui": android_package_fs_recipe(
            "com.android.systemui",
            "",
            True,
            "shared_prefs,files",
            2,
            80,
            "",
        ),
        "android_runtime_file_watch_recipe_lawnchair": android_runtime_file_watch_recipe(
            "app.lawnchair",
            "",
            True,
            2,
            "shared_prefs,files",
            2,
            80,
            "",
        ),
        "android_http_observation_recipe_systemui": android_http_observation_recipe(
            "com.android.systemui",
            "",
            "",
            False,
            2,
            False,
            120,
            "okhttp_newcall,okhttp_response",
            "",
        ),
        "android_crypto_unpack_templates": {
            template_id: android_frida_render_template(template_id, "")
            for template_id in android_mumu.ANDROID_CRYPTO_UNPACK_TEMPLATES.split(",")
        },
        "android_logcat_dump": android_logcat_dump(
            "",
            str(android_mumu._app_output_path("com.android.systemui", "logs", "mumu-logcat", ".txt")),
            clear_before=False,
            max_lines=200,
        ),
    }
    frida_status_result = checks["android_frida_status"]
    if (
        "error" not in frida_status_result
        and frida_status_result.get("matched_device")
        and frida_status_result.get("frida_server_running")
    ):
        checks["android_frida_processes_systemui"] = android_frida_processes("", "systemui", 20)
        checks["android_frida_run_script_systemui"] = android_frida_run_script(
            "com.android.systemui",
            "send({event: 'hello', pid: Process.id});",
            "",
            "attach",
            2,
            str(android_mumu._app_output_path("com.android.systemui", "frida", "frida-run-com.android.systemui", ".json")),
        )
    else:
        checks["android_frida_processes_systemui"] = {"skipped": True, "reason": "Frida bridge or frida-server unavailable"}
        checks["android_frida_run_script_systemui"] = {"skipped": True, "reason": "Frida bridge or frida-server unavailable"}
    print(json.dumps(checks, ensure_ascii=False, indent=2))
    return 0 if all("error" not in value for value in checks.values()) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="ReverseLab local tools MCP server")
    parser.add_argument("--profile", default="all", help="tool profile to register (all, android, pe, ctf, minimal)")
    parser.add_argument("--self-test", metavar="FILE", help="run tool self-test against a file and exit")
    parser.add_argument("--headless-test", metavar="FILE", help="run Ghidra headless smoke test against a file and exit")
    parser.add_argument("--summary-test", nargs="?", const="", metavar="SUMMARY_JSON", help="run Ghidra summary query smoke test and exit")
    parser.add_argument("--mutation-test", metavar="FILE", help="run safe mutation smoke test against a file and exit")
    parser.add_argument("--pe-patch-test", metavar="FILE", help="run PE RVA/VA patch smoke test against a file and exit")
    parser.add_argument("--pattern-test", metavar="FILE", help="run pattern patch/report smoke test against a file and exit")
    parser.add_argument("--toolbox-test", action="store_true", help="run toolbox list/version smoke test and exit")
    parser.add_argument("--debug-script-test", metavar="FILE", help="run x64dbg script generation smoke test against a file and exit")
    parser.add_argument("--debug-script-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --debug-script-test")
    parser.add_argument("--procmon-filter-test", metavar="FILE", help="run Procmon filter generation smoke test against a file and exit")
    parser.add_argument("--procmon-filter-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --procmon-filter-test")
    parser.add_argument("--triage-note-test", metavar="FILE", help="run triage-to-notes generation smoke test against a file and exit")
    parser.add_argument("--triage-note-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --triage-note-test")
    parser.add_argument("--ioc-extract-test", metavar="FILE", help="run IOC extraction smoke test against a file and exit")
    parser.add_argument("--ioc-extract-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --ioc-extract-test")
    parser.add_argument("--ioc-extract-note", metavar="NOTE_MD", default="", help="optional note for --ioc-extract-test")
    parser.add_argument("--yara-stub-test", metavar="FILE", help="run YARA stub generation smoke test against a file and exit")
    parser.add_argument("--yara-stub-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --yara-stub-test")
    parser.add_argument("--yara-stub-ioc", metavar="IOC_JSON", default="", help="optional IOC JSON for --yara-stub-test")
    parser.add_argument("--pe-crypto-unpack-test", metavar="FILE", help="run PE crypto/unpack plan generation against a file and exit")
    parser.add_argument("--pe-crypto-unpack-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --pe-crypto-unpack-test")
    parser.add_argument("--carve-payloads-test", metavar="FILE", help="run PE/DEX dump carving against a file and exit")
    parser.add_argument("--android-crypto-parse-test", metavar="JSON", help="parse Android crypto/unpack Frida JSON and exit")
    parser.add_argument("--frida-buffer-extract-test", metavar="JSON", help="extract binary data_hex buffers from Frida JSON and exit")
    parser.add_argument("--crypto-replay-scaffold-test", metavar="JSON", help="generate crypto replay scaffold from Frida JSON and exit")
    parser.add_argument("--crypto-solve-test", metavar="JSON", help="solve crypto transforms from Frida key/IV/input/output evidence and exit")
    parser.add_argument("--frida-crypto-postprocess-test", metavar="JSON", help="run full Frida crypto parse/solve/replay/extract pipeline and exit")
    parser.add_argument("--sigma-stub-test", metavar="FILE", help="run Sigma stub generation smoke test against a file and exit")
    parser.add_argument("--sigma-stub-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --sigma-stub-test")
    parser.add_argument("--sigma-stub-ioc", metavar="IOC_JSON", default="", help="optional IOC JSON for --sigma-stub-test")
    parser.add_argument("--procmon-export-test", metavar="PML", help="run Procmon CSV export smoke test against a PML file and exit")
    parser.add_argument("--procmon-export-config", metavar="PMC", default="", help="optional Procmon config for --procmon-export-test")
    parser.add_argument("--ioc-refine-test", metavar="IOC_JSON", help="run IOC source refinement smoke test against an IOC JSON and exit")
    parser.add_argument("--workspace-crud-test", action="store_true", help="run workspace CRUD smoke test and exit")
    parser.add_argument("--sample-crud-test", metavar="FILE", help="run sample CRUD smoke test against a file and exit")
    parser.add_argument("--rizin-write-test", metavar="FILE", help="run Rizin write/assemble patch smoke test against a file and exit")
    parser.add_argument("--python-re-tools-test", action="store_true", help="run Python reverse-engineering library status/version test and exit")
    parser.add_argument("--mcp-update-audit-test", action="store_true", help="run MCP update/deprecation audit and exit")
    parser.add_argument("--sample-full-workup-test", metavar="FILE", help="run automated sample full workup against a file and exit")
    parser.add_argument("--sample-full-workup-summary", metavar="SUMMARY_JSON", default="", help="optional summary for --sample-full-workup-test")
    parser.add_argument("--sample-full-workup-ghidra", action="store_true", help="run Ghidra headless during --sample-full-workup-test")
    parser.add_argument("--sample-autopilot-round-test", nargs="?", const="", metavar="MANIFEST_JSON", help="plan next automated reverse-engineering round from a battleplan manifest and exit")
    parser.add_argument("--sample-autopilot-execute", action="store_true", help="execute planned actions for --sample-autopilot-round-test")
    parser.add_argument("--android-mumu-test", action="store_true", help="run MuMu ADB/Frida smoke test and exit")
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(_self_test(args.self_test))
    if args.headless_test:
        raise SystemExit(_headless_test(args.headless_test))
    if args.summary_test is not None:
        raise SystemExit(_summary_test(args.summary_test))
    if args.mutation_test:
        raise SystemExit(_mutation_test(args.mutation_test))
    if args.pe_patch_test:
        raise SystemExit(_pe_patch_test(args.pe_patch_test))
    if args.pattern_test:
        raise SystemExit(_pattern_test(args.pattern_test))
    if args.toolbox_test:
        raise SystemExit(_toolbox_test())
    if args.debug_script_test:
        raise SystemExit(_debug_script_test(args.debug_script_test, args.debug_script_summary))
    if args.procmon_filter_test:
        raise SystemExit(_procmon_filter_test(args.procmon_filter_test, args.procmon_filter_summary))
    if args.triage_note_test:
        raise SystemExit(_triage_note_test(args.triage_note_test, args.triage_note_summary))
    if args.ioc_extract_test:
        raise SystemExit(_ioc_extract_test(args.ioc_extract_test, args.ioc_extract_summary, args.ioc_extract_note))
    if args.yara_stub_test:
        raise SystemExit(_yara_stub_test(args.yara_stub_test, args.yara_stub_summary, args.yara_stub_ioc))
    if args.pe_crypto_unpack_test:
        raise SystemExit(_pe_crypto_unpack_test(args.pe_crypto_unpack_test, args.pe_crypto_unpack_summary))
    if args.carve_payloads_test:
        raise SystemExit(_carve_payloads_test(args.carve_payloads_test))
    if args.android_crypto_parse_test:
        raise SystemExit(_android_crypto_parse_test(args.android_crypto_parse_test))
    if args.frida_buffer_extract_test:
        raise SystemExit(_frida_buffer_extract_test(args.frida_buffer_extract_test))
    if args.crypto_replay_scaffold_test:
        raise SystemExit(_crypto_replay_scaffold_test(args.crypto_replay_scaffold_test))
    if args.crypto_solve_test:
        raise SystemExit(_crypto_solve_test(args.crypto_solve_test))
    if args.frida_crypto_postprocess_test:
        raise SystemExit(_frida_crypto_postprocess_test(args.frida_crypto_postprocess_test))
    if args.sigma_stub_test:
        raise SystemExit(_sigma_stub_test(args.sigma_stub_test, args.sigma_stub_summary, args.sigma_stub_ioc))
    if args.procmon_export_test:
        raise SystemExit(_procmon_export_test(args.procmon_export_test, args.procmon_export_config))
    if args.ioc_refine_test:
        raise SystemExit(_ioc_refine_test(args.ioc_refine_test))
    if args.workspace_crud_test:
        raise SystemExit(_workspace_crud_test())
    if args.sample_crud_test:
        raise SystemExit(_sample_crud_test(args.sample_crud_test))
    if args.rizin_write_test:
        raise SystemExit(_rizin_write_test(args.rizin_write_test))
    if args.python_re_tools_test:
        raise SystemExit(_python_re_tools_test())
    if args.mcp_update_audit_test:
        raise SystemExit(_mcp_update_audit_test())
    if args.sample_full_workup_test:
        raise SystemExit(_sample_full_workup_test(args.sample_full_workup_test, args.sample_full_workup_summary, args.sample_full_workup_ghidra))
    if args.sample_autopilot_round_test is not None:
        raise SystemExit(_sample_autopilot_round_test(args.sample_autopilot_round_test, args.sample_autopilot_execute))
    if args.android_mumu_test:
        raise SystemExit(_android_mumu_test())

    notice = linked_worktree_notice()
    if notice:
        print(f"[{SERVER_NAME}] WARNING: {notice}", file=sys.stderr, flush=True)

    mcp.run()


if __name__ == "__main__":
    main()
