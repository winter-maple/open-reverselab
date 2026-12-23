"""MCP 工具效应审计表 —— 单一事实来源。

每个工具的副作用在这里声明一次，MCP 注解由 `annotations_for()` 机械派生，
不手写。缺条目的工具在启动/测试时直接失败，不兜底。

为什么要有这张表：宿主 agent（Claude Code / Codex / Cursor）用注解判断
哪些工具可以自动批、哪些要人工确认。之前没有任何工具向客户端声明这一点，
agent 只能靠工具名和中文描述猜。

字段语义（与 REA 的 ToolEffects 对齐，只保留 lab 用得上的）：

  mutates_target     改动被分析的目标（样本 / APK / 设备上的包）
  mutates_session    写入会话状态（本项目无长驻会话，恒 False，保留位）
  writes_filesystem  落盘产物
  launches_process   启动子进程（含 GUI 工具、adb、Ghidra、x64dbg）
  accesses_network   主动发起网络请求
  may_discard_data   可能覆盖/删除调用方无法从本工具恢复的数据
  executes_foreign_code
                     运行 REA 之外的、非本仓库的代码（目标程序、Frida 脚本、
                     shellcode）。运行本仓库自己的辅助脚本不算。
  writes_to_device   在设备上新增文件或状态（screencap 写 /sdcard、push 落文件、
                     install 装包）。**纯新增**，不删除既有内容。
  destroys_device_state
                     可能破坏设备上调用方无法从本工具恢复的状态（卸载清数据、
                     清 logcat 缓冲、杀进程、覆盖安装丢应用数据）。
                     比 writes_to_device 强 —— 破坏性工具通常同时也写设备。
  idempotent         同参数重复调用结果等价
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

# ── 效应组合的命名预设 ──────────────────────────────────────────────
# 只读：什么都不动。绝大多数查询类工具。
READ_ONLY: dict[str, bool] = {}

# 读 + 落盘：分析产物写到 exports/，不改目标。
WRITES_ARTIFACT: dict[str, bool] = {
    "writes_filesystem": True,
    "idempotent": False,
}

# 读 + 落盘 + 起进程：需要调外部引擎（Ghidra / Procmon / DiE）才能出结果。
WRITES_ARTIFACT_WITH_PROCESS: dict[str, bool] = {
    "writes_filesystem": True,
    "launches_process": True,
    "idempotent": False,
}

# 只读 + 起进程：查设备/进程状态，不落盘。
READS_WITH_PROCESS: dict[str, bool] = {
    "launches_process": True,
    "idempotent": False,
}

# 只读 + 起子进程但结果幂等：调外部 CLI 做纯查询（rz-bin -I、diec -j、python -c 探版本）。
# 与 READS_WITH_PROCESS 的区别在 idempotent —— 同一文件重复扫描结果不变。
READS_WITH_IDEMPOTENT_PROCESS: dict[str, bool] = {
    "launches_process": True,
    "idempotent": True,
}

# 只读 + 联网：目标侧探测，不落盘。
READS_WITH_NETWORK: dict[str, bool] = {
    "accesses_network": True,
    "idempotent": False,
}

# 改设备且可能破坏状态：装包 / 卸载 / 清缓冲 / 杀进程。
MUTATES_DEVICE: dict[str, bool] = {
    "writes_to_device": True,
    "destroys_device_state": True,
    "launches_process": True,
    "idempotent": False,
}

# 在设备上新增文件，不破坏既有状态：screencap 落 png。
WRITES_DEVICE_ADDITIVELY: dict[str, bool] = {
    "writes_to_device": True,
    "launches_process": True,
    "writes_filesystem": True,
    "idempotent": False,
}

# 只从设备读、落到本机：adb pull。
# 设备侧是只读的 —— adb pull 从设备读字节、往主机写，不改设备状态。
# （2026-10-13 修正：此前误标为 mutates_device，把只读取证工具变成了
# 需要二次确认的"破坏性"操作。）
READS_DEVICE_TO_ARTIFACT: dict[str, bool] = {
    "launches_process": True,
    "writes_filesystem": True,
    "idempotent": False,
}

# 改样本副本（纯 Python 文件写入）：patch 系列，原样本不动，只写 patches/。
MUTATES_ARTIFACT_COPY: dict[str, bool] = {
    "writes_filesystem": True,
    "mutates_target": False,  # 原样本不动，只动副本 —— 这是本仓库的核心纪律
    "idempotent": False,
}

# 改样本副本 + 起外部引擎（rizin / rz-asm）。
MUTATES_ARTIFACT_COPY_WITH_PROCESS: dict[str, bool] = {
    "writes_filesystem": True,
    "mutates_target": False,
    "launches_process": True,
    "idempotent": False,
}

# 删数据：默认 dry_run，但传 dry_run=False 即真删。
DISCARDS: dict[str, bool] = {
    "writes_filesystem": True,
    "may_discard_data": True,
    "idempotent": False,
}

# 跑外部代码：Frida 脚本注入目标进程。
EXECUTES_FOREIGN: dict[str, bool] = {
    "executes_foreign_code": True,
    "launches_process": True,
    "mutates_target": True,
    "idempotent": False,
}


# ── 逐工具审计 ──────────────────────────────────────────────────────
# 键集合必须与 tools 包上 @_tool() 注册的函数完全一致（registered_tool_defs
# 扫描），由 tests/test_mcp_tool_effects.py 强制。
EFFECTS: dict[str, dict[str, bool]] = {
    # ── triage / 初筛 ──
    "hash_file": READ_ONLY,
    "die_scan": READS_WITH_IDEMPOTENT_PROCESS,   # 起 diec.exe
    "rizin_bin_info": READS_WITH_IDEMPOTENT_PROCESS,   # 起 rz-bin.exe
    "rizin_sections": READS_WITH_IDEMPOTENT_PROCESS,
    "rizin_imports": READS_WITH_IDEMPOTENT_PROCESS,
    "rizin_strings": READS_WITH_IDEMPOTENT_PROCESS,
    "triage_pe": WRITES_ARTIFACT_WITH_PROCESS,  # 可选 write_markdown，起 DiE/rz-bin
    "inspect_go_binary": WRITES_ARTIFACT,
    "analyze_electron_app": {
        "writes_filesystem": True,
        "may_discard_data": True,   # extract_to 非空时向既有目标目录解包并覆盖同名文件
        "idempotent": False,
    },
    "inspect_analysis_view": READ_ONLY,
    "list_evidence_records": READ_ONLY,

    # ── Case Investigation Ledger（跨会话证据/假设/未知项账本） ──
    "case_state": WRITES_ARTIFACT,
    "case_attach_evidence": WRITES_ARTIFACT,
    "case_record_claim": WRITES_ARTIFACT,
    "case_export_report": WRITES_ARTIFACT,
    "re_autopilot_run": WRITES_ARTIFACT,

    # ── 零依赖原生格式适配器与跨版本差分 ──
    "triage_apk": WRITES_ARTIFACT,
    "triage_elf": WRITES_ARTIFACT,
    "inspect_python_bundle": WRITES_ARTIFACT,
    "diff_static_summaries": WRITES_ARTIFACT,
    "triage_macho": WRITES_ARTIFACT,
    "inspect_rust_binary": WRITES_ARTIFACT,
    "inspect_firmware_image": WRITES_ARTIFACT,

    # ── Ghidra ──
    "ghidra_headless_analyze": WRITES_ARTIFACT_WITH_PROCESS,
    "ghidra_summary_list": READ_ONLY,  # 同上：mkdir 自己即将扫描的目录，幂等
    "ghidra_summary_overview": READ_ONLY,
    "ghidra_summary_functions": READ_ONLY,
    "ghidra_summary_function_detail": READ_ONLY,
    "ghidra_summary_imports": READ_ONLY,
    "ghidra_summary_strings": READ_ONLY,
    "ghidra_summary_call_focus": READ_ONLY,

    # ── patch / 变异（全部只动 patches/ 副本）──
    "copy_sample_to_patches": MUTATES_ARTIFACT_COPY,
    "patch_bytes": MUTATES_ARTIFACT_COPY,
    "pe_address_to_offset": READ_ONLY,
    "patch_pe_bytes": MUTATES_ARTIFACT_COPY,
    "search_pattern": READ_ONLY,
    "patch_pattern": MUTATES_ARTIFACT_COPY,
    "generate_patch_report": WRITES_ARTIFACT,
    "list_generated_artifacts": READ_ONLY,
    "delete_generated_artifact": DISCARDS,
    "mutation_audit_tail": READ_ONLY,

    # ── Android / MuMu ──
    "android_mumu_instance_info": READS_WITH_PROCESS,
    "android_adb_connect": READS_WITH_PROCESS,   # 起 adb server，不改设备
    "android_adb_devices": READS_WITH_PROCESS,
    "android_device_info": READS_WITH_PROCESS,
    "android_list_packages": READS_WITH_PROCESS,
    "android_install_apk": MUTATES_DEVICE,
    "android_uninstall_package": MUTATES_DEVICE,
    # 拉起 app 是纯状态变更，不清数据不破坏 —— 与 runtime_file_watch_recipe 一致
    "android_start_package": {
        "writes_to_device": True,
        "launches_process": True,
        "idempotent": False,
    },
    "android_force_stop": MUTATES_DEVICE,
    "android_logcat_dump": {
        **WRITES_ARTIFACT_WITH_PROCESS,
        "writes_to_device": True,          # clear_before=True 会执行 logcat -c
        "destroys_device_state": True,
    },
    "android_clear_logcat": MUTATES_DEVICE,
    "android_push_file": MUTATES_DEVICE,
    "android_pull_file": READS_DEVICE_TO_ARTIFACT,   # adb pull 设备侧只读
    "android_current_activity": READS_WITH_PROCESS,
    "android_package_paths": READS_WITH_PROCESS,
    "android_pull_package_apk": READS_DEVICE_TO_ARTIFACT,
    "android_capture_screenshot": WRITES_DEVICE_ADDITIVELY,   # screencap 落 png
    "android_package_info": WRITES_ARTIFACT_WITH_PROCESS,  # dumpsys 落盘
    "android_frida_ensure_server": {
        "writes_to_device": True,          # 推 frida-server 到 /data/local/tmp
        "destroys_device_state": True,     # 覆盖同名既有文件
        "launches_process": True,
        "writes_filesystem": True,   # 本地缓存二进制
        "accesses_network": True,    # 首次可能下载
        "idempotent": False,
    },
    "android_frida_install_status": READS_WITH_PROCESS,
    "android_frida_status": READS_WITH_PROCESS,
    "android_frida_processes": READS_WITH_PROCESS,
    "android_frida_run_script": {
        **EXECUTES_FOREIGN,
        "writes_to_device": True,          # spawn 模式会启动目标进程
        "writes_filesystem": True,         # 结果 JSON 落盘
    },
    "android_frida_template_library": READ_ONLY,
    "android_frida_render_template": READ_ONLY,  # 纯文本渲染，不落盘
    "android_app_baseline": {
        # 内部调 android_install_apk + android_start_package：装包、起进程。
        # 不是只读的 baseline 快照 —— 会覆盖同包名既有安装。
        "writes_to_device": True,
        "destroys_device_state": True,   # install -r 覆盖既有安装，丢应用数据
        "launches_process": True,
        "writes_filesystem": True,
        "idempotent": False,
    },
    # 内部调 android_capture_screenshot —— 会在设备上落 png（新增，不破坏）
    "android_pull_artifact_recipe": {
        **READS_DEVICE_TO_ARTIFACT,
        "writes_to_device": True,
    },
    # 内部走 _archive_remote_dir：在设备 /sdcard/Download/ 建 tgz 再 pull，
    # 正常路径 finally 会删掉，但超时/异常中断时归档会留在设备上
    "android_package_fs_recipe": {
        **READS_DEVICE_TO_ARTIFACT,
        "writes_to_device": True,
    },
    "android_runtime_file_watch_recipe": {
        # launch 默认 True：会启动目标 app 再快照文件变化
        "writes_to_device": True,
        "launches_process": True,
        "writes_filesystem": True,
        "idempotent": False,
    },
    "android_http_observation_recipe": {
        **EXECUTES_FOREIGN,
        "writes_to_device": True,          # launch=True / ensure_server / clear_logcat
        "destroys_device_state": True,     # 会清 logcat 缓冲并部署 frida-server
        "accesses_network": True,          # 首次 ensure_server 可能联网下载
        "writes_filesystem": True,
    },
    "android_crypto_unpack_recipe": {
        **EXECUTES_FOREIGN,
        "writes_to_device": True,
        "destroys_device_state": True,     # 会清 logcat 缓冲并部署 frida-server
        "accesses_network": True,          # 首次 ensure_server 可能联网下载
        "writes_filesystem": True,
    },

    # ── 样本管理 ──
    "import_sample": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},  # move_source=True 时移动原件
    # list_samples / ghidra_summary_list 会 mkdir 自己即将扫描的目录（空目录时
    # 也要能返回空清单）。这是幂等的目录创建，不构成 readOnlyHint=False 的理由 ——
    # 否则宿主 agent 会把「列个样本」当成需要确认的写操作。
    "list_samples": READ_ONLY,
    "rename_sample": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},  # overwrite=True 会覆盖既有目标样本
    "copy_sample": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},    # overwrite=True 会覆盖既有目标样本
    "move_sample": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    # move=True：源文件从 samples/ 移走；overwrite=True 时会 unlink 既有隔离副本
    "quarantine_sample": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    "delete_sample": DISCARDS,

    # ── workspace ──
    "workspace_read_text": READ_ONLY,
    "workspace_write_text": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    "workspace_copy_artifact": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    "workspace_move_artifact": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    "workspace_delete_artifact": DISCARDS,

    # ── toolbox / procmon ──
    "toolbox_list": READ_ONLY,
    "toolbox_version": {"launches_process": True, "idempotent": True},  # 起 <tool> --version
    "toolbox_launch": {
        "launches_process": True,
        "executes_foreign_code": True,   # 启动外部 GUI 工具
        "idempotent": False,
    },
    "procmon_start_capture": {
        "launches_process": True,
        "writes_filesystem": True,
        "idempotent": False,
    },
    "procmon_stop_capture": {"launches_process": True, "idempotent": False},
    "procmon_export_csv": {
        "writes_filesystem": True,
        "launches_process": True,
        "may_discard_data": True,   # terminate_when_done 默认 True，会关掉既有 Procmon 实例
        "idempotent": False,
    },

    # ── rizin 写入 ──
    "rizin_write_bytes": MUTATES_ARTIFACT_COPY_WITH_PROCESS,
    "rizin_assemble_bytes": READS_WITH_IDEMPOTENT_PROCESS,  # 起 rz-asm，纯转换不落盘且幂等
    "rizin_assemble_patch": MUTATES_ARTIFACT_COPY_WITH_PROCESS,

    # ── 产物生成器（全部落盘）──
    "make_x64dbg_breakpoint_script": WRITES_ARTIFACT_WITH_PROCESS,
    "make_pe_crypto_unpack_plan": WRITES_ARTIFACT_WITH_PROCESS,
    "carve_payloads_from_dump": {
        "writes_filesystem": True,
        "launches_process": True,   # 可选 run_triage
        "idempotent": False,
    },
    "parse_android_crypto_unpack_result": WRITES_ARTIFACT,
    "extract_frida_buffers": {
        "writes_filesystem": True,
        "launches_process": True,   # 可选 carve + triage
        "idempotent": False,
    },
    "make_crypto_replay_scaffold": WRITES_ARTIFACT,
    "solve_crypto_from_evidence": {
        "writes_filesystem": True,
        "launches_process": True,
        "idempotent": False,
    },
    "postprocess_frida_crypto_result": {
        "writes_filesystem": True,
        "launches_process": True,
        "idempotent": False,
    },
    "make_procmon_filters": WRITES_ARTIFACT_WITH_PROCESS,
    "triage_to_notes": {
        **WRITES_ARTIFACT_WITH_PROCESS,
        "may_discard_data": True,   # overwrite=True 会覆盖既有分析笔记
    },
    "extract_iocs_from_summary": WRITES_ARTIFACT_WITH_PROCESS,
    "refine_ioc_sources": WRITES_ARTIFACT,
    "make_yara_stub": WRITES_ARTIFACT_WITH_PROCESS,
    "make_sigma_stub": WRITES_ARTIFACT_WITH_PROCESS,

    # ── Python 逆向库 ──
    "python_re_tool_status": READS_WITH_IDEMPOTENT_PROCESS,   # 起 python -c 探版本
    "python_re_tool_install": {
        "writes_filesystem": True,
        "launches_process": True,
        "accesses_network": True,   # pip/uv 从索引拉包
        "idempotent": False,
    },
    "python_re_tool_version": READS_WITH_IDEMPOTENT_PROCESS,

    # ── MCP 自省 ──
    "mcp_update_audit": {
        "launches_process": True,
        "accesses_network": True,   # 查上游更新，只读不落盘
        "idempotent": False,
    },

    # ── 工作流编排 ──
    "sample_full_workup": {
        "writes_filesystem": True,
        "launches_process": True,
        "may_discard_data": True,   # overwrite_note 默认 True
        "idempotent": False,
    },
    "sample_autopilot_round": {
        "writes_filesystem": True,
        "launches_process": True,
        "may_discard_data": True,   # execute=True 时会调度 sample_full_workup（overwrite_note）
        "idempotent": False,
    },

    # ── Web CTF ──
    "http_probe": READS_WITH_NETWORK,
    "kb_router": READ_ONLY,
    "kb_read_file": READ_ONLY,
    "kb_catalog": READ_ONLY,
    "ctf_new_challenge": {"writes_filesystem": True, "idempotent": False},
    "ctf_autopilot_round": {
        "writes_filesystem": True,
        "launches_process": True,
        "accesses_network": True,
        "idempotent": False,
    },
    "run_ctf_tool": {
        "launches_process": True,
        "executes_foreign_code": True,   # 跑 sqlmap/dirsearch 等第三方工具
        "accesses_network": True,
        "idempotent": False,
    },
    "ctf_tool_status": READ_ONLY,
    "ctf_save_request": {"writes_filesystem": True, "may_discard_data": True, "idempotent": False},
    "run_sqlmap_request": {
        "launches_process": True,
        "executes_foreign_code": True,
        "accesses_network": True,
        "writes_filesystem": True,
        "idempotent": False,
    },
    "burp_status": READ_ONLY,
    "burp_launch": {
        "launches_process": True,
        "executes_foreign_code": True,
        "idempotent": False,
    },

    # ── 静态后端（IDA-first / Ghidra fallback）与原生格式适配器（.NET / PCAP / WASM）──
    "static_backend_status": READ_ONLY,
    "ida_headless_analyze": WRITES_ARTIFACT_WITH_PROCESS,
    "static_headless_analyze": WRITES_ARTIFACT_WITH_PROCESS,
    "dotnet_metadata": READ_ONLY,
    "dotnet_list_types": READS_WITH_IDEMPOTENT_PROCESS,
    "dotnet_decompile_type": READS_WITH_IDEMPOTENT_PROCESS,
    "pcap_summary": READS_WITH_IDEMPOTENT_PROCESS,
    "pcap_extract_http": READS_WITH_IDEMPOTENT_PROCESS,
    "wasm_info": READS_WITH_IDEMPOTENT_PROCESS,

    # ── skills / 自省 ──
    "project_skills_status": READ_ONLY,
    "mcp_tool_graph": READ_ONLY,  # 只读接线图常量，不执行任何工具
}


_INLINE_EFFECTS: dict[str, dict[str, bool]] = {}


def register_inline_effect(tool_name: str, effects: dict[str, bool]) -> None:
    """Register inline effect flags supplied directly on `@_tool(effects=...)`."""
    _INLINE_EFFECTS[tool_name] = dict(effects)


def _lookup_effects(name: str) -> dict[str, bool]:
    if name in _INLINE_EFFECTS:
        return _INLINE_EFFECTS[name]
    return EFFECTS[name]


def annotation_flags(name: str) -> dict[str, bool]:
    """从效应表机械派生 MCP 注解的四个布尔量。缺条目直接 KeyError，不兜底。

    纯函数，不依赖 mcp SDK —— 测试在系统 Python 下跑，没装 mcp。

    派生规则（与 REA 的 annotationsFromEffects 对齐）：

      readOnlyHint    = 所有效应标志全 False
      destructiveHint = may_discard_data | executes_foreign_code | destroys_device_state
                        —— MCP 把 destructive 定义为「可能非增量地改变环境」。
                        关键是「非增量」：截图在设备上新增一个 png 是增量的，
                        卸载应用清掉数据不是。所以判定用 destroys_device_state
                        而不是 writes_to_device。
      idempotentHint  = idempotent
      openWorldHint   = launches_process | accesses_network
    """
    effects = _lookup_effects(name)
    active_non_idempotent = {k for k, v in effects.items() if v and k != "idempotent"}
    if not active_non_idempotent:
        return {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": effects.get("idempotent", True),
            "openWorldHint": False,
        }
    return {
        "readOnlyHint": False,
        "destructiveHint": bool(
            effects.get("may_discard_data")
            or effects.get("executes_foreign_code")
            or effects.get("destroys_device_state")
        ),
        "idempotentHint": effects.get("idempotent", True),
        "openWorldHint": bool(
            effects.get("launches_process") or effects.get("accesses_network")
        ),
    }


def annotations_for(name: str) -> Any:
    """包成 mcp.types.ToolAnnotations，供工具注册使用。

    mcp SDK 只在 uv 项目环境里可用，所以导入放在函数内 —— 测试与静态检查
    走 annotation_flags()，不需要装 SDK。
    """
    from mcp.types import ToolAnnotations

    # 逐字段构造：**annotation_flags() 展开会让 pyrefly 把 dict[str, bool]
    # 对到 ToolAnnotations 的每个参数上（含 title/icons），报 5 个类型错误。
    flags = annotation_flags(name)
    return ToolAnnotations(
        readOnlyHint=flags["readOnlyHint"],
        destructiveHint=flags["destructiveHint"],
        idempotentHint=flags["idempotentHint"],
        openWorldHint=flags["openWorldHint"],
    )


def effect_flags(name: str) -> frozenset[str]:
    """该工具声明为 True 的活跃效应名集合，供测试与自省使用。"""
    return frozenset(k for k, v in _lookup_effects(name).items() if v)


def tool_name_from_ast(node: Any) -> str:
    """从 AST 的 `@_tool()` 装饰器解析出公开工具名。

    `_tool()` 可以带显式名字（`@_tool("public_name")`），不带时用函数名。
    所有 AST 扫描器（效应表、输出 schema、接线图、审计覆盖）都走这个函数，
    否则一旦有工具名与函数名不一致，各扫描器会各解析各的，静默错位。

    工具名是公开 API 契约，函数名是实现细节 —— 允许两者不同，
    重命名任一侧都不该要求同步改另一侧。
    """
    decorators = getattr(node, "decorator_list", []) or []
    for dec in decorators:
        if not isinstance(dec, ast.Call):
            continue
        if getattr(dec.func, "id", "") != "_tool":
            continue
        if dec.args and isinstance(dec.args[0], ast.Constant):
            value = dec.args[0].value
            if isinstance(value, str) and value:
                return value
        for kw in dec.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                value = kw.value.value
                if isinstance(value, str) and value:
                    return value
    return getattr(node, "name", "")


def registered_tool_defs(tools_root: Path) -> list[tuple[str, str, str, ast.FunctionDef]]:
    """扫描 tools 包里所有 @_tool() 装饰的函数，返回注册清单。

    每项是 (tool_name, module_name, func_name, node)：

    - tool_name 经 `tool_name_from_ast()` 解析（显式名优先）
    - module_name 对单文件模块是文件名 stem；对包（如 android_mumu/）是包
      目录名 —— 与 `from reverselab_mcp.tools import <module>` 的名字一致
    - node 是装饰函数的 AST 节点，参数表 / 返回注解 / docstring 都能直接取

    2026-10-24 并源重构后，注册发生在各 tools 模块的实现函数上（见
    reverselab_mcp/registry.py），AST 扫描器不再解析入口脚本。所有扫描器
    共用这里 —— 各自实现清单提取会各自漂移，那是双登记的另一种形态。
    """
    results: list[tuple[str, str, str, ast.FunctionDef]] = []
    for path in sorted(tools_root.rglob("*.py")):
        rel = path.relative_to(tools_root)
        module_name = rel.with_suffix("").parts[0]
        if module_name == "__init__":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            if not any(
                isinstance(d, ast.Call) and getattr(d.func, "id", "") == "_tool"
                for d in node.decorator_list
            ):
                continue
            results.append((tool_name_from_ast(node), module_name, node.name, node))
    results.sort(key=lambda item: (item[1], item[3].lineno))
    return results
