"""Zero-dependency native format adapters and cross-version static summary diff.

All 11 tools emit `reverselab.envelope.v1` structures, record full payloads into
`evidence_ledger` for paginated view slicing (`inspect_analysis_view`), and can be
attached directly to any Case Investigation Ledger (`case_attach_evidence`).
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from reverselab_core.adapters import (
    inspect_apk as inspect_apk_core,
    inspect_delivery_artifact as inspect_delivery_artifact_core,
    inspect_elf as inspect_elf_core,
    inspect_firmware_image as inspect_firmware_image_core,
    inspect_il2cpp_metadata as inspect_il2cpp_metadata_core,
    inspect_java_archive as inspect_java_archive_core,
    inspect_macho as inspect_macho_core,
    inspect_python_bundle as inspect_python_bundle_core,
    inspect_rust_binary as inspect_rust_binary_core,
    inspect_script_artifact as inspect_script_artifact_core,
    inspect_shellcode as inspect_shellcode_core,
    inspect_windows_dfir as inspect_windows_dfir_core,
    render_gdb_breakpoint_script,
)
from reverselab_core.batch_scan import render_campaign_markdown, scan_directory as scan_directory_core
from reverselab_core.binary_diff import (
    diff_binary_artifacts as diff_binary_artifacts_core,
    render_binary_diff_markdown,
)
from reverselab_core.standards_export import export_stix_bundle
from reverselab_core.strings_extract import (
    build_ioc_payload_from_strings_result,
    extract_obfuscated_strings as extract_obfuscated_strings_core,
)
from reverselab_core.summary_diff import diff_static_summaries as diff_static_summaries_core
from reverselab_core.winlinks import has_reparse_ancestor, is_reparse_point
from reverselab_core.yara_eval import verify_yara_rule_file as verify_yara_rule_core

from .. import config as mcp_config
from .. import evidence_ledger
from ..artifact_edges import SUMMARY_ACCEPTED_FORMATS
from ..contracts.envelope import Coverage, ok
from ..errors import ToolError
from ..paths import (
    check_not_protected_ledger_or_audit,
    ensure_under,
    resolve_file,
    resolve_summary,
    resolve_target,
    validate_export_schema,
)
from ..registry import _tool
from ..effects import WRITES_ARTIFACT
from ..profiles import (
    ANDROID_CORE,
    CTF_AND_GENERAL,
    GENERAL_AND_ANDROID,
    PE_AND_GENERAL,
    PE_CORE,
    PE_GENERAL_CTF,
    SHARED_BINARY_ANALYSIS,
)
from ..schemas import (
    DiffBinaryArtifactsResult,
    DiffStaticSummariesResult,
    ExtractObfuscatedStringsResult,
    InspectDeliveryArtifactResult,
    InspectFirmwareImageResult,
    InspectIl2cppMetadataResult,
    InspectJavaArchiveResult,
    InspectPythonBundleResult,
    InspectRustBinaryResult,
    InspectScriptArtifactResult,
    InspectShellcodeResult,
    InspectWindowsDfirResult,
    ScanSampleDirectoryResult,
    TriageApkResult,
    TriageElfResult,
    TriageMachoResult,
    VerifyYaraRuleResult,
)
from ..utils import slug


def _atomic_write_text(path: Path, content: str, *, stop_at: Path | None = None) -> None:
    if path.name.lower() in {"ai_manifest.json", ".ai_manifest.json.lock"}:
        raise ToolError(f"refusing to overwrite protected case manifest file: {path}")
    if is_reparse_point(path) or (stop_at is not None and has_reparse_ancestor(path, stop_at=stop_at)):
        raise ToolError(f"refusing to write through symlink/reparse point: {path}")
    check_not_protected_ledger_or_audit(path, "write")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_bytes(content.encode("utf-8"))
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _safe_artifact_dest(raw_dest: Path, root: Path, label: str) -> Path:
    if is_reparse_point(raw_dest) or has_reparse_ancestor(raw_dest, stop_at=root):
        raise ToolError(f"refusing to write through symlink/reparse point: {raw_dest}")
    dest = ensure_under(raw_dest, [root], label)
    check_not_protected_ledger_or_audit(dest, "write")
    return dest


_MAX_SUMMARY_BYTES = 128 * 1024 * 1024


def _load_summary_json(summary_path: str) -> tuple[Path, dict[str, Any]]:
    resolved = resolve_summary(summary_path)
    if not resolved.is_file():
        raise ToolError(f"summary file does not exist: {resolved}")
    try:
        st_size = resolved.stat().st_size
    except OSError as exc:
        raise ToolError(f"failed to stat summary {resolved.name}: {exc}") from exc
    if st_size > _MAX_SUMMARY_BYTES:
        raise ToolError(
            f"summary JSON exceeds max supported size ({st_size} > {_MAX_SUMMARY_BYTES} bytes): {resolved.name}"
        )
    try:
        data = json.loads(resolved.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"summary is not valid JSON: {resolved}") from exc
    if not isinstance(data, dict):
        raise ToolError(f"summary root must be a JSON object: {resolved}")
    validate_export_schema(data, SUMMARY_ACCEPTED_FORMATS, "summary", resolved.name)
    return resolved, data


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=ANDROID_CORE)
def triage_apk(path: str) -> TriageApkResult:
    """零依赖纯静态 APK/AXML/DEX/Native 初筛，提取 Manifest、权限、导出组件、加固壳特征与 JNI 提示并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_apk_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="triage_apk",
        data=data,
        metadata={
            "package": (data.get("manifest") or {}).get("package", ""),
            "sha256": data.get("sha256", ""),
            "abis": data.get("abis", []),
        },
    )
    is_dex = bool(data.get("is_dex"))
    fmt = str(data.get("format") or ("dex" if is_dex else "apk"))
    scope_map = {
        "dex": "dex static header/classes/strings",
        "xapk": "xapk split-apk bundle static archive/axml/dex/so",
        "apk": "apk static archive/axml/dex/so",
    }
    envelope = ok(
        "triage_apk",
        engine="reverselab_core.apk_inspect",
        target={"path": str(resolved), "format": fmt, "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope=scope_map.get(fmt, f"{fmt} static archive/axml/dex/so"),
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='dex_files') to inspect DEX samples."},
    )
    result: TriageApkResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "triage_apk",
        "engine": "reverselab_core.apk_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "package": str((data.get("manifest") or {}).get("package") or ""),
        "packers": data.get("packers") or [],
        "abis": data.get("abis") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=CTF_AND_GENERAL)
def triage_elf(path: str, write_gdb_script: bool = False) -> TriageElfResult:
    """零依赖纯静态 ELF32/ELF64 初筛与 checksec（RELRO/Canary/NX/PIE/FORTIFY/符号/高熵节），可选落盘 GDB 断点脚本。"""
    if not isinstance(write_gdb_script, bool):
        raise ToolError("write_gdb_script must be a boolean")
    resolved = resolve_file(path)
    try:
        data = inspect_elf_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    gdb_script_path = ""
    if write_gdb_script:
        exports_root = mcp_config.REVERSE_ROOT.resolve() / "exports"
        dest = _safe_artifact_dest(
            exports_root / "general" / f"{slug(resolved.stem)}_gdb_breakpoints.gdb",
            exports_root,
            "gdb_script_path",
        )
        _atomic_write_text(dest, render_gdb_breakpoint_script(data), stop_at=exports_root)
        gdb_script_path = str(dest)
        data["gdb_script_path"] = gdb_script_path

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="triage_elf",
        data=data,
        metadata={
            "arch": data.get("arch", ""),
            "bits": data.get("bits"),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "triage_elf",
        engine="reverselab_core.elf_inspect",
        target={"path": str(resolved), "format": "elf", "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="elf headers/checksec/symbols",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='imports') to paginate imports."},
    )
    result: TriageElfResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "triage_elf",
        "engine": "reverselab_core.elf_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "arch": str(data.get("arch") or ""),
        "checksec": data.get("checksec") or {},
        "gdb_script_path": gdb_script_path,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_GENERAL_CTF)
def inspect_python_bundle(path: str) -> InspectPythonBundleResult:
    """零依赖安全静态分析 PyInstaller（CArchive/PYZ TOC）、.pyc 字节码常量/导入与 Nuitka/Cython 特征，全程不加载目标代码。"""
    resolved = resolve_file(path)
    try:
        data = inspect_python_bundle_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_python_bundle",
        data=data,
        metadata={
            "bundle_type": data.get("bundle_type", "unknown"),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_python_bundle",
        engine="reverselab_core.python_bundle_inspect",
        target={"path": str(resolved), "format": str(data.get("bundle_type") or "unknown"), "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="python bundle static inspection",
            complete=bool(data.get("is_python_bundle")) and len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='pyinstaller') to inspect TOC."},
    )
    result: InspectPythonBundleResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_python_bundle",
        "engine": "reverselab_core.python_bundle_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_python_bundle": bool(data.get("is_python_bundle")),
        "bundle_type": str(data.get("bundle_type") or "unknown"),
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def diff_static_summaries(
    before_summary_path: str,
    after_summary_path: str,
    max_items: int = 100,
) -> DiffStaticSummariesResult:
    """对两份同构静态分析摘要（IDA/Ghidra JSON）进行跨版本/补丁差分，定位新增/删除/变更函数、导入与安全补丁信号。"""
    if isinstance(max_items, bool) or max_items <= 0:
        raise ToolError("max_items must be a positive integer")
    before_path, before_data = _load_summary_json(before_summary_path)
    after_path, after_data = _load_summary_json(after_summary_path)

    diff = diff_static_summaries_core(before_data, after_data, max_items=max_items)
    unknowns = diff.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=f"{before_path.stem}_vs_{after_path.stem}",
        operation="diff_static_summaries",
        data=diff,
        metadata={
            "before_path": str(before_path),
            "after_path": str(after_path),
            "counts": diff.get("counts", {}),
        },
    )
    envelope = ok(
        "diff_static_summaries",
        engine="reverselab_core.summary_diff",
        target={"before_summary_path": str(before_path), "after_summary_path": str(after_path)},
        findings=diff,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="static summary cross-version diff",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} matching caveats recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='modified_functions') to paginate diffs."},
    )
    result: DiffStaticSummariesResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "diff_static_summaries",
        "engine": "reverselab_core.summary_diff",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "counts": diff.get("counts") or {},
        "before_summary_path": str(before_path),
        "after_summary_path": str(after_path),
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=CTF_AND_GENERAL)
def triage_macho(path: str) -> TriageMachoResult:
    """零依赖纯静态 Mach-O 32/64、Universal Fat 与 iOS IPA 初筛，提取架构、加固标志、FairPlay 加密、ObjC/Swift 节与签名 Entitlements。"""
    resolved = resolve_file(path)
    try:
        data = inspect_macho_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    primary = data.get("primary") or {}
    slices = [s for s in (data.get("slices") or []) if isinstance(s, dict)] or ([primary] if primary else [])
    all_dangerous_entitlements = sorted(
        {str(ent) for sl in slices for ent in (sl.get("dangerous_entitlements") or []) if str(ent)}
    )
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="triage_macho",
        data=data,
        metadata={
            "format": data.get("format", "macho"),
            "archs": data.get("archs", []),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "triage_macho",
        engine="reverselab_core.macho_inspect",
        target={"path": str(resolved), "format": str(data.get("format") or "macho"), "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="macho/ipa headers/load_commands/entitlements",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='slices') to inspect Mach-O slices."},
    )
    result: TriageMachoResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "triage_macho",
        "engine": "reverselab_core.macho_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "format": str(data.get("format") or "macho"),
        "archs": data.get("archs") or [],
        "hardening": primary.get("hardening") or {},
        "dangerous_entitlements": all_dangerous_entitlements,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def inspect_rust_binary(path: str) -> InspectRustBinaryResult:
    """零依赖纯静态 Rust 二进制元数据分析，恢复 rustc 版本、Cargo crate 依赖表、密码/异步库与源码 panic 路径并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_rust_binary_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_rust_binary",
        data=data,
        metadata={
            "is_rust": data.get("is_rust", False),
            "rustc_version": data.get("rustc_version", ""),
            "crate_count": data.get("crate_count", 0),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_rust_binary",
        engine="reverselab_core.rust_inspect",
        target={"path": str(resolved), "format": str(data.get("container") or "unknown"), "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="rust toolchain/crates/panic paths",
            complete=bool(data.get("is_rust")) and len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='crates') to paginate recovered crates."},
    )
    result: InspectRustBinaryResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_rust_binary",
        "engine": "reverselab_core.rust_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_rust": bool(data.get("is_rust")),
        "rustc_version": str(data.get("rustc_version") or ""),
        "crate_count": int(data.get("crate_count") or 0),
        "crypto_crates": data.get("crypto_crates") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=GENERAL_AND_ANDROID)
def inspect_firmware_image(path: str) -> InspectFirmwareImageResult:
    """零依赖纯静态固件镜像扫描（binwalk-lite），识别 U-Boot/Android Boot/DTB/SquashFS 等头结构、PEM 证书与分块香农熵图。"""
    resolved = resolve_file(path)
    try:
        data = inspect_firmware_image_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_firmware_image",
        data=data,
        metadata={
            "signature_count": data.get("signature_count", 0),
            "overall_entropy": data.get("overall_entropy", 0.0),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_firmware_image",
        engine="reverselab_core.firmware_inspect",
        target={"path": str(resolved), "format": "firmware", "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="firmware magic signatures & chunked entropy map",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} high-entropy or opaque regions recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='signatures') to paginate firmware hits."},
    )
    result: InspectFirmwareImageResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_firmware_image",
        "engine": "reverselab_core.firmware_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "overall_entropy": float(data.get("overall_entropy") or 0.0),
        "signature_count": int(data.get("signature_count") or 0),
        "filesystems": data.get("filesystems") or [],
        "bootloaders": data.get("bootloaders") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=GENERAL_AND_ANDROID)
def inspect_java_archive(path: str) -> InspectJavaArchiveResult:
    """零依赖纯静态分析 Java .class 字节码与 JAR/WAR/EAR/Spring Boot 归档，提取常量池危险 API 调用、Manifest、依赖坐标与混淆特征并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_java_archive_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_java_archive",
        data=data,
        metadata={
            "format": data.get("format", "unknown"),
            "is_java": data.get("is_java", False),
            "class_count": data.get("class_count", 0),
            "sha256": data.get("sha256", ""),
        },
    )
    fmt = str(data.get("format") or "unknown")
    envelope = ok(
        "inspect_java_archive",
        engine="reverselab_core.java_jar_inspect",
        target={"path": str(resolved), "format": fmt, "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="jvm bytecode constant pool & archive metadata",
            complete=bool(data.get("is_java")) and len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='sinks') to paginate API sinks."},
    )
    result: InspectJavaArchiveResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_java_archive",
        "engine": "reverselab_core.java_jar_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_java": bool(data.get("is_java")),
        "format": fmt,
        "main_class": str(data.get("start_class") or data.get("main_class") or ""),
        "is_spring_boot": bool(data.get("is_spring_boot")),
        "is_java_agent": bool(data.get("is_java_agent")),
        "class_count": int(data.get("class_count") or 0),
        "sink_categories": data.get("sink_categories") or [],
        "notable_dependencies": data.get("notable_dependencies") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def inspect_delivery_artifact(path: str) -> InspectDeliveryArtifactResult:
    """零依赖纯静态分析 Windows LNK、Office OOXML/OLE2/MSI 与 PDF 投递载体，提取 LOLBins、Tracker 溯源、VBA 宏、远程模板注入与 PDF 危险动作并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_delivery_artifact_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_delivery_artifact",
        data=data,
        metadata={
            "format": data.get("format", "unknown"),
            "risk_level": data.get("risk_level", "low"),
            "has_macros": data.get("has_macros", False),
            "sha256": data.get("sha256", ""),
        },
    )
    fmt = str(data.get("format") or "unknown")
    envelope = ok(
        "inspect_delivery_artifact",
        engine="reverselab_core.maldoc_inspect",
        target={"path": str(resolved), "format": fmt, "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope=f"{fmt} delivery artifact static structure & indicator extraction",
            complete=bool(data.get("is_delivery_artifact")) and len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='indicators') to inspect findings."},
    )
    result: InspectDeliveryArtifactResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_delivery_artifact",
        "engine": "reverselab_core.maldoc_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_delivery_artifact": bool(data.get("is_delivery_artifact")),
        "format": fmt,
        "risk_level": str(data.get("risk_level") or "low"),
        "has_macros": bool(data.get("has_macros")),
        "lolbins": data.get("lolbins") or [],
        "urls": data.get("urls") or [],
        "indicators": data.get("indicators") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def inspect_script_artifact(path: str) -> InspectScriptArtifactResult:
    """零依赖纯静态分析与多阶段去混淆 PowerShell/Batch/VBScript/HTA/JScript/Shell 脚本 Stager，还原编码/压缩层、LOLBins、COM 对象、行为分类与网络/持久化 IOC 并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_script_artifact_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    lang = str(data.get("language") or data.get("format") or "unknown")
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_script_artifact",
        data=data,
        metadata={
            "language": lang,
            "risk_level": data.get("risk_level", "low"),
            "decoded_layer_count": int(data.get("decoded_layer_count") or 0),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_script_artifact",
        engine="reverselab_core.script_stager_inspect",
        target={"path": str(resolved), "format": lang, "sha256": data.get("sha256", "")},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope=f"{lang} script static deobfuscation & indicator extraction",
            complete=bool(data.get("is_script_artifact")) and len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={"view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='decoded_layers') to inspect unpacked layers."},
    )
    result: InspectScriptArtifactResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_script_artifact",
        "engine": "reverselab_core.script_stager_inspect",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_script_artifact": bool(data.get("is_script_artifact")),
        "language": lang,
        "risk_level": str(data.get("risk_level") or "low"),
        "decoded_layer_count": int(data.get("decoded_layer_count") or 0),
        "obfuscation_techniques": data.get("obfuscation_techniques") or [],
        "behavior_categories": data.get("behavior_categories") or [],
        "lolbins": data.get("lolbins") or [],
        "urls": data.get("urls") or [],
        "indicators": data.get("indicators") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def scan_sample_directory(
    directory: str,
    recursive: bool = True,
    max_files: int = 100,
    campaign_name: str = "",
    write_ioc_json: bool = True,
    write_report: bool = False,
    write_stix: bool = False,
) -> ScanSampleDirectoryResult:
    """零依赖防 Junction 穿透的目录级多样本批量静态初筛与跨文件 IOC 关联分析，输出统一 reverselab-ioc-v1 JSON（可选 STIX 2.1 Bundle）并记入证据账本。"""
    if isinstance(max_files, bool) or not isinstance(recursive, bool):
        raise ToolError("max_files must be an integer and recursive must be a boolean")
    if max_files <= 0:
        raise ToolError("max_files must be a positive integer")
    if not isinstance(write_ioc_json, bool) or not isinstance(write_report, bool) or not isinstance(write_stix, bool):
        raise ToolError("write_ioc_json, write_report, and write_stix must be booleans")

    resolved = resolve_target(directory)
    if not resolved.is_dir():
        raise ToolError(f"scan target must be a directory: {resolved}")

    try:
        data = scan_directory_core(
            resolved,
            recursive=recursive,
            max_files=max_files,
            campaign_name=campaign_name,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    camp_slug = slug(str(data.get("campaign") or resolved.name or "campaign"))
    ioc_json_path = ""
    stix_json_path = ""
    report_path = ""
    if write_ioc_json or write_stix:
        exports_root = mcp_config.REVERSE_ROOT.resolve() / "exports"
        ioc_dir = exports_root / "windows" / "iocs"
        if write_ioc_json:
            ioc_dest = _safe_artifact_dest(
                ioc_dir / f"{camp_slug}_campaign_iocs.json",
                exports_root,
                "ioc_json_path",
            )
            _atomic_write_text(
                ioc_dest,
                json.dumps(data["merged_ioc"], ensure_ascii=False, indent=2) + "\n",
                stop_at=exports_root,
            )
            ioc_json_path = str(ioc_dest)
            data["ioc_json_path"] = ioc_json_path
        if write_stix:
            stix_dest = _safe_artifact_dest(
                ioc_dir / f"{camp_slug}_campaign_stix.json",
                exports_root,
                "stix_json_path",
            )
            stix_bundle = export_stix_bundle(data["merged_ioc"], campaign_name=str(data.get("campaign") or camp_slug))
            _atomic_write_text(
                stix_dest,
                json.dumps(stix_bundle, ensure_ascii=False, indent=2) + "\n",
                stop_at=exports_root,
            )
            stix_json_path = str(stix_dest)
            data["stix_json_path"] = stix_json_path
    if write_report:
        reports_root = mcp_config.REVERSE_ROOT.resolve() / "reports"
        rep_dest = _safe_artifact_dest(
            reports_root / "general" / f"{camp_slug}_campaign_report.md",
            reports_root,
            "report_path",
        )
        _atomic_write_text(rep_dest, render_campaign_markdown(data), stop_at=reports_root)
        report_path = str(rep_dest)
        data["report_path"] = report_path

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=str(data.get("campaign") or resolved.name),
        operation="scan_sample_directory",
        data=data,
        metadata={
            "directory": str(resolved),
            "artifacts_analyzed": int((data.get("counts") or {}).get("artifacts_analyzed") or 0),
            "shared_indicators": int((data.get("counts") or {}).get("shared_indicators") or 0),
        },
    )
    envelope = ok(
        "scan_sample_directory",
        engine="reverselab_core.batch_scan",
        target={"path": str(resolved), "format": "directory"},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="junction-safe multi-artifact static scan & IOC correlation",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} scan coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='artifacts') to paginate scanned artifacts."
        },
    )
    result: ScanSampleDirectoryResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "scan_sample_directory",
        "engine": "reverselab_core.batch_scan",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "campaign": str(data.get("campaign") or ""),
        "counts": data.get("counts") or {},
        "shared_indicators": data.get("shared_indicators") or [],
        "ioc_json_path": ioc_json_path,
        "stix_json_path": stix_json_path,
        "report_path": report_path,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def extract_obfuscated_strings(
    path: str,
    min_length: int = 4,
    max_strings: int = 200,
    enable_xor: bool = True,
    enable_add: bool = True,
    enable_rol: bool = True,
    enable_stack: bool = True,
    enable_encoded: bool = True,
    write_ioc_json: bool = False,
) -> ExtractObfuscatedStringsResult:
    """零依赖纯静态提取二进制与内存转储中的明文、x86/x64 栈字符串、单字节/多字节循环 XOR、ADD/ROL 密文字符串、内联 Base64/Hex 与 C2 配置，可选落盘 reverselab-ioc-v1 JSON 并记入证据账本。"""
    if isinstance(min_length, bool) or isinstance(max_strings, bool):
        raise ToolError("min_length and max_strings must be integers")
    if min_length < 4:
        raise ToolError("min_length must be >= 4")
    if max_strings <= 0:
        raise ToolError("max_strings must be a positive integer")
    for name, val in (
        ("enable_xor", enable_xor),
        ("enable_add", enable_add),
        ("enable_rol", enable_rol),
        ("enable_stack", enable_stack),
        ("enable_encoded", enable_encoded),
        ("write_ioc_json", write_ioc_json),
    ):
        if not isinstance(val, bool):
            raise ToolError(f"{name} must be a boolean")

    resolved = resolve_file(path)
    try:
        data = extract_obfuscated_strings_core(
            resolved,
            min_length=min_length,
            max_strings=max_strings,
            enable_xor=enable_xor,
            enable_add=enable_add,
            enable_rol=enable_rol,
            enable_stack=enable_stack,
            enable_encoded=enable_encoded,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    ioc_json_path = ""
    if write_ioc_json:
        ioc_payload = build_ioc_payload_from_strings_result(data, sample_name=resolved.name)
        exports_root = mcp_config.REVERSE_ROOT.resolve() / "exports"
        ioc_dest = _safe_artifact_dest(
            exports_root / "windows" / "iocs" / f"{slug(resolved.stem)}_obf_strings_iocs.json",
            exports_root,
            "ioc_json_path",
        )
        _atomic_write_text(
            ioc_dest,
            json.dumps(ioc_payload, ensure_ascii=False, indent=2) + "\n",
            stop_at=exports_root,
        )
        ioc_json_path = str(ioc_dest)
        data["ioc_json_path"] = ioc_json_path

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="extract_obfuscated_strings",
        data=data,
        metadata={
            "artifact_format": data.get("artifact_format", "unknown"),
            "sha256": data.get("sha256", ""),
            "obfuscated_strings": int((data.get("counts") or {}).get("obfuscated_strings") or 0),
            "stack_strings": int((data.get("counts") or {}).get("stack_strings") or 0),
        },
    )
    envelope = ok(
        "extract_obfuscated_strings",
        engine="reverselab_core.strings_extract",
        target={
            "path": str(resolved),
            "format": str(data.get("artifact_format") or "unknown"),
            "sha256": str(data.get("sha256") or ""),
        },
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="static/stack/xor/rolling-xor/add/rol/base64/hex obfuscated string & config extraction",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} extraction coverage gaps recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": (
                f"Use inspect_analysis_view(source_ref='{ev_id}', facet='obfuscated_strings') "
                "or facet='stack_strings'/'recovered_configs' to inspect extracted items."
            )
        },
    )
    result: ExtractObfuscatedStringsResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "extract_obfuscated_strings",
        "engine": "reverselab_core.strings_extract",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "artifact_format": str(data.get("artifact_format") or "unknown"),
        "counts": data.get("counts") or {},
        "method_counts": data.get("method_counts") or {},
        "recovered_configs": data.get("recovered_configs") or [],
        "ioc_json_path": ioc_json_path,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def diff_binary_artifacts(
    before_path: str,
    after_path: str,
    adapter: str = "",
    max_items: int = 100,
    write_report: bool = False,
) -> DiffBinaryArtifactsResult:
    """零依赖纯静态直接对比两个原生二进制或载体样本（PE/.NET/资源/签名、ELF、APK、Mach-O、JAR、Minidump、脚本等），输出结构变更、安全姿态退化与 IOC 增量并记入证据账本。"""
    if isinstance(max_items, bool) or max_items <= 0:
        raise ToolError("max_items must be a positive integer")
    if not isinstance(write_report, bool):
        raise ToolError("write_report must be a boolean")

    b_resolved = resolve_file(before_path)
    a_resolved = resolve_file(after_path)
    try:
        data = diff_binary_artifacts_core(
            b_resolved,
            a_resolved,
            adapter_name=adapter,
            max_items=max_items,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    report_path = ""
    if write_report:
        reports_root = mcp_config.REVERSE_ROOT.resolve() / "reports"
        rep_dest = _safe_artifact_dest(
            reports_root / "general" / f"{slug(b_resolved.stem)}_vs_{slug(a_resolved.stem)}_binary_diff.md",
            reports_root,
            "report_path",
        )
        _atomic_write_text(rep_dest, render_binary_diff_markdown(data), stop_at=reports_root)
        report_path = str(rep_dest)
        data["report_path"] = report_path

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=f"{b_resolved.name} -> {a_resolved.name}",
        operation="diff_binary_artifacts",
        data=data,
        metadata={
            "before": str(b_resolved),
            "after": str(a_resolved),
            "risk_delta": data.get("risk_delta", "unknown"),
            "identical_bytes": bool(data.get("identical_bytes")),
        },
    )
    envelope = ok(
        "diff_binary_artifacts",
        engine="reverselab_core.binary_diff",
        target={"before": str(b_resolved), "after": str(a_resolved), "format": "binary_diff"},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="zero-dep native binary structural, security-posture & IOC diff",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} diff coverage notes recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='highlights') to inspect ranked changes."
        },
    )
    result: DiffBinaryArtifactsResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "diff_binary_artifacts",
        "engine": "reverselab_core.binary_diff",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "identical_bytes": bool(data.get("identical_bytes")),
        "risk_delta": str(data.get("risk_delta") or "unknown"),
        "counts": data.get("counts") or {},
        "highlights": data.get("highlights") or [],
        "before_path": str(b_resolved),
        "after_path": str(a_resolved),
        "report_path": report_path,
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=ANDROID_CORE)
def inspect_il2cpp_metadata(path: str) -> InspectIl2cppMetadataResult:
    """零依赖纯静态解析 Unity IL2CPP global-metadata.dat（版本、程序集、类型、方法、字符串字面量与加密头检测）或 Flutter Dart AOT Snapshot（libapp.so 快照哈希、特性标志与 Dart 包 URI）并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_il2cpp_metadata_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_il2cpp_metadata",
        data=data,
        metadata={
            "format": data.get("format", "unknown"),
            "metadata_version": data.get("metadata_version"),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_il2cpp_metadata",
        engine="reverselab_core.adapters.il2cpp",
        target={
            "path": str(resolved),
            "format": str(data.get("format") or "unknown"),
            "sha256": str(data.get("sha256") or ""),
        },
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="Unity IL2CPP global-metadata.dat / Flutter Dart AOT snapshot static triage",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} mobile runtime analysis gaps recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": (
                f"Use inspect_analysis_view(source_ref='{ev_id}', facet='type_definitions') "
                "or facet='method_definitions'/'string_literals'/'flutter_snapshot' to inspect details."
            )
        },
    )
    result: InspectIl2cppMetadataResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_il2cpp_metadata",
        "engine": "reverselab_core.adapters.il2cpp",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "format": str(data.get("format") or "unknown"),
        "is_il2cpp_metadata": bool(data.get("is_il2cpp_metadata")),
        "is_flutter_snapshot": bool(data.get("is_flutter_snapshot")),
        "encrypted_or_obfuscated": bool(data.get("encrypted_or_obfuscated")),
        "metadata_version": data.get("metadata_version"),
        "counts": data.get("counts") or {},
        "user_assemblies": data.get("user_assemblies") or [],
        "suspicious_methods": data.get("suspicious_methods") or [],
        "urls": data.get("urls") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_CORE)
def inspect_windows_dfir(path: str) -> InspectWindowsDfirResult:
    """零依赖纯静态解析 Windows DFIR 二进制取证载体：注册表 Hive (regf 持久化/UserAssist ROT13/BAM)、事件日志 (.evtx BinXML 与高危 EventID) 与 Prefetch (.pf SCCA / Win10-11 MAM XPRESS Huffman) 并记入证据账本。"""
    resolved = resolve_file(path)
    try:
        data = inspect_windows_dfir_core(resolved)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_windows_dfir",
        data=data,
        metadata={
            "artifact_type": data.get("artifact_type", "unknown"),
            "risk_level": data.get("risk_level", "low"),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_windows_dfir",
        engine="reverselab_core.adapters.win_dfir",
        target={
            "path": str(resolved),
            "format": str(data.get("format") or "unknown"),
            "sha256": str(data.get("sha256") or ""),
        },
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="Windows DFIR binary artifact static parsing (regf / evtx / prefetch)",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} forensic coverage notes recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": (
                f"Use inspect_analysis_view(source_ref='{ev_id}', facet='persistence_entries') "
                "or facet='execution_artifacts'/'suspicious_events'/'prefetch' to inspect forensic items."
            )
        },
    )
    result: InspectWindowsDfirResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_windows_dfir",
        "engine": "reverselab_core.adapters.win_dfir",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_windows_dfir": bool(data.get("is_windows_dfir")),
        "artifact_type": str(data.get("artifact_type") or "unknown"),
        "risk_level": str(data.get("risk_level") or "low"),
        "persistence_entries": data.get("persistence_entries") or [],
        "execution_artifacts": data.get("execution_artifacts") or [],
        "suspicious_events": data.get("suspicious_events") or [],
        "urls": data.get("urls") or [],
        "lolbins": data.get("lolbins") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_AND_GENERAL)
def inspect_shellcode(path: str, arch: str = "auto") -> InspectShellcodeResult:
    """零依赖纯静态分析 x86/x64/ARM64 裸机器码与 Shellcode：识别 PEB/TEB 遍历、GetPC、直接系统调用、XOR/ADD 解密桩、内置 WinAPI 哈希反查（ROR13/DJB2/CRC32/FNV-1a）与嵌入配置并记入证据账本。"""
    if not isinstance(arch, str) or arch.strip().lower() not in {"", "auto", "x86", "x64", "arm64"}:
        raise ToolError("arch must be one of: auto, x86, x64, arm64")
    resolved = resolve_file(path)
    try:
        data = inspect_shellcode_core(resolved, arch=arch.strip().lower() or "auto")
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=resolved.name,
        operation="inspect_shellcode",
        data=data,
        metadata={
            "arch": data.get("arch", "unknown"),
            "confidence": data.get("confidence", "low"),
            "resolved_api_count": len(data.get("resolved_api_names") or []),
            "sha256": data.get("sha256", ""),
        },
    )
    envelope = ok(
        "inspect_shellcode",
        engine="reverselab_core.adapters.shellcode",
        target={
            "path": str(resolved),
            "format": "shellcode_raw",
            "sha256": str(data.get("sha256") or ""),
        },
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="raw shellcode static PIC pattern, WinAPI hash lookup & decoder stub analysis",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} static analysis boundary note(s) recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": (
                f"Use inspect_analysis_view(source_ref='{ev_id}', facet='resolved_apis') "
                "or facet='technique_hits'/'decoder_stubs' to inspect recovered items."
            )
        },
    )
    result: InspectShellcodeResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "inspect_shellcode",
        "engine": "reverselab_core.adapters.shellcode",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "is_shellcode": bool(data.get("is_shellcode")),
        "arch": str(data.get("arch") or "unknown"),
        "confidence": str(data.get("confidence") or "low"),
        "risk_level": str(data.get("risk_level") or "low"),
        "techniques": data.get("techniques") or [],
        "resolved_api_names": data.get("resolved_api_names") or [],
        "hash_algorithms": data.get("hash_algorithms") or [],
        "decoder_stubs": data.get("decoder_stubs") or [],
        "urls": data.get("urls") or [],
    }
    return result


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=PE_CORE)
def verify_yara_rule(
    rule_path: str,
    target_path: str,
    recursive: bool = True,
    max_files: int = 100,
) -> VerifyYaraRuleResult:
    """零依赖离线静态校验并匹配 YARA 规则（文本/Hex 字节模式/正则/pe.imports/条件表达式），对单样本或防 Junction 穿透目录进行规则自验并记入证据账本。"""
    if isinstance(max_files, bool) or not isinstance(recursive, bool):
        raise ToolError("max_files must be an integer and recursive must be a boolean")
    if max_files <= 0:
        raise ToolError("max_files must be a positive integer")

    resolved_rule = resolve_file(rule_path)
    resolved_target = resolve_target(target_path)
    try:
        data = verify_yara_rule_core(
            resolved_rule,
            resolved_target,
            recursive=recursive,
            max_files=max_files,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    unknowns = data.get("unknowns") or []
    ev_id = evidence_ledger.record_evidence(
        target=f"{resolved_rule.name} -> {resolved_target.name}",
        operation="verify_yara_rule",
        data=data,
        metadata={
            "rule_path": str(resolved_rule),
            "target_path": str(resolved_target),
            "matched": bool(data.get("matched")),
            "matched_rules": data.get("matched_rules") or [],
        },
    )
    envelope = ok(
        "verify_yara_rule",
        engine="reverselab_core.yara_eval",
        target={"rule_path": str(resolved_rule), "target_path": str(resolved_target)},
        findings=data,
        evidence_ref=ev_id,
        coverage=Coverage(
            scope="offline pure-Python YARA-lite syntax validation & pattern matching",
            complete=len(unknowns) == 0,
            reason="" if not unknowns else f"{len(unknowns)} offline matcher boundary note(s) recorded",
        ),
        unknowns=unknowns,
        metadata={
            "view_hint": f"Use inspect_analysis_view(source_ref='{ev_id}', facet='rules') to inspect matched string offsets."
        },
    )
    result: VerifyYaraRuleResult = {
        "envelope_schema": str(envelope["schema"]),
        "ok": True,
        "operation": "verify_yara_rule",
        "engine": "reverselab_core.yara_eval",
        "target": envelope["target"],
        "findings": envelope["findings"],
        "evidence_ref": ev_id,
        "coverage": envelope["coverage"],
        "unknowns": envelope["unknowns"],
        "metadata": envelope["metadata"],
        "evidence_id": ev_id,
        "syntax_valid": bool(data.get("syntax_valid")),
        "matched": bool(data.get("matched")),
        "rule_count": int(data.get("rule_count") or 0),
        "targets_scanned": int(data.get("targets_scanned") or 0),
        "matched_targets": int(data.get("matched_targets") or 0),
        "matched_rules": data.get("matched_rules") or [],
        "rule_path": str(resolved_rule),
        "target_path": str(resolved_target),
    }
    return result
