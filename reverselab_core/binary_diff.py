"""Zero-dependency native binary & artifact structural diff engine.

Compares any two raw binaries, archives, scripts, documents, dumps, or captures directly
using `reverselab_core` built-in/plugin adapters (PE/.NET/resources/Authenticode, ELF,
APK/XAPK/DEX, Mach-O/IPA, Java/JAR, Maldoc, Script Stager, Minidump, Rust, Go, Python,
Electron, Firmware, WASM, PCAP) without requiring IDA Pro or Ghidra.

Surfaces format-aware structural deltas, security-posture regressions/improvements,
normalized IOC & behavior-tag deltas, ranked risk highlights, and deterministic evidence IDs.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .ioc import extract_iocs_from_adapter_findings
from .plugins import inspect_with_adapter

_DANGEROUS_PE_IMPORTS = frozenset(
    {
        "virtualalloc",
        "virtualallocex",
        "virtualprotect",
        "virtualprotectex",
        "writeprocessmemory",
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "ntallocatevirtualmemory",
        "ntunmapviewofsection",
        "setthreadcontext",
        "resumethread",
        "queueuserapc",
        "loadlibrarya",
        "loadlibraryw",
        "getprocaddress",
        "winexec",
        "shellexecutea",
        "shellexecutew",
        "createprocessa",
        "createprocessw",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "internetopena",
        "internetopenw",
        "winhttpopen",
        "regsetvalueexa",
        "regsetvalueexw",
    }
)


_MAX_DIFF_FILE_BYTES = 256 * 1024 * 1024


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _set_diff(before: set[str], after: set[str], limit: int) -> dict[str, Any]:
    added = sorted(after - before)
    removed = sorted(before - after)
    return {
        "added_count": len(added),
        "removed_count": len(removed),
        "added": added[:limit],
        "removed": removed[:limit],
    }


def _collect_pe_imports(findings: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for field in ("imports", "delay_imports", "imports_flat"):
        raw = findings.get(field)
        if isinstance(raw, dict):
            for dll_key, funcs in raw.items():
                dll = str(dll_key or "").strip().lower()
                if isinstance(funcs, list):
                    for fn in funcs:
                        if isinstance(fn, dict):
                            name = str(fn.get("name") or fn.get("ordinal") or "").strip()
                        else:
                            name = str(fn or "").strip()
                        if name:
                            out.add(f"{dll}!{name}" if dll else name)
                elif isinstance(funcs, str) and funcs.strip():
                    out.add(f"{dll}!{funcs.strip()}" if dll else funcs.strip())
        elif isinstance(raw, list):
            for entry in raw:
                if isinstance(entry, dict):
                    dll = str(entry.get("dll") or entry.get("library") or "").strip().lower()
                    funcs = entry.get("functions")
                    if isinstance(funcs, list):
                        for fn in funcs:
                            if isinstance(fn, dict):
                                name = str(fn.get("name") or fn.get("ordinal") or "").strip()
                            else:
                                name = str(fn or "").strip()
                            if name:
                                out.add(f"{dll}!{name}" if dll else name)
                    else:
                        name = str(entry.get("name") or entry.get("ordinal") or "").strip()
                        if name:
                            out.add(f"{dll}!{name}" if dll else name)
                elif isinstance(entry, str) and entry.strip():
                    out.add(entry.strip())
    return out


def _collect_pe_exports(findings: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for entry in findings.get("exports") or []:
        if isinstance(entry, dict):
            name = str(entry.get("name") or entry.get("ordinal") or "").strip()
        else:
            name = str(entry or "").strip()
        if name:
            out.add(name)
    return out


def _diff_sections(
    before_secs: list[Any],
    after_secs: list[Any],
    limit: int,
) -> dict[str, Any]:
    bmap: dict[str, dict[str, Any]] = {}
    amap: dict[str, dict[str, Any]] = {}
    for sec in before_secs:
        if isinstance(sec, dict) and sec.get("name"):
            bmap[str(sec["name"])] = sec
    for sec in after_secs:
        if isinstance(sec, dict) and sec.get("name"):
            amap[str(sec["name"])] = sec

    added = [
        {
            "name": name,
            "raw_size": int(amap[name].get("raw_size") or amap[name].get("size") or 0),
            "entropy": float(amap[name].get("entropy") or 0.0),
            "perm": str(amap[name].get("perm") or ""),
            "is_rwx": bool(amap[name].get("is_rwx")),
        }
        for name in sorted(set(amap) - set(bmap))[:limit]
    ]
    removed = [
        {
            "name": name,
            "raw_size": int(bmap[name].get("raw_size") or bmap[name].get("size") or 0),
            "entropy": float(bmap[name].get("entropy") or 0.0),
            "perm": str(bmap[name].get("perm") or ""),
        }
        for name in sorted(set(bmap) - set(amap))[:limit]
    ]
    modified: list[dict[str, Any]] = []
    for name in sorted(set(bmap) & set(amap)):
        bs, a_s = bmap[name], amap[name]
        b_ent = float(bs.get("entropy") or 0.0)
        a_ent = float(a_s.get("entropy") or 0.0)
        b_sz = int(bs.get("raw_size") or bs.get("size") or 0)
        a_sz = int(a_s.get("raw_size") or a_s.get("size") or 0)
        b_perm = str(bs.get("perm") or "")
        a_perm = str(a_s.get("perm") or "")
        b_rwx = bool(bs.get("is_rwx"))
        a_rwx = bool(a_s.get("is_rwx"))
        if abs(a_ent - b_ent) >= 0.05 or a_sz != b_sz or a_perm != b_perm or a_rwx != b_rwx:
            modified.append(
                {
                    "name": name,
                    "size_before": b_sz,
                    "size_after": a_sz,
                    "size_delta": a_sz - b_sz,
                    "entropy_before": round(b_ent, 4),
                    "entropy_after": round(a_ent, 4),
                    "entropy_delta": round(a_ent - b_ent, 4),
                    "perm_before": b_perm,
                    "perm_after": a_perm,
                    "rwx_before": b_rwx,
                    "rwx_after": a_rwx,
                }
            )
    return {
        "added": added,
        "removed": removed,
        "modified": modified[:limit],
    }


def _diff_pe(
    before: dict[str, Any],
    after: dict[str, Any],
    limit: int,
    highlights: list[dict[str, str]],
) -> dict[str, Any]:
    sec_diff = _diff_sections(before.get("sections") or [], after.get("sections") or [], limit)
    for s in sec_diff["added"]:
        if s.get("is_rwx"):
            highlights.append(
                {"severity": "high", "category": "section_rwx", "summary": f"Added RWX PE section {s['name']!r}"}
            )
        elif float(s.get("entropy") or 0.0) >= 7.0:
            highlights.append(
                {
                    "severity": "medium",
                    "category": "section_entropy",
                    "summary": f"Added high-entropy PE section {s['name']!r} (entropy={s['entropy']:.2f})",
                }
            )
    for s in sec_diff["modified"]:
        if not s["rwx_before"] and s["rwx_after"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "section_rwx",
                    "summary": f"Section {s['name']!r} became RWX ({s['perm_before']} -> {s['perm_after']})",
                }
            )
        elif s["rwx_before"] and not s["rwx_after"]:
            highlights.append(
                {
                    "severity": "info",
                    "category": "security_improvement",
                    "summary": f"Section {s['name']!r} removed RWX permission ({s['perm_before']} -> {s['perm_after']})",
                }
            )
        elif s["entropy_delta"] >= 1.5 and s["entropy_after"] >= 6.8:
            highlights.append(
                {
                    "severity": "medium",
                    "category": "section_entropy",
                    "summary": f"Section {s['name']!r} entropy jumped +{s['entropy_delta']:.2f} ({s['entropy_before']:.2f} -> {s['entropy_after']:.2f})",
                }
            )

    imp_diff = _set_diff(_collect_pe_imports(before), _collect_pe_imports(after), limit)
    new_susp_imps = [
        imp
        for imp in imp_diff["added"]
        if imp.split("!", 1)[-1].lower() in _DANGEROUS_PE_IMPORTS
    ]
    if new_susp_imps:
        highlights.append(
            {
                "severity": "high",
                "category": "suspicious_imports",
                "summary": f"Added {len(new_susp_imps)} high-risk PE import(s): {', '.join(new_susp_imps[:6])}",
            }
        )

    exp_diff = _set_diff(_collect_pe_exports(before), _collect_pe_exports(after), limit)

    # TLS callbacks & syscall stubs
    b_tls = [str(x) for x in (before.get("tls_callbacks") or [])]
    a_tls = [str(x) for x in (after.get("tls_callbacks") or [])]
    if len(a_tls) > len(b_tls):
        highlights.append(
            {
                "severity": "high",
                "category": "tls_callbacks",
                "summary": f"TLS callbacks increased ({len(b_tls)} -> {len(a_tls)})",
            }
        )
    if not before.get("has_syscall_stub") and after.get("has_syscall_stub"):
        highlights.append(
            {
                "severity": "high",
                "category": "direct_syscall",
                "summary": "Direct x64 syscall stub introduced in updated PE",
            }
        )

    # .NET ECMA-335 diff
    b_dn = before.get("dotnet") if isinstance(before.get("dotnet"), dict) else {}
    a_dn = after.get("dotnet") if isinstance(after.get("dotnet"), dict) else {}
    b_types = {
        f"{t.get('namespace', '')}.{t.get('name', '')}".lstrip(".")
        for t in (b_dn.get("type_defs") or [])
        if isinstance(t, dict) and t.get("name")
    }
    a_types = {
        f"{t.get('namespace', '')}.{t.get('name', '')}".lstrip(".")
        for t in (a_dn.get("type_defs") or [])
        if isinstance(t, dict) and t.get("name")
    }
    b_pinv = {
        f"{p.get('dll', '').lower()}!{p.get('import_name', '')}"
        for p in (b_dn.get("pinvoke_imports") or [])
        if isinstance(p, dict) and p.get("import_name")
    }
    a_pinv = {
        f"{p.get('dll', '').lower()}!{p.get('import_name', '')}"
        for p in (a_dn.get("pinvoke_imports") or [])
        if isinstance(p, dict) and p.get("import_name")
    }
    pinv_diff = _set_diff(b_pinv, a_pinv, limit)
    if pinv_diff["added"]:
        highlights.append(
            {
                "severity": "high",
                "category": "dotnet_pinvoke",
                "summary": f"Added {pinv_diff['added_count']} .NET P/Invoke import(s): {', '.join(pinv_diff['added'][:5])}",
            }
        )
    dotnet_diff = {
        "managed_before": bool(before.get("is_managed")),
        "managed_after": bool(after.get("is_managed")),
        "type_defs": _set_diff(b_types, a_types, limit),
        "pinvoke_imports": pinv_diff,
        "obfuscators": _set_diff(
            {str(x) for x in (b_dn.get("obfuscators") or [])},
            {str(x) for x in (a_dn.get("obfuscators") or [])},
            limit,
        ),
    }

    # PE .rsrc resources diff
    b_rsrc = before.get("resources") if isinstance(before.get("resources"), dict) else {}
    a_rsrc = after.get("resources") if isinstance(after.get("resources"), dict) else {}
    b_mft = b_rsrc.get("manifest") if isinstance(b_rsrc.get("manifest"), dict) else {}
    a_mft = a_rsrc.get("manifest") if isinstance(a_rsrc.get("manifest"), dict) else {}
    a_vi = a_rsrc.get("version_info") if isinstance(a_rsrc.get("version_info"), dict) else {}

    if not b_rsrc.get("masquerade_suspected") and a_rsrc.get("masquerade_suspected"):
        highlights.append(
            {
                "severity": "high",
                "category": "version_masquerade",
                "summary": f"RT_VERSION masquerade introduced (OriginalFilename={a_vi.get('OriginalFilename', '')!r})",
            }
        )
    if not b_mft.get("auto_elevate") and a_mft.get("auto_elevate"):
        highlights.append(
            {"severity": "high", "category": "uac_auto_elevate", "summary": "RT_MANIFEST enabled UAC autoElevate=true"}
        )
    if b_mft.get("execution_level") != a_mft.get("execution_level") and a_mft.get("execution_level") == "requireAdministrator":
        highlights.append(
            {
                "severity": "medium",
                "category": "uac_elevation",
                "summary": f"UAC execution level changed: {b_mft.get('execution_level', '')!r} -> 'requireAdministrator'",
            }
        )

    b_susp_r = {
        f"{s.get('type', '')}/{s.get('name', '')}"
        for s in (b_rsrc.get("suspicious_resources") or [])
        if isinstance(s, dict)
    }
    a_susp_r = {
        f"{s.get('type', '')}/{s.get('name', '')}"
        for s in (a_rsrc.get("suspicious_resources") or [])
        if isinstance(s, dict)
    }
    susp_r_diff = _set_diff(b_susp_r, a_susp_r, limit)
    if susp_r_diff["added"]:
        highlights.append(
            {
                "severity": "high",
                "category": "suspicious_resource",
                "summary": f"Added suspicious PE resource(s): {', '.join(susp_r_diff['added'][:5])}",
            }
        )

    # Authenticode diff
    b_auth = before.get("authenticode") if isinstance(before.get("authenticode"), dict) else {}
    a_auth = after.get("authenticode") if isinstance(after.get("authenticode"), dict) else {}
    b_signed = bool(b_auth.get("present"))
    a_signed = bool(a_auth.get("present"))
    b_anoms = {str(x) for x in (b_auth.get("anomalies") or [])}
    a_anoms = {str(x) for x in (a_auth.get("anomalies") or [])}
    new_anoms = sorted(a_anoms - b_anoms)
    if b_signed and not a_signed:
        highlights.append(
            {
                "severity": "high",
                "category": "authenticode_removed",
                "summary": f"Authenticode signature removed (was signed by {b_auth.get('signer_cn', '')!r})",
            }
        )
    elif not b_signed and a_signed and not a_anoms:
        highlights.append(
            {
                "severity": "info",
                "category": "security_improvement",
                "summary": f"Authenticode signature added (signed by {a_auth.get('signer_cn', '')!r})",
            }
        )
    elif b_signed and a_signed and b_auth.get("signer_cn") != a_auth.get("signer_cn"):
        highlights.append(
            {
                "severity": "medium",
                "category": "authenticode_signer_changed",
                "summary": f"Authenticode signer changed: {b_auth.get('signer_cn', '')!r} -> {a_auth.get('signer_cn', '')!r}",
            }
        )
    if new_anoms:
        highlights.append(
            {
                "severity": "high",
                "category": "authenticode_anomaly",
                "summary": f"New Authenticode anomaly(ies): {', '.join(new_anoms)}",
            }
        )

    return {
        "imphash_before": str(before.get("imphash") or ""),
        "imphash_after": str(after.get("imphash") or ""),
        "imphash_changed": str(before.get("imphash") or "") != str(after.get("imphash") or ""),
        "entry_point_before": str(before.get("entry_point_rva_hex") or ""),
        "entry_point_after": str(after.get("entry_point_rva_hex") or ""),
        "pdb_before": str(before.get("pdb_path") or ""),
        "pdb_after": str(after.get("pdb_path") or ""),
        "sections": sec_diff,
        "imports": imp_diff,
        "exports": exp_diff,
        "tls_callbacks_delta": {"before": len(b_tls), "after": len(a_tls)},
        "dotnet": dotnet_diff,
        "resources": {
            "masquerade_before": bool(b_rsrc.get("masquerade_suspected")),
            "masquerade_after": bool(a_rsrc.get("masquerade_suspected")),
            "uac_before": str(b_mft.get("execution_level") or ""),
            "uac_after": str(a_mft.get("execution_level") or ""),
            "auto_elevate_before": bool(b_mft.get("auto_elevate")),
            "auto_elevate_after": bool(a_mft.get("auto_elevate")),
            "suspicious_resources": susp_r_diff,
        },
        "authenticode": {
            "signed_before": b_signed,
            "signed_after": a_signed,
            "signer_before": str(b_auth.get("signer_cn") or ""),
            "signer_after": str(a_auth.get("signer_cn") or ""),
            "anomalies": _set_diff(b_anoms, a_anoms, limit),
            "trailing_padding_before": int(b_auth.get("trailing_padding_bytes") or 0),
            "trailing_padding_after": int(a_auth.get("trailing_padding_bytes") or 0),
        },
    }


def _diff_elf(
    before: dict[str, Any],
    after: dict[str, Any],
    limit: int,
    highlights: list[dict[str, str]],
) -> dict[str, Any]:
    b_cs = before.get("checksec") if isinstance(before.get("checksec"), dict) else {}
    a_cs = after.get("checksec") if isinstance(after.get("checksec"), dict) else {}
    checksec_changes: dict[str, dict[str, Any]] = {}
    for key in ("relro", "canary", "nx", "pie", "fortify", "stripped", "rpath", "runpath"):
        if b_cs.get(key) != a_cs.get(key):
            checksec_changes[key] = {"before": b_cs.get(key), "after": a_cs.get(key)}
            # Detect security regressions
            if (key in {"canary", "nx", "pie", "fortify"} and b_cs.get(key) is True and a_cs.get(key) is False) or (
                key == "relro" and b_cs.get(key) == "full" and a_cs.get(key) in {"partial", "none"}
            ):
                highlights.append(
                    {
                        "severity": "high",
                        "category": "checksec_regression",
                        "summary": f"ELF hardening regression: {key} changed {b_cs.get(key)!r} -> {a_cs.get(key)!r}",
                    }
                )
            elif key in {"canary", "nx", "pie", "fortify"} and b_cs.get(key) is False and a_cs.get(key) is True:
                highlights.append(
                    {
                        "severity": "info",
                        "category": "checksec_improvement",
                        "summary": f"ELF hardening enabled: {key} changed False -> True",
                    }
                )

    sec_diff = _diff_sections(before.get("sections") or [], after.get("sections") or [], limit)
    libs_diff = _set_diff(
        {str(x) for x in (before.get("needed_libs") or [])},
        {str(x) for x in (after.get("needed_libs") or [])},
        limit,
    )
    imps_diff = _set_diff(
        {str(x) for x in (before.get("imports") or [])},
        {str(x) for x in (after.get("imports") or [])},
        limit,
    )
    dang_diff = _set_diff(
        {str(x) for x in (before.get("dangerous_imports") or [])},
        {str(x) for x in (after.get("dangerous_imports") or [])},
        limit,
    )
    if dang_diff["added"]:
        highlights.append(
            {
                "severity": "high",
                "category": "dangerous_imports",
                "summary": f"Added dangerous ELF import(s): {', '.join(dang_diff['added'][:6])}",
            }
        )
    syms_diff = _set_diff(
        {str(x) for x in (before.get("defined_symbols") or [])},
        {str(x) for x in (after.get("defined_symbols") or [])},
        limit,
    )
    return {
        "checksec_changes": checksec_changes,
        "sections": sec_diff,
        "needed_libs": libs_diff,
        "imports": imps_diff,
        "dangerous_imports": dang_diff,
        "defined_symbols": syms_diff,
    }


def _diff_apk(
    before: dict[str, Any],
    after: dict[str, Any],
    limit: int,
    highlights: list[dict[str, str]],
) -> dict[str, Any]:
    bm = before.get("manifest") if isinstance(before.get("manifest"), dict) else {}
    am = after.get("manifest") if isinstance(after.get("manifest"), dict) else {}
    perms = _set_diff(
        {str(x) for x in (bm.get("permissions") or [])},
        {str(x) for x in (am.get("permissions") or [])},
        limit,
    )
    hi_perms = _set_diff(
        {str(x) for x in (bm.get("high_risk_permissions") or [])},
        {str(x) for x in (am.get("high_risk_permissions") or [])},
        limit,
    )
    if hi_perms["added"]:
        highlights.append(
            {
                "severity": "high",
                "category": "android_permissions",
                "summary": f"Added high-risk Android permission(s): {', '.join(hi_perms['added'][:5])}",
            }
        )
    b_exp = {
        str(c.get("name") or c) if isinstance(c, dict) else str(c)
        for c in (bm.get("exported_components") or [])
    }
    a_exp = {
        str(c.get("name") or c) if isinstance(c, dict) else str(c)
        for c in (am.get("exported_components") or [])
    }
    exp_diff = _set_diff(b_exp, a_exp, limit)
    if exp_diff["added"]:
        highlights.append(
            {
                "severity": "medium",
                "category": "exported_components",
                "summary": f"Added {exp_diff['added_count']} exported Android component(s): {', '.join(exp_diff['added'][:5])}",
            }
        )
    if bm.get("debuggable") is not True and am.get("debuggable") is True:
        highlights.append(
            {"severity": "high", "category": "debuggable_enabled", "summary": "APK enabled android:debuggable=true"}
        )
    b_packers = {str(p.get("name") or p) if isinstance(p, dict) else str(p) for p in (before.get("packers") or [])}
    a_packers = {str(p.get("name") or p) if isinstance(p, dict) else str(p) for p in (after.get("packers") or [])}
    pack_diff = _set_diff(b_packers, a_packers, limit)
    if pack_diff["added"]:
        highlights.append(
            {
                "severity": "high",
                "category": "apk_packer",
                "summary": f"New APK packer signature(s): {', '.join(pack_diff['added'][:5])}",
            }
        )
    b_classes = {
        str(c)
        for dex in (before.get("dex_files") or [])
        if isinstance(dex, dict)
        for c in (dex.get("sample_classes") or [])
    }
    a_classes = {
        str(c)
        for dex in (after.get("dex_files") or [])
        if isinstance(dex, dict)
        for c in (dex.get("sample_classes") or [])
    }
    b_libs = {str(lib.get("path") or lib.get("name") or "") for lib in (before.get("native_libs") or []) if isinstance(lib, dict)}
    a_libs = {str(lib.get("path") or lib.get("name") or "") for lib in (after.get("native_libs") or []) if isinstance(lib, dict)}
    return {
        "package_before": str(bm.get("package") or ""),
        "package_after": str(am.get("package") or ""),
        "version_before": f"{bm.get('version_name', '')} ({bm.get('version_code', '')})",
        "version_after": f"{am.get('version_name', '')} ({am.get('version_code', '')})",
        "permissions": perms,
        "high_risk_permissions": hi_perms,
        "exported_components": exp_diff,
        "packers": pack_diff,
        "native_libs": _set_diff(b_libs, a_libs, limit),
        "dex_sample_classes": _set_diff(b_classes, a_classes, limit),
    }


def _diff_generic_adapter(
    adapter_name: str,
    before: dict[str, Any],
    after: dict[str, Any],
    limit: int,
    highlights: list[dict[str, str]],
) -> dict[str, Any]:
    """Format-aware diff for Mach-O, Java/JAR, Maldoc, Script, Minidump, Rust, Go, Python, Electron, Firmware, WASM, PCAP."""
    if adapter_name == "macho":
        bp = before.get("primary") if isinstance(before.get("primary"), dict) else {}
        ap = after.get("primary") if isinstance(after.get("primary"), dict) else {}
        ent_diff = _set_diff(
            {str(x) for x in (bp.get("dangerous_entitlements") or [])},
            {str(x) for x in (ap.get("dangerous_entitlements") or [])},
            limit,
        )
        if ent_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "macho_entitlements",
                    "summary": f"Added dangerous Mach-O entitlement(s): {', '.join(ent_diff['added'][:5])}",
                }
            )
        return {
            "hardening_before": bp.get("hardening") or {},
            "hardening_after": ap.get("hardening") or {},
            "dylibs": _set_diff(
                {str(x) for x in (bp.get("dylibs") or [])},
                {str(x) for x in (ap.get("dylibs") or [])},
                limit,
            ),
            "dangerous_entitlements": ent_diff,
        }

    if adapter_name == "java_jar":
        sinks = _set_diff(
            {str(x) for x in (before.get("sink_categories") or [])},
            {str(x) for x in (after.get("sink_categories") or [])},
            limit,
        )
        if sinks["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "java_sinks",
                    "summary": f"Added high-risk JVM sink category(ies): {', '.join(sinks['added'][:5])}",
                }
            )
        return {
            "main_class_before": str(before.get("start_class") or before.get("main_class") or ""),
            "main_class_after": str(after.get("start_class") or after.get("main_class") or ""),
            "classes": _set_diff(
                {str(x) for x in (before.get("sample_classes") or [])},
                {str(x) for x in (after.get("sample_classes") or [])},
                limit,
            ),
            "sink_categories": sinks,
            "notable_dependencies": _set_diff(
                {str(x) for x in (before.get("notable_dependencies") or [])},
                {str(x) for x in (after.get("notable_dependencies") or [])},
                limit,
            ),
        }

    if adapter_name == "minidump":
        b_mods = {str(m.get("name") or m.get("path") or "") for m in (before.get("modules") or []) if isinstance(m, dict)}
        a_mods = {str(m.get("name") or m.get("path") or "") for m in (after.get("modules") or []) if isinstance(m, dict)}
        b_susp = {str(m.get("name") or m.get("path") or "") for m in (before.get("suspicious_modules") or []) if isinstance(m, dict)}
        a_susp = {str(m.get("name") or m.get("path") or "") for m in (after.get("suspicious_modules") or []) if isinstance(m, dict)}
        susp_diff = _set_diff(b_susp, a_susp, limit)
        if susp_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "minidump_module",
                    "summary": f"New suspicious loaded module(s): {', '.join(susp_diff['added'][:5])}",
                }
            )
        b_rwx = len(before.get("rwx_regions") or [])
        a_rwx = len(after.get("rwx_regions") or [])
        if a_rwx > b_rwx:
            highlights.append(
                {
                    "severity": "high",
                    "category": "minidump_rwx",
                    "summary": f"RWX memory regions increased ({b_rwx} -> {a_rwx})",
                }
            )
        return {
            "modules": _set_diff(b_mods, a_mods, limit),
            "suspicious_modules": susp_diff,
            "rwx_regions_delta": {"before": b_rwx, "after": a_rwx},
            "unbacked_exec_delta": {
                "before": len(before.get("unbacked_exec_regions") or []),
                "after": len(after.get("unbacked_exec_regions") or []),
            },
            "carved_payloads_delta": {
                "before": len(before.get("carved_payloads") or []),
                "after": len(after.get("carved_payloads") or []),
            },
        }

    if adapter_name in {"maldoc", "script_stager"}:
        lol_diff = _set_diff(
            {str(x) for x in (before.get("lolbins") or [])},
            {str(x) for x in (after.get("lolbins") or [])},
            limit,
        )
        if lol_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "lolbins",
                    "summary": f"Added LOLBin execution reference(s): {', '.join(lol_diff['added'][:5])}",
                }
            )
        out: dict[str, Any] = {
            "risk_before": str(before.get("risk_level") or ""),
            "risk_after": str(after.get("risk_level") or ""),
            "lolbins": lol_diff,
            "urls": _set_diff(
                {str(x) for x in (before.get("urls") or [])},
                {str(x) for x in (after.get("urls") or [])},
                limit,
            ),
        }
        if adapter_name == "script_stager":
            out["obfuscation_techniques"] = _set_diff(
                {str(x) for x in (before.get("obfuscation_techniques") or [])},
                {str(x) for x in (after.get("obfuscation_techniques") or [])},
                limit,
            )
            out["behavior_categories"] = _set_diff(
                {str(x) for x in (before.get("behavior_categories") or [])},
                {str(x) for x in (after.get("behavior_categories") or [])},
                limit,
            )
        else:
            out["has_macros_before"] = bool(before.get("has_macros"))
            out["has_macros_after"] = bool(after.get("has_macros"))
        return out

    if adapter_name == "il2cpp":
        b_asms = {str(x) for x in (before.get("user_assemblies") or [])}
        a_asms = {str(x) for x in (after.get("user_assemblies") or [])}
        b_types = {str(t.get("full_name") or "") for t in (before.get("type_definitions") or []) if isinstance(t, dict) and t.get("full_name")}
        a_types = {str(t.get("full_name") or "") for t in (after.get("type_definitions") or []) if isinstance(t, dict) and t.get("full_name")}
        b_meths = {str(m.get("qualified") or "") for m in (before.get("method_definitions") or []) if isinstance(m, dict) and m.get("qualified")}
        a_meths = {str(m.get("qualified") or "") for m in (after.get("method_definitions") or []) if isinstance(m, dict) and m.get("qualified")}
        b_susp = {str(x) for x in (before.get("suspicious_methods") or [])}
        a_susp = {str(x) for x in (after.get("suspicious_methods") or [])}
        susp_diff = _set_diff(b_susp, a_susp, limit)
        if susp_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "il2cpp_suspicious_methods",
                    "summary": f"Added security-relevant IL2CPP method(s): {', '.join(susp_diff['added'][:5])}",
                }
            )
        return {
            "version_before": before.get("metadata_version"),
            "version_after": after.get("metadata_version"),
            "user_assemblies": _set_diff(b_asms, a_asms, limit),
            "type_definitions": _set_diff(b_types, a_types, limit),
            "method_definitions": _set_diff(b_meths, a_meths, limit),
            "suspicious_methods": susp_diff,
            "high_signal_literals": _set_diff(
                {str(x) for x in (before.get("high_signal_literals") or [])},
                {str(x) for x in (after.get("high_signal_literals") or [])},
                limit,
            ),
        }

    if adapter_name == "win_dfir":
        b_pers = {
            f"{p.get('key_path', '')}!{p.get('value_name', '')}={p.get('value_data', '')}"
            for p in (before.get("persistence_entries") or [])
            if isinstance(p, dict)
        }
        a_pers = {
            f"{p.get('key_path', '')}!{p.get('value_name', '')}={p.get('value_data', '')}"
            for p in (after.get("persistence_entries") or [])
            if isinstance(p, dict)
        }
        pers_diff = _set_diff(b_pers, a_pers, limit)
        if pers_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "win_dfir_persistence",
                    "summary": f"Added {pers_diff['added_count']} Windows Registry persistence entry(ies)",
                }
            )
        b_pf = before.get("prefetch") if isinstance(before.get("prefetch"), dict) else {}
        a_pf = after.get("prefetch") if isinstance(after.get("prefetch"), dict) else {}
        b_ev = before.get("evtx") if isinstance(before.get("evtx"), dict) else {}
        a_ev = after.get("evtx") if isinstance(after.get("evtx"), dict) else {}
        return {
            "artifact_type_before": str(before.get("artifact_type") or ""),
            "artifact_type_after": str(after.get("artifact_type") or ""),
            "risk_before": str(before.get("risk_level") or ""),
            "risk_after": str(after.get("risk_level") or ""),
            "persistence_entries": pers_diff,
            "lolbins": _set_diff(
                {str(x) for x in (before.get("lolbins") or [])},
                {str(x) for x in (after.get("lolbins") or [])},
                limit,
            ),
            "evtx_event_ids_before": b_ev.get("event_id_counts") or {},
            "evtx_event_ids_after": a_ev.get("event_id_counts") or {},
            "prefetch_run_count_delta": {
                "before": int(b_pf.get("run_count") or 0),
                "after": int(a_pf.get("run_count") or 0),
            },
            "prefetch_referenced_files": _set_diff(
                {str(x) for x in (b_pf.get("referenced_files") or [])},
                {str(x) for x in (a_pf.get("referenced_files") or [])},
                limit,
            ),
        }

    if adapter_name == "shellcode":
        tech_diff = _set_diff(
            {str(x) for x in (before.get("techniques") or [])},
            {str(x) for x in (after.get("techniques") or [])},
            limit,
        )
        api_diff = _set_diff(
            {str(x) for x in (before.get("resolved_api_names") or [])},
            {str(x) for x in (after.get("resolved_api_names") or [])},
            limit,
        )
        if tech_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "shellcode_techniques",
                    "summary": f"Added shellcode PIC technique(s): {', '.join(tech_diff['added'][:5])}",
                }
            )
        if api_diff["added"]:
            highlights.append(
                {
                    "severity": "high",
                    "category": "shellcode_resolved_apis",
                    "summary": f"Added hashed WinAPI(s): {', '.join(api_diff['added'][:6])}",
                }
            )
        return {
            "arch_before": str(before.get("arch") or ""),
            "arch_after": str(after.get("arch") or ""),
            "techniques": tech_diff,
            "resolved_apis": api_diff,
            "decoder_stubs_delta": {
                "before": len(before.get("decoder_stubs") or []),
                "after": len(after.get("decoder_stubs") or []),
            },
            "stack_strings": _set_diff(
                {str(x) for x in (before.get("stack_strings") or [])},
                {str(x) for x in (after.get("stack_strings") or [])},
                limit,
            ),
        }

    # Fallback structured set diffs for remaining adapters (rust, go, python_bundle, electron, firmware, wasm, pcap)
    field_candidates = (
        "crates",
        "user_functions",
        "imports",
        "exports",
        "ipc_channels",
        "dns_queries",
        "tls_sni",
        "modules",
        "local_sources",
        "security_findings",
    )
    deltas: dict[str, Any] = {}
    for key in field_candidates:
        bv, av = before.get(key), after.get(key)
        if isinstance(bv, list) or isinstance(av, list):
            bset = {
                str(x.get("name") or x.get("issue") or x.get("channel") or x) if isinstance(x, dict) else str(x)
                for x in (bv or [])
            }
            aset = {
                str(x.get("name") or x.get("issue") or x.get("channel") or x) if isinstance(x, dict) else str(x)
                for x in (av or [])
            }
            if bset or aset:
                deltas[key] = _set_diff(bset, aset, limit)
    return deltas


def _diff_iocs(
    before_adapter: str,
    before_findings: dict[str, Any],
    after_adapter: str,
    after_findings: dict[str, Any],
    limit: int,
    highlights: list[dict[str, str]],
) -> dict[str, Any]:
    b_ioc = extract_iocs_from_adapter_findings(before_adapter, before_findings, sample_name="before")
    a_ioc = extract_iocs_from_adapter_findings(after_adapter, after_findings, sample_name="after")

    b_cats = b_ioc.get("categories") if isinstance(b_ioc.get("categories"), dict) else {}
    a_cats = a_ioc.get("categories") if isinstance(a_ioc.get("categories"), dict) else {}

    added_by_cat: dict[str, list[str]] = {}
    removed_by_cat: dict[str, list[str]] = {}
    total_added = 0
    total_removed = 0
    for cat in sorted(set(b_cats) | set(a_cats)):
        bvals = {str(it.get("value") or "") for it in (b_cats.get(cat) or []) if isinstance(it, dict) and it.get("value")}
        avals = {str(it.get("value") or "") for it in (a_cats.get(cat) or []) if isinstance(it, dict) and it.get("value")}
        add_list = sorted(avals - bvals)
        rem_list = sorted(bvals - avals)
        if add_list:
            added_by_cat[cat] = add_list[:limit]
            total_added += len(add_list)
        if rem_list:
            removed_by_cat[cat] = rem_list[:limit]
            total_removed += len(rem_list)

    for net_cat in ("urls", "domains", "ipv4s"):
        if added_by_cat.get(net_cat):
            highlights.append(
                {
                    "severity": "high",
                    "category": f"added_{net_cat}",
                    "summary": f"Added {len(added_by_cat[net_cat])} {net_cat}: {', '.join(added_by_cat[net_cat][:4])}",
                }
            )

    b_tags = {str(x) for x in (b_ioc.get("behavior_tags") or [])}
    a_tags = {str(x) for x in (a_ioc.get("behavior_tags") or [])}
    return {
        "added_total": total_added,
        "removed_total": total_removed,
        "added_by_category": added_by_cat,
        "removed_by_category": removed_by_cat,
        "behavior_tags": _set_diff(b_tags, a_tags, limit),
    }


def diff_binary_artifacts(
    before_path: str | Path,
    after_path: str | Path,
    *,
    adapter_name: str = "",
    max_items: int = 100,
    include_entry_points: bool = True,
) -> dict[str, Any]:
    """Compute zero-dependency structural, security-posture & IOC diff between two raw artifacts."""
    if isinstance(max_items, bool):
        raise ValueError("max_items must be an integer")
    limit = max(1, min(500, int(max_items)))

    b_path = Path(before_path).expanduser().resolve()
    a_path = Path(after_path).expanduser().resolve()
    if not b_path.is_file():
        raise FileNotFoundError(f"before artifact not found: {b_path}")
    if not a_path.is_file():
        raise FileNotFoundError(f"after artifact not found: {a_path}")

    b_size = b_path.stat().st_size
    a_size = a_path.stat().st_size
    if b_size > _MAX_DIFF_FILE_BYTES:
        raise ValueError(f"before artifact exceeds {_MAX_DIFF_FILE_BYTES} byte cap ({b_size} bytes): {b_path.name}")
    if a_size > _MAX_DIFF_FILE_BYTES:
        raise ValueError(f"after artifact exceeds {_MAX_DIFF_FILE_BYTES} byte cap ({a_size} bytes): {a_path.name}")
    b_sha = _sha256_file(b_path)
    a_sha = _sha256_file(a_path)

    b_res = inspect_with_adapter(b_path, adapter_name=adapter_name, include_entry_points=include_entry_points)
    a_res = inspect_with_adapter(a_path, adapter_name=adapter_name, include_entry_points=include_entry_points)

    b_adapter = str(b_res["adapter"])
    a_adapter = str(a_res["adapter"])
    b_findings = b_res["findings"] if isinstance(b_res.get("findings"), dict) else {}
    a_findings = a_res["findings"] if isinstance(a_res.get("findings"), dict) else {}

    highlights: list[dict[str, str]] = []
    unknowns: list[dict[str, str]] = []
    structural: dict[str, Any] = {}

    if b_adapter != a_adapter:
        unknowns.append(
            {
                "scope": "cross_adapter_comparison",
                "detail": (
                    f"Artifacts resolved to different adapters ({b_adapter!r} vs {a_adapter!r}); "
                    "only file-level metadata and normalized IOC deltas were compared"
                ),
            }
        )
        highlights.append(
            {
                "severity": "medium",
                "category": "format_changed",
                "summary": f"Artifact format/adapter changed: {b_adapter} -> {a_adapter}",
            }
        )
    elif b_adapter == "pe":
        structural = _diff_pe(b_findings, a_findings, limit, highlights)
    elif b_adapter == "elf":
        structural = _diff_elf(b_findings, a_findings, limit, highlights)
    elif b_adapter == "apk":
        structural = _diff_apk(b_findings, a_findings, limit, highlights)
    else:
        structural = _diff_generic_adapter(b_adapter, b_findings, a_findings, limit, highlights)

    ioc_diff = _diff_iocs(b_adapter, b_findings, a_adapter, a_findings, limit, highlights)

    # Note function-level code diff limitation explicitly for native compiled binaries
    if b_sha != a_sha and b_adapter in {"pe", "elf", "macho", "rust", "go"}:
        unknowns.append(
            {
                "scope": "function_body_diff",
                "detail": (
                    "Zero-dependency binary diff covers headers, sections, imports/exports, .NET/resources/signatures, "
                    "checksec, and IOCs; for per-function instruction/pseudocode patch diffing, export IDA/Ghidra summaries "
                    "and run diff_static_summaries"
                ),
            }
        )

    sev_rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
    highlights.sort(key=lambda h: (-sev_rank.get(h["severity"], 0), h["category"], h["summary"]))
    high_cnt = sum(1 for h in highlights if h["severity"] == "high")
    med_cnt = sum(1 for h in highlights if h["severity"] == "medium")
    change_score = high_cnt * 4 + med_cnt * 2 + min(10, ioc_diff["added_total"])

    has_improvement = any(
        h.get("category") in {"checksec_improvement", "security_improvement"} for h in highlights
    )
    if b_sha == a_sha:
        risk_delta = "unchanged"
    elif high_cnt > 0 or ioc_diff["added_total"] > 0:
        risk_delta = "increased"
    elif med_cnt == 0 and (ioc_diff["removed_total"] > 0 or has_improvement):
        risk_delta = "decreased"
    else:
        risk_delta = "changed"

    counts = {
        "highlights_total": len(highlights),
        "highlights_high": high_cnt,
        "highlights_medium": med_cnt,
        "added_iocs": ioc_diff["added_total"],
        "removed_iocs": ioc_diff["removed_total"],
        "change_score": change_score,
    }
    # Surface adapter-specific headline counts for easy agent/CLI consumption
    if b_adapter == "pe" and structural:
        counts["added_imports"] = int((structural.get("imports") or {}).get("added_count") or 0)
        counts["removed_imports"] = int((structural.get("imports") or {}).get("removed_count") or 0)
        counts["added_sections"] = len((structural.get("sections") or {}).get("added") or [])
        counts["modified_sections"] = len((structural.get("sections") or {}).get("modified") or [])
    elif b_adapter == "elf" and structural:
        counts["added_imports"] = int((structural.get("imports") or {}).get("added_count") or 0)
        counts["removed_imports"] = int((structural.get("imports") or {}).get("removed_count") or 0)
        counts["checksec_changes"] = len(structural.get("checksec_changes") or {})
    elif b_adapter == "apk" and structural:
        counts["added_permissions"] = int((structural.get("permissions") or {}).get("added_count") or 0)
        counts["added_exported_components"] = int((structural.get("exported_components") or {}).get("added_count") or 0)

    fp_blob = json.dumps(
        {
            "before_sha256": b_sha,
            "after_sha256": a_sha,
            "adapter": f"{b_adapter}->{a_adapter}",
            "counts": counts,
            "highlights": highlights[:20],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8", errors="replace")
    evidence_id = f"ev_bdiff_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": "reverselab-binary-diff-v1",
        "diff_mode": "binary",
        "evidence_id": evidence_id,
        "identical_bytes": b_sha == a_sha,
        "risk_delta": risk_delta,
        "before_meta": {
            "name": b_path.name,
            "path": str(b_path),
            "size": b_size,
            "sha256": b_sha,
            "adapter": b_adapter,
            "format": str(b_findings.get("format") or b_adapter),
        },
        "after_meta": {
            "name": a_path.name,
            "path": str(a_path),
            "size": a_size,
            "sha256": a_sha,
            "adapter": a_adapter,
            "format": str(a_findings.get("format") or a_adapter),
        },
        "size_delta": a_size - b_size,
        "counts": counts,
        "highlights": highlights[:limit],
        "structural_diff": structural,
        "ioc_diff": ioc_diff,
        "unknowns": unknowns,
    }


def _md_cell(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return text.strip()


def render_binary_diff_markdown(diff: dict[str, Any]) -> str:
    """Render a clean, table-safe Markdown diff report from `diff_binary_artifacts()`."""
    bm = diff.get("before_meta") or {}
    am = diff.get("after_meta") or {}
    counts = diff.get("counts") or {}
    lines = [
        f"# Binary Structural Diff: {_md_cell(bm.get('name', 'before'))} -> {_md_cell(am.get('name', 'after'))}",
        "",
        f"- **Evidence ID**: `{_md_cell(diff.get('evidence_id', ''))}`",
        f"- **Identical Bytes**: `{bool(diff.get('identical_bytes'))}`",
        f"- **Risk Delta**: `{_md_cell(diff.get('risk_delta', 'unknown'))}` (score={counts.get('change_score', 0)})",
        f"- **Size Delta**: `{int(diff.get('size_delta') or 0):+d}` bytes ({bm.get('size', 0)} -> {am.get('size', 0)})",
        "",
        "## 1. Artifacts",
        "",
        "| Side | File | Adapter | Size | SHA-256 |",
        "|---|---|---|---:|---|",
        f"| Before | {_md_cell(bm.get('name', ''))} | {_md_cell(bm.get('adapter', ''))} | {bm.get('size', 0)} | `{_md_cell(str(bm.get('sha256', ''))[:16])}...` |",
        f"| After | {_md_cell(am.get('name', ''))} | {_md_cell(am.get('adapter', ''))} | {am.get('size', 0)} | `{_md_cell(str(am.get('sha256', ''))[:16])}...` |",
        "",
        "## 2. Security & Structural Highlights",
        "",
    ]
    highlights = diff.get("highlights") or []
    if highlights:
        lines.append("| Severity | Category | Summary |")
        lines.append("|---|---|---|")
        for h in highlights[:30]:
            lines.append(
                f"| `{_md_cell(h.get('severity', ''))}` | `{_md_cell(h.get('category', ''))}` | {_md_cell(h.get('summary', ''))} |"
            )
    else:
        lines.append("_No high-signal structural or security regressions detected._")

    ioc_diff = diff.get("ioc_diff") or {}
    added_iocs = ioc_diff.get("added_by_category") or {}
    removed_iocs = ioc_diff.get("removed_by_category") or {}
    lines.extend(["", "## 3. IOC Delta", ""])
    if added_iocs or removed_iocs:
        for cat, vals in sorted(added_iocs.items()):
            lines.append(f"- **Added `{_md_cell(cat)}` ({len(vals)})**: {', '.join(f'`{_md_cell(v)}`' for v in vals[:10])}")
        for cat, vals in sorted(removed_iocs.items()):
            lines.append(f"- **Removed `{_md_cell(cat)}` ({len(vals)})**: {', '.join(f'`{_md_cell(v)}`' for v in vals[:10])}")
    else:
        lines.append("_No IOC delta between artifacts._")

    unknowns = diff.get("unknowns") or []
    if unknowns:
        lines.extend(["", "## 4. Coverage Gaps / Unknowns", ""])
        for u in unknowns:
            lines.append(f"- **{_md_cell(u.get('scope', 'unknown'))}**: {_md_cell(u.get('detail', ''))}")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "diff_binary_artifacts",
    "render_binary_diff_markdown",
]
