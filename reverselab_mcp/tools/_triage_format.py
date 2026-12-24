"""Pure stateless Markdown and fallback envelope formatters for `triage`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def markdown_triage(result: dict[str, Any]) -> str:
    file_hashes = result["hashes"]
    rz_info = result.get("rizin_info", {}).get("stdout") or {}
    info = rz_info.get("info", {}) if isinstance(rz_info, dict) else {}
    die_scan_result = result.get("die_scan", {}).get("stdout")
    die_entropy = result.get("die_entropy", {}).get("stdout")
    sections = result.get("sections", {}).get("stdout") or {}
    imports = result.get("imports", {}).get("stdout") or {}
    strings = result.get("strings", {}).get("stdout") or {}

    section_items = sections.get("sections", []) if isinstance(sections, dict) else []
    import_items = imports.get("imports", []) if isinstance(imports, dict) else []
    string_items = strings.get("strings", []) if isinstance(strings, dict) else []

    lines = [
        f"# 初筛：{file_hashes['name']}",
        "",
        "## 1. Basic Info",
        "",
        f"- Path: `{file_hashes['path']}`",
        f"- Size: `{file_hashes['size']}` bytes",
        f"- MD5: `{file_hashes['md5']}`",
        f"- SHA1: `{file_hashes['sha1']}`",
        f"- SHA256: `{file_hashes['sha256']}`",
        f"- Type: `{info.get('bintype', '')}` / `{info.get('class', '')}`",
        f"- Architecture: `{info.get('arch', '')}` `{info.get('bits', '')}`",
        f"- Subsystem: `{info.get('subsys', '')}`",
        f"- Base Address: `{info.get('baddr', '')}`",
        f"- Entry Point: `{info.get('entry', '')}`",
        f"- Compiler: `{info.get('compiler', '')}`",
        f"- PDB: `{info.get('dbg_file', '')}`",
        f"- NX: `{info.get('NX', '')}`",
        f"- PIE: `{info.get('PIE', '')}`",
        "",
        "## 2. DiE 扫描",
        "",
        "```json",
        json.dumps(die_scan_result, ensure_ascii=False, indent=2),
        "```",
        "",
        "## 3. Entropy",
        "",
        "```json",
        json.dumps(die_entropy, ensure_ascii=False, indent=2),
        "```",
        "",
        "## 4. Sections",
        "",
        "| Name | PAddr | VAddr | Size | VSize | Perm | Flags |",
        "|---|---:|---:|---:|---:|---|---|",
    ]

    for sec in section_items:
        flags = ", ".join(sec.get("flags", [])) if isinstance(sec.get("flags"), list) else sec.get("flags", "")
        lines.append(
            f"| `{sec.get('name', '')}` | `{sec.get('paddr', '')}` | `{sec.get('vaddr', '')}` | "
            f"`{sec.get('size', '')}` | `{sec.get('vsize', '')}` | `{sec.get('perm', '')}` | `{flags}` |"
        )

    lines.extend(["", "## 5. Imports 快照", ""])
    for imp in import_items[:80]:
        lines.append(f"- `{imp.get('libname', '')}!{imp.get('name', '')}`")
    if len(import_items) > 80:
        lines.append(f"- ... truncated, total imports: `{len(import_items)}`")

    lines.extend(["", "## 6. Strings 快照", ""])
    for item in string_items[:80]:
        if isinstance(item, dict):
            addr = item.get("vaddr", item.get("paddr", ""))
            text = item.get("string", item.get("text", ""))
            lines.append(f"- `{addr}`: `{str(text)[:180]}`")
        else:
            lines.append(f"- `{str(item)[:220]}`")
    if len(string_items) > 80:
        lines.append(f"- ... truncated, total strings: `{len(string_items)}`")

    lines.extend(["", "## 7. 初步结论", "", "- 待人工/AI 结合 imports、strings、sections 继续判断。"])
    return "\n".join(lines) + "\n"


def _pe_fallback_envelopes(pe_data: dict[str, Any], target: Path) -> dict[str, Any]:
    """Convert `reverselab_core.pe_inspect` findings into `triage_pe`-compatible CLI envelopes."""
    is_pe = bool(pe_data.get("is_pe"))
    if not is_pe:
        note = "not a PE file; pure-Python PE fallback skipped"
        empty = {"tool": "pe_inspect", "option": "fallback", "returncode": 0, "stdout": {}, "stderr": note}
        return {
            "die_scan": empty,
            "die_entropy": empty,
            "rizin_info": empty,
            "sections": {"tool": "pe_inspect", "option": "fallback", "returncode": 0, "stdout": {"sections": []}, "stderr": note},
            "imports": {"tool": "pe_inspect", "option": "fallback", "returncode": 0, "stdout": {"imports": []}, "stderr": note},
            "strings": {"tool": "pe_inspect", "option": "fallback", "returncode": 0, "stdout": {"strings": [], "strings_total": 0, "format": "pe_inspect ascii fallback"}, "stderr": note},
        }

    mitigations = pe_data.get("mitigations") or {}
    packer_hits = [str(s) for s in (pe_data.get("packed_indicators") or [])]
    entropy_records = [
        {
            "name": str(sec.get("name") or ""),
            "entropy": sec.get("entropy", 0.0),
            "status": "packed" if sec.get("is_high_entropy") or sec.get("packer_section_hit") else "not packed",
        }
        for sec in (pe_data.get("sections") or [])
    ]
    overall_status = "packed" if (pe_data.get("high_entropy_sections") or packer_hits) else "not packed"
    die_detects: list[dict[str, Any]] = [
        {"filetype": f"PE{pe_data.get('bits', '')}", "values": [{"type": "Architecture", "name": str(pe_data.get("arch") or "")}]}
    ]
    if pe_data.get("is_managed"):
        die_detects[0]["values"].append({"type": "Runtime", "name": f".NET CLR {pe_data.get('clr_version') or ''}".strip()})

    rz_sections = [
        {
            "name": str(sec.get("name") or ""),
            "paddr": sec.get("raw_offset_hex", ""),
            "vaddr": sec.get("virtual_address_hex", ""),
            "size": sec.get("raw_size", 0),
            "vsize": sec.get("virtual_size", 0),
            "perm": sec.get("perm", ""),
            "flags": sec.get("flags", []),
            "entropy": sec.get("entropy", 0.0),
        }
        for sec in (pe_data.get("sections") or [])
    ]
    rz_imports: list[dict[str, Any]] = [
        {"libname": str(imp.get("dll") or ""), "name": str(imp.get("name") or "")}
        for imp in (pe_data.get("imports_flat") or [])
    ]
    seen_imports = {(e["libname"].lower(), e["name"].lower()) for e in rz_imports}
    delay_imports = pe_data.get("delay_imports")
    if isinstance(delay_imports, dict):
        for dll, funcs in delay_imports.items():
            if not isinstance(funcs, list):
                continue
            for fn in funcs:
                pair = (str(dll).lower(), str(fn).lower())
                if pair in seen_imports:
                    continue
                seen_imports.add(pair)
                rz_imports.append({"libname": str(dll), "name": str(fn), "delay_load": True})
    strings_list = [str(s) for s in (pe_data.get("strings") or [])]
    note = f"zero-dependency fallback via reverselab_core.pe_inspect on {target.name}"

    return {
        "die_scan": {
            "tool": "pe_inspect",
            "option": "fallback",
            "returncode": 0,
            "stdout": {"detects": die_detects, "packed_indicators": packer_hits},
            "stderr": note,
        },
        "die_entropy": {
            "tool": "pe_inspect",
            "option": "fallback-entropy",
            "returncode": 0,
            "stdout": {"status": overall_status, "records": entropy_records},
            "stderr": note,
        },
        "rizin_info": {
            "tool": "pe_inspect",
            "option": "fallback-I",
            "returncode": 0,
            "stdout": {
                "info": {
                    "bintype": "pe",
                    "class": f"PE{pe_data.get('bits', '')}",
                    "arch": str(pe_data.get("arch") or ""),
                    "bits": pe_data.get("bits", 0),
                    "subsys": str(pe_data.get("subsystem") or ""),
                    "baddr": pe_data.get("image_base_hex", ""),
                    "entry": pe_data.get("entry_point_rva_hex", ""),
                    "compiler": "CLR/.NET" if pe_data.get("is_managed") else "",
                    "dbg_file": str(pe_data.get("pdb_path") or ""),
                    "NX": bool(mitigations.get("dep_nx")),
                    "PIE": bool(mitigations.get("aslr")),
                    "imphash": str(pe_data.get("imphash") or ""),
                }
            },
            "stderr": note,
        },
        "sections": {
            "tool": "pe_inspect",
            "option": "fallback-S",
            "returncode": 0,
            "stdout": {"sections": rz_sections},
            "stderr": note,
        },
        "imports": {
            "tool": "pe_inspect",
            "option": "fallback-i",
            "returncode": 0,
            "stdout": {"imports": rz_imports},
            "stderr": note,
        },
        "strings": {
            "tool": "pe_inspect",
            "option": "fallback-zz",
            "returncode": 0,
            "stdout": {
                "strings": strings_list,
                "strings_total": len(strings_list),
                "format": "pe_inspect ascii fallback",
            },
            "stderr": note,
        },
    }
