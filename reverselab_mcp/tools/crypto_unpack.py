from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from reverselab_core.adapters.pe import inspect_pe as inspect_pe_core

from ..config import DEBUG_SCRIPTS_DIR, EXPORTS_ROOT, SCRIPTS_DIR
from ..errors import ToolError
from ..paths import anchor_path, ensure_under, is_root_itself, resolve_file
from ..utils import slug
from . import ghidra_summary, triage
from ._crypto_unpack_templates import render_windows_crypto_unpack_frida
from ..registry import _tool
from ..effects import WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import PE_ONLY

CRYPTO_APIS = [
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "CryptCreateHash",
    "CryptHashData",
    "CryptDeriveKey",
    "CryptImportKey",
    "CryptGenKey",
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptDestroyKey",
    "BCryptOpenAlgorithmProvider",
    "BCryptSetProperty",
    "BCryptGenerateSymmetricKey",
    "BCryptImportKey",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "BCryptCreateHash",
    "BCryptHashData",
    "BCryptFinishHash",
    "NCryptDecrypt",
    "NCryptEncrypt",
]

UNPACK_APIS = [
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "MapViewOfFile",
    "CreateFileMappingW",
    "CreateFileMappingA",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "NtUnmapViewOfSection",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
]

CRT_CRYPTO_HINTS = [
    "memcpy",
    "memmove",
    "memcmp",
    "RtlMoveMemory",
    "RtlCopyMemory",
]

CRYPTO_STRING_HINTS = [
    "aes",
    "des",
    "rc4",
    "rsa",
    "xor",
    "base64",
    "sha1",
    "sha256",
    "md5",
    "key",
    "iv",
    "salt",
    "decrypt",
    "encrypt",
]


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")


def _load_import_names(sample_path: str, summary_path: str) -> tuple[set[str], list[dict[str, Any]], str]:
    names: set[str] = set()
    imports: list[dict[str, Any]] = []
    sources: list[str] = []
    if summary_path.strip():
        path, data = ghidra_summary.load_summary(summary_path)
        for item in data.get("imports", []) if isinstance(data.get("imports"), list) else []:
            if isinstance(item, dict) and item.get("name"):
                names.add(str(item.get("name", "")).lower())
                imports.append(item)
        sources.append(str(path))
    if sample_path.strip():
        resolved_sample = resolve_file(sample_path)
        try:
            result = triage.rizin_imports(str(resolved_sample), limit=5000)
            stdout = result.get("stdout", {})
            for item in stdout.get("imports", []) if isinstance(stdout, dict) and isinstance(stdout.get("imports"), list) else []:
                if isinstance(item, dict) and item.get("name"):
                    names.add(str(item.get("name", "")).lower())
                    imports.append(item)
            sources.append("rizin_imports")
        except (FileNotFoundError, ToolError) as exc:
            if isinstance(exc, ToolError) and "not found" not in str(exc).lower():
                raise
            pe_data = inspect_pe_core(resolved_sample)
            seen_pairs: set[tuple[str, str]] = set()
            for imp in pe_data.get("imports_flat") or []:
                if isinstance(imp, dict) and imp.get("name"):
                    dll = str(imp.get("dll") or "")
                    fn = str(imp["name"])
                    names.add(fn.lower())
                    seen_pairs.add((dll.lower(), fn.lower()))
                    imports.append({"libname": dll, "name": fn})
            delay_imports = pe_data.get("delay_imports")
            if isinstance(delay_imports, dict):
                for dll, funcs in delay_imports.items():
                    if not isinstance(funcs, list):
                        continue
                    for fn in funcs:
                        if not fn:
                            continue
                        dll_s = str(dll)
                        fn_s = str(fn)
                        pair = (dll_s.lower(), fn_s.lower())
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)
                        names.add(fn_s.lower())
                        imports.append({"libname": dll_s, "name": fn_s, "delay_load": True})
            sources.append("pe_inspect_fallback")
    return names, imports, ", ".join(sources)


def _load_summary_strings(summary_path: str) -> list[dict[str, Any]]:
    if not summary_path.strip():
        return []
    _path, data = ghidra_summary.load_summary(summary_path)
    strings = data.get("strings", [])
    return [item for item in strings if isinstance(item, dict)] if isinstance(strings, list) else []


def _matching(items: list[str], imported_names: set[str]) -> list[str]:
    return [item for item in items if item.lower() in imported_names]


def _summary_focus(summary_path: str, mode: str, limit: int) -> list[dict[str, Any]]:
    if not summary_path.strip():
        return []
    query = ""
    behavior = ""
    if mode == "crypto":
        query = "\n".join(CRYPTO_APIS + CRYPTO_STRING_HINTS)
    elif mode == "unpack":
        query = "\n".join(UNPACK_APIS)
        behavior = "process"
    else:
        query = "\n".join(CRYPTO_APIS + UNPACK_APIS + CRYPTO_STRING_HINTS)
    result = ghidra_summary.ghidra_summary_call_focus(summary_path, query, behavior, 16, limit)
    return [item for item in result.get("suggested_functions", []) if isinstance(item, dict)]


def _parse_image_base(raw_base: Any) -> int | None:
    if raw_base is None or isinstance(raw_base, bool):
        return None
    if isinstance(raw_base, int):
        return raw_base
    text = str(raw_base).strip().lower()
    if not text:
        return None
    return int(text, 16)


def _x64dbg_script(sample_name: str, mode: str, apis: list[str], focus_functions: list[dict[str, Any]], summary_path: str = "") -> Path:
    DEBUG_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    path = DEBUG_SCRIPTS_DIR / f"{slug(sample_name)}-{slug(mode)}-crypto-unpack-{_stamp()}.txt"
    lines = [
        "// ReverseLab crypto/unpack x64dbg probe",
        f"// Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"// Mode: {mode}",
        "// Load the sample in x64dbg, run this script, then exercise the target path.",
        "// API breakpoints catch decrypt/unpack boundaries; function breakpoints come from Ghidra semantic focus.",
        "",
        "// API breakpoints",
    ]
    for api in apis:
        lines.append(f"bp {api}")
    if focus_functions:
        lines.extend(["", "// Focus function breakpoints (module-relative RVA)"])
        image_base: int | None = None
        if summary_path.strip():
            try:
                _p, sdata = ghidra_summary.load_summary(summary_path)
                raw_base = sdata.get("program", {}).get("image_base")
                image_base = _parse_image_base(raw_base)
            except Exception:
                image_base = None

        for item in focus_functions:
            if image_base is None:
                raw_base = item.get("image_base") or (item.get("program", {}).get("image_base") if isinstance(item.get("program"), dict) else None)
                if raw_base is not None:
                    try:
                        image_base = _parse_image_base(raw_base)
                    except (ValueError, TypeError):
                        pass

            raw_entry = item.get("entry") if item.get("entry") is not None else item.get("address", "")
            entry = str(raw_entry).strip().lower().removeprefix("0x")
            if len(entry) >= 6:
                try:
                    value = int(entry, 16)
                    curr_base = image_base
                    if curr_base is None:
                        if value >= 0x140000000:
                            curr_base = 0x140000000
                        elif 0x400000 <= value < 0x80000000:
                            curr_base = 0x400000
                        else:
                            curr_base = value & ~0xFFFF
                        if image_base is None:
                            image_base = curr_base
                    rva = value - curr_base
                    if rva >= 0:
                        lines.append(f"bp mod.main()+0x{rva:X} // {item.get('name', '')} score={item.get('score', '')}")
                except ValueError:
                    continue
    lines.extend(
        [
            "",
            "// Manual dump checkpoints:",
            "// - On VirtualProtect/VirtualProtectEx changing pages to executable, inspect base/size and dump the region.",
            "// - On GetProcAddress/LoadLibrary*, watch dynamically resolved APIs.",
            "// - On BCryptDecrypt/CryptDecrypt return, inspect output buffer and caller.",
            "// - After unpacking, search for MZ/PE headers or high-entropy-to-code transitions in memory map.",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _frida_script(sample_name: str, mode: str, apis: list[str]) -> Path:
    out_dir = SCRIPTS_DIR / "frida" / "windows"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{slug(sample_name)}-{slug(mode)}-crypto-unpack-{_stamp()}.js"
    script = render_windows_crypto_unpack_frida(apis, path.name)
    path.write_text(script, encoding="utf-8")
    return path


def _plan_path(sample_name: str, mode: str, output_path: str) -> Path:
    base = EXPORTS_ROOT / "unpack"
    if output_path.strip():
        resolved = ensure_under(anchor_path(output_path), [base], "crypto/unpack plan output")
        if is_root_itself(resolved, [base]):
            raise ToolError(f"refusing to write crypto/unpack plan to directory root itself: {resolved}")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        return resolved
    base.mkdir(parents=True, exist_ok=True)
    return ensure_under(
        base / f"{slug(Path(sample_name).stem)}-{slug(mode)}-crypto-unpack-plan-{_stamp()}.json",
        [base],
        "crypto/unpack plan output",
    )


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def make_pe_crypto_unpack_plan(
    sample_path: str,
    summary_path: str = "",
    mode: str = "both",
    output_path: str = "",
    include_frida: bool = True,
    focus_limit: int = 12,
) -> dict[str, Any]:
    """生成 PE 解密/去壳动态分析包：x64dbg 断点脚本、Windows Frida hook、重点函数队列和 JSON plan。"""
    if isinstance(focus_limit, bool):
        raise ToolError("focus_limit must be an integer")
    normalized_mode = mode.strip().lower() or "both"
    if normalized_mode not in {"crypto", "unpack", "both"}:
        raise ToolError("mode must be one of: crypto, unpack, both")

    sample = resolve_file(sample_path)
    imported_names, imports, import_source = _load_import_names(str(sample), summary_path)
    strings = _load_summary_strings(summary_path)

    selected_apis: list[str] = []
    if normalized_mode in {"crypto", "both"}:
        selected_apis.extend(CRYPTO_APIS)
    if normalized_mode in {"unpack", "both"}:
        selected_apis.extend(UNPACK_APIS)
    selected_apis.extend(CRT_CRYPTO_HINTS if normalized_mode in {"crypto", "both"} else [])
    selected_apis = list(dict.fromkeys(selected_apis))

    imported_crypto = _matching(CRYPTO_APIS, imported_names)
    imported_unpack = _matching(UNPACK_APIS, imported_names)
    imported_crt_hints = _matching(CRT_CRYPTO_HINTS, imported_names)
    string_hits = []
    for item in strings:
        value = str(item.get("value", ""))
        lowered = value.lower()
        if any(hint in lowered for hint in CRYPTO_STRING_HINTS):
            string_hits.append(item)

    destination = _plan_path(sample.name, normalized_mode, output_path)
    focus_functions = _summary_focus(summary_path, normalized_mode, focus_limit) if focus_limit > 0 else []
    x64dbg_path = _x64dbg_script(sample.name, normalized_mode, selected_apis, focus_functions, summary_path=summary_path)
    frida_path = _frida_script(sample.name, normalized_mode, selected_apis) if include_frida else None

    plan = {
        "sample_path": str(sample),
        "summary_path": summary_path,
        "mode": normalized_mode,
        "import_source": import_source,
        "selected_api_breakpoints": selected_apis,
        "imported_crypto_apis": imported_crypto,
        "imported_unpack_apis": imported_unpack,
        "imported_crt_crypto_hints": imported_crt_hints,
        "crypto_string_hits": string_hits[:50],
        "focus_functions": focus_functions,
        "x64dbg_script_path": str(x64dbg_path),
        "frida_script_path": str(frida_path) if frida_path else "",
        "next_actions": [
            "Run x64dbg script and exercise target input; inspect buffers after CryptDecrypt/BCryptDecrypt returns.",
            "Break on VirtualProtect/VirtualProtectEx and dump executable regions after permissions change.",
            "Use Frida probe for fast API telemetry if the sample can be launched safely in the lab VM.",
            "Feed dumped code or decrypted buffers back into Ghidra/Rizin and rerun sample_full_workup.",
        ],
    }
    destination.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    plan["plan_path"] = str(destination)
    return plan
