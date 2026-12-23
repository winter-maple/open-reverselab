from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from reverselab_core.adapters.pe import inspect_pe as inspect_pe_core

from .. import config as _config
from ..config import EXPORTS_DIR
from ..paths import check_tool, resolve_file
from ..runner import run
from ..utils import json_or_text, limited_list, sanitize_line, slug
from ..registry import _tool
from ..effects import READS_WITH_IDEMPOTENT_PROCESS, READ_ONLY, WRITES_ARTIFACT_WITH_PROCESS
from ..profiles import COMMON, PE_ONLY, SHARED_BINARY_ANALYSIS
from ..schemas import ExternalToolResult, HashFileResult, RizinBinInfoResult, RizinImportsResult, RizinSectionsResult, RizinStringsResult, TriagePeResult

DIEC_EXE: Path | None = None
RZ_BIN_EXE: Path | None = None


def _diec_exe() -> Path:
    return DIEC_EXE if DIEC_EXE is not None else _config.get_diec_exe()


def _rz_bin_exe() -> Path:
    return RZ_BIN_EXE if RZ_BIN_EXE is not None else _config.get_rz_bin_exe()

_TRIAGE_CACHE_LOCK = threading.Lock()
_TRIAGE_CACHE: dict[tuple[Any, ...], Any] = {}
_TRIAGE_CACHE_MAX = 128
# Separate cache for cheap file hashes so list_samples (up to 200 files) never
# evicts expensive DiE / rz-bin external-tool triage entries.
_HASH_CACHE: dict[tuple[Any, ...], Any] = {}
_HASH_CACHE_MAX = 512


def _file_sig(path: Path) -> tuple[str, int, int] | None:
    try:
        resolved = path.resolve()
        st = resolved.stat()
        return (str(resolved), st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _cached_probe(
    key: tuple[Any, ...],
    compute,
    should_cache=None,
    *,
    store: dict[tuple[Any, ...], Any] | None = None,
    max_entries: int | None = None,
):
    cache = _TRIAGE_CACHE if store is None else store
    cap = _TRIAGE_CACHE_MAX if max_entries is None else max_entries
    with _TRIAGE_CACHE_LOCK:
        if key in cache:
            return copy.deepcopy(cache[key])
    val = compute()
    if should_cache is None or should_cache(val):
        with _TRIAGE_CACHE_LOCK:
            if len(cache) >= cap:
                cache.pop(next(iter(cache)), None)
            cache[key] = copy.deepcopy(val)
    return val


def hashes(path: Path) -> Any:
    sig = _file_sig(path)

    def _compute() -> dict[str, Any]:
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
        stat = path.stat()
        return {
            "path": str(path),
            "name": path.name,
            "size": stat.st_size,
            "md5": md5.hexdigest().upper(),
            "sha1": sha1.hexdigest().upper(),
            "sha256": sha256.hexdigest().upper(),
        }

    if sig is None:
        return _compute()
    res = _cached_probe(("hashes", *sig), _compute, store=_HASH_CACHE, max_entries=_HASH_CACHE_MAX)
    res["path"] = str(path)
    res["name"] = path.name
    return res


def rz_bin_json(path: Path, option: str, timeout: int = 60) -> Any:
    rz_bin = _rz_bin_exe()
    check_tool(rz_bin, rz_bin.name)
    sig = _file_sig(path)

    def _compute() -> dict[str, Any]:
        code, stdout, stderr = run([str(rz_bin), "-j", option, str(path)], timeout=timeout)
        return {
            "tool": "rz-bin",
            "option": option,
            "returncode": code,
            "stdout": json_or_text(stdout),
            "stderr": stderr,
        }

    if sig is None:
        return _compute()
    return _cached_probe(("rz_bin", option, *sig), _compute, should_cache=lambda r: r.get("returncode") == 0)


def die_json(path: Path, args: list[str], timeout: int = 60) -> Any:
    diec = _diec_exe()
    check_tool(diec, diec.name)
    sig = _file_sig(path)

    def _compute() -> dict[str, Any]:
        code, stdout, stderr = run([str(diec), *args, str(path)], timeout=timeout)
        return {
            "tool": "diec",
            "args": list(args),
            "returncode": code,
            "stdout": json_or_text(stdout),
            "stderr": stderr,
        }

    if sig is None:
        return _compute()
    return _cached_probe(("diec", tuple(args), *sig), _compute, should_cache=lambda r: r.get("returncode") == 0)


def rz_strings_text(path: Path, limit: int, timeout: int = 60) -> Any:
    rz_bin = _rz_bin_exe()
    check_tool(rz_bin, rz_bin.name)
    sig = _file_sig(path)

    def _compute_all_lines() -> tuple[int, list[str], str]:
        code, stdout, stderr = run([str(rz_bin), "-zz", str(path)], timeout=timeout)
        lines = [sanitize_line(line) for line in stdout.splitlines() if line.strip()]
        return code, lines, stderr

    code, lines, stderr = (
        _compute_all_lines()
        if sig is None
        else _cached_probe(("rz_strings", *sig), _compute_all_lines, should_cache=lambda r: r[0] == 0)
    )
    return {
        "tool": "rz-bin",
        "option": "-zz",
        "returncode": code,
        "stdout": {
            "strings": lines[: max(0, limit)],
            "strings_total": len(lines),
            "format": "rz-bin text lines",
        },
        "stderr": stderr,
    }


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


@_tool(effects=READ_ONLY, profiles=COMMON)
def hash_file(path: str) -> HashFileResult:
    """计算文件 MD5/SHA1/SHA256 和大小。"""
    return hashes(resolve_file(path))


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def die_scan(path: str, deep: bool = False, heuristic: bool = False, entropy: bool = False) -> ExternalToolResult:
    """使用 DiE/diec 扫描文件类型、编译器、packer/signature。默认 JSON 输出。"""
    target = resolve_file(path)
    args = ["-j"]
    if deep:
        args.append("-d")
    if heuristic:
        args.append("-u")
    if entropy:
        args.append("-e")
    return die_json(target, args)


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def rizin_bin_info(path: str) -> RizinBinInfoResult:
    """使用 rz-bin -j -I 输出二进制基础信息。"""
    return rz_bin_json(resolve_file(path), "-I")


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def rizin_sections(path: str) -> RizinSectionsResult:
    """使用 rz-bin -j -S 输出节区信息。"""
    return rz_bin_json(resolve_file(path), "-S")


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def rizin_imports(path: str, limit: int = 300) -> RizinImportsResult:
    """使用 rz-bin -j -i 输出导入表，可限制返回数量。"""
    result = rz_bin_json(resolve_file(path), "-i")
    result["stdout"] = limited_list(result.get("stdout"), "imports", limit)
    return result


@_tool(effects=READS_WITH_IDEMPOTENT_PROCESS, profiles=SHARED_BINARY_ANALYSIS)
def rizin_strings(path: str, limit: int = 300) -> RizinStringsResult:
    """使用 rz-bin -zz 输出 raw strings 文本行，可限制返回数量。"""
    return rz_strings_text(resolve_file(path), limit)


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
    rz_imports = [
        {"libname": str(imp.get("dll") or ""), "name": str(imp.get("name") or "")}
        for imp in (pe_data.get("imports_flat") or [])
    ]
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


def _probe_optional(fn, tool_label: str, missing: list[str], lock: threading.Lock) -> Any:
    try:
        return fn()
    except FileNotFoundError:
        with lock:
            if tool_label not in missing:
                missing.append(tool_label)
        return None


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def triage_pe(path: str, write_markdown: bool = False) -> TriagePeResult:
    """组合 hash、DiE、rz-bin info/sections/imports/strings 生成初筛结果；缺外部工具时自动回落至零依赖 PE 解析器。"""
    target = resolve_file(path)
    missing_tools: list[str] = []
    missing_lock = threading.Lock()
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_hashes = pool.submit(lambda: hashes(target))
        f_die = pool.submit(lambda: _probe_optional(lambda: die_json(target, ["-j"]), "diec", missing_tools, missing_lock))
        f_entropy = pool.submit(lambda: _probe_optional(lambda: die_json(target, ["-j", "-e"]), "diec", missing_tools, missing_lock))
        f_info = pool.submit(lambda: _probe_optional(lambda: rz_bin_json(target, "-I"), "rz-bin", missing_tools, missing_lock))
        f_sections = pool.submit(lambda: _probe_optional(lambda: rz_bin_json(target, "-S"), "rz-bin", missing_tools, missing_lock))
        f_imports = pool.submit(lambda: _probe_optional(lambda: rizin_imports(str(target), limit=500), "rz-bin", missing_tools, missing_lock))
        f_strings = pool.submit(lambda: _probe_optional(lambda: rizin_strings(str(target), limit=500), "rz-bin", missing_tools, missing_lock))

    die_res = f_die.result()
    entropy_res = f_entropy.result()
    info_res = f_info.result()
    sections_res = f_sections.result()
    imports_res = f_imports.result()
    strings_res = f_strings.result()

    pe_data: dict[str, Any] | None = None
    fallback_map: dict[str, Any] = {}
    if missing_tools:
        pe_data = inspect_pe_core(target)
        fallback_map = _pe_fallback_envelopes(pe_data, target)

    result: Any = {
        "hashes": f_hashes.result(),
        "die_scan": die_res if die_res is not None else fallback_map["die_scan"],
        "die_entropy": entropy_res if entropy_res is not None else fallback_map["die_entropy"],
        "rizin_info": info_res if info_res is not None else fallback_map["rizin_info"],
        "sections": sections_res if sections_res is not None else fallback_map["sections"],
        "imports": imports_res if imports_res is not None else fallback_map["imports"],
        "strings": strings_res if strings_res is not None else fallback_map["strings"],
        "fallback_used": bool(missing_tools),
        "missing_external_tools": sorted(missing_tools),
        "pe_inspect": pe_data,
    }
    if write_markdown:
        EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = EXPORTS_DIR / f"{slug(target.stem)}-triage.md"
        out_path.write_text(markdown_triage(result), encoding="utf-8")
        result["markdown_path"] = str(out_path)
    return result
