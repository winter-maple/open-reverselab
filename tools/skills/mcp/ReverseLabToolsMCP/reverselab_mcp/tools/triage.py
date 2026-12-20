from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from .. import config as _config
from ..config import EXPORTS_DIR
from ..paths import check_tool, resolve_file
from ..runner import run
from ..utils import json_or_text, limited_list, sanitize_line, slug
from ..registry import _tool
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


@_tool()
def hash_file(path: str) -> HashFileResult:
    """计算文件 MD5/SHA1/SHA256 和大小。"""
    return hashes(resolve_file(path))


@_tool()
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


@_tool()
def rizin_bin_info(path: str) -> RizinBinInfoResult:
    """使用 rz-bin -j -I 输出二进制基础信息。"""
    return rz_bin_json(resolve_file(path), "-I")


@_tool()
def rizin_sections(path: str) -> RizinSectionsResult:
    """使用 rz-bin -j -S 输出节区信息。"""
    return rz_bin_json(resolve_file(path), "-S")


@_tool()
def rizin_imports(path: str, limit: int = 300) -> RizinImportsResult:
    """使用 rz-bin -j -i 输出导入表，可限制返回数量。"""
    result = rz_bin_json(resolve_file(path), "-i")
    result["stdout"] = limited_list(result.get("stdout"), "imports", limit)
    return result


@_tool()
def rizin_strings(path: str, limit: int = 300) -> RizinStringsResult:
    """使用 rz-bin -zz 输出 raw strings 文本行，可限制返回数量。"""
    return rz_strings_text(resolve_file(path), limit)


@_tool(audit=True)
def triage_pe(path: str, write_markdown: bool = False) -> TriagePeResult:
    """组合 hash、DiE、rz-bin info/sections/imports/strings，生成只读初筛结果。"""
    target = resolve_file(path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_hashes = pool.submit(lambda: hashes(target))
        f_die = pool.submit(lambda: die_json(target, ["-j"]))
        f_entropy = pool.submit(lambda: die_json(target, ["-j", "-e"]))
        f_info = pool.submit(lambda: rz_bin_json(target, "-I"))
        f_sections = pool.submit(lambda: rz_bin_json(target, "-S"))
        f_imports = pool.submit(lambda: rizin_imports(str(target), limit=500))
        f_strings = pool.submit(lambda: rizin_strings(str(target), limit=500))
    result: Any = {
        "hashes": f_hashes.result(),
        "die_scan": f_die.result(),
        "die_entropy": f_entropy.result(),
        "rizin_info": f_info.result(),
        "sections": f_sections.result(),
        "imports": f_imports.result(),
        "strings": f_strings.result(),
    }
    if write_markdown:
        EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = EXPORTS_DIR / f"{slug(target.stem)}-triage.md"
        out_path.write_text(markdown_triage(result), encoding="utf-8")
        result["markdown_path"] = str(out_path)
    return result
