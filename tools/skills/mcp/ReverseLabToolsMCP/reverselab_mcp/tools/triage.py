from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
from typing import Any

from ..config import DIEC_EXE, EXPORTS_DIR, RZ_BIN_EXE
from ..paths import check_tool, resolve_file
from ..runner import run
from ..utils import json_or_text, limited_list, sanitize_line
from ..registry import _tool
from ..schemas import ExternalToolResult, HashFileResult, RizinBinInfoResult, RizinImportsResult, RizinSectionsResult, RizinStringsResult, TriagePeResult


def hashes(path: Path) -> Any:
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


def rz_bin_json(path: Path, option: str, timeout: int = 60) -> Any:
    check_tool(RZ_BIN_EXE, RZ_BIN_EXE.name)
    code, stdout, stderr = run([str(RZ_BIN_EXE), "-j", option, str(path)], timeout=timeout)
    return {
        "tool": "rz-bin",
        "option": option,
        "returncode": code,
        "stdout": json_or_text(stdout),
        "stderr": stderr,
    }


def die_json(path: Path, args: list[str], timeout: int = 60) -> Any:
    check_tool(DIEC_EXE, DIEC_EXE.name)
    code, stdout, stderr = run([str(DIEC_EXE), *args, str(path)], timeout=timeout)
    return {
        "tool": "diec",
        "args": args,
        "returncode": code,
        "stdout": json_or_text(stdout),
        "stderr": stderr,
    }


def rz_strings_text(path: Path, limit: int, timeout: int = 60) -> Any:
    check_tool(RZ_BIN_EXE, RZ_BIN_EXE.name)
    code, stdout, stderr = run([str(RZ_BIN_EXE), "-zz", str(path)], timeout=timeout)
    lines = [sanitize_line(line) for line in stdout.splitlines() if line.strip()]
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
        f"- Entry Point: `{info.get('intrp', info.get('entry', ''))}`",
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
        out_path = EXPORTS_DIR / f"{target.stem}-triage.md"
        out_path.write_text(markdown_triage(result), encoding="utf-8")
        result["markdown_path"] = str(out_path)
    return result
