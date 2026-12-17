from __future__ import annotations

import json
import os
import re
import shutil
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from ..artifact_edges import ARTIFACT_EDGES
from ..config import REPORTS_DIR, REVERSE_ROOT
from ..paths import anchor_path, is_relative_to
from ..registry import _tool
from ..runner import run
from ..schemas import ToolGraphResult


NPM_TIMEOUT = 45
GIT_TIMEOUT = 60
PYPI_TIMEOUT = 20
_SAFE_GIT_URL_PREFIXES = ("https://", "http://", "ssh://", "git@")


def _validate_git_url(url: str) -> str | None:
    cleaned = url.strip()
    if not cleaned:
        return "missing git URL"
    if cleaned.startswith("-") or any(ch in cleaned for ch in ("\n", "\r", "\x00")):
        return f"unsafe git URL rejected: {cleaned!r}"
    if not cleaned.startswith(_SAFE_GIT_URL_PREFIXES):
        return f"unsupported git URL scheme: {cleaned!r}"
    return None


def _parse_latest_tag(remote_lines: str) -> tuple[dict[str, str], str]:
    refs: dict[str, str] = {}
    latest_tag = ""
    for line in remote_lines.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        refs[parts[1]] = parts[0]
        if parts[1].startswith("refs/tags/") and not parts[1].endswith("^{}"):
            latest_tag = parts[1].removeprefix("refs/tags/")
    return refs, latest_tag


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    return value if isinstance(value, dict) else {}


def _read_toml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("rb") as handle:
        value = tomllib.load(handle)
    return value if isinstance(value, dict) else {}


def _workspace_mcp_servers() -> dict[str, dict[str, Any]]:
    data = _read_json(REVERSE_ROOT / ".mcp.json")
    servers = data.get("mcpServers", {})
    return servers if isinstance(servers, dict) else {}


def _codex_mcp_servers() -> dict[str, dict[str, Any]]:
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    data = _read_toml(home / ".codex" / "config.toml")
    servers = data.get("mcp_servers", {})
    return servers if isinstance(servers, dict) else {}


def _norm_args(entry: dict[str, Any]) -> list[str]:
    args = entry.get("args", [])
    return [str(item) for item in args] if isinstance(args, list) else []


def _strip_npm_spec(spec: str) -> str:
    if spec.startswith("@"):
        parts = spec.split("@")
        if len(parts) >= 3:
            return "@" + parts[1]
        return spec
    return spec.split("@", 1)[0]


def _npm_package(args: list[str]) -> str:
    for arg in args:
        if arg in {"-y", "--yes", "--package", "-p"}:
            continue
        if arg.startswith("-"):
            continue
        return _strip_npm_spec(arg)
    return ""


def _uvx_package(args: list[str]) -> str:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"--from", "-p", "--python"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return ""


def _json_command(args: list[str], timeout: int) -> tuple[dict[str, Any] | None, str]:
    args = _resolve_command(args)
    code, stdout, stderr = run(args, timeout=timeout)
    if code != 0:
        return None, stderr or stdout
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError:
        return None, stdout
    return value if isinstance(value, dict) else {"value": value}, ""


def _resolve_command(args: list[str]) -> list[str]:
    if not args:
        return args
    executable = shutil.which(args[0])
    return [executable or args[0], *args[1:]]


def _npm_view(package: str) -> dict[str, Any]:
    if not package:
        return {"error": "missing npm package"}
    value, error = _json_command(["npm", "view", package, "version", "deprecated", "repository.url", "--json"], NPM_TIMEOUT)
    if value is None:
        return {"package": package, "error": error}
    value["package"] = package
    return value


def _strip_pypi_spec(spec: str) -> str:
    return re.split(r"[\[\s=<>!~;@]", spec.strip(), maxsplit=1)[0]


def _pypi_view(package: str) -> dict[str, Any]:
    pkg_name = _strip_pypi_spec(package)
    if not pkg_name:
        return {"error": "missing PyPI package"}
    url = f"https://pypi.org/pypi/{pkg_name}/json"
    try:
        with urllib.request.urlopen(url, timeout=PYPI_TIMEOUT) as response:
            data = json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"package": pkg_name, "error": str(exc)}
    info = data.get("info", {}) if isinstance(data, dict) else {}
    return {
        "package": pkg_name,
        "version": str(info.get("version", "")),
        "summary": str(info.get("summary", "")),
        "project_url": f"https://pypi.org/project/{pkg_name}/",
    }


def _git_remote_head(repo_path: Path) -> dict[str, Any]:
    if not repo_path.exists():
        return {"error": f"path not found: {repo_path}"}
    code, local_head, stderr = run(_resolve_command(["git", "-C", str(repo_path), "rev-parse", "HEAD"]), timeout=GIT_TIMEOUT)
    if code != 0:
        return {"error": stderr or local_head}
    code, remote_url, stderr = run(_resolve_command(["git", "-C", str(repo_path), "remote", "get-url", "origin"]), timeout=GIT_TIMEOUT)
    if code != 0:
        return {"local_head": local_head, "error": stderr or remote_url}
    url_error = _validate_git_url(remote_url)
    if url_error:
        return {"local_head": local_head, "remote_url": remote_url, "error": url_error}
    code, remote_lines, stderr = run(
        _resolve_command(["git", "ls-remote", "--", remote_url.strip(), "HEAD", "refs/heads/main", "refs/tags/*"]),
        timeout=GIT_TIMEOUT,
    )
    if code != 0:
        return {"local_head": local_head, "remote_url": remote_url, "error": stderr or remote_lines}
    refs, latest_tag = _parse_latest_tag(remote_lines)
    remote_head = refs.get("refs/heads/main") or refs.get("HEAD", "")
    return {
        "local_head": local_head,
        "remote_url": remote_url,
        "remote_head": remote_head,
        "latest_tag": latest_tag,
        "up_to_date": bool(remote_head) and local_head == remote_head,
    }


def _git_url_refs(url: str) -> dict[str, Any]:
    url_error = _validate_git_url(url)
    if url_error:
        return {"remote_url": url, "error": url_error}
    cleaned = url.strip()
    code, remote_lines, stderr = run(
        _resolve_command(["git", "ls-remote", "--", cleaned, "HEAD", "refs/heads/main", "refs/tags/*"]),
        timeout=GIT_TIMEOUT,
    )
    if code != 0:
        return {"remote_url": cleaned, "error": stderr or remote_lines}
    refs, latest_tag = _parse_latest_tag(remote_lines)
    return {
        "remote_url": cleaned,
        "remote_head": refs.get("refs/heads/main") or refs.get("HEAD", ""),
        "latest_tag": latest_tag,
    }


def _package_json_for_args(args: list[str]) -> Path | None:
    for arg in args:
        candidate = Path(arg)
        if candidate.suffix.lower() in {".js", ".mjs", ".cjs"} and candidate.exists():
            for parent in [candidate.parent, *candidate.parents]:
                package_json = parent / "package.json"
                if package_json.exists():
                    return package_json
    return None


def _local_node_project(args: list[str]) -> dict[str, Any] | None:
    package_json = _package_json_for_args(args)
    if not package_json:
        return None
    data = _read_json(package_json)
    repo = data.get("repository", {})
    repo_url = repo.get("url", "") if isinstance(repo, dict) else str(repo)
    repo_url = repo_url.removeprefix("git+").strip()
    local = {
        "package_json": str(package_json),
        "name": str(data.get("name", "")),
        "version": str(data.get("version", "")),
        "repository": repo_url,
    }
    if repo_url.startswith(("https://", "http://")) and _validate_git_url(repo_url) is None:
        code, refs, stderr = run(
            _resolve_command(["git", "ls-remote", "--", repo_url, "HEAD", "refs/heads/main", "refs/tags/*"]),
            timeout=GIT_TIMEOUT,
        )
        local["remote_accessible"] = code == 0
        local["remote_error"] = "" if code == 0 else (stderr or refs)
        if code == 0:
            match = re.search(r"^([0-9a-f]{40})\s+HEAD$", refs, re.MULTILINE)
            local["remote_head"] = match.group(1) if match else ""
    return local


def _entry_audit(name: str, source: str, entry: dict[str, Any]) -> dict[str, Any]:
    command = str(entry.get("command", ""))
    args = _norm_args(entry)
    result: dict[str, Any] = {
        "name": name,
        "source": source,
        "command": command,
        "args": args,
        "status": "unchecked",
    }
    if "url" in entry:
        result.update({"status": "remote_http", "url": entry.get("url"), "note": "HTTP MCP endpoint; verify by token/authenticated /mcp check."})
        return result
    if command == "npx":
        package = _npm_package(args)
        view = _npm_view(package)
        result.update({"status": "npm_checked", "package": package, "latest": view})
        if view.get("deprecated"):
            result["recommendation"] = f"replace deprecated npm package: {view['deprecated']}"
        return result
    if command == "uvx":
        if "--from" in args:
            index = args.index("--from")
            if index + 1 < len(args):
                source = args[index + 1]
                if source.startswith("git+"):
                    result.update({"status": "git_source_checked", "git": _git_url_refs(source.removeprefix("git+"))})
                    return result
        package = _uvx_package(args)
        result.update({"status": "pypi_checked", "package": package, "latest": _pypi_view(package)})
        return result
    local_node = _local_node_project(args)
    if local_node:
        result.update({"status": "local_node_checked", "local_project": local_node})
        if local_node.get("remote_error"):
            result["recommendation"] = "verify repository URL or pin a reachable upstream."
        return result
    for arg in args:
        path = Path(arg)
        if path.exists():
            repo_path = path if path.is_dir() else path.parent
            for parent in [repo_path, *repo_path.parents]:
                if (parent / ".git").exists():
                    result.update({"status": "git_checked", "git": _git_remote_head(parent)})
                    return result
    result["note"] = "No registry or git upstream recognized."
    return result


@_tool()
def mcp_update_audit(include_global: bool = True, include_workspace: bool = True) -> dict[str, Any]:
    """审计工作区/全局 MCP 配置中的本地 Git、npm、PyPI/uvx 工具是否有上游更新或弃用风险。"""
    entries: list[dict[str, Any]] = []
    if include_workspace:
        for name, entry in sorted(_workspace_mcp_servers().items()):
            if isinstance(entry, dict):
                entries.append(_entry_audit(name, "workspace:.mcp.json", entry))
    if include_global:
        for name, entry in sorted(_codex_mcp_servers().items()):
            if isinstance(entry, dict):
                entries.append(_entry_audit(name, "global:~/.codex/config.toml", entry))

    deprecated = [item for item in entries if item.get("latest", {}).get("deprecated")]
    not_up_to_date = [
        item for item in entries
        if item.get("status") == "git_checked" and item.get("git", {}).get("up_to_date") is False
    ]
    errors = [
        item
        for item in entries
        if "error" in item.get("latest", {})
        or "error" in item.get("git", {})
        or bool((item.get("local_project") or {}).get("remote_error"))
    ]
    return {
        "workspace_root": str(REVERSE_ROOT),
        "checked_count": len(entries),
        "deprecated_count": len(deprecated),
        "git_behind_count": len(not_up_to_date),
        "error_count": len(errors),
        "entries": entries,
    }


def _report_output_path(output_path: str = "") -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path:
        resolved = anchor_path(output_path).resolve()
        if not is_relative_to(resolved, REPORTS_DIR.resolve()):
            raise ValueError(f"report output must be under {REPORTS_DIR}: {resolved}")
        if resolved.suffix.lower() != ".md":
            raise ValueError(f"report output must use .md suffix: {resolved}")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        return resolved
    from datetime import datetime

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return REPORTS_DIR / f"mcp-update-audit-{stamp}.md"


def _entry_line(entry: dict[str, Any]) -> str:
    name = str(entry.get("name", ""))
    source = str(entry.get("source", ""))
    status = str(entry.get("status", ""))
    evidence = ""
    action = str(entry.get("recommendation", ""))
    if entry.get("latest"):
        latest = entry["latest"]
        evidence = str(latest.get("version", latest.get("error", "")))
        if latest.get("deprecated") and not action:
            action = "replace deprecated package"
    elif entry.get("git"):
        git = entry["git"]
        evidence = f"remote={git.get('remote_head', '')} tag={git.get('latest_tag', '')}".strip()
        if git.get("up_to_date") is False:
            action = "review upstream update"
    elif entry.get("local_project"):
        project = entry["local_project"]
        evidence = f"{project.get('name', '')} {project.get('version', '')}".strip()
    elif entry.get("url"):
        evidence = str(entry.get("url", ""))
    if not action:
        action = str(entry.get("note", "")) or "none"
    return f"| `{name}` | {source} | {status} | {evidence} | {action} |"


def mcp_update_report(output_path: str = "", include_global: bool = True, include_workspace: bool = True) -> dict[str, Any]:
    audit = mcp_update_audit(include_global=include_global, include_workspace=include_workspace)
    output = _report_output_path(output_path)
    lines = [
        "# MCP Update Audit",
        "",
        f"- Workspace root: `{audit['workspace_root']}`",
        f"- Checked entries: `{audit['checked_count']}`",
        f"- Deprecated packages: `{audit['deprecated_count']}`",
        f"- Git behind count: `{audit['git_behind_count']}`",
        f"- Error count: `{audit['error_count']}`",
        "",
        "| Name | Source | Status | Evidence | Action |",
        "|---|---|---|---|---|",
    ]
    lines.extend(_entry_line(entry) for entry in audit["entries"])
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "output_path": str(output),
        "audit": audit,
    }


@_tool()
def mcp_tool_graph(tool: str = "", profile: str = "") -> ToolGraphResult:
    """返回工具之间的产物接线图：哪个工具产出的键可以喂给哪个工具的哪个参数。

    只读，不执行任何工具。不传 tool 时返回全图（32 条边）；传 tool 时只返回
    与该工具相关的边（上游 + 下游）；传 profile（如 core/pe/android/ctf/general/active）
    时仅保留两端都在该 profile 内的边。

    用途：agent 想知道「跑完 A 之后能接着跑什么」「这个 summary_path 参数该
    填谁产出的」，一次调用就能拿到，不必逐个工具读 _meta。

    每条边含 producer 的键、consumer 的参数、以及产物格式标识（有格式约束时）。
    格式标识对应产物的 `export_schema` 字段 —— 例如 Ghidra summary 是
    `reverselab-ghidra-summary-v2`，读取方会拒绝未知格式而不是尽力解析。
    """
    from ..profiles import is_tool_in_profile
    from ..registry import _active_profile

    query = tool.strip()
    prof = profile.strip().lower()
    if prof == "active":
        prof = _active_profile()

    selected = (
        [e for e in ARTIFACT_EDGES if e.from_tool == query or e.to_tool == query]
        if query
        else list(ARTIFACT_EDGES)
    )
    if prof:
        selected = [
            e for e in selected
            if is_tool_in_profile(e.from_tool, prof) and is_tool_in_profile(e.to_tool, prof)
        ]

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


@_tool()
def project_skills_status() -> dict[str, Any]:
    """查看项目级 skills/MCP 安装状态和推荐安装命令。"""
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
