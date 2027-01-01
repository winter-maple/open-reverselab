"""远端文件系统操作：mumu shell base64 传输、目录树/归档/快照、push/pull 工具。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import base64
import posixpath
import re
import uuid
from pathlib import Path
from typing import Any

from ...audit import append_audit, audit_log_path
from ...config import ANDROID_EXPORTS_DIR
from ...errors import ToolError
from ...paths import anchor_path, ensure_under, is_root_itself, resolve_file
from ...registry import _tool
from ...effects import MUTATES_DEVICE, READS_DEVICE_TO_ARTIFACT
from ...profiles import ANDROID_FULL_ONLY
from ...utils import slug
from ._exec import _adb, _sh_quote, _shell, _shell_stdout, _su_cmd
from ._mumu_cli import _mumu_cli, _mumu_vmindex
from ._paths import _android_output_path
from ._serial import _is_default_mumu_serial, _serial


_RUNNER_TRUNCATION_MARKER = "[truncated by runner:"
_SAFE_SUFFIX_RE = re.compile(r"^\.[A-Za-z0-9_-]{1,16}$")


def _safe_file_suffix(remote_path: str) -> str:
    raw_ext = Path(remote_path.strip()).suffix
    if raw_ext and _SAFE_SUFFIX_RE.fullmatch(raw_ext):
        return raw_ext
    return ".bin"


def _pull_via_mumu_shell(remote_path: str, destination: Path, timeout: int = 300) -> None:
    code, stdout, stderr = _mumu_cli(
        ["sh", "--vmindex", _mumu_vmindex(), "--cmd", _su_cmd(f"base64 {_sh_quote(remote_path)}")],
        timeout=timeout,
        check=True,
    )
    if code != 0:
        raise ToolError(f"mumu shell pull failed: {stderr or stdout}")
    if _RUNNER_TRUNCATION_MARKER in stdout:
        raise ToolError(
            "mumu shell pull output was truncated by runner output limit; "
            "use adb pull or chunked transfer instead of single-shot base64"
        )
    compact = "".join(stdout.split())
    try:
        data = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise ToolError(
            "failed to validate/decode base64 data from MuMu shell "
            "(output may be truncated or polluted); use adb pull or chunked transfer instead"
        ) from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)


def _push_via_mumu_shell(source: Path, remote_path: str, timeout: int = 300) -> None:
    data = base64.b64encode(source.read_bytes()).decode("ascii")
    remote_b64 = f"{remote_path}.reverselab.b64"
    remote_dir = posixpath.dirname(remote_path) or "."
    quoted_dir = _sh_quote(remote_dir)
    quoted_path = _sh_quote(remote_path)
    quoted_b64 = _sh_quote(remote_b64)
    try:
        setup = _su_cmd(f"mkdir -p {quoted_dir} && : > {quoted_b64}")
        _mumu_cli(["sh", "--vmindex", _mumu_vmindex(), "--cmd", setup], timeout=timeout, check=True)
        chunk_size = 32768
        for index in range(0, len(data), chunk_size):
            chunk = data[index:index + chunk_size]
            append = _su_cmd(f"printf %s {_sh_quote(chunk)} >> {quoted_b64}")
            _mumu_cli(["sh", "--vmindex", _mumu_vmindex(), "--cmd", append], timeout=timeout, check=True)
        finalize = _su_cmd(f"base64 -d {quoted_b64} > {quoted_path} && rm -f {quoted_b64}")
        _mumu_cli(["sh", "--vmindex", _mumu_vmindex(), "--cmd", finalize], timeout=timeout, check=True)
    except Exception:
        try:
            _mumu_cli(["sh", "--vmindex", _mumu_vmindex(), "--cmd", _su_cmd(f"rm -f {quoted_b64}")], timeout=30, check=False)
        except Exception:
            pass
        raise


def _remote_path_exists(path: str, serial: str = "", as_root: bool = True) -> bool:
    code = _shell(f"test -e {_sh_quote(path)}", serial=serial, as_root=as_root, timeout=20, check=False).get("returncode", 1)
    return code == 0


def _remote_dir_exists(path: str, serial: str = "", as_root: bool = True) -> bool:
    code = _shell(f"test -d {_sh_quote(path)}", serial=serial, as_root=as_root, timeout=20, check=False).get("returncode", 1)
    return code == 0


def _validate_package_name(package_name: str) -> str:
    import re

    pkg = package_name.strip()
    if not pkg:
        raise ToolError("package_name is required")
    if not re.fullmatch(r"[A-Za-z0-9._]+", pkg) or ".." in pkg:
        raise ToolError(f"invalid Android package_name: {package_name!r}")
    return pkg


def _validate_subdirs(raw_subdirs: list[str] | None) -> list[str]:
    import re

    normalized_subdirs: list[str] = []
    for item in raw_subdirs or ["shared_prefs", "databases", "files"]:
        raw = item.strip()
        if not raw:
            continue
        if raw.startswith(("/", "\\")) or "\\" in raw:
            raise ToolError(f"invalid subdir name: {item!r}")
        sub = raw.strip("/")
        if not sub:
            continue
        parts = sub.split("/")
        if any(
            p in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9._+-]+", p)
            for p in parts
        ):
            raise ToolError(f"invalid subdir name: {item!r}")
        normalized_subdirs.append(sub)
    return normalized_subdirs


def _package_private_dirs(package_name: str, serial: str = "") -> list[str]:
    pkg = _validate_package_name(package_name)
    output = _shell_stdout(
        f"dumpsys package {_sh_quote(pkg)} | grep -E 'dataDir=|credentialProtectedDataDir=|deviceProtectedDataDir=' || true",
        serial=serial,
        timeout=60,
    )
    found: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        _, value = line.split("=", 1)
        value = value.strip()
        if value and value not in found:
            found.append(value)
    for candidate in [
        f"/data/user/0/{pkg}",
        f"/data/user_de/0/{pkg}",
        f"/data/data/{pkg}",
    ]:
        if candidate not in found and _remote_dir_exists(candidate, serial=serial, as_root=True):
            found.append(candidate)
    return found


def _list_remote_tree(path: str, serial: str = "", max_depth: int = 2, max_entries: int = 200) -> list[str]:
    depth = max(1, max_depth)
    entries = max(1, max_entries)
    command = f"find {_sh_quote(path)} -maxdepth {depth} \\( -type d -o -type f \\) | head -n {entries}"
    stdout = _shell_stdout(command, serial=serial, as_root=True, timeout=60)
    return [line.strip() for line in stdout.splitlines() if line.strip()]


def _archive_remote_dir(remote_dir: str, local_destination: Path, serial: str = "", timeout: int = 600) -> dict[str, Any]:
    normalized_remote = remote_dir.rstrip("/") or "/"
    leaf = posixpath.basename(normalized_remote)
    if not leaf:
        raise ToolError(f"refusing to archive remote root directory: {remote_dir!r}")
    parent = posixpath.dirname(normalized_remote) or "/"
    archive_name = f"reverselab-{slug(leaf)}-{uuid.uuid4().hex[:8]}.tgz"
    remote_archive = f"/sdcard/Download/{archive_name}"
    _shell(f"rm -f {_sh_quote(remote_archive)}", serial=serial, as_root=True, timeout=30)
    try:
        _shell(
            f"tar -czf {_sh_quote(remote_archive)} -C {_sh_quote(parent)} {_sh_quote(leaf)}",
            serial=serial,
            as_root=True,
            timeout=timeout,
            check=True,
        )
        local_destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            _adb(["pull", remote_archive, str(local_destination)], serial=_serial(serial), timeout=timeout, check=True)
        except Exception:
            if not _is_default_mumu_serial(serial):
                raise
            _pull_via_mumu_shell(remote_archive, local_destination, timeout=timeout)
    finally:
        try:
            _shell(f"rm -f {_sh_quote(remote_archive)}", serial=serial, as_root=True, timeout=30, check=False)
        except Exception:
            pass
    return {
        "remote_dir": remote_dir,
        "remote_archive": remote_archive,
        "local_archive": str(local_destination),
        "size_bytes": local_destination.stat().st_size if local_destination.exists() else 0,
    }


def _snapshot_package_subdirs(
    package_name: str,
    serial: str = "",
    subdirs: list[str] | None = None,
    max_depth: int = 2,
    max_entries: int = 200,
) -> dict[str, Any]:
    normalized_subdirs = _validate_subdirs(subdirs)
    roots = []
    for root_dir in _package_private_dirs(package_name, serial):
        root_item: dict[str, Any] = {
            "path": root_dir,
            "exists": _remote_dir_exists(root_dir, serial=serial, as_root=True),
            "selected_subdirs": [],
        }
        if root_item["exists"]:
            for subdir_name in normalized_subdirs:
                candidate = f"{root_dir.rstrip('/')}/{subdir_name}"
                exists = _remote_dir_exists(candidate, serial=serial, as_root=True)
                listing = _list_remote_tree(candidate, serial=serial, max_depth=max_depth, max_entries=max_entries) if exists else []
                root_item["selected_subdirs"].append(
                    {
                        "path": candidate,
                        "name": subdir_name,
                        "exists": exists,
                        "listing": listing,
                    }
                )
        roots.append(root_item)
    return {
        "package_name": package_name,
        "subdirs": normalized_subdirs,
        "roots": roots,
    }


def _build_runtime_diff(before_snapshot: dict[str, Any], after_snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    before_map: dict[str, set[str]] = {}
    after_map: dict[str, set[str]] = {}
    for root in before_snapshot.get("roots", []):
        for item in root.get("selected_subdirs", []):
            before_map[item["path"]] = set(item.get("listing", []))
    for root in after_snapshot.get("roots", []):
        for item in root.get("selected_subdirs", []):
            after_map[item["path"]] = set(item.get("listing", []))
    all_paths = sorted(set(before_map) | set(after_map))
    diffs = []
    for path in all_paths:
        before_entries = before_map.get(path, set())
        after_entries = after_map.get(path, set())
        added = sorted(after_entries - before_entries)
        removed = sorted(before_entries - after_entries)
        diffs.append(
            {
                "path": path,
                "before_count": len(before_entries),
                "after_count": len(after_entries),
                "added_count": len(added),
                "removed_count": len(removed),
                "added": added[:100],
                "removed": removed[:100],
            }
        )
    return diffs


def _validate_remote_path(remote_path: str) -> str:
    cleaned = remote_path.strip()
    if not cleaned:
        raise ToolError("remote_path is required")
    if cleaned.startswith("-") or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ToolError(f"invalid Android remote_path: {remote_path!r}")
    return cleaned


@_tool(effects=MUTATES_DEVICE, profiles=ANDROID_FULL_ONLY)
def android_push_file(local_path: str, remote_path: str, serial: str = "") -> dict[str, Any]:
    """把本地文件推送到 Android 设备。"""
    source = resolve_file(local_path)
    clean_remote = _validate_remote_path(remote_path)
    target = _serial(serial)
    try:
        code, stdout, stderr = _adb(["push", str(source), clean_remote], serial=target, timeout=300, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        _push_via_mumu_shell(source, clean_remote, timeout=300)
        code, stdout, stderr = 0, "", ""
    audit_record = append_audit(
        {
            "action": "android_push_file",
            "status": "ok",
            "serial": target,
            "source_path": str(source),
            "remote_path": clean_remote,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "source_path": str(source),
        "remote_path": clean_remote,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=READS_DEVICE_TO_ARTIFACT, profiles=ANDROID_FULL_ONLY)
def android_pull_file(remote_path: str, serial: str = "", output_path: str = "") -> dict[str, Any]:
    """从 Android 设备拉取文件到 exports\\android。"""
    clean_remote = _validate_remote_path(remote_path)
    target = _serial(serial)
    if output_path.strip():
        destination = ensure_under(anchor_path(output_path), [ANDROID_EXPORTS_DIR], "android pull output")
        if is_root_itself(destination, [ANDROID_EXPORTS_DIR]):
            raise ToolError(f"refusing to write android pull output to exports root itself: {destination}")
        if destination.exists() and destination.is_dir():
            raise ToolError(f"refusing to overwrite directory with android pull output: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
    else:
        destination = _android_output_path("", f"pull-{slug(Path(clean_remote).name or 'artifact')}", _safe_file_suffix(clean_remote))
    try:
        code, stdout, stderr = _adb(["pull", clean_remote, str(destination)], serial=target, timeout=300, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        _pull_via_mumu_shell(clean_remote, destination, timeout=300)
        code, stdout, stderr = 0, "", ""
    audit_record = append_audit(
        {
            "action": "android_pull_file",
            "status": "ok",
            "serial": target,
            "remote_path": clean_remote,
            "destination_path": str(destination),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "remote_path": clean_remote,
        "destination_path": str(destination),
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "audit_log": str(audit_log_path()),
    }
