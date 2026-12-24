"""Direct static inspection of Electron ASAR archives and application trees.

Extracts package metadata, security posture, IPC channel mappings, and contextBridge bindings.
Pure Python, zero external dependencies.
"""

from __future__ import annotations

import json
import os
import re
import struct
from pathlib import Path
from typing import Any

from ..winlinks import has_reparse_ancestor, is_reparse_point, safe_walk

DEFAULT_MAX_EXTRACT_BYTES = 256 * 1024 * 1024  # 256 MiB
DEFAULT_MAX_EXTRACT_FILES = 10_000
MAX_SCAN_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB per scanned source file
MAX_ASAR_HEADER_BYTES = 32 * 1024 * 1024  # 32 MiB max ASAR JSON header
_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _has_reserved_device_segment(rel_path: str) -> bool:
    for segment in rel_path.replace("\\", "/").split("/"):
        stem = segment.strip().rstrip(". ").split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_DEVICE_NAMES:
            return True
    return False


class AsarArchive:
    """Pure-Python read-only ASAR parser."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.asar_path = Path(file_path)
        self._data: bytes | None = None
        self._file_size: int = 0
        self._data_offset: int = 0
        self.header_json: dict[str, Any] = {}
        self.header_size: int = 0
        self.files: dict[str, tuple[int, int]] = {}  # rel_path -> (offset, size)

    def load(self, *, max_header_bytes: int | None = None) -> None:
        self.asar_path = Path(self.file_path)
        self._file_size = self.asar_path.stat().st_size
        if self._file_size < 16:
            raise ValueError("File too small to be a valid ASAR archive.")

        header_limit = MAX_ASAR_HEADER_BYTES if max_header_bytes is None else max_header_bytes
        if header_limit < 0:
            raise ValueError(f"max_header_bytes must be >= 0, got {header_limit}")

        with open(self.asar_path, "rb") as f:
            header_prefix = f.read(16)
            if len(header_prefix) < 16:
                raise ValueError("File too small to be a valid ASAR archive.")

            pickle_size, payload_size, _pickle_len, json_len = struct.unpack_from(
                "<IIII", header_prefix, 0
            )
            if pickle_size != 4:
                raise ValueError(f"Invalid ASAR pickle size: {pickle_size}")

            header_size = 8 + payload_size
            if header_size < 16 or header_size > self._file_size or 16 + json_len > header_size:
                raise ValueError("Corrupt ASAR: header length exceeds file size.")
            if json_len > header_limit:
                raise ValueError(
                    f"ASAR header size ({json_len} bytes) exceeds maximum allowed limit ({header_limit} bytes)."
                )

            header_bytes = f.read(json_len)
            if len(header_bytes) < json_len:
                raise ValueError("Corrupt ASAR: header truncated.")

        header_json = json.loads(header_bytes.decode("utf-8"))
        if not isinstance(header_json, dict):
            raise ValueError("Corrupt ASAR: header JSON root must be an object.")
        self.header_json = header_json
        self.header_size = header_size
        self._data_offset = self.header_size
        self._flatten_tree(self.header_json.get("files", {}), "")

    def _flatten_tree(self, node: dict[str, Any], current_path: str) -> None:
        if not isinstance(node, dict):
            return
        for name, info in node.items():
            if not isinstance(info, dict):
                continue
            rel = f"{current_path}/{name}".lstrip("/")
            if "files" in info:
                self._flatten_tree(info["files"], rel)
            elif "size" in info and "offset" in info:
                try:
                    offset = int(info["offset"])
                    size = int(info["size"])
                except (TypeError, ValueError):
                    continue
                if offset < 0 or size < 0:
                    continue
                self.files[rel] = (offset, size)

    def read_file(self, rel_path: str, *, max_bytes: int | None = None) -> bytes | None:
        rel = rel_path.replace("\\", "/").lstrip("/")
        if rel not in self.files:
            return None
        offset, size = self.files[rel]
        if offset < 0 or size < 0:
            return None
        if max_bytes is not None and size > max_bytes:
            return None
        start = self._data_offset + offset
        if start < self._data_offset or start + size > self._file_size:
            return None
        try:
            with open(self.asar_path, "rb") as f:
                f.seek(start)
                return f.read(size)
        except OSError:
            return None

    def extract_all(
        self,
        dest_dir: str,
        *,
        max_total_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
        max_files: int = DEFAULT_MAX_EXTRACT_FILES,
    ) -> int:
        if max_total_bytes < 0:
            raise ValueError(f"max_total_bytes must be >= 0, got {max_total_bytes}")
        if max_files < 0:
            raise ValueError(f"max_files must be >= 0, got {max_files}")

        dest_root = Path(dest_dir).resolve()
        count = 0
        total_bytes = 0
        try:
            handle = open(self.asar_path, "rb")
        except OSError:
            return 0
        with handle as f:
            for rel, (offset, size) in self.files.items():
                if offset < 0 or size < 0:
                    continue
                start = self._data_offset + offset
                if start < self._data_offset or start + size > self._file_size:
                    continue
                cleaned_rel = rel.lstrip("/\\")
                if not cleaned_rel or _has_reserved_device_segment(cleaned_rel):
                    continue
                candidate = dest_root / cleaned_rel
                if has_reparse_ancestor(candidate, stop_at=dest_root):
                    continue
                out_path = candidate.resolve()
                if out_path == dest_root or not out_path.is_relative_to(dest_root):
                    continue
                if out_path.is_dir():
                    continue
                if count >= max_files:
                    raise ValueError(
                        f"ASAR extraction aborted: file count exceeds max_files limit ({max_files})."
                    )
                if total_bytes + size > max_total_bytes:
                    raise ValueError(
                        f"ASAR extraction aborted: total extracted bytes would exceed max_total_bytes limit ({max_total_bytes})."
                    )
                try:
                    f.seek(start)
                    content = f.read(size)
                except OSError:
                    continue
                try:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_bytes(content)
                except (FileExistsError, IsADirectoryError, NotADirectoryError):
                    continue
                total_bytes += len(content)
                count += 1
        return count


class ElectronScanner:
    """Scans JavaScript/HTML files for Electron security risks and IPC mechanisms."""

    IPC_MAIN_PATTERN = re.compile(
        r"\bipcMain\.(handle|on|once|handleOnce)\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    )
    IPC_RENDERER_PATTERN = re.compile(
        r"\bipcRenderer\.(invoke|send|sendSync|on|once)\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    )
    WEB_CONTENTS_PATTERN = re.compile(
        r"\bwebContents\.send\s*\(\s*['\"`]([^'\"`]+)['\"`]"
    )
    CONTEXT_BRIDGE_PATTERN = re.compile(
        r"\bcontextBridge\.exposeInMainWorld\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*({|[\w$]+)"
    )
    SHELL_EXEC_PATTERN = re.compile(
        r"\b(shell\.openExternal|child_process\.(exec|execSync|spawn|spawnSync))\s*\("
    )

    SECURITY_PREFS = (
        ("nodeIntegration", True, "HIGH", "Node.js integration enabled in BrowserWindow renderer."),
        ("contextIsolation", False, "HIGH", "Context isolation explicitly disabled, exposing DOM to Node context."),
        ("webSecurity", False, "HIGH", "Chromium webSecurity disabled (same-origin policy bypassed)."),
        ("sandbox", False, "MEDIUM", "Chromium sandbox explicitly disabled."),
        ("allowRunningInsecureContent", True, "MEDIUM", "Allowed running insecure HTTP content on HTTPS origins."),
        ("enableRemoteModule", True, "MEDIUM", "Deprecated @electron/remote module enabled."),
    )

    def __init__(self) -> None:
        self.ipc_main_channels: dict[str, list[dict[str, Any]]] = {}
        self.ipc_renderer_channels: dict[str, list[dict[str, Any]]] = {}
        self.context_bridge_apis: list[dict[str, Any]] = []
        self.security_findings: list[dict[str, Any]] = []
        self.external_calls: list[dict[str, Any]] = []

    def scan_code(self, file_path: str, content: str) -> None:
        lines = content.splitlines()

        for match in self.IPC_MAIN_PATTERN.finditer(content):
            method, channel = match.group(1), match.group(2)
            self.ipc_main_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": method,
            })

        for match in self.IPC_RENDERER_PATTERN.finditer(content):
            method, channel = match.group(1), match.group(2)
            self.ipc_renderer_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": method,
            })

        for match in self.WEB_CONTENTS_PATTERN.finditer(content):
            channel = match.group(1)
            self.ipc_main_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": "webContents.send",
            })

        for match in self.CONTEXT_BRIDGE_PATTERN.finditer(content):
            api_name = match.group(1)
            self.context_bridge_apis.append({
                "file": file_path,
                "api_name": api_name,
            })

        for line_no, line in enumerate(lines, 1):
            if self.SHELL_EXEC_PATTERN.search(line):
                self.external_calls.append({
                    "file": file_path,
                    "line": line_no,
                    "snippet": line.strip()[:100],
                })

        for pref_key, risky_val, severity, description in self.SECURITY_PREFS:
            seen_lines: set[int] = set()
            for m in re.finditer(
                rf"\b{pref_key}\s*:\s*(true\b|false\b|!0(?![0-9A-Za-z_$])|!1(?![0-9A-Za-z_$]))",
                content,
            ):
                val = m.group(1) in ("true", "!0")
                if val != risky_val:
                    continue
                line_no = content.count("\n", 0, m.start()) + 1
                if line_no in seen_lines:
                    continue
                seen_lines.add(line_no)
                self.security_findings.append({
                    "file": file_path,
                    "setting": pref_key,
                    "value": val,
                    "severity": severity,
                    "description": description,
                    "line": line_no,
                })


def inspect_electron_app(
    target_path: str,
    extract_to: str | None = None,
    max_files: int = 500,
) -> dict[str, Any]:
    """Inspects an Electron app directory or .asar archive."""
    if not os.path.exists(target_path):
        return {"error": f"Target not found: {target_path}", "is_electron": False}

    is_asar = os.path.isfile(target_path) and target_path.lower().endswith(".asar")
    file_map: dict[str, str] = {}
    package_json: dict[str, Any] | None = None

    if is_asar:
        asar = AsarArchive(target_path)
        try:
            asar.load()
        except Exception as e:
            return {"error": f"Failed to parse ASAR archive: {e}", "is_electron": False}

        if extract_to:
            try:
                os.makedirs(extract_to, exist_ok=True)
                asar.extract_all(extract_to)
            except (ValueError, OSError) as e:
                return {"error": f"Failed to extract ASAR archive: {e}", "is_electron": True}

        pkg_bytes = asar.read_file("package.json", max_bytes=MAX_SCAN_FILE_BYTES)
        if pkg_bytes:
            try:
                package_json = json.loads(pkg_bytes.decode("utf-8"))
            except Exception:
                pass

        scanned_count = 0
        for rel in asar.files:
            if scanned_count >= max_files:
                break
            if any(rel.endswith(ext) for ext in (".js", ".cjs", ".mjs", ".ts", ".html")):
                if "node_modules" in rel.split("/"):
                    continue
                if asar.files[rel][1] > MAX_SCAN_FILE_BYTES:
                    continue
                content_bytes = asar.read_file(rel)
                if content_bytes:
                    try:
                        file_map[rel] = content_bytes.decode("utf-8", errors="replace")
                        scanned_count += 1
                    except Exception:
                        pass
        total_files = len(asar.files)
    else:
        total_files = 0
        scanned_count = 0
        pkg_path = os.path.join(target_path, "package.json")
        if os.path.isfile(pkg_path) and not is_reparse_point(pkg_path):
            try:
                if os.path.getsize(pkg_path) <= MAX_SCAN_FILE_BYTES:
                    with open(pkg_path, encoding="utf-8", errors="replace") as f:
                        package_json = json.load(f)
            except Exception:
                pass

        for root, _dirs, files in safe_walk(target_path, skip_dirs={"node_modules"}):
            for fname in files:
                total_files += 1
                if scanned_count >= max_files:
                    continue
                if any(fname.endswith(ext) for ext in (".js", ".cjs", ".mjs", ".ts", ".html")):
                    full_p = os.path.join(root, fname)
                    rel_p = os.path.relpath(full_p, target_path).replace("\\", "/")
                    try:
                        if os.path.getsize(full_p) > MAX_SCAN_FILE_BYTES:
                            continue
                        with open(full_p, encoding="utf-8", errors="replace") as f:
                            file_map[rel_p] = f.read()
                        scanned_count += 1
                    except Exception:
                        pass

    scanner = ElectronScanner()
    for rel_path, code in file_map.items():
        scanner.scan_code(rel_path, code)

    all_channels: set[str] = set(scanner.ipc_main_channels.keys()) | set(
        scanner.ipc_renderer_channels.keys()
    )
    ipc_mapping: list[dict[str, Any]] = []
    for ch in sorted(all_channels):
        main_listeners = scanner.ipc_main_channels.get(ch, [])
        renderer_callers = scanner.ipc_renderer_channels.get(ch, [])
        ipc_mapping.append({
            "channel": ch,
            "main_handlers": main_listeners,
            "renderer_invocations": renderer_callers,
            "is_unpaired": len(main_listeners) == 0 or len(renderer_callers) == 0,
        })

    has_electron_pkg = False
    if isinstance(package_json, dict):
        deps = package_json.get("dependencies") if isinstance(package_json.get("dependencies"), dict) else {}
        dev_deps = package_json.get("devDependencies") if isinstance(package_json.get("devDependencies"), dict) else {}
        has_electron_pkg = (
            "electron" in deps
            or "electron" in dev_deps
            or "build" in package_json
            or bool(scanner.security_findings)
            or bool(scanner.context_bridge_apis)
        )

    is_electron = bool(
        is_asar
        or has_electron_pkg
        or scanner.ipc_main_channels
        or scanner.ipc_renderer_channels
    )

    metadata: dict[str, Any] = {}
    if isinstance(package_json, dict):
        deps_obj = package_json.get("dependencies")
        metadata = {
            "name": package_json.get("name"),
            "version": package_json.get("version"),
            "description": package_json.get("description"),
            "main_entry": package_json.get("main"),
            "dependencies": list(deps_obj.keys()) if isinstance(deps_obj, dict) else [],
        }

    return {
        "target": os.path.basename(target_path),
        "target_type": "asar" if is_asar else "directory",
        "is_electron": is_electron,
        "total_files": total_files,
        "scanned_code_files": len(file_map),
        "metadata": metadata,
        "security_findings": scanner.security_findings,
        "context_bridge_apis": scanner.context_bridge_apis,
        "ipc_channel_count": len(ipc_mapping),
        "ipc_channels": ipc_mapping,
        "external_command_calls": scanner.external_calls,
    }
