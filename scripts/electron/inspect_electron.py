#!/usr/bin/env python3
"""
Electron Application / ASAR Static Inspector (inspect_electron.py)
Direct static analysis of Electron ASAR archives and application directories without runtime execution.
Extracts package metadata, security posture, IPC channel mappings, and contextBridge bindings.
Inspired by REA (Reverse Engineer Anything).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
from typing import Any, Dict, List, Optional, Set, Tuple


class AsarArchive:
    """Pure-Python read-only ASAR parser."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.asar_path = Path(file_path)
        self._data: Optional[bytes] = None
        self._file_size: int = 0
        self._data_offset: int = 0
        self.header_json: Dict[str, Any] = {}
        self.header_size: int = 0
        self.files: Dict[str, Tuple[int, int]] = {}  # rel_path -> (offset, size)

    def load(self) -> None:
        self.asar_path = Path(self.file_path)
        self._file_size = self.asar_path.stat().st_size
        if self._file_size < 16:
            raise ValueError("File too small to be a valid ASAR archive.")

        with open(self.asar_path, "rb") as f:
            header_prefix = f.read(16)
            if len(header_prefix) < 16:
                raise ValueError("File too small to be a valid ASAR archive.")

            pickle_size, payload_size, pickle_len, json_len = struct.unpack_from(
                "<IIII", header_prefix, 0
            )
            if pickle_size != 4:
                raise ValueError(f"Invalid ASAR pickle size: {pickle_size}")

            header_size = 8 + payload_size
            if header_size < 16 or header_size > self._file_size or 16 + json_len > header_size:
                raise ValueError("Corrupt ASAR: header length exceeds file size.")

            header_bytes = f.read(json_len)
            if len(header_bytes) < json_len:
                raise ValueError("Corrupt ASAR: header truncated.")

        self.header_json = json.loads(header_bytes.decode("utf-8"))
        self.header_size = header_size
        self._data_offset = self.header_size

        # Flatten directory tree
        self._flatten_tree(self.header_json.get("files", {}), "")

    def _flatten_tree(self, node: Dict[str, Any], current_path: str) -> None:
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

    def read_file(self, rel_path: str) -> Optional[bytes]:
        rel = rel_path.replace("\\", "/").lstrip("/")
        if rel not in self.files:
            return None
        offset, size = self.files[rel]
        if offset < 0 or size < 0:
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

    def extract_all(self, dest_dir: str) -> int:
        dest_root = Path(dest_dir).resolve()
        count = 0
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
                out_path = (dest_root / rel.lstrip("/\\")).resolve()
                if not out_path.is_relative_to(dest_root):
                    continue
                try:
                    f.seek(start)
                    content = f.read(size)
                except OSError:
                    continue
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(content)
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

    def __init__(self):
        self.ipc_main_channels: Dict[str, List[Dict[str, Any]]] = {}
        self.ipc_renderer_channels: Dict[str, List[Dict[str, Any]]] = {}
        self.context_bridge_apis: List[Dict[str, Any]] = []
        self.security_findings: List[Dict[str, Any]] = []
        self.external_calls: List[Dict[str, Any]] = []

    def scan_code(self, file_path: str, content: str) -> None:
        lines = content.splitlines()

        # IPC Main
        for match in self.IPC_MAIN_PATTERN.finditer(content):
            method, channel = match.group(1), match.group(2)
            self.ipc_main_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": method,
            })

        # IPC Renderer
        for match in self.IPC_RENDERER_PATTERN.finditer(content):
            method, channel = match.group(1), match.group(2)
            self.ipc_renderer_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": method,
            })

        # webContents.send
        for match in self.WEB_CONTENTS_PATTERN.finditer(content):
            channel = match.group(1)
            self.ipc_main_channels.setdefault(channel, []).append({
                "file": file_path,
                "method": "webContents.send",
            })

        # contextBridge
        for match in self.CONTEXT_BRIDGE_PATTERN.finditer(content):
            api_name = match.group(1)
            self.context_bridge_apis.append({
                "file": file_path,
                "api_name": api_name,
            })

        # Shell execution
        for line_no, line in enumerate(lines, 1):
            if self.SHELL_EXEC_PATTERN.search(line):
                self.external_calls.append({
                    "file": file_path,
                    "line": line_no,
                    "snippet": line.strip()[:100],
                })

        # Security WebPreferences
        for pref_key, risky_val, severity, description in self.SECURITY_PREFS:
            m = re.search(rf"\b{pref_key}\s*:\s*(true|false)\b", content)
            if m:
                val = m.group(1) == "true"
                if val == risky_val:
                    self.security_findings.append({
                        "file": file_path,
                        "setting": pref_key,
                        "value": val,
                        "severity": severity,
                        "description": description,
                    })


def inspect_electron_app(
    target_path: str,
    extract_to: Optional[str] = None,
    max_files: int = 500,
) -> Dict[str, Any]:
    """Inspects an Electron app directory or .asar archive."""
    if not os.path.exists(target_path):
        return {"error": f"Target not found: {target_path}", "is_electron": False}

    is_asar = os.path.isfile(target_path) and target_path.lower().endswith(".asar")
    file_map: Dict[str, str] = {}  # rel_path -> text content
    package_json: Optional[Dict[str, Any]] = None

    if is_asar:
        asar = AsarArchive(target_path)
        try:
            asar.load()
        except Exception as e:
            return {"error": f"Failed to parse ASAR archive: {e}", "is_electron": False}

        if extract_to:
            os.makedirs(extract_to, exist_ok=True)
            asar.extract_all(extract_to)

        pkg_bytes = asar.read_file("package.json")
        if pkg_bytes:
            try:
                package_json = json.loads(pkg_bytes.decode("utf-8"))
            except Exception:
                pass

        # Read scannable files
        scanned_count = 0
        for rel in asar.files.keys():
            if scanned_count >= max_files:
                break
            if any(rel.endswith(ext) for ext in (".js", ".cjs", ".mjs", ".ts", ".html")):
                # skip heavy third-party vendor code in node_modules if huge
                if "node_modules" in rel and not rel.endswith("package.json"):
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
        # Directory mode
        total_files = 0
        scanned_count = 0
        pkg_path = os.path.join(target_path, "package.json")
        if os.path.isfile(pkg_path):
            try:
                with open(pkg_path, "r", encoding="utf-8", errors="replace") as f:
                    package_json = json.load(f)
            except Exception:
                pass

        for root, dirs, files in os.walk(target_path):
            # prune large node_modules directories for speed
            if "node_modules" in dirs:
                dirs.remove("node_modules")
            for fname in files:
                total_files += 1
                if scanned_count >= max_files:
                    continue
                if any(fname.endswith(ext) for ext in (".js", ".cjs", ".mjs", ".ts", ".html")):
                    full_p = os.path.join(root, fname)
                    rel_p = os.path.relpath(full_p, target_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="replace") as f:
                            file_map[rel_p] = f.read()
                        scanned_count += 1
                    except Exception:
                        pass

    scanner = ElectronScanner()
    for rel_path, code in file_map.items():
        scanner.scan_code(rel_path, code)

    # Correlate IPC channels
    all_channels: Set[str] = set(scanner.ipc_main_channels.keys()) | set(
        scanner.ipc_renderer_channels.keys()
    )
    ipc_mapping: List[Dict[str, Any]] = []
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

    metadata: Dict[str, Any] = {}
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


def main():
    parser = argparse.ArgumentParser(description="Electron application / ASAR static inspector")
    parser.add_argument("target", help="Path to .asar archive or extracted Electron app directory")
    parser.add_argument("--extract-to", help="Directory to unpack ASAR files into", default=None)
    parser.add_argument("--json", action="store_true", help="Output JSON result")
    args = parser.parse_args()

    res = inspect_electron_app(args.target, extract_to=args.extract_to)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[*] Target: {res.get('target')} ({res.get('target_type')})")
        meta = res.get("metadata", {})
        if meta:
            print(f"[*] App: {meta.get('name')} v{meta.get('version')} (Main: {meta.get('main_entry')})")
        print(f"[*] Scanned Files: {res.get('scanned_code_files')} / {res.get('total_files')}")
        
        findings = res.get("security_findings", [])
        if findings:
            print(f"[!] Security Findings ({len(findings)}):")
            for f in findings:
                print(f"    [{f['severity']}] {f['setting']}: {f['description']} (in {f['file']})")
        else:
            print("[+] No high-risk BrowserWindow settings detected.")

        bridges = res.get("context_bridge_apis", [])
        if bridges:
            print(f"[*] ContextBridge APIs ({len(bridges)}):")
            for b in bridges:
                print(f"    - Window.{b['api_name']} (in {b['file']})")

        channels = res.get("ipc_channels", [])
        if channels:
            print(f"[*] IPC Channels ({len(channels)}):")
            for c in channels[:20]:
                flag = " [UNPAIRED]" if c["is_unpaired"] else ""
                print(f"    - {c['channel']}{flag} (Main: {len(c['main_handlers'])}, Renderer: {len(c['renderer_invocations'])})")


if __name__ == "__main__":
    main()
