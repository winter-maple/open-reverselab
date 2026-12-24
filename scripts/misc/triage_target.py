#!/usr/bin/env python3
"""ReverseLab live target triage engine.

Performs real static inspection of a PE/APK/ELF file, a web endpoint, or a
container directory, and prints one JSON object.  Every field comes from the
target itself: when a parser is unavailable or a path does not exist the
result says so instead of inventing architecture, capabilities, or hashes.

Usage:
    python scripts/misc/triage_target.py <path-or-url>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.http_safety import SafeRedirectHandler, validate_http_url  # noqa: E402
from reverselab_core.winlinks import safe_walk  # noqa: E402

SAMPLE_SUFFIXES = {".exe", ".dll", ".sys", ".apk", ".dex", ".so", ".elf", ".bin", ".scr"}
MAX_SCAN_FILES = 500
MAX_SCAN_DEPTH = 3


def hash_file(file_path: Path) -> dict[str, Any]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with file_path.open("rb") as f:
        while chunk := f.read(65536):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sizeBytes": size,
    }


def extract_strings(data: bytes, min_len: int = 5, limit: int = 25) -> list[str]:
    safe_min = max(1, int(min_len))
    safe_limit = max(0, int(limit))
    if safe_limit == 0:
        return []
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(safe_min).encode() + rb",}")
    matches = [m.group(0).decode("latin1", errors="ignore") for m in ascii_re.finditer(data[:524288])]
    interesting = []
    for s in matches:
        low = s.lower()
        if any(
            kw in low
            for kw in (
                "http",
                "api",
                "key",
                "pass",
                "reg",
                "soft",
                "curren",
                "temp",
                "cmd",
                "exec",
                ".dll",
                "error",
            )
        ):
            interesting.append(s)
            if len(interesting) >= safe_limit:
                break
    return interesting if interesting else matches[:safe_limit]


def triage_pe(file_path: Path) -> dict[str, Any]:
    hashes = hash_file(file_path)
    with file_path.open("rb") as f:
        file_bytes = f.read(1048576)
    res: dict[str, Any] = {
        "board": "pe-reverse",
        "fileType": "Windows PE Binary",
        "targetPath": str(file_path),
        **hashes,
    }

    try:
        import pefile  # type: ignore
    except Exception as exc:  # pragma: no cover - environment dependent
        res["parseWarning"] = f"pefile unavailable: {exc}"
        res["stringsSample"] = extract_strings(file_bytes, min_len=6, limit=15)
        return res

    pe = None
    try:
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        machine = pe.FILE_HEADER.Machine
        is_64 = machine == 0x8664
        res["arch"] = "x86_64" if is_64 else ("i386" if machine == 0x014C else f"0x{machine:04X}")
        res["entryPoint"] = f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08X}"
        res["imageBase"] = f"0x{pe.OPTIONAL_HEADER.ImageBase:08X}"
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        res["subsystem"] = "GUI" if subsystem == 2 else ("Console" if subsystem == 3 else f"Subsystem_{subsystem}")
        res["linkerVersion"] = f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}"

        sections = []
        executable_sections = []
        is_upx = False
        for section in pe.sections:
            name = section.Name.decode("latin1", errors="ignore").strip("\x00")
            entropy = round(section.get_entropy(), 2)
            is_exec = bool(section.Characteristics & 0x20000000)
            if "UPX" in name.upper():
                is_upx = True
            if is_exec:
                executable_sections.append(name)
            sections.append(
                {
                    "name": name,
                    "entropy": entropy,
                    "virtualSize": f"0x{section.Misc_VirtualSize:X}",
                    "rawSize": section.SizeOfRawData,
                    "isExecutable": is_exec,
                }
            )
        res["sections"] = sections
        res["executableSections"] = executable_sections
        high_entropy = any(s["entropy"] > 7.3 for s in sections)
        res["packer"] = (
            "UPX" if is_upx else ("High Entropy (Packed / Protected)" if high_entropy else "None (Unpacked)")
        )

        is_dotnet = False
        try:
            if hasattr(pe, "OPTIONAL_HEADER") and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14:
                is_dotnet = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
        except Exception:
            pass

        if is_dotnet:
            res["compiler"] = ".NET CLR (C# / VB.NET)"
        elif b"Borland" in file_bytes or b"Delphi" in file_bytes:
            res["compiler"] = "Embarcadero Delphi / C++Builder"
        elif b"Go buildid" in file_bytes:
            res["compiler"] = "Golang"
        elif b"rust_eh_personality" in file_bytes or b"library\\std" in file_bytes:
            res["compiler"] = "Rust"
        else:
            res["compiler"] = "Unknown / MSVC-compatible"

        imported_dlls: list[str] = []
        api_categories: dict[str, list[str]] = {
            "antiDebug": [],
            "processMemory": [],
            "registryPersistence": [],
            "networkC2": [],
            "crypto": [],
            "fileSystem": [],
        }
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin1", errors="ignore").upper()
                imported_dlls.append(dll)
                for imp in entry.imports:
                    if not imp.name:
                        continue
                    api = imp.name.decode("latin1", errors="ignore")
                    full_api = f"{dll}!{api}"
                    if api in (
                        "IsDebuggerPresent",
                        "CheckRemoteDebuggerPresent",
                        "NtQueryInformationProcess",
                        "OutputDebugStringA",
                    ):
                        api_categories["antiDebug"].append(full_api)
                    elif api in (
                        "VirtualAlloc",
                        "VirtualProtect",
                        "WriteProcessMemory",
                        "CreateRemoteThread",
                        "SetWindowsHookExW",
                    ):
                        api_categories["processMemory"].append(full_api)
                    elif api in (
                        "RegOpenKeyExW",
                        "RegCreateKeyExW",
                        "RegSetValueExW",
                        "RegDeleteKeyW",
                        "RegQueryValueExW",
                    ):
                        api_categories["registryPersistence"].append(full_api)
                    elif api in (
                        "InternetOpenW",
                        "HttpSendRequestW",
                        "WSAStartup",
                        "connect",
                        "send",
                        "recv",
                        "WinHttpOpen",
                    ):
                        api_categories["networkC2"].append(full_api)
                    elif api in (
                        "CryptAcquireContextW",
                        "CryptEncrypt",
                        "CryptDecrypt",
                        "CryptHashData",
                        "BCryptOpenAlgorithmProvider",
                    ):
                        api_categories["crypto"].append(full_api)
                    elif api in ("CreateFileW", "DeleteFileW", "MoveFileExW", "WriteFile"):
                        api_categories["fileSystem"].append(full_api)

        res["importedDlls"] = imported_dlls[:12]
        res["capabilities"] = {k: v[:6] for k, v in api_categories.items() if v}
        res["stringsSample"] = extract_strings(file_bytes, min_len=6, limit=15)
    except Exception as exc:
        res["parseWarning"] = str(exc)
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass

    return res


def triage_dex(file_path: Path) -> dict[str, Any]:
    hashes = hash_file(file_path)
    with file_path.open("rb") as f:
        head = f.read(1048576)
    res: dict[str, Any] = {
        "board": "apk-reverse",
        "fileType": "Android Dalvik Executable (DEX)",
        "targetPath": str(file_path),
        **hashes,
    }
    if head.startswith(b"dex\n") and len(head) >= 8:
        res["dexVersion"] = head[4:7].decode("ascii", errors="replace")
    else:
        res["parseWarning"] = "missing standard dex\\n magic header"
    res["stringsSample"] = extract_strings(head, min_len=6, limit=15)
    return res


def triage_apk(file_path: Path) -> dict[str, Any]:
    hashes = hash_file(file_path)
    res: dict[str, Any] = {
        "board": "apk-reverse",
        "fileType": "Android Package (APK)",
        "targetPath": str(file_path),
        **hashes,
    }
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = zf.namelist()
            dex_files = [n for n in names if n.endswith(".dex")]
            so_files = [n for n in names if n.endswith(".so")]
            res["dexCount"] = len(dex_files)
            res["nativeLibraries"] = [Path(s).name for s in so_files[:8]]
            res["hasManifest"] = "AndroidManifest.xml" in names
            res["packer"] = "SecShell / Tencent" if any("secneo" in s or "/tx" in s for s in names) else "Standard"
    except Exception as exc:
        res["parseWarning"] = str(exc)
    return res


def triage_web(url: str) -> dict[str, Any]:
    res: dict[str, Any] = {
        "board": "ctf-website",
        "fileType": "Web Endpoint",
        "targetUrl": url,
    }
    scheme_err = validate_http_url(url)
    if scheme_err:
        res["httpError"] = scheme_err
        return res
    try:
        opener = urllib.request.build_opener(SafeRedirectHandler())
        req = urllib.request.Request(url, headers={"User-Agent": "ReverseLab/0.1.0 (Security Scanner)"})
        with opener.open(req, timeout=5) as resp:
            res["httpStatus"] = resp.status
            res["headers"] = {
                k: v
                for k, v in resp.headers.items()
                if k.lower() in ("server", "content-type", "x-powered-by", "set-cookie", "location")
            }
    except urllib.error.HTTPError as exc:
        try:
            res["httpStatus"] = exc.code
            if exc.headers:
                res["headers"] = {
                    k: v
                    for k, v in exc.headers.items()
                    if k.lower() in ("server", "content-type", "x-powered-by", "set-cookie", "location")
                }
            res["httpError"] = str(exc)
        finally:
            try:
                exc.close()
            except Exception:
                pass
    except Exception as exc:
        res["httpError"] = str(exc)
    return res


def _is_apk_archive(file_path: Path) -> bool:
    if file_path.suffix.lower() in (".apk", ".xapk", ".aab"):
        return True
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = zf.namelist()
            return "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names)
    except Exception:
        return False


def classify_file(file_path: Path) -> dict[str, Any]:
    with file_path.open("rb") as f:
        magic = f.read(4)
    if magic.startswith(b"MZ"):
        return triage_pe(file_path)
    if magic.startswith(b"PK"):
        if _is_apk_archive(file_path):
            return triage_apk(file_path)
        return {
            "board": "general",
            "fileType": "ZIP Archive",
            "targetPath": str(file_path),
            **hash_file(file_path),
        }
    if magic.startswith(b"dex\n"):
        return triage_dex(file_path)
    if magic.startswith(b"\x7fELF"):
        return {
            "board": "general",
            "fileType": "Linux ELF Executable",
            "targetPath": str(file_path),
            **hash_file(file_path),
        }
    return {
        "board": "general",
        "fileType": "Generic Binary",
        "targetPath": str(file_path),
        **hash_file(file_path),
    }


def discover_samples(directory: Path) -> list[dict[str, Any]]:
    """Inventory supported samples up to a bounded depth and count."""
    found: list[dict[str, Any]] = []
    for current, _dirnames, filenames in safe_walk(directory, max_depth=MAX_SCAN_DEPTH):
        for name in filenames:
            suffix = Path(name).suffix.lower()
            if suffix not in SAMPLE_SUFFIXES:
                continue
            path = Path(current) / name
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            found.append(
                {
                    "name": name,
                    "path": str(path),
                    "sizeBytes": size,
                    "ext": suffix,
                    "type": (
                        "PE Executable"
                        if suffix == ".exe"
                        else "Dynamic Library"
                        if suffix == ".dll"
                        else "Kernel Driver"
                        if suffix == ".sys"
                        else "Android Package"
                        if suffix in (".apk", ".dex")
                        else "Binary Module"
                    ),
                }
            )
            if len(found) >= MAX_SCAN_FILES:
                return found
    return found


def display_path(path: Path) -> str:
    """Prefer a repo-relative path so the MCP whitelist keeps accepting it.

    Deliberately does not call resolve(): repository data directories may be
    NTFS junctions, and resolving one would turn `samples/...` into an absolute
    path outside the checkout that the MCP path whitelist rejects.
    """
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def triage_target(target: str) -> dict[str, Any]:
    target_clean = target.strip().strip("'\"")
    if not target_clean:
        return {
            "error": "target is empty",
            "board": "general",
            "fileType": "Unknown",
            "target": target_clean,
        }
    if target_clean.startswith(("http://", "https://")):
        return triage_web(target_clean)

    path = Path(target_clean)
    if not path.is_absolute():
        # normpath (not resolve) keeps junction-backed paths inside the repo
        # spelled as `samples/...` instead of their absolute target.
        path = Path(os.path.normpath(ROOT / path))

    if not path.exists():
        return {
            "error": f"target not found: {target_clean}",
            "board": "general",
            "fileType": "Unknown",
            "target": target_clean,
        }

    if path.is_file():
        return classify_file(path)

    if not path.is_dir():
        return {
            "error": f"target is not a regular file or directory: {target_clean}",
            "board": "general",
            "fileType": "Unknown",
            "target": target_clean,
        }

    samples = discover_samples(path)
    samples.sort(key=lambda s: s["sizeBytes"], reverse=True)
    if not samples:
        return {
            "error": f"no supported samples found in {target_clean}",
            "board": "general",
            "fileType": "Directory",
            "containerDirectory": display_path(path),
            "isContainerDirectory": True,
            "discoveredSamples": [],
        }

    exes = [s for s in samples if s["ext"] == ".exe"]
    apks = [s for s in samples if s["ext"] in (".apk", ".dex")]
    primary = (exes or apks or samples)[0]
    primary_path = Path(primary["path"])

    if primary["ext"] == ".exe":
        res = triage_pe(primary_path)
    elif primary["ext"] == ".apk":
        res = triage_apk(primary_path)
    elif primary["ext"] == ".dex":
        res = triage_dex(primary_path)
    else:
        res = classify_file(primary_path)

    for sample in samples:
        sample["isPrimary"] = sample["path"] == primary["path"]
    res["isContainerDirectory"] = True
    res["containerDirectory"] = display_path(path)
    res["resolvedBinary"] = display_path(primary_path)
    res["resolvedBinaryPath"] = str(primary_path)
    res["discoveredSamples"] = samples[:30]
    return res


def main() -> int:
    parser = argparse.ArgumentParser(description="ReverseLab live triage engine")
    parser.add_argument("target", help="File path, directory or URL to triage")
    args = parser.parse_args()
    try:
        data = triage_target(args.target)
    except Exception as exc:  # keep the JSON contract even on unexpected failures
        data = {"error": f"triage failed: {exc}", "board": "general", "fileType": "Unknown"}
    json.dump(data, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
