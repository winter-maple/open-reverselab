"""Zero-dependency raw shellcode & PIC (position-independent code) static analyzer.

Performs pure-Python static inspection of raw x86 / x64 / ARM64 shellcode and carved
memory buffers without executing or emulating target code:
  - Architecture inference (x86, x64, ARM64)
  - PIC & evasion primitive detection: PEB/TEB walking (`gs:[0x60]` / `fs:[0x30]`),
    GetPC (`call $+5; pop`, FPU `fnstenv`, `jmp/call/pop`), direct syscalls (`syscall`,
    `int 0x80`, `sysenter`, `svc #0`), WoW64 Heaven's Gate, egg-hunters, NOP sleds
  - Built-in WinAPI hash reverse lookup across 4 standard algorithms:
    ROR13 (bare API & Metasploit/Cobalt Strike composite DLL+API), DJB2, CRC32, FNV-1a
  - XOR / ADD / SUB decryption stub detection with bounded automatic tail decoding
  - Integrated obfuscated/stack/XOR/Base64 string & C2 config extraction (FLOSS-lite)
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

from .._binary import (
    DART_SNAPSHOT_MAGIC,
    MACHO_MAGICS,
    OLE2_MAGIC,
    PCAP_MAGICS,
    PDF_MAGIC,
    WASM_MAGIC,
    is_il2cpp_metadata_magic,
    is_lnk_magic,
    is_minidump_magic,
    is_windows_dfir_magic,
)
from ..strings_extract import extract_obfuscated_strings_bytes

_MAX_SHELLCODE_FILE_BYTES = 16 * 1024 * 1024
_MAX_SCAN_WINDOW = 2 * 1024 * 1024
_MAX_TECHNIQUE_HITS = 64
_MAX_RESOLVED_APIS = 64

# Curated catalog of high-signal Windows DLL -> API names commonly resolved via API hashing.
_WINAPI_CATALOG: dict[str, tuple[str, ...]] = {
    "kernel32.dll": (
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "GetProcAddress",
        "GetModuleHandleA",
        "GetModuleHandleW",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualProtect",
        "VirtualProtectEx",
        "VirtualFree",
        "WriteProcessMemory",
        "ReadProcessMemory",
        "CreateThread",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "OpenProcess",
        "OpenThread",
        "ResumeThread",
        "SuspendThread",
        "GetThreadContext",
        "SetThreadContext",
        "QueueUserAPC",
        "CreateProcessA",
        "CreateProcessW",
        "WinExec",
        "ExitProcess",
        "ExitThread",
        "TerminateProcess",
        "WaitForSingleObject",
        "Sleep",
        "SleepEx",
        "GetTickCount",
        "GetTickCount64",
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "CreateFileA",
        "CreateFileW",
        "ReadFile",
        "WriteFile",
        "CloseHandle",
        "DeleteFileA",
        "DeleteFileW",
        "CreatePipe",
        "CreateNamedPipeA",
        "CreateNamedPipeW",
        "ConnectNamedPipe",
        "GetTempPathA",
        "GetTempPathW",
        "GetSystemDirectoryA",
        "GetSystemDirectoryW",
        "GetComputerNameA",
        "GetComputerNameW",
        "GetCurrentProcess",
        "GetCurrentProcessId",
        "CreateToolhelp32Snapshot",
        "Process32First",
        "Process32Next",
        "HeapAlloc",
        "HeapCreate",
        "GetProcessHeap",
        "LocalAlloc",
        "GlobalAlloc",
        "FlushInstructionCache",
        "ExpandEnvironmentStringsA",
        "ExpandEnvironmentStringsW",
        "GetCommandLineA",
        "GetCommandLineW",
        "FreeLibrary",
    ),
    "ntdll.dll": (
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtWriteVirtualMemory",
        "NtReadVirtualMemory",
        "NtCreateThreadEx",
        "NtQueueApcThread",
        "NtUnmapViewOfSection",
        "NtMapViewOfSection",
        "NtCreateSection",
        "NtOpenProcess",
        "NtClose",
        "NtDelayExecution",
        "NtQuerySystemInformation",
        "NtQueryInformationProcess",
        "NtSetInformationThread",
        "NtResumeThread",
        "RtlMoveMemory",
        "RtlCopyMemory",
        "RtlAllocateHeap",
        "RtlExitUserThread",
        "RtlExitUserProcess",
        "LdrLoadDll",
        "LdrGetProcedureAddress",
        "EtwEventWrite",
    ),
    "wininet.dll": (
        "InternetOpenA",
        "InternetOpenW",
        "InternetConnectA",
        "InternetConnectW",
        "InternetOpenUrlA",
        "InternetOpenUrlW",
        "HttpOpenRequestA",
        "HttpOpenRequestW",
        "HttpSendRequestA",
        "HttpSendRequestW",
        "HttpQueryInfoA",
        "InternetReadFile",
        "InternetSetOptionA",
        "InternetCloseHandle",
    ),
    "winhttp.dll": (
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
        "WinHttpReceiveResponse",
        "WinHttpReadData",
        "WinHttpWriteData",
        "WinHttpQueryDataAvailable",
        "WinHttpQueryHeaders",
        "WinHttpSetOption",
        "WinHttpCloseHandle",
        "WinHttpGetIEProxyConfigForCurrentUser",
    ),
    "ws2_32.dll": (
        "WSAStartup",
        "WSASocketA",
        "WSASocketW",
        "WSAConnect",
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "send",
        "recv",
        "closesocket",
        "getaddrinfo",
        "gethostbyname",
        "inet_addr",
        "htons",
    ),
    "advapi32.dll": (
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
        "RegSetValueExA",
        "RegSetValueExW",
        "RegQueryValueExA",
        "RegQueryValueExW",
        "RegCloseKey",
        "OpenProcessToken",
        "AdjustTokenPrivileges",
        "LookupPrivilegeValueA",
        "LookupPrivilegeValueW",
        "CreateServiceA",
        "CreateServiceW",
        "OpenSCManagerA",
        "OpenSCManagerW",
        "StartServiceA",
        "StartServiceW",
        "CryptAcquireContextA",
        "CryptCreateHash",
        "CryptHashData",
        "CryptDecrypt",
        "CryptEncrypt",
        "GetUserNameA",
        "GetUserNameW",
    ),
    "user32.dll": (
        "MessageBoxA",
        "MessageBoxW",
        "GetAsyncKeyState",
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "FindWindowA",
        "FindWindowW",
        "ShowWindow",
        "EnumWindows",
    ),
    "shell32.dll": (
        "ShellExecuteA",
        "ShellExecuteW",
        "ShellExecuteExA",
        "ShellExecuteExW",
    ),
    "urlmon.dll": (
        "URLDownloadToFileA",
        "URLDownloadToFileW",
        "URLDownloadToCacheFileA",
    ),
    "amsi.dll": (
        "AmsiScanBuffer",
        "AmsiInitialize",
    ),
    "crypt32.dll": (
        "CryptStringToBinaryA",
        "CryptBinaryToStringA",
        "CryptUnprotectData",
    ),
}


def _ror32(val: int, bits: int) -> int:
    return ((val >> bits) | ((val << (32 - bits)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _hash_ror13_bytes(raw: bytes) -> int:
    h = 0
    for b in raw:
        h = (_ror32(h, 13) + b) & 0xFFFFFFFF
    return h


def compute_winapi_hash(name: str, algorithm: str, *, dll: str = "") -> int:
    """Compute a deterministic 32-bit WinAPI hash for the requested algorithm."""
    alg = algorithm.strip().lower()
    raw = name.encode("ascii", errors="ignore")
    if alg == "ror13":
        return _hash_ror13_bytes(raw)
    if alg == "ror13_msf":
        if not dll:
            raise ValueError("dll is required for ror13_msf composite hash")
        mod_hash = _hash_ror13_bytes(dll.upper().encode("utf-16le") + b"\x00\x00")
        fn_hash = _hash_ror13_bytes(raw + b"\x00")
        return (mod_hash + fn_hash) & 0xFFFFFFFF
    if alg == "djb2":
        h = 5381
        for b in raw:
            h = ((h << 5) + h + b) & 0xFFFFFFFF
        return h
    if alg == "crc32":
        return zlib.crc32(raw) & 0xFFFFFFFF
    if alg == "fnv1a":
        h = 0x811C9DC5
        for b in raw:
            h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
        return h
    raise ValueError(f"unsupported WinAPI hash algorithm: {algorithm!r}")


def _build_winapi_hash_lookup() -> dict[int, tuple[str, str, str]]:
    """Build `{hash_u32: (algorithm, dll, api_name)}` table once at module import."""
    table: dict[int, tuple[str, str, str]] = {}
    for dll, apis in _WINAPI_CATALOG.items():
        for api in apis:
            # Prefer MSF composite hash, then bare ROR13, DJB2, CRC32, FNV-1a
            for alg in ("ror13_msf", "ror13", "djb2", "crc32", "fnv1a"):
                h = compute_winapi_hash(api, alg, dll=dll)
                table.setdefault(h, (alg, dll, api))
    return table


_WINAPI_HASH_TABLE: dict[int, tuple[str, str, str]] = _build_winapi_hash_lookup()

# Exact static byte signatures: (technique, arch_hint, pattern, description)
_EXACT_SIGNATURES: tuple[tuple[str, str, bytes, str], ...] = (
    # x64 PEB / TEB walks
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00", "mov rax, gs:[0x60] (x64 PEB access)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x0c\x25\x60\x00\x00\x00", "mov rcx, gs:[0x60] (x64 PEB access)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x14\x25\x60\x00\x00\x00", "mov rdx, gs:[0x60] (x64 PEB access)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x34\x25\x60\x00\x00\x00", "mov rsi, gs:[0x60] (x64 PEB access)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x40\x60", "mov rax, gs:[rax+0x60] (x64 PEB via zeroed reg)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x52\x60", "mov rdx, gs:[rdx+0x60] (x64 PEB via zeroed reg)"),
    ("peb_walk_x64", "x64", b"\x65\x48\x8b\x50\x60", "mov rdx, gs:[rax+0x60] (x64 PEB via zeroed reg)"),
    ("teb_access_x64", "x64", b"\x65\x48\x8b\x04\x25\x30\x00\x00\x00", "mov rax, gs:[0x30] (x64 TEB access)"),
    # x86 PEB / TEB walks
    ("peb_walk_x86", "x86", b"\x64\xa1\x30\x00\x00\x00", "mov eax, fs:[0x30] (x86 PEB access)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x05\x30\x00\x00\x00", "mov eax, fs:[0x30] (x86 PEB access)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x15\x30\x00\x00\x00", "mov edx, fs:[0x30] (x86 PEB access)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x35\x30\x00\x00\x00", "mov esi, fs:[0x30] (x86 PEB access)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x40\x30", "mov eax, fs:[eax+0x30] (x86 PEB via zeroed reg)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x50\x30", "mov edx, fs:[eax+0x30] (x86 PEB via zeroed reg)"),
    ("peb_walk_x86", "x86", b"\x64\x8b\x58\x30", "mov ebx, fs:[eax+0x30] (x86 PEB via zeroed reg)"),
    ("teb_access_x86", "x86", b"\x64\xa1\x18\x00\x00\x00", "mov eax, fs:[0x18] (x86 TEB access)"),
    # FPU GetPC
    ("getpc_fpu", "x86", b"\xd9\xee\xd9\x74\x24\xf4", "fldz; fnstenv [esp-0xC] (FPU GetPC)"),
    ("getpc_fpu", "x86", b"\xd9\xe8\xd9\x74\x24\xf4", "fld1; fnstenv [esp-0xC] (FPU GetPC)"),
    # Direct syscalls
    ("direct_syscall_x64", "x64", b"\x4c\x8b\xd1\xb8", "mov r10, rcx; mov eax, <ssn> (x64 Windows direct syscall prelude)"),
    ("linux_int80", "x86", b"\xcd\x80", "int 0x80 (Linux x86 syscall)"),
    ("win_int2e", "x86", b"\xcd\x2e", "int 0x2e (Windows legacy syscall / egg-hunter)"),
    ("sysenter", "x86", b"\x0f\x34", "sysenter instruction"),
    # Egg-hunter (NtDisplayString classic)
    ("egghunter", "x86", b"\x66\x81\xca\xff\x0f\x42\x52\x6a\x02\x58\xcd\x2e", "NtDisplayString egg-hunter stub"),
    # WoW64 Heaven's Gate (switch from x86 CS=0x23 to x64 CS=0x33)
    ("heavens_gate", "x86", b"\x6a\x33\xe8\x00\x00\x00\x00", "push 0x33; call $+5 (WoW64 Heaven's Gate x86->x64 transition)"),
)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def _has_known_container_magic(data: bytes) -> bool:
    if len(data) < 4:
        return False
    head = data[:16]
    if head.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"PK\x05\x06", b"dex\n", b"dey\n", WASM_MAGIC, PDF_MAGIC, OLE2_MAGIC)):
        return True
    if head[:4] in MACHO_MAGICS or head[:4] in PCAP_MAGICS:
        return True
    if is_minidump_magic(head) or is_lnk_magic(head) or is_windows_dfir_magic(head) or is_il2cpp_metadata_magic(head):
        return True
    if head.startswith(DART_SNAPSHOT_MAGIC):
        return True
    return False


def _looks_like_plain_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:4096]
    printable = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    return (printable / len(sample)) >= 0.92


def _scan_getpc_and_syscalls(view: bytes) -> tuple[list[dict[str, Any]], dict[str, int]]:
    hits: list[dict[str, Any]] = []
    arch_votes: dict[str, int] = {"x64": 0, "x86": 0, "arm64": 0}
    n = len(view)

    # 1) Exact byte signatures
    for tech, arch_hint, pat, desc in _EXACT_SIGNATURES:
        start = 0
        count_for_pat = 0
        while count_for_pat < 4 and len(hits) < _MAX_TECHNIQUE_HITS:
            pos = view.find(pat, start)
            if pos < 0:
                break
            start = pos + max(1, len(pat))
            # Extra validation for `4c 8b d1 b8` -> expect `0f 05` syscall within 16 bytes
            if tech == "direct_syscall_x64":
                tail_win = view[pos + 4 : min(n, pos + 24)]
                if b"\x0f\x05" not in tail_win:
                    continue
                ssn = struct.unpack_from("<I", view, pos + 4)[0] if pos + 8 <= n else 0
                if ssn > 0x2000:
                    continue
                desc_full = f"mov r10, rcx; mov eax, 0x{ssn:x}; syscall (x64 direct syscall)"
            else:
                desc_full = desc
            count_for_pat += 1
            arch_votes[arch_hint] = arch_votes.get(arch_hint, 0) + 4
            hits.append(
                {
                    "technique": tech,
                    "arch": arch_hint,
                    "offset": pos,
                    "offset_hex": hex(pos),
                    "bytes_hex": pat.hex(),
                    "description": desc_full,
                }
            )

    # 2) `call $+5; pop reg` (`E8 00 00 00 00` followed by `58..5F` or `41 58..5F`)
    start = 0
    while len(hits) < _MAX_TECHNIQUE_HITS:
        pos = view.find(b"\xe8\x00\x00\x00\x00", start)
        if pos < 0 or pos + 5 >= n:
            break
        start = pos + 5
        nxt = view[pos + 5]
        if 0x58 <= nxt <= 0x5F:
            regs = ("eax/rax", "ecx/rcx", "edx/rdx", "ebx/rbx", "esp/rsp", "ebp/rbp", "esi/rsi", "edi/rdi")
            hits.append(
                {
                    "technique": "getpc_call_pop",
                    "arch": "x86/x64",
                    "offset": pos,
                    "offset_hex": hex(pos),
                    "bytes_hex": view[pos : pos + 6].hex(),
                    "description": f"call $+5; pop {regs[nxt - 0x58]} (GetPC)",
                }
            )
            arch_votes["x86"] += 2
            arch_votes["x64"] += 2
        elif nxt == 0x41 and pos + 6 < n and 0x58 <= view[pos + 6] <= 0x5F:
            reg = f"r{8 + (view[pos + 6] - 0x58)}"
            hits.append(
                {
                    "technique": "getpc_call_pop",
                    "arch": "x64",
                    "offset": pos,
                    "offset_hex": hex(pos),
                    "bytes_hex": view[pos : pos + 7].hex(),
                    "description": f"call $+5; pop {reg} (x64 GetPC)",
                }
            )
            arch_votes["x64"] += 4

    # 3) Classic `jmp short +N ... call -M; pop reg` GetPC
    for pos in range(0, max(0, min(n - 8, 4096))):
        if len(hits) >= _MAX_TECHNIQUE_HITS:
            break
        if view[pos] == 0xEB:
            disp = view[pos + 1]
            if 4 <= disp <= 120:
                call_off = pos + 2 + disp
                if call_off + 5 <= n and view[call_off] == 0xE8:
                    rel32 = struct.unpack_from("<i", view, call_off + 1)[0]
                    target = call_off + 5 + rel32
                    if target == pos + 2 and (0x58 <= view[target] <= 0x5F or (view[target] == 0x41 and target + 1 < n and 0x58 <= view[target + 1] <= 0x5F)):
                        hits.append(
                            {
                                "technique": "getpc_jmp_call_pop",
                                "arch": "x86/x64",
                                "offset": pos,
                                "offset_hex": hex(pos),
                                "bytes_hex": view[pos : pos + 2].hex() + "..." + view[call_off : call_off + 5].hex(),
                                "description": f"jmp short +{disp} -> call {rel32} -> pop (classic JMP/CALL/POP GetPC)",
                            }
                        )
                        arch_votes["x86"] += 2
                        arch_votes["x64"] += 2
                        break

    # 4) Standalone x64 `syscall` (`0F 05`) when accompanied by x64 prologues / REX.W
    has_rexw = any(p in view for p in (b"\x48\x83\xec", b"\x48\x89\xe5", b"\x48\x31\xc0", b"\x48\x31\xc9", b"\x48\x8d\x0d"))
    if has_rexw:
        arch_votes["x64"] += 3
        pos = view.find(b"\x0f\x05")
        if pos >= 0 and not any(h["technique"] == "direct_syscall_x64" for h in hits):
            hits.append(
                {
                    "technique": "syscall_x64",
                    "arch": "x64",
                    "offset": pos,
                    "offset_hex": hex(pos),
                    "bytes_hex": "0f05",
                    "description": "x64 syscall instruction in REX.W code region",
                }
            )
            arch_votes["x64"] += 3

    # 5) ARM64 4-byte aligned `svc #0` (`01 00 00 D4`), `ret` (`C0 03 5F D6`), `nop` sled (`1F 20 03 D5`)
    if n >= 8:
        arm64_svc_hits = 0
        arm64_ret_hits = 0
        arm64_nop_run = 0
        arm64_nop_start = -1
        for off in range(0, min(n - 3, 65536), 4):
            ins = view[off : off + 4]
            if ins == b"\x01\x00\x00\xd4":
                arm64_svc_hits += 1
                if arm64_svc_hits <= 3 and len(hits) < _MAX_TECHNIQUE_HITS:
                    hits.append(
                        {
                            "technique": "arm64_svc",
                            "arch": "arm64",
                            "offset": off,
                            "offset_hex": hex(off),
                            "bytes_hex": ins.hex(),
                            "description": "ARM64 svc #0 supervisor call",
                        }
                    )
            elif ins == b"\xc0\x03\x5f\xd6":
                arm64_ret_hits += 1
            if ins == b"\x1f\x20\x03\xd5":
                if arm64_nop_run == 0:
                    arm64_nop_start = off
                arm64_nop_run += 1
            else:
                if arm64_nop_run >= 4 and len(hits) < _MAX_TECHNIQUE_HITS:
                    hits.append(
                        {
                            "technique": "nop_sled_arm64",
                            "arch": "arm64",
                            "offset": arm64_nop_start,
                            "offset_hex": hex(arm64_nop_start),
                            "bytes_hex": "1f2003d5",
                            "description": f"ARM64 NOP sled ({arm64_nop_run} instructions / {arm64_nop_run * 4} bytes)",
                        }
                    )
                    arch_votes["arm64"] += 4
                arm64_nop_run = 0
        if arm64_svc_hits:
            arch_votes["arm64"] += 4 * min(arm64_svc_hits, 3)
        if arm64_ret_hits:
            arch_votes["arm64"] += 2 * min(arm64_ret_hits, 2)

    # 6) x86/x64 NOP sled (`\x90` * 8+)
    nop_pos = view.find(b"\x90" * 8)
    if nop_pos >= 0 and len(hits) < _MAX_TECHNIQUE_HITS:
        end = nop_pos + 8
        while end < n and view[end] == 0x90:
            end += 1
        hits.append(
            {
                "technique": "nop_sled",
                "arch": "x86/x64",
                "offset": nop_pos,
                "offset_hex": hex(nop_pos),
                "bytes_hex": "90" * min(8, end - nop_pos),
                "description": f"x86/x64 NOP sled ({end - nop_pos} bytes)",
            }
        )
        arch_votes["x86"] += 1
        arch_votes["x64"] += 1

    return hits, arch_votes


def _scan_winapi_hashes(view: bytes) -> list[dict[str, Any]]:
    """Resolve 32-bit WinAPI hashes embedded in immediate instructions or contiguous hash tables."""
    n = len(view)
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    def _record(val: int, off: int, ctx: str) -> None:
        if len(found) >= _MAX_RESOLVED_APIS:
            return
        hit = _WINAPI_HASH_TABLE.get(val)
        if hit is None:
            return
        alg, dll, api = hit
        key = (alg, api, off)
        if key in seen:
            return
        seen.add(key)
        found.append(
            {
                "api": api,
                "dll": dll,
                "algorithm": alg,
                "hash_hex": f"0x{val:08x}",
                "offset": off,
                "offset_hex": hex(off),
                "context": ctx,
            }
        )

    # 1) Instruction immediate 32-bit scans (O(N) single pass)
    i = 0
    limit = min(n, 512 * 1024)
    while i + 5 <= limit and len(found) < _MAX_RESOLVED_APIS:
        b0 = view[i]
        # `push imm32` (68 <imm32>)
        if b0 == 0x68:
            val = struct.unpack_from("<I", view, i + 1)[0]
            if val in _WINAPI_HASH_TABLE:
                _record(val, i, "push imm32")
                i += 5
                continue
        # `mov r32, imm32` (B8..BF <imm32>)
        elif 0xB8 <= b0 <= 0xBF:
            val = struct.unpack_from("<I", view, i + 1)[0]
            if val in _WINAPI_HASH_TABLE:
                _record(val, i, "mov reg32, imm32")
                i += 5
                continue
        # `mov r8d..r15d, imm32` (41 B8..BF <imm32>, including Metasploit `41 BA <hash>`)
        elif b0 == 0x41 and i + 6 <= limit and 0xB8 <= view[i + 1] <= 0xBF:
            val = struct.unpack_from("<I", view, i + 2)[0]
            if val in _WINAPI_HASH_TABLE:
                reg_num = 8 + (view[i + 1] - 0xB8)
                _record(val, i, f"mov r{reg_num}d, imm32")
                i += 6
                continue
        # `cmp eax, imm32` (3D <imm32>)
        elif b0 == 0x3D:
            val = struct.unpack_from("<I", view, i + 1)[0]
            if val in _WINAPI_HASH_TABLE:
                _record(val, i, "cmp eax, imm32")
                i += 5
                continue
        # `cmp reg32, imm32` (81 F8..FF <imm32>)
        elif b0 == 0x81 and i + 6 <= limit and 0xF8 <= view[i + 1] <= 0xFF:
            val = struct.unpack_from("<I", view, i + 2)[0]
            if val in _WINAPI_HASH_TABLE:
                _record(val, i, "cmp reg32, imm32")
                i += 6
                continue
        i += 1

    # 2) Contiguous 4-byte hash array tables (require >= 2 adjacent dwords matching the SAME algorithm)
    scan_end = min(n - 7, 131_072)
    off = 0
    while off <= scan_end and len(found) < _MAX_RESOLVED_APIS:
        v0 = struct.unpack_from("<I", view, off)[0]
        h0 = _WINAPI_HASH_TABLE.get(v0)
        if h0 is not None:
            v1 = struct.unpack_from("<I", view, off + 4)[0]
            h1 = _WINAPI_HASH_TABLE.get(v1)
            if h1 is not None and h1[0] == h0[0] and h1[2] != h0[2]:
                run_off = off
                while run_off + 4 <= min(n, 131_072) and len(found) < _MAX_RESOLVED_APIS:
                    vk = struct.unpack_from("<I", view, run_off)[0]
                    hk = _WINAPI_HASH_TABLE.get(vk)
                    if hk is None or hk[0] != h0[0]:
                        break
                    _record(vk, run_off, "hash_table_dword")
                    run_off += 4
                off = run_off
                continue
        off += 1

    # Deduplicate by (api, algorithm) keeping earliest offset
    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for item in found:
        dk = (item["api"], item["algorithm"])
        if dk not in dedup or item["offset"] < dedup[dk]["offset"]:
            dedup[dk] = item
    return sorted(dedup.values(), key=lambda x: (x["offset"], x["api"]))


def _scan_decoder_stubs(view: bytes) -> tuple[list[dict[str, Any]], list[bytes]]:
    """Detect x86/x64 XOR/ADD/SUB single-byte & dword decoder loops and decode trailing payload."""
    n = len(view)
    stubs: list[dict[str, Any]] = []
    decoded_tails: list[bytes] = []
    limit = min(n, 4096)

    i = 0
    while i + 4 <= limit and len(stubs) < 8:
        op = ""
        key_val = 0
        inst_len = 0
        b0 = view[i]
        b1 = view[i + 1]

        # `80 /6 ib`: xor byte ptr [reg], imm8 (ModRM 30..37) or [reg+disp8], imm8 (70..77)
        if b0 == 0x80:
            if 0x30 <= b1 <= 0x37 and b1 != 0x34 and b1 != 0x35:
                op, key_val, inst_len = "xor", view[i + 2], 3
            elif 0x70 <= b1 <= 0x77 and b1 != 0x74 and i + 4 <= limit:
                op, key_val, inst_len = "xor", view[i + 3], 4
            elif 0x00 <= b1 <= 0x07 and b1 != 0x04 and b1 != 0x05:
                op, key_val, inst_len = "add", view[i + 2], 3
            elif 0x28 <= b1 <= 0x2F and b1 != 0x2C and b1 != 0x2D:
                op, key_val, inst_len = "sub", view[i + 2], 3
        elif b0 == 0x81 and i + 6 <= limit and 0x30 <= b1 <= 0x37 and b1 != 0x34 and b1 != 0x35:
            op = "xor32"
            key_val = struct.unpack_from("<I", view, i + 2)[0]
            inst_len = 6

        if op and key_val != 0:
            # Look ahead <= 20 bytes for a backward loop instruction (`E2 neg` loop, `75 neg` jnz, `EB neg` jmp)
            loop_end = -1
            loop_kind = ""
            for j in range(i + inst_len, min(n - 1, i + inst_len + 20)):
                lb = view[j]
                if lb in (0xE2, 0x75, 0xEB):
                    rel8 = struct.unpack_from("<b", view, j + 1)[0]
                    target = j + 2 + rel8
                    if target <= i and (j + 2 - target) <= 32:
                        loop_end = j + 2
                        loop_kind = {0xE2: "loop", 0x75: "jnz", 0xEB: "jmp"}[lb]
                        break
            if loop_end > 0:
                key_hex = f"0x{key_val:08x}" if op == "xor32" else f"0x{key_val:02x}"
                stubs.append(
                    {
                        "operation": op,
                        "key": key_hex,
                        "offset": i,
                        "offset_hex": hex(i),
                        "loop_end_offset": loop_end,
                        "loop_end_hex": hex(loop_end),
                        "loop_instruction": loop_kind,
                    }
                )
                # Decode trailing bytes after the stub for string/config extraction (bounded to 64 KiB)
                tail = view[loop_end : min(n, loop_end + 65536)]
                if len(tail) >= 8:
                    if op == "xor":
                        decoded_tails.append(bytes(b ^ key_val for b in tail))
                    elif op == "add":
                        decoded_tails.append(bytes((b + key_val) & 0xFF for b in tail))
                    elif op == "sub":
                        decoded_tails.append(bytes((b - key_val) & 0xFF for b in tail))
                i = loop_end
                continue
        i += 1

    return stubs, decoded_tails


def is_shellcode_bytes(data: bytes) -> bool:
    """Return True when raw bytes look like position-independent shellcode (not a formatted container or plain text)."""
    if len(data) < 16 or _has_known_container_magic(data) or _looks_like_plain_text(data):
        return False
    view = data[: min(len(data), 131_072)]
    hits, _votes = _scan_getpc_and_syscalls(view)
    techs = {h["technique"] for h in hits}
    strong_techs = {
        "peb_walk_x64",
        "peb_walk_x86",
        "getpc_call_pop",
        "getpc_jmp_call_pop",
        "getpc_fpu",
        "direct_syscall_x64",
        "egghunter",
        "heavens_gate",
    }
    if techs & strong_techs:
        return True
    stubs, _ = _scan_decoder_stubs(view)
    if stubs:
        return True
    apis = _scan_winapi_hashes(view)
    if len(apis) >= 2:
        return True
    return len(techs) >= 2


def inspect_shellcode_bytes(
    data: bytes | bytearray | memoryview,
    *,
    name: str = "",
    arch: str = "auto",
) -> dict[str, Any]:
    """Statically analyze raw shellcode / PIC bytes without execution or emulation."""
    raw = bytes(data) if not isinstance(data, bytes) else data
    size = len(raw)
    sha256 = hashlib.sha256(raw).hexdigest()
    view = raw[:_MAX_SCAN_WINDOW]
    entropy = _shannon_entropy(view[:65536])

    unknowns: list[dict[str, str]] = []
    if size > _MAX_SCAN_WINDOW:
        unknowns.append(
            {
                "scope": "shellcode_window_truncated",
                "detail": f"Input size {size} bytes exceeds {_MAX_SCAN_WINDOW} byte static scan cap; only leading 2 MiB analyzed.",
            }
        )

    tech_hits, arch_votes = _scan_getpc_and_syscalls(view)
    resolved_apis = _scan_winapi_hashes(view)
    decoder_stubs, decoded_tails = _scan_decoder_stubs(view)

    # Also resolve WinAPI hashes inside stub-decoded tails!
    if decoded_tails:
        for tail_dec in decoded_tails[:2]:
            for api_hit in _scan_winapi_hashes(tail_dec):
                api_hit["context"] = f"decoded_tail:{api_hit['context']}"
                if not any(a["api"] == api_hit["api"] and a["algorithm"] == api_hit["algorithm"] for a in resolved_apis):
                    resolved_apis.append(api_hit)
            tail_hits, tail_votes = _scan_getpc_and_syscalls(tail_dec)
            for th in tail_hits:
                th["description"] = f"[after decoder stub] {th['description']}"
                if len(tech_hits) < _MAX_TECHNIQUE_HITS:
                    tech_hits.append(th)
            for k, v in tail_votes.items():
                arch_votes[k] = arch_votes.get(k, 0) + v

    # Run FLOSS-lite obfuscated/stack/config extraction on shellcode (+ decoded tail if present)
    str_res = extract_obfuscated_strings_bytes(view, filename=name or "shellcode.bin", max_strings=100)
    stack_strings = [str(it["value"]) for it in (str_res.get("stack_strings") or []) if it.get("value")]
    obfuscated_strings = [
        {
            "value": str(it["value"]),
            "method": str(it.get("method") or ""),
            "key": str(it.get("key") or ""),
            "offset_hex": str(it.get("offset_hex") or ""),
        }
        for it in (str_res.get("obfuscated_strings") or [])[:40]
        if it.get("value")
    ]
    recovered_configs = list(str_res.get("recovered_configs") or [])
    seen_cfg_sigs: set[str] = {
        json.dumps({"format": c.get("format"), "fields": c.get("fields")}, sort_keys=True, ensure_ascii=False)
        for c in recovered_configs
        if isinstance(c, dict)
    }
    urls: list[str] = [str(it["value"]) for it in ((str_res.get("extracted_iocs") or {}).get("urls") or []) if it.get("value")]
    ips: list[str] = [str(it["value"]) for it in ((str_res.get("extracted_iocs") or {}).get("ipv4s") or []) if it.get("value")]
    reg_keys: list[str] = [
        str(it["value"]) for it in ((str_res.get("extracted_iocs") or {}).get("registry_paths") or []) if it.get("value")
    ]

    # Merge strings/IOCs from stub-decoded payload tails
    for tail_dec in decoded_tails[:2]:
        t_str = extract_obfuscated_strings_bytes(
            tail_dec,
            filename="decoded_tail.bin",
            max_strings=60,
            enable_xor=False,
            enable_add=False,
            enable_rol=False,
        )
        for u_it in (t_str.get("extracted_iocs") or {}).get("urls") or []:
            uval = str(u_it.get("value") or "")
            if uval and uval not in urls:
                urls.append(uval)
        for ip_it in (t_str.get("extracted_iocs") or {}).get("ipv4s") or []:
            ival = str(ip_it.get("value") or "")
            if ival and ival not in ips:
                ips.append(ival)
        for rk_it in (t_str.get("extracted_iocs") or {}).get("registry_paths") or []:
            rval = str(rk_it.get("value") or "")
            if rval and rval not in reg_keys:
                reg_keys.append(rval)
        for cfg in t_str.get("recovered_configs") or []:
            if not isinstance(cfg, dict):
                continue
            sig = json.dumps({"format": cfg.get("format"), "fields": cfg.get("fields")}, sort_keys=True, ensure_ascii=False)
            if sig not in seen_cfg_sigs:
                seen_cfg_sigs.add(sig)
                cfg_copy = dict(cfg)
                if str(cfg_copy.get("method") or "").startswith("static_") and decoder_stubs:
                    cfg_copy["method"] = f"decoder_stub:{decoder_stubs[0].get('operation', 'xor')}"
                    cfg_copy["key"] = str(decoder_stubs[0].get("key") or "")
                recovered_configs.append(cfg_copy)
        for st_it in (t_str.get("static_strings") or [])[:20]:
            sval = str(st_it.get("value") or "")
            if sval and st_it.get("score", 0) >= 3 and not any(o["value"] == sval for o in obfuscated_strings):
                obfuscated_strings.append(
                    {
                        "value": sval,
                        "method": "decoder_stub",
                        "key": decoder_stubs[0]["key"] if decoder_stubs else "",
                        "offset_hex": str(st_it.get("offset_hex") or ""),
                    }
                )

    techniques: list[str] = list(dict.fromkeys(str(h["technique"]) for h in tech_hits))
    if resolved_apis:
        techniques.append("winapi_hash_resolution")
    if decoder_stubs:
        for st in decoder_stubs:
            tag = f"{st['operation']}_decoder_stub"
            if tag not in techniques:
                techniques.append(tag)
    if stack_strings:
        techniques.append("stack_strings")
    techniques = sorted(set(techniques))

    # Architecture resolution
    req_arch = (arch or "auto").strip().lower()
    if req_arch in {"x86", "x64", "arm64"}:
        inferred_arch = req_arch
    else:
        if any(a.get("context", "").startswith("mov r") for a in resolved_apis):
            arch_votes["x64"] += 4
        if any(it.get("arch") in {"rbp64", "rsp64"} for it in (str_res.get("stack_strings") or [])):
            arch_votes["x64"] += 3
        best_arch, best_score = max(arch_votes.items(), key=lambda kv: kv[1])
        if best_score == 0:
            inferred_arch = "unknown"
        elif arch_votes["x64"] == arch_votes["x86"] and arch_votes["x64"] > arch_votes["arm64"]:
            inferred_arch = "x86/x64"
        else:
            inferred_arch = best_arch

    is_container = _has_known_container_magic(raw)
    signal_score = (
        len(tech_hits) * 2
        + len(resolved_apis) * 2
        + len(decoder_stubs) * 3
        + (2 if stack_strings else 0)
        + (1 if obfuscated_strings else 0)
    )
    is_sc = (not is_container) and (not _looks_like_plain_text(raw)) and signal_score >= 2
    confidence = "high" if signal_score >= 5 else ("medium" if signal_score >= 2 else "low")

    high_risk_techs = {
        "peb_walk_x64",
        "peb_walk_x86",
        "direct_syscall_x64",
        "winapi_hash_resolution",
        "xor_decoder_stub",
        "heavens_gate",
        "egghunter",
    }
    if (set(techniques) & high_risk_techs) or len(resolved_apis) >= 2:
        risk_level = "high"
    elif techniques or urls or stack_strings:
        risk_level = "medium"
    else:
        risk_level = "low"

    if is_container:
        unknowns.append(
            {
                "scope": "shellcode_container_input",
                "detail": "Input starts with a standard container header (PE/ELF/Mach-O/etc.); use the format adapter or carve raw shellcode first.",
            }
        )
    unknowns.append(
        {
            "scope": "shellcode_emulation",
            "detail": (
                "Pure-static shellcode inspection resolves known PIC patterns, decoder stubs, and built-in WinAPI hashes "
                "(ROR13/DJB2/CRC32/FNV-1a); polymorphic/multi-stage encryption or custom hash seeds require emulation (Unicorn/Speakeasy) or debugging."
            ),
        }
    )

    api_names = sorted({str(a["api"]) for a in resolved_apis})
    hash_algorithms = sorted({str(a["algorithm"]) for a in resolved_apis})

    fp_blob = json.dumps(
        {
            "sha256": sha256,
            "arch": inferred_arch,
            "techniques": techniques,
            "apis": api_names[:30],
            "urls": urls[:20],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8", errors="replace")
    evidence_id = f"ev_sc_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": "reverselab-shellcode-v1",
        "evidence_id": evidence_id,
        "name": name or "shellcode.bin",
        "format": "shellcode_raw",
        "is_shellcode": is_sc,
        "arch": inferred_arch,
        "confidence": confidence,
        "risk_level": risk_level,
        "file_size": size,
        "sha256": sha256,
        "overall_entropy": entropy,
        "techniques": techniques,
        "technique_hits": tech_hits,
        "resolved_apis": resolved_apis,
        "resolved_api_names": api_names,
        "hash_algorithms": hash_algorithms,
        "decoder_stubs": decoder_stubs,
        "stack_strings": stack_strings[:40],
        "obfuscated_strings": obfuscated_strings,
        "recovered_configs": recovered_configs,
        "urls": sorted(set(urls)),
        "ips": sorted(set(ips)),
        "registry_keys": sorted(set(reg_keys)),
        "unknowns": unknowns,
    }


def inspect_shellcode(path: str | Path, *, arch: str = "auto") -> dict[str, Any]:
    """Read a raw shellcode file safely and run zero-dependency PIC static analysis."""
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"shellcode file not found: {p}")
    size = p.stat().st_size
    if size > _MAX_SHELLCODE_FILE_BYTES:
        raise ValueError(f"shellcode file exceeds {_MAX_SHELLCODE_FILE_BYTES} byte cap ({size} bytes): {p.name}")
    data = p.read_bytes()
    res = inspect_shellcode_bytes(data, name=p.name, arch=arch)
    res["path"] = str(p)
    return res


__all__ = [
    "compute_winapi_hash",
    "inspect_shellcode",
    "inspect_shellcode_bytes",
    "is_shellcode_bytes",
]
