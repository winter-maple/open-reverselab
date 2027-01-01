"""Zero-dependency pure-Python static analyzer & bounded deobfuscator for script stagers.

Supports five high-frequency script/stager families strictly statically (never invokes
`eval`, `exec`, or any external interpreter/subprocess):
  - PowerShell (`.ps1`, `.psm1`, `.psd1`): `-EncodedCommand` UTF-16LE Base64,
    `FromBase64String`, bounded GZip/Deflate decompression, backtick stripping,
    literal string concatenation, `-f` format operator expansion, `[char[]]`/`[byte[]]`
    reconstruction, single-byte `-bxor` decoding, AMSI/ETW bypass & injection detection
  - Windows Batch (`.bat`, `.cmd`): caret `^` escape stripping, static `set` variable
    tracking, and bounded `%var:~start,len%` substring slicing evaluation
  - VBScript / HTA (`.vbs`, `.wsf`, `.hta`): `<hta:application>` metadata & `<script>`
    block extraction, `Chr()`/`ChrW()` chain decoding, `StrReverse()` evaluation, COM
    object & execution sink recovery
  - JScript / JS stagers (`.js`): `String.fromCharCode()`, `\\xHH`/`\\uHHHH` escape
    decoding, literal concatenation, `ActiveXObject` & Base64 payload extraction
  - Shell scripts (`.sh`, `.bash`): `base64 -d` payload extraction, pipe-to-shell
    download cradles, `/dev/tcp/` reverse shells & persistence indicators
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from .._binary import (
    FIRMWARE_HEAD_MAGICS,
    JAVA_CLASS_MAGIC,
    MACHO_MAGICS,
    OLE2_MAGIC,
    PCAP_MAGICS,
    PDF_MAGIC,
    WASM_MAGIC,
    is_java_class_magic,
    is_lnk_magic,
    sha256_bytes,
    shannon_entropy,
)

_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_DEOBF_TEXT_CHARS = 512_000
_MAX_DECODE_DEPTH = 4
_MAX_DECODED_LAYERS = 24
_MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024
_MAX_ITEMS = 80
_MAX_LAYER_PREVIEW = 400
_MAX_DEOBF_PREVIEW = 2000

SCRIPT_EXTENSIONS: tuple[str, ...] = (
    ".ps1",
    ".psm1",
    ".psd1",
    ".bat",
    ".cmd",
    ".vbs",
    ".wsf",
    ".hta",
    ".js",
    ".sh",
    ".bash",
)

_EXT_TO_LANG: dict[str, str] = {
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".vbs": "vbscript",
    ".wsf": "vbscript",
    ".hta": "hta",
    ".js": "jscript",
    ".sh": "shell",
    ".bash": "shell",
}

_NON_SCRIPT_TEXT_EXTS: frozenset[str] = frozenset(
    {
        ".json",
        ".jsonl",
        ".ndjson",
        ".xml",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".md",
        ".rst",
        ".txt",
        ".csv",
        ".tsv",
        ".log",
        ".py",
        ".pyi",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".cs",
        ".rb",
        ".php",
        ".sql",
        ".html",
        ".htm",
        ".css",
        ".svg",
        ".yara",
        ".yar",
        ".gdb",
    }
)

_BINARY_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"dex\n",
    b"dey\n",
    OLE2_MAGIC,
    PDF_MAGIC,
    WASM_MAGIC,
    *MACHO_MAGICS,
    *PCAP_MAGICS,
    *FIRMWARE_HEAD_MAGICS,
)

# ── Indicator & behavior regexes ─────────────────────────────────────

_URL_RE = re.compile(
    r"(?:https?|wss?|ftp|smb|ms-msdt)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}"
    r"|ms-msdt:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_UNC_RE = re.compile(r"\\\\[A-Za-z0-9._-]{2,64}\\[A-Za-z0-9._$\\-]{1,128}")
_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|"
    r"HKLM|HKCU|HKCR|HKU|HKCC):?\\[A-Za-z0-9._\\/{} \t-]{2,180}",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(
    r"(?:\b[A-Za-z]:\\|%(?:APPDATA|LOCALAPPDATA|PROGRAMDATA|TEMP|TMP|USERPROFILE|PUBLIC|SYSTEMROOT|WINDIR)%\\|"
    r"\$env:(?:APPDATA|LOCALAPPDATA|PROGRAMDATA|TEMP|TMP|USERPROFILE|PUBLIC|SYSTEMROOT|WINDIR)\\)"
    r"[A-Za-z0-9._\\-]{1,180}",
    re.IGNORECASE,
)
_UNIX_PATH_RE = re.compile(r"(?<!:/)(?:/(?:tmp|var/tmp|dev/shm|etc/systemd|etc/cron|usr/local/bin)/[A-Za-z0-9._/-]{1,120})")

_LOLBIN_RE = re.compile(
    r"\b(powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|"
    r"msiexec|forfiles|conhost|curl|wget|schtasks|odbcconf|installutil|msbuild|regasm|"
    r"regsvcs|pcalua|bash|sh|nc|ncat|python3?)(?:\.exe)?\b",
    re.IGNORECASE,
)

_COM_OBJ_RE = re.compile(
    r"""(?:CreateObject|ActiveXObject|New-Object\s+-ComObject)\s*\(?\s*["']([A-Za-z0-9._-]{3,80})["']""",
    re.IGNORECASE,
)

_BEHAVIOR_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "download_cradle",
        "Remote payload download cradle detected",
        re.compile(
            r"\b(?:DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|"
            r"Start-BitsTransfer|URLDownloadToFile|MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|"
            r"ServerXMLHTTP|Net\.WebClient|System\.Net\.Http)\b"
            r"|certutil(?:\.exe)?[^\r\n]{0,80}-urlcache"
            r"|(?:curl|wget)[^\r\n]{0,160}\|\s*(?:ba)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dynamic_execution",
        "Dynamic code/script evaluation or reflective assembly loading detected",
        re.compile(
            r"\b(?:Invoke-Expression|IEX|ExecuteGlobal|Eval|Invoke-Command|Add-Type)\b"
            r"|Reflection\.Assembly\]?::Load"
            r"|\bExecute\s*\("
            r"|\bFunction\s*\([^)]{0,120}\)\s*\("
            r"|\b(?:WScript\.Shell|Shell\.Application)\b[^\r\n]{0,120}\.(?:Run|Exec|ShellExecute)",
            re.IGNORECASE,
        ),
    ),
    (
        "amsi_etw_bypass",
        "AMSI or ETW telemetry bypass markers detected",
        re.compile(
            r"\b(?:AmsiUtils|amsiInitFailed|AmsiScanBuffer|AmsiContext|EtwEventWrite|NtTraceEvent)\b"
            r"|amsi\.dll",
            re.IGNORECASE,
        ),
    ),
    (
        "memory_injection",
        "In-memory shellcode allocation/injection API markers detected",
        re.compile(
            r"\b(?:VirtualAlloc|VirtualAllocEx|VirtualProtect|VirtualProtectEx|CreateThread|"
            r"CreateRemoteThread|WriteProcessMemory|RtlMoveMemory|NtAllocateVirtualMemory|"
            r"GetDelegateForFunctionPointer|Marshal\]?::Copy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "persistence",
        "Host persistence mechanism markers detected",
        re.compile(
            r"CurrentVersion\\Run(?:Once)?\b"
            r"|\b(?:schtasks|New-ScheduledTask|Register-ScheduledTask|__EventFilter|CommandLineEventConsumer|"
            r"crontab|systemctl)\b"
            r"|\\Start Menu\\Programs\\Startup\b"
            r"|/etc/systemd/system/"
            r"|~/\.bashrc\b",
            re.IGNORECASE,
        ),
    ),
    (
        "evasion_window_policy",
        "Hidden execution or execution-policy bypass flags detected",
        re.compile(
            r"(?:^|\s)-(?:w|win|windowstyle)\s+(?:hidden|1)\b"
            r"|(?:^|\s)-(?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)\b"
            r"|ShowInTaskbar\s*=\s*['\"]?no['\"]?"
            r"|WindowState\s*=\s*['\"]?minimize['\"]?"
            r"|\bSW_HIDE\b",
            re.IGNORECASE,
        ),
    ),
    (
        "recon_credential",
        "Host reconnaissance or credential access markers detected",
        re.compile(
            r"\b(?:whoami|systeminfo|nltest|mimikatz|sekurlsa|lsass|Get-Credential|ConvertTo-SecureString)\b"
            r"|/etc/shadow\b",
            re.IGNORECASE,
        ),
    ),
    (
        "reverse_shell",
        "Reverse shell / raw socket command channel markers detected",
        re.compile(
            r"/dev/tcp/[A-Za-z0-9._-]+/\d+"
            r"|\bNet\.Sockets\.TCPClient\b"
            r"|\bnc(?:at)?\b[^\r\n]{0,60}\s-e\s"
            r"|\bmkfifo\b[^\r\n]{0,80}\b(?:ba)?sh\b",
            re.IGNORECASE,
        ),
    ),
)

# ── Deobfuscation regexes ────────────────────────────────────────────

_BATCH_SET_RE = re.compile(
    r"""^\s*@?set\s+(?:"([A-Za-z_][A-Za-z0-9_]{0,63})=([^"\r\n]{0,4096})"|([A-Za-z_][A-Za-z0-9_]{0,63})=([^\r\n]{0,4096}))""",
    re.IGNORECASE,
)
_BATCH_SLICE_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]{0,63}):~(-?\d+)(?:,(-?\d+))?%")
_BATCH_VAR_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]{0,63})%")

_PS_CONCAT_SINGLE_RE = re.compile(r"'([^'\r\n]{0,4096})'\s*\+\s*'([^'\r\n]{0,4096})'")
_PS_CONCAT_DOUBLE_RE = re.compile(r'"([^"\r\n]{0,4096})"\s*\+\s*"([^"\r\n]{0,4096})"')
_PS_FORMAT_RE = re.compile(
    r"""\(\s*(["'])([^"'\r\n]{1,240})\1\s*-f\s*((?:['"][^'"\r\n]{0,160}['"]\s*,\s*){0,24}['"][^'"\r\n]{0,160}['"])\s*\)""",
    re.IGNORECASE,
)
_PS_FMT_ARG_RE = re.compile(r"""(['"])([^"'\r\n]{0,160})\1""")
_PS_CHAR_ARRAY_RE = re.compile(
    r"""(?:\[(?:char|byte)\[\]\]\s*)?@?\(\s*((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){3,1024}(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))\s*\)(?:\s*-bxor\s*(0x[0-9a-fA-F]{1,2}|\d{1,3}))?""",
    re.IGNORECASE,
)
_PS_CHAR_CAST_CHAIN_RE = re.compile(
    r"""(?:\[char\]\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*\+\s*){3,256}\[char\]\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})""",
    re.IGNORECASE,
)
_PS_SINGLE_CHAR_RE = re.compile(r"\[char\]\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})", re.IGNORECASE)

_VBS_CHR_CHAIN_RE = re.compile(
    r"""(?:ChrW?\(\s*\d{1,5}(?:\s*[+-]\s*\d{1,5})?\s*\)\s*[&+]\s*){3,256}ChrW?\(\s*\d{1,5}(?:\s*[+-]\s*\d{1,5})?\s*\)""",
    re.IGNORECASE,
)
_VBS_CHR_CALL_RE = re.compile(r"ChrW?\(\s*(\d{1,5})(?:\s*([+-])\s*(\d{1,5}))?\s*\)", re.IGNORECASE)
_VBS_STRREVERSE_RE = re.compile(r'StrReverse\(\s*"([^"\r\n]{3,400})"\s*\)', re.IGNORECASE)
_HTA_APP_TAG_RE = re.compile(r"<hta:application\b([^>]{0,2000})>", re.IGNORECASE | re.DOTALL)
_HTA_ATTR_RE = re.compile(r"""([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_SCRIPT_OPEN_RE = re.compile(r"<script\b([^>]{0,512})>", re.IGNORECASE)

_JS_FROMCHARCODE_RE = re.compile(
    r"""String\.fromCharCode\(\s*((?:(?:0x[0-9a-fA-F]{1,4}|\d{1,5})\s*,\s*){3,1024}(?:0x[0-9a-fA-F]{1,4}|\d{1,5}))\s*\)""",
    re.IGNORECASE,
)
_JS_ESCAPE_SEQ_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){3,512}")

# Multi-layer payload extraction regexes (ReDoS-hardened: disjoint whitespace vs payload classes)
_PS_ENC_CMD_RE = re.compile(
    r"""(?:^|[\s"'&|;])-(?:e|ec|en|enc|encodedcommand)\s+["']?([A-Za-z0-9+/=]{16,65536})["']?""",
    re.IGNORECASE,
)
_FROM_B64_RE = re.compile(
    r"""(?:FromBase64String|atob)\s*\(\s*["']([A-Za-z0-9+/=][A-Za-z0-9+/=\s]{14,131070}[A-Za-z0-9+/=])["']\s*\)(?:[^\r\n]{0,80}-bxor\s*(0x[0-9a-fA-F]{1,2}|\d{1,3}))?""",
    re.IGNORECASE,
)
_SHELL_B64_RE = re.compile(
    r"""(?:echo|printf)\s+(?:-n\s+)?(?:["']([A-Za-z0-9+/=][A-Za-z0-9+/=\s]{14,65534}[A-Za-z0-9+/=])["']|([A-Za-z0-9+/=]{16,65536}))\s*\|\s*base64\s+(?:-d|--decode)""",
    re.IGNORECASE,
)
_HEX_PAYLOAD_RE = re.compile(
    r"""(?:fromhex|FromHexString|decodehex|xxd\s+-r)[^\r\n]{0,40}["']([0-9a-fA-F]{24,65536})["']""",
    re.IGNORECASE,
)
_STANDALONE_B64_RE = re.compile(r"""["']([A-Za-z0-9+/]{48,65536}={0,2})["']""")
_XOR_HINT_RE = re.compile(r"-bxor\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})", re.IGNORECASE)

_REDACT_HEADER_RE = re.compile(
    r"""(Authorization\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)[^\s"'`]{6,}""",
    re.IGNORECASE,
)
_REDACT_URL_CRED_RE = re.compile(
    r"((?:https?|wss?|ftp|smb)://)[^\s/@\"'<>`]+@",
    re.IGNORECASE,
)
_REDACT_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|api_key|apikey|access_token|secret|password|passwd|auth)=)[^&\s\"'`<>]+",
    re.IGNORECASE,
)


def _strip_surrogates(text: str) -> str:
    """Replace any lone UTF-16 surrogate code points (U+D800..U+DFFF) so UTF-8 encoding never fails."""
    if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return text
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def _is_valid_decoded_codepoint(val: int) -> bool:
    return 9 <= val <= 0xFFFF and not (0xD800 <= val <= 0xDFFF)


def _looks_like_utf16le_bytes(data: bytes) -> bool:
    sample = data[:4096]
    even_len = len(sample) & ~1
    if even_len < 8:
        return False
    half = even_len // 2
    odd_nulls = sum(1 for i in range(1, even_len, 2) if sample[i] == 0)
    even_printable = sum(
        1 for i in range(0, even_len, 2) if sample[i] in (9, 10, 13) or 32 <= sample[i] <= 126
    )
    return odd_nulls >= half * 0.75 and even_printable >= half * 0.75


def _decode_text_bytes(data: bytes) -> tuple[str, str, bool]:
    """Decode script bytes safely; returns (text, encoding, looks_textual)."""
    if not data:
        return "", "utf-8", False
    if data.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
        text = data.decode("utf-8-sig", errors="replace")
    elif data.startswith(b"\xff\xfe\x00\x00"):
        encoding = "utf-32-le"
        text = data.decode("utf-32", errors="replace")
    elif data.startswith(b"\x00\x00\xfe\xff"):
        encoding = "utf-32-be"
        text = data.decode("utf-32", errors="replace")
    elif data.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
        text = data.decode("utf-16", errors="replace")
    elif data.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
        text = data.decode("utf-16", errors="replace")
    elif _looks_like_utf16le_bytes(data):
        encoding = "utf-16-le"
        even_end = len(data) & ~1
        text = data[:even_end].decode("utf-16-le", errors="replace")
    else:
        encoding = "utf-8"
        text = data.decode("utf-8", errors="replace")

    text = _strip_surrogates(text)
    probe = text[:8192]
    if not probe:
        return text, encoding, False
    bad = sum(
        1
        for ch in probe
        if (ord(ch) < 32 and ch not in "\t\r\n\x0c") or ch == "\ufffd"
    )
    looks_textual = (bad / len(probe)) <= 0.12
    return text, encoding, looks_textual


def _is_pe_binary_header(data: bytes) -> bool:
    if len(data) < 64 or not data.startswith(b"MZ"):
        return False
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if 0x40 <= pe_off <= len(data) - 4 and data[pe_off : pe_off + 4] == b"PE\x00\x00":
        return True
    # Also reject binary MZ stubs (DOS/corrupt PE) that are clearly non-textual
    _txt, _enc, looks_txt = _decode_text_bytes(data[:1024])
    return not looks_txt


def _is_known_binary_magic(data: bytes) -> bool:
    if not data:
        return False
    if _is_pe_binary_header(data):
        return True
    if is_lnk_magic(data) or is_java_class_magic(data):
        return True
    if data[:4] == JAVA_CLASS_MAGIC:
        return True
    return any(data.startswith(prefix) for prefix in _BINARY_PREFIXES)


def detect_script_language(data: bytes, name: str = "", *, strict_auto: bool = False) -> str:
    """Identify script stager language from extension and/or content markers.

    When `strict_auto=True` (used by plugin auto-detection), known non-script text
    extensions (`.json`, `.py`, `.md`, `.txt`, etc.) are not hijacked, and content
    detection requires unambiguous shebang or stager signatures.
    """
    if not data or _is_known_binary_magic(data):
        return ""
    ext = Path(name).suffix.lower() if name else ""
    text, _enc, looks_textual = _decode_text_bytes(data[:65536])
    if not looks_textual:
        return ""

    if ext in _EXT_TO_LANG:
        return _EXT_TO_LANG[ext]
    if strict_auto and ext in _NON_SCRIPT_TEXT_EXTS:
        return ""

    head = text.lstrip()
    low = head.lower()
    first_line = head.splitlines()[0].strip().lower() if head else ""

    if first_line.startswith("#!") and any(tok in first_line for tok in ("/sh", "/bash", " bash", " sh")):
        return "shell"
    if "<hta:application" in low:
        return "hta"
    if "<job" in low and "<script" in low:
        return "vbscript"
    if first_line.startswith("@echo off") or "@echo off" in low[:256]:
        return "batch"
    if _BATCH_SLICE_RE.search(head[:4096]) and "set " in low[:4096]:
        return "batch"

    ps_hits = sum(
        1
        for marker in (
            "-encodedcommand",
            "[convert]::frombase64string",
            "invoke-expression",
            "net.webclient",
            "amsiutils",
            "system.management.automation",
            "io.compression.gzipstream",
            "io.compression.deflatestream",
        )
        if marker in low[:8192]
    )
    if ps_hits >= 1 and (not strict_auto or ps_hits >= 2 or "-encodedcommand" in low[:4096]):
        return "powershell"

    if "createobject(" in low[:8192] and ("wscript.shell" in low[:8192] or "msxml2.xmlhttp" in low[:8192]):
        return "vbscript"
    if "new activexobject(" in low[:8192]:
        return "jscript"
    return ""


def is_script_stager_bytes(data: bytes, name: str = "") -> bool:
    """Return True if `data`/`name` confidently identifies a script stager artifact."""
    return bool(detect_script_language(data, name=name, strict_auto=True))


def _parse_int_literal(token: str) -> int:
    raw = token.strip().lower()
    if raw.startswith("0x"):
        return int(raw, 16)
    return int(raw, 10)


def _strip_batch_carets(line: str) -> tuple[str, bool]:
    """Strip Windows Batch `^` escape characters outside double-quoted strings."""
    out: list[str] = []
    in_quotes = False
    changed = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            in_quotes = not in_quotes
            out.append(ch)
            i += 1
            continue
        if ch == "^" and not in_quotes and i + 1 < n:
            changed = True
            out.append(line[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), changed


def _eval_batch_slice(value: str, start: int, length: int | None) -> str:
    if start < 0:
        start = max(0, len(value) + start)
    if length is None:
        return value[start:]
    if length < 0:
        end = max(start, len(value) + length)
        return value[start:end]
    return value[start : start + length]


def _expand_batch_bounded(
    line: str,
    env_vars: dict[str, str],
    *,
    max_len: int = 32_768,
) -> tuple[str, int]:
    """Expand `%var:~s,l%` and `%var%` with a strict streaming output-character budget."""
    slice_hits = 0

    def _run_regex(pattern: re.Pattern[str], src: str, resolve_fn: Any) -> str:
        parts: list[str] = []
        total = 0
        pos = 0
        for m in pattern.finditer(src):
            lit = src[pos : m.start()]
            if lit:
                rem = max_len - total
                if rem <= 0:
                    break
                take = lit[:rem]
                parts.append(take)
                total += len(take)
                if total >= max_len:
                    pos = len(src)
                    break
            rep = resolve_fn(m)
            rem = max_len - total
            if rem <= 0:
                pos = len(src)
                break
            take = rep[:rem]
            parts.append(take)
            total += len(take)
            pos = m.end()
            if total >= max_len:
                break
        if pos < len(src) and total < max_len:
            parts.append(src[pos : pos + (max_len - total)])
        return "".join(parts)

    def _resolve_slice(m: re.Match[str]) -> str:
        nonlocal slice_hits
        vname = m.group(1).lower()
        if vname not in env_vars:
            return m.group(0)
        start = int(m.group(2))
        length = int(m.group(3)) if m.group(3) is not None else None
        slice_hits += 1
        return _eval_batch_slice(env_vars[vname], start, length)

    def _resolve_var(m: re.Match[str]) -> str:
        vname = m.group(1).lower()
        return env_vars[vname] if vname in env_vars else m.group(0)

    cur = line[:max_len]
    for _ in range(3):
        nxt = _run_regex(_BATCH_SLICE_RE, cur, _resolve_slice)
        nxt = _run_regex(_BATCH_VAR_RE, nxt, _resolve_var)
        if nxt == cur:
            break
        cur = nxt
        if len(cur) >= max_len:
            break
    return cur, slice_hits


def _deobfuscate_batch(text: str) -> tuple[str, list[str]]:
    techniques: list[str] = []
    env_vars: dict[str, str] = {}
    output_lines: list[str] = []
    total_chars = 0
    caret_hits = 0
    slice_hits = 0

    for raw_line in text.splitlines()[:4000]:
        if total_chars >= _MAX_DEOBF_TEXT_CHARS:
            break
        # Handle `&`-chained batch statements on one line (outside quotes)
        sub_lines = [seg for seg in re.split(r"(?<!\^)&+(?=[^\r\n])", raw_line) if seg.strip()] or [raw_line]
        rebuilt_segments: list[str] = []
        for seg in sub_lines:
            # Strip carets first so `%^x%` / `%x^:~0,4%` become visible, then expand, then strip newly revealed carets
            line, caret_changed_1 = _strip_batch_carets(seg)
            if caret_changed_1:
                caret_hits += 1
            line, sh = _expand_batch_bounded(line, env_vars, max_len=min(32_768, _MAX_DEOBF_TEXT_CHARS - total_chars))
            slice_hits += sh
            line, caret_changed_2 = _strip_batch_carets(line)
            if caret_changed_2:
                caret_hits += 1
                line, sh2 = _expand_batch_bounded(
                    line, env_vars, max_len=min(32_768, _MAX_DEOBF_TEXT_CHARS - total_chars)
                )
                slice_hits += sh2

            set_match = _BATCH_SET_RE.match(line)
            if set_match and len(env_vars) < 256:
                if set_match.group(1) is not None:
                    k, v = set_match.group(1).lower(), set_match.group(2)
                else:
                    k, v = set_match.group(3).lower(), set_match.group(4)
                env_vars[k] = v[:4096]
            rebuilt_segments.append(line)

        joined = " & ".join(rebuilt_segments) if len(rebuilt_segments) > 1 else rebuilt_segments[0]
        rem_budget = _MAX_DEOBF_TEXT_CHARS - total_chars
        if len(joined) > rem_budget:
            joined = joined[:rem_budget]
        output_lines.append(joined)
        total_chars += len(joined) + 1

    if slice_hits >= 2:
        techniques.append("batch_env_slicing")
    if caret_hits >= 1:
        techniques.append("batch_caret_escape")
    return "\n".join(output_lines), techniques


_PS_DOUBLE_QUOTE_ESCAPES = frozenset("0abfnrtv\"'`$")


def _strip_ps_backticks(text: str) -> tuple[str, int]:
    """Strip PowerShell obfuscation backticks while preserving valid escapes inside double quotes."""
    out: list[str] = []
    in_single = False
    in_double = False
    stripped = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            i += 1
            continue
        if ch == "`" and not in_single and i + 1 < n:
            nxt = text[i + 1]
            if in_double and nxt in _PS_DOUBLE_QUOTE_ESCAPES:
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            if nxt.isalnum() or nxt in "_.-":
                stripped += 1
                out.append(nxt)
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out), stripped


def _deobfuscate_powershell(text: str) -> tuple[str, list[str], list[dict[str, Any]]]:
    techniques: list[str] = []
    extra_layers: list[dict[str, Any]] = []
    work = text[:_MAX_DEOBF_TEXT_CHARS]

    # 1. Strip obfuscation backticks (quote-aware so double-quoted `r`n`t escapes survive)
    tick_cleaned, tick_count = _strip_ps_backticks(work)
    if tick_count >= 2:
        techniques.append("ps_backtick_obfuscation")
        work = tick_cleaned

    # 2. Collapse simple literal string concatenations ('a' + 'b' and "a" + "b")
    concat_hits = 0
    for _ in range(16):
        work, c1 = _PS_CONCAT_SINGLE_RE.subn(r"'\1\2'", work)
        work, c2 = _PS_CONCAT_DOUBLE_RE.subn(r'"\1\2"', work)
        concat_hits += c1 + c2
        if c1 + c2 == 0:
            break
    if concat_hits >= 2:
        techniques.append("ps_string_concat")

    # 3. Expand simple PowerShell -f format expressions with literal args
    fmt_hits = 0

    def _expand_fmt(m: re.Match[str]) -> str:
        nonlocal fmt_hits
        quote, template, args_raw = m.group(1), m.group(2), m.group(3)
        args = [am.group(2) for am in _PS_FMT_ARG_RE.finditer(args_raw)]
        if not args:
            return m.group(0)

        def _slot(sm: re.Match[str]) -> str:
            idx = int(sm.group(1))
            if 0 <= idx < len(args):
                return args[idx]
            return sm.group(0)

        rendered = re.sub(r"\{(\d{1,2})\}", _slot, template)
        fmt_hits += 1
        return f"{quote}{rendered}{quote}"

    work = _PS_FORMAT_RE.sub(_expand_fmt, work)
    if fmt_hits >= 1:
        techniques.append("ps_format_operator")

    # 4. Decode [char]72+[char]101 chains
    char_chain_hits = 0

    def _decode_char_chain(m: re.Match[str]) -> str:
        nonlocal char_chain_hits
        nums = [_parse_int_literal(cm.group(1)) for cm in _PS_SINGLE_CHAR_RE.finditer(m.group(0))]
        if not nums or any(not _is_valid_decoded_codepoint(n) for n in nums):
            return m.group(0)
        decoded = "".join(chr(n) for n in nums)
        char_chain_hits += 1
        extra_layers.append(
            {
                "technique": "ps_char_cast_chain",
                "encoding": "char_codes",
                "decoded_text": decoded,
                "raw_bytes": decoded.encode("utf-8", errors="replace"),
            }
        )
        return f"'{decoded}'"

    work = _PS_CHAR_CAST_CHAIN_RE.sub(_decode_char_chain, work)

    # 5. Decode [char[]]@(72,101,...) / [byte[]]@(0x48,...) with optional -bxor
    for arr_match in _PS_CHAR_ARRAY_RE.finditer(work):
        raw_nums = [tok.strip() for tok in arr_match.group(1).split(",") if tok.strip()]
        xor_tok = arr_match.group(2)
        if len(raw_nums) < 4:
            continue
        try:
            vals = [_parse_int_literal(tok) for tok in raw_nums]
            xor_key = _parse_int_literal(xor_tok) if xor_tok else 0
        except ValueError:
            continue
        if any(v < 0 or v > 255 for v in vals):
            continue
        raw_bytes = bytes((v ^ xor_key) & 0xFF for v in vals)
        decoded_str, _enc, looks_txt = _decode_text_bytes(raw_bytes)
        if looks_txt or _detect_binary_magic_label(raw_bytes):
            tech = "ps_xor_array" if xor_tok else "ps_char_array"
            if xor_tok and "ps_xor_obfuscation" not in techniques:
                techniques.append("ps_xor_obfuscation")
            elif not xor_tok and "ps_char_array" not in techniques:
                techniques.append("ps_char_array")
            extra_layers.append(
                {
                    "technique": tech,
                    "encoding": f"xor:0x{xor_key:02x}" if xor_tok else "byte_array",
                    "decoded_text": decoded_str if looks_txt else "",
                    "raw_bytes": raw_bytes,
                }
            )
            if len(extra_layers) >= 8:
                break

    if char_chain_hits >= 1 and "ps_char_array" not in techniques:
        techniques.append("ps_char_array")

    return work, techniques, extra_layers


def _iter_script_blocks(work: str) -> list[tuple[str, str]]:
    """Extract `<script ...>...</script>` blocks linearly in O(N) time (no ReDoS)."""
    low = work.lower()
    if "</script>" not in low:
        return []
    blocks: list[tuple[str, str]] = []
    pos = 0
    while pos < len(work) and len(blocks) < 64:
        m = _SCRIPT_OPEN_RE.search(work, pos)
        if m is None:
            break
        close_idx = low.find("</script>", m.end())
        if close_idx < 0:
            break
        blocks.append((m.group(1), work[m.end() : close_idx]))
        pos = close_idx + len("</script>")
    return blocks


def _deobfuscate_vbscript_hta(text: str, *, is_hta: bool, extract_script_tags: bool = False) -> tuple[str, list[str], dict[str, Any]]:
    techniques: list[str] = []
    hta_meta: dict[str, Any] = {}
    work = text[:_MAX_DEOBF_TEXT_CHARS]

    if is_hta:
        app_match = _HTA_APP_TAG_RE.search(work)
        if app_match:
            attrs: dict[str, str] = {}
            for am in _HTA_ATTR_RE.finditer(app_match.group(1)):
                k = am.group(1).lower()
                v = am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else (am.group(4) or ""))
                attrs[k] = v
            hta_meta["application_attributes"] = attrs
            if attrs.get("showintaskbar", "").lower() == "no" or attrs.get("windowstate", "").lower() == "minimize":
                techniques.append("hta_hidden_window")

    if is_hta or extract_script_tags:
        blocks: list[dict[str, str]] = []
        extracted_parts: list[str] = []
        for header, raw_body in _iter_script_blocks(work):
            body = raw_body.strip()
            lang_m = re.search(r"""(?:language|type)\s*=\s*["']?([A-Za-z0-9/_-]+)["']?""", header, re.IGNORECASE)
            block_lang = lang_m.group(1).lower() if lang_m else "unknown"
            blocks.append({"language": block_lang, "length": str(len(body))})
            if body:
                extracted_parts.append(body)
        if blocks:
            hta_meta["script_blocks"] = blocks[:16]
            work = "\n".join(extracted_parts) if extracted_parts else work

    # Evaluate StrReverse("...")
    rev_hits = 0

    def _eval_rev(m: re.Match[str]) -> str:
        nonlocal rev_hits
        rev_hits += 1
        return f'"{m.group(1)[::-1]}"'

    work = _VBS_STRREVERSE_RE.sub(_eval_rev, work)
    if rev_hits >= 1:
        techniques.append("vbs_strreverse")

    # Decode Chr()/ChrW() chains
    chr_hits = 0

    def _eval_chr_chain(m: re.Match[str]) -> str:
        nonlocal chr_hits
        chars: list[str] = []
        for cm in _VBS_CHR_CALL_RE.finditer(m.group(0)):
            val = int(cm.group(1))
            op = cm.group(2)
            rhs = int(cm.group(3)) if cm.group(3) is not None else 0
            if op == "+":
                val += rhs
            elif op == "-":
                val -= rhs
            if _is_valid_decoded_codepoint(val):
                chars.append(chr(val))
            else:
                return m.group(0)
        if not chars:
            return m.group(0)
        chr_hits += 1
        return f'"{"".join(chars)}"'

    work = _VBS_CHR_CHAIN_RE.sub(_eval_chr_chain, work)
    if chr_hits >= 1:
        techniques.append("vbs_chr_encoding")

    return work, techniques, hta_meta


def _deobfuscate_jscript(text: str) -> tuple[str, list[str]]:
    techniques: list[str] = []
    work = text[:_MAX_DEOBF_TEXT_CHARS]

    fcc_hits = 0

    def _eval_fcc(m: re.Match[str]) -> str:
        nonlocal fcc_hits
        tokens = [t.strip() for t in m.group(1).split(",") if t.strip()]
        chars: list[str] = []
        for tok in tokens:
            try:
                val = _parse_int_literal(tok)
            except ValueError:
                return m.group(0)
            if _is_valid_decoded_codepoint(val):
                chars.append(chr(val))
            else:
                return m.group(0)
        if not chars:
            return m.group(0)
        fcc_hits += 1
        return f'"{"".join(chars)}"'

    work = _JS_FROMCHARCODE_RE.sub(_eval_fcc, work)
    if fcc_hits >= 1:
        techniques.append("js_fromcharcode")

    esc_hits = 0

    def _eval_escapes(m: re.Match[str]) -> str:
        nonlocal esc_hits
        raw = m.group(0)
        out: list[str] = []
        i = 0
        while i < len(raw):
            if raw[i : i + 2] == "\\x" and i + 4 <= len(raw):
                val = int(raw[i + 2 : i + 4], 16)
                out.append(chr(val) if _is_valid_decoded_codepoint(val) else raw[i : i + 4])
                i += 4
            elif raw[i : i + 2] == "\\u" and i + 6 <= len(raw):
                val = int(raw[i + 2 : i + 6], 16)
                out.append(chr(val) if _is_valid_decoded_codepoint(val) else raw[i : i + 6])
                i += 6
            else:
                out.append(raw[i])
                i += 1
        esc_hits += 1
        return "".join(out)

    work = _JS_ESCAPE_SEQ_RE.sub(_eval_escapes, work)
    if esc_hits >= 1:
        techniques.append("js_hex_unicode_escape")

    concat_hits = 0
    for _ in range(16):
        work, c1 = _PS_CONCAT_SINGLE_RE.subn(r"'\1\2'", work)
        work, c2 = _PS_CONCAT_DOUBLE_RE.subn(r'"\1\2"', work)
        concat_hits += c1 + c2
        if c1 + c2 == 0:
            break
    if concat_hits >= 2:
        techniques.append("js_string_concat")

    return work, techniques


def _detect_binary_magic_label(blob: bytes) -> str:
    if len(blob) < 4:
        return ""
    if blob.startswith(b"MZ") and len(blob) >= 64:
        return "pe"
    if blob.startswith(b"\x7fELF"):
        return "elf"
    if blob.startswith(b"PK\x03\x04"):
        return "zip"
    if blob.startswith(b"%PDF-"):
        return "pdf"
    if blob.startswith(b"\x00asm"):
        return "wasm"
    if blob.startswith(b"\x1f\x8b"):
        return "gzip"
    if blob.startswith(OLE2_MAGIC):
        return "ole2"
    if is_lnk_magic(blob):
        return "lnk"
    return ""


def _bounded_decompress(blob: bytes, *, wbits: int) -> tuple[bytes | None, bool]:
    """Decompress gzip/deflate safely with strict output cap; returns (bytes_or_none, truncated)."""
    try:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(blob, _MAX_DECOMPRESSED_BYTES + 1)
        truncated = len(out) > _MAX_DECOMPRESSED_BYTES or bool(dec.unconsumed_tail)
        if truncated:
            out = out[:_MAX_DECOMPRESSED_BYTES]
        else:
            tail = dec.flush(min(65536, max(1, _MAX_DECOMPRESSED_BYTES - len(out) + 1)))
            if len(out) + len(tail) > _MAX_DECOMPRESSED_BYTES:
                truncated = True
                out = (out + tail)[:_MAX_DECOMPRESSED_BYTES]
            else:
                out += tail
        return out, truncated
    except zlib.error:
        return None, False


def _safe_b64decode(raw_b64: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", raw_b64)
    if len(cleaned) < 12 or len(cleaned) > 200_000:
        return None
    pad = (-len(cleaned)) % 4
    try:
        return base64.b64decode(cleaned + ("=" * pad), validate=False)
    except (ValueError, TypeError):
        return None


def _decode_b64_payload_bytes(
    raw_bytes: bytes,
    *,
    prefer_utf16le: bool = False,
    deflate_hint: bool = False,
    xor_key: int | None = None,
) -> tuple[str, str, bytes, str, bool]:
    """Interpret decoded binary bytes as text, gzip/deflate, XOR, or binary magic.

    Returns (decoded_text, encoding_label, effective_bytes, magic_label, was_truncated).
    """
    work = raw_bytes
    if xor_key is not None:
        work = bytes((b ^ xor_key) & 0xFF for b in work)

    # GZip magic
    if work.startswith(b"\x1f\x8b"):
        decomp, trunc = _bounded_decompress(work, wbits=16 + zlib.MAX_WBITS)
        if decomp is not None and decomp:
            txt, enc, ok_txt = _decode_text_bytes(decomp)
            magic = _detect_binary_magic_label(decomp)
            return (txt if ok_txt else ""), f"gzip+{enc}" if ok_txt else "gzip+binary", decomp, magic, trunc

    # Raw Deflate when context mentions DeflateStream
    if deflate_hint:
        decomp, trunc = _bounded_decompress(work, wbits=-zlib.MAX_WBITS)
        if decomp is not None and decomp:
            txt, enc, ok_txt = _decode_text_bytes(decomp)
            magic = _detect_binary_magic_label(decomp)
            if ok_txt or magic:
                return (txt if ok_txt else ""), f"deflate+{enc}" if ok_txt else "deflate+binary", decomp, magic, trunc

    magic = _detect_binary_magic_label(work)
    if magic:
        return "", "binary", work, magic, False

    if prefer_utf16le and len(work) >= 4 and len(work) % 2 == 0 and (
        work.startswith(b"\xff\xfe") or _looks_like_utf16le_bytes(work)
    ):
        try:
            u16 = _strip_surrogates(work.decode("utf-16-le", errors="strict").lstrip("\ufeff"))
            bad = sum(1 for ch in u16[:2048] if ord(ch) < 32 and ch not in "\t\r\n")
            if u16 and (bad / max(1, min(len(u16), 2048))) <= 0.1:
                return u16, "utf-16-le", work, "", False
        except UnicodeDecodeError:
            pass

    txt, enc, ok_txt = _decode_text_bytes(work)
    if ok_txt:
        return txt, enc, work, "", False
    return "", "binary", work, "", False


def _sanitize_url(url: str) -> str:
    cleaned = url.rstrip(").,;\"'`]>}")
    try:
        parsed = urlparse(cleaned)
        if "@" in (parsed.netloc or ""):
            hostport = parsed.netloc.rsplit("@", 1)[-1]
            netloc = f"[REDACTED]@{hostport}"
            cleaned = urlunparse(
                (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
            )
    except ValueError:
        cleaned = _REDACT_URL_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    return _REDACT_QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)


def _redact_preview(text: str, limit: int) -> str:
    cleaned = _strip_surrogates(text)
    cleaned = _REDACT_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _REDACT_URL_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _REDACT_QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    compact = re.sub(r"\s+", " ", cleaned).strip()
    return compact[:limit]


def _extract_iocs(corpus: str) -> dict[str, list[str]]:
    urls: list[str] = []
    domains: list[str] = []
    ips: list[str] = []
    unc_paths: list[str] = []
    registry_keys: list[str] = []
    file_paths: list[str] = []
    lolbins: list[str] = []
    com_objects: list[str] = []

    seen_urls: set[str] = set()
    seen_domains: set[str] = set()
    seen_ips: set[str] = set()
    seen_unc: set[str] = set()
    seen_reg: set[str] = set()
    seen_paths: set[str] = set()
    seen_lol: set[str] = set()
    seen_com: set[str] = set()

    for m in _URL_RE.finditer(corpus):
        raw_u = m.group(0).rstrip(").,;\"'`]>}")
        if len(raw_u) < 8:
            continue
        try:
            parsed = urlparse(raw_u)
            scheme_low = (parsed.scheme or "").lower()
            netloc = parsed.netloc or ""
            host = (parsed.hostname or "").strip().lower()
        except ValueError:
            continue
        if "{" in netloc or "}" in netloc or "$" in netloc:
            continue
        is_ip = False
        if scheme_low != "ms-msdt":
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if not is_ip and not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host
            ):
                continue
        u = _sanitize_url(raw_u)
        if u in seen_urls:
            continue
        seen_urls.add(u)
        urls.append(u)
        if is_ip:
            if host not in seen_ips and len(ips) < _MAX_ITEMS:
                seen_ips.add(host)
                ips.append(host)
        elif host and host not in seen_domains and len(domains) < _MAX_ITEMS:
            seen_domains.add(host)
            domains.append(host)
        if len(urls) >= _MAX_ITEMS:
            break

    for m in _IPV4_RE.finditer(corpus):
        raw_ip = m.group(0)
        if raw_ip in seen_ips or raw_ip in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        # Skip low-octet version-like literals such as 1.0.0.0 / 2.0.0.0 / 4.0.30319.0
        if ip_obj.packed[0] == 0:
            continue
        seen_ips.add(raw_ip)
        ips.append(raw_ip)
        if len(ips) >= _MAX_ITEMS:
            break

    for m in _UNC_RE.finditer(corpus):
        unc = m.group(0).rstrip(".,;\"'")
        if unc not in seen_unc:
            seen_unc.add(unc)
            unc_paths.append(unc)
            if len(unc_paths) >= _MAX_ITEMS:
                break

    for m in _REGISTRY_RE.finditer(corpus):
        rk = m.group(0).strip().rstrip(".,;\"')")
        if rk not in seen_reg:
            seen_reg.add(rk)
            registry_keys.append(rk)
            if len(registry_keys) >= _MAX_ITEMS:
                break

    for pattern in (_WIN_PATH_RE, _UNIX_PATH_RE):
        for m in pattern.finditer(corpus):
            fp = m.group(0).rstrip(".,;\"')")
            if fp not in seen_paths:
                seen_paths.add(fp)
                file_paths.append(fp)
                if len(file_paths) >= _MAX_ITEMS:
                    break

    for m in _LOLBIN_RE.finditer(corpus):
        lb = m.group(1).lower()
        if lb not in seen_lol:
            seen_lol.add(lb)
            lolbins.append(lb)

    for m in _COM_OBJ_RE.finditer(corpus):
        co = m.group(1)
        if co.lower() not in seen_com:
            seen_com.add(co.lower())
            com_objects.append(co)

    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "unc_paths": unc_paths,
        "registry_keys": registry_keys,
        "file_paths": file_paths,
        "lolbins": sorted(lolbins),
        "com_objects": com_objects,
    }


def inspect_script_artifact_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Statically analyze and bounded-deobfuscate a script/stager artifact in memory."""
    file_size = len(data)
    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().upper()
    sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    sha256 = sha256_bytes(data)
    entropy = shannon_entropy(data[: min(file_size, 1024 * 1024)], decimals=4)

    if file_size == 0 or file_size > _MAX_FILE_BYTES:
        raise ValueError(
            f"script artifact must be between 1 and {_MAX_FILE_BYTES} bytes (got {file_size})"
        )

    lang = detect_script_language(data, name=name, strict_auto=False)
    if not lang:
        return {
            "is_script_artifact": False,
            "format": "unknown",
            "language": "unknown",
            "name": name,
            "file_size": file_size,
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "entropy": entropy,
            "unknowns": [],
        }

    raw_text, text_encoding, _looks_txt = _decode_text_bytes(data)
    truncated_input = len(raw_text) > _MAX_DEOBF_TEXT_CHARS
    work_text = raw_text[:_MAX_DEOBF_TEXT_CHARS]
    line_count = raw_text.count("\n") + (1 if raw_text else 0)

    obfuscation_techniques: list[str] = []
    hta_metadata: dict[str, Any] = {}
    seed_layers: list[dict[str, Any]] = []

    def _add_tech(tech: str) -> None:
        if tech and tech not in obfuscation_techniques:
            obfuscation_techniques.append(tech)

    # Language-specific primary static deobfuscation pass
    deobf_text = work_text
    if lang == "batch":
        deobf_text, b_techs = _deobfuscate_batch(work_text)
        for t in b_techs:
            _add_tech(t)
        # Batch often drops inline PowerShell commands; run PS literal cleanup on expanded text too
        ps_text, ps_techs, ps_layers = _deobfuscate_powershell(deobf_text)
        if ps_techs or ps_layers:
            deobf_text = ps_text
            for t in ps_techs:
                _add_tech(t)
            seed_layers.extend(ps_layers)
    elif lang == "powershell":
        deobf_text, ps_techs, ps_layers = _deobfuscate_powershell(work_text)
        for t in ps_techs:
            _add_tech(t)
        seed_layers.extend(ps_layers)
    elif lang in {"vbscript", "hta"}:
        ext_low = Path(name).suffix.lower() if name else ""
        is_wsf = ext_low == ".wsf" or ("<job" in work_text.lower() and "<script" in work_text.lower())
        deobf_text, v_techs, hta_metadata = _deobfuscate_vbscript_hta(
            work_text, is_hta=(lang == "hta"), extract_script_tags=is_wsf
        )
        for t in v_techs:
            _add_tech(t)
        # HTA and WSF may embed JScript blocks too
        if (lang == "hta" or is_wsf) and (
            "String.fromCharCode" in deobf_text
            or "\\x" in deobf_text
            or "\\u" in deobf_text
            or "ActiveXObject" in deobf_text
        ):
            js_text, js_techs = _deobfuscate_jscript(deobf_text)
            if js_techs:
                deobf_text = js_text
                for t in js_techs:
                    _add_tech(t)
    elif lang == "jscript":
        deobf_text, js_techs = _deobfuscate_jscript(work_text)
        for t in js_techs:
            _add_tech(t)

    # Multi-layer static payload decoding BFS (depth-bounded, deduplicated by sha256)
    decoded_layers: list[dict[str, Any]] = []
    embedded_payloads: list[dict[str, Any]] = []
    seen_layer_hashes: set[str] = {sha256}
    seen_embed_hashes: set[str] = set()
    decompression_truncated = False
    max_corpus_chars = _MAX_DEOBF_TEXT_CHARS * 2
    corpus_parts: list[str] = [work_text]
    corpus_len = len(work_text)
    if deobf_text != work_text:
        add_chunk = deobf_text[: max(0, max_corpus_chars - corpus_len)]
        if add_chunk:
            corpus_parts.append(add_chunk)
            corpus_len += len(add_chunk)

    queue: list[tuple[int, str]] = [(0, deobf_text[:_MAX_DEOBF_TEXT_CHARS])]

    def _record_layer(
        *,
        depth: int,
        technique: str,
        encoding: str,
        raw_bytes: bytes,
        decoded_text: str,
        magic: str,
        was_truncated: bool = False,
    ) -> None:
        nonlocal decompression_truncated, corpus_len
        if was_truncated:
            decompression_truncated = True
        layer_sha = sha256_bytes(raw_bytes)
        if magic and layer_sha not in seen_embed_hashes and len(embedded_payloads) < 16:
            seen_embed_hashes.add(layer_sha)
            embedded_payloads.append(
                {
                    "magic": magic,
                    "size": len(raw_bytes),
                    "sha256": layer_sha,
                    "entropy": shannon_entropy(raw_bytes[: min(len(raw_bytes), 262_144)], decimals=4),
                    "source_technique": technique,
                    "depth": depth,
                }
            )
        if layer_sha in seen_layer_hashes or len(decoded_layers) >= _MAX_DECODED_LAYERS:
            return
        seen_layer_hashes.add(layer_sha)
        safe_decoded = _strip_surrogates(decoded_text) if decoded_text else ""
        entry: dict[str, Any] = {
            "depth": depth,
            "technique": technique,
            "encoding": encoding,
            "decoded_size": len(raw_bytes),
            "sha256": layer_sha,
            "detected_magic": magic,
            "truncated": was_truncated,
            "preview": _redact_preview(safe_decoded, _MAX_LAYER_PREVIEW) if safe_decoded else f"<binary:{magic or 'raw'} {len(raw_bytes)}B>",
        }
        decoded_layers.append(entry)
        if safe_decoded:
            # Run PowerShell cleanup on decoded layers and propagate nested char/byte/XOR arrays
            cleaned_next = safe_decoded[:_MAX_DEOBF_TEXT_CHARS]
            nested_extra: list[dict[str, Any]] = []
            if depth < _MAX_DECODE_DEPTH:
                ps_next, next_techs, nested_extra = _deobfuscate_powershell(cleaned_next)
                if next_techs:
                    cleaned_next = ps_next[:_MAX_DEOBF_TEXT_CHARS]
                    for t in next_techs:
                        _add_tech(t)
                queue.append((depth, cleaned_next))
            if corpus_len < max_corpus_chars:
                add_chunk = cleaned_next[: max_corpus_chars - corpus_len]
                if add_chunk:
                    corpus_parts.append(add_chunk)
                    corpus_len += len(add_chunk)
            if depth < _MAX_DECODE_DEPTH:
                for extra in nested_extra:
                    if len(decoded_layers) >= _MAX_DECODED_LAYERS:
                        break
                    ex_bytes = extra["raw_bytes"]
                    _record_layer(
                        depth=depth + 1,
                        technique=extra["technique"],
                        encoding=extra["encoding"],
                        raw_bytes=ex_bytes,
                        decoded_text=extra["decoded_text"],
                        magic=_detect_binary_magic_label(ex_bytes),
                    )

    for seed in seed_layers:
        raw_b = seed["raw_bytes"]
        d_txt = seed["decoded_text"]
        _record_layer(
            depth=1,
            technique=seed["technique"],
            encoding=seed["encoding"],
            raw_bytes=raw_b,
            decoded_text=d_txt,
            magic=_detect_binary_magic_label(raw_b),
        )

    while queue and len(decoded_layers) < _MAX_DECODED_LAYERS:
        depth, current_text = queue.pop(0)
        if depth >= _MAX_DECODE_DEPTH:
            continue
        deflate_hint = "deflatestream" in current_text.lower() or "io.compression" in current_text.lower()

        # 1. PowerShell -EncodedCommand / -enc
        for m in _PS_ENC_CMD_RE.finditer(current_text):
            raw_b = _safe_b64decode(m.group(1))
            if not raw_b:
                continue
            _add_tech("ps_encoded_command")
            d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(
                raw_b, prefer_utf16le=True, deflate_hint=deflate_hint
            )
            if d_txt or magic:
                _record_layer(
                    depth=depth + 1,
                    technique="powershell_encoded_command",
                    encoding=f"base64+{enc}",
                    raw_bytes=eff_b,
                    decoded_text=d_txt,
                    magic=magic,
                    was_truncated=trunc,
                )

        # 2. FromBase64String('...') / atob('...')
        for m in _FROM_B64_RE.finditer(current_text):
            raw_b = _safe_b64decode(m.group(1))
            if not raw_b:
                continue
            xor_tok = m.group(2)
            xor_key = _parse_int_literal(xor_tok) if xor_tok else None
            if xor_key is not None:
                _add_tech("ps_xor_obfuscation")
            _add_tech("base64_payload")
            d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(
                raw_b, prefer_utf16le=False, deflate_hint=deflate_hint, xor_key=xor_key
            )
            if d_txt or magic:
                tech_name = "base64_gzip_or_deflate" if enc.startswith(("gzip", "deflate")) else "from_base64_string"
                if enc.startswith(("gzip", "deflate")):
                    _add_tech("compressed_payload")
                _record_layer(
                    depth=depth + 1,
                    technique=tech_name,
                    encoding=f"base64+{enc}",
                    raw_bytes=eff_b,
                    decoded_text=d_txt,
                    magic=magic,
                    was_truncated=trunc,
                )

        # 3. Shell `echo ... | base64 -d` (guarded by cheap substring check)
        if "base64" in current_text.lower():
            for m in _SHELL_B64_RE.finditer(current_text):
                raw_tok = m.group(1) or m.group(2) or ""
                raw_b = _safe_b64decode(raw_tok)
                if not raw_b:
                    continue
                _add_tech("shell_base64_pipe")
                d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(
                    raw_b, prefer_utf16le=False, deflate_hint=False
                )
                if d_txt or magic:
                    _record_layer(
                        depth=depth + 1,
                        technique="shell_base64_decode",
                        encoding=f"base64+{enc}",
                        raw_bytes=eff_b,
                        decoded_text=d_txt,
                        magic=magic,
                        was_truncated=trunc,
                    )

        # 4. Hex decode contexts
        for m in _HEX_PAYLOAD_RE.finditer(current_text):
            hex_str = m.group(1)
            if len(hex_str) % 2 != 0:
                continue
            try:
                raw_b = bytes.fromhex(hex_str)
            except ValueError:
                continue
            _add_tech("hex_payload")
            d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(raw_b, deflate_hint=deflate_hint)
            if d_txt or magic:
                _record_layer(
                    depth=depth + 1,
                    technique="hex_decode",
                    encoding=f"hex+{enc}",
                    raw_bytes=eff_b,
                    decoded_text=d_txt,
                    magic=magic,
                    was_truncated=trunc,
                )

        # 5. Standalone quoted long base64 payloads (e.g. stored in a variable then decoded)
        xor_hint_m = _XOR_HINT_RE.search(current_text)
        xor_hint_val = _parse_int_literal(xor_hint_m.group(1)) if xor_hint_m else None
        for m in _STANDALONE_B64_RE.finditer(current_text):
            if len(decoded_layers) >= _MAX_DECODED_LAYERS:
                break
            raw_b = _safe_b64decode(m.group(1))
            if not raw_b or len(raw_b) < 24:
                continue
            d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(
                raw_b, prefer_utf16le=False, deflate_hint=deflate_hint
            )
            if not d_txt and not magic and xor_hint_val is not None:
                d_txt, enc, eff_b, magic, trunc = _decode_b64_payload_bytes(
                    raw_b, prefer_utf16le=False, deflate_hint=deflate_hint, xor_key=xor_hint_val
                )
            if (d_txt and any(ch.isalpha() for ch in d_txt)) or magic:
                _add_tech("base64_payload")
                if enc.startswith(("gzip", "deflate")):
                    _add_tech("compressed_payload")
                _record_layer(
                    depth=depth + 1,
                    technique="standalone_base64_blob",
                    encoding=f"base64+{enc}",
                    raw_bytes=eff_b,
                    decoded_text=d_txt,
                    magic=magic,
                    was_truncated=trunc,
                )

    combined_corpus = "\n".join(corpus_parts)
    iocs = _extract_iocs(combined_corpus)

    behavior_categories: list[str] = []
    indicators: list[str] = []
    for cat, desc, pat in _BEHAVIOR_PATTERNS:
        if pat.search(combined_corpus):
            behavior_categories.append(cat)
            indicators.append(desc)

    if embedded_payloads:
        magics = sorted({str(p["magic"]) for p in embedded_payloads})
        indicators.append(f"Embedded binary payload(s) decoded statically: {', '.join(magics)}")
    if obfuscation_techniques:
        indicators.append(f"Static deobfuscation resolved {len(obfuscation_techniques)} technique(s): {', '.join(obfuscation_techniques)}")
    if decoded_layers:
        indicators.append(f"Unpacked {len(decoded_layers)} nested encoded/compressed script layer(s)")

    high_triggers = {"amsi_etw_bypass", "memory_injection", "reverse_shell"}
    if (
        (set(behavior_categories) & high_triggers)
        or embedded_payloads
        or ({"download_cradle", "dynamic_execution"} <= set(behavior_categories))
        or len(behavior_categories) >= 3
    ):
        risk_level = "high"
    elif behavior_categories or decoded_layers or obfuscation_techniques:
        risk_level = "medium"
    else:
        risk_level = "low"

    unknowns: list[dict[str, str]] = []
    if "download_cradle" in behavior_categories or iocs["urls"]:
        unknowns.append(
            {
                "scope": "remote_second_stage",
                "detail": "Script references external URL(s) or download cradle; remote stage content cannot be statically verified offline without isolated acquisition.",
            }
        )
    if "dynamic_execution" in behavior_categories or len(decoded_layers) >= _MAX_DECODED_LAYERS:
        unknowns.append(
            {
                "scope": "runtime_evaluation",
                "detail": "Dynamic evaluation (IEX/Eval/Execute/Assembly.Load) detected; validate final runtime payload via PowerShell ScriptBlock Logging (Event 4104), AMSI tracing, or isolated sandbox.",
            }
        )
    if embedded_payloads:
        unknowns.append(
            {
                "scope": "embedded_binary_payload",
                "detail": "Embedded binary payload(s) detected inside decoded layers; extract and inspect with PE/ELF/archive adapters for full code-level verification.",
            }
        )
    if truncated_input or decompression_truncated:
        unknowns.append(
            {
                "scope": "bounded_static_truncation",
                "detail": "Script text or decompressed layer exceeded static safety cap and was truncated to prevent memory/decompression DoS.",
            }
        )

    result: dict[str, Any] = {
        "is_script_artifact": True,
        "format": lang,
        "language": lang,
        "name": name,
        "file_size": file_size,
        "line_count": line_count,
        "text_encoding": text_encoding,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "entropy": entropy,
        "risk_level": risk_level,
        "obfuscation_techniques": obfuscation_techniques,
        "behavior_categories": behavior_categories,
        "indicators": indicators,
        "decoded_layer_count": len(decoded_layers),
        "decoded_layers": decoded_layers,
        "embedded_payloads": embedded_payloads,
        "urls": iocs["urls"],
        "domains": iocs["domains"],
        "ips": iocs["ips"],
        "unc_paths": iocs["unc_paths"],
        "registry_keys": iocs["registry_keys"],
        "file_paths": iocs["file_paths"],
        "lolbins": iocs["lolbins"],
        "com_objects": iocs["com_objects"],
        "deobfuscated_preview": _redact_preview(deobf_text, _MAX_DEOBF_PREVIEW),
        "unknowns": unknowns,
    }
    if hta_metadata:
        result["hta_metadata"] = hta_metadata
    return result


def inspect_script_artifact(path: str | Path) -> dict[str, Any]:
    """Statically inspect and deobfuscate a script stager file on disk (zero execution)."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"script artifact does not exist: {target}")
    size = target.stat().st_size
    if size == 0:
        raise ValueError(f"script artifact is empty: {target}")
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"script artifact exceeds {_MAX_FILE_BYTES} byte limit: {target}")
    data = target.read_bytes()
    result = inspect_script_artifact_bytes(data, name=target.name)
    if not result.get("is_script_artifact"):
        raise ValueError(f"unsupported or binary non-script artifact: {target}")
    result["path"] = str(target)
    return result
