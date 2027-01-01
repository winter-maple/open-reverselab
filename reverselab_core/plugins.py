"""Zero-dependency plugin architecture using Python `importlib.metadata.entry_points`.

Provides two cleanly separated extension points:
  - `reverselab.adapters`: Third-party binary/format analyzers implementing `AdapterPlugin`.
  - `reverselab.mcp_tools`: Opt-in third-party MCP tool registrars (explicitly gated behind
    `REVERSELAB_ENABLE_PLUGINS=1` or `--enable-plugins` to protect agent safety invariants).

Broken third-party packages are isolated into structured `errors` rather than crashing discovery.
"""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._binary import (
    FIRMWARE_HEAD_MAGICS as _FIRMWARE_HEAD_MAGICS,
    GO_BUILDINFO_MAGIC as _GO_BUILDINFO_MAGIC,
    MACHO_MAGICS as _MACHO_MAGICS,
    OLE2_MAGIC as _OLE2_MAGIC,
    PCAP_MAGICS as _PCAP_MAGICS,
    PDF_MAGIC as _PDF_MAGIC,
    PYINSTALLER_COOKIE_MAGIC as _PYINSTALLER_COOKIE_MAGIC,
    WASM_MAGIC as _WASM_MAGIC,
    is_il2cpp_metadata_magic as _is_il2cpp_metadata_magic,
    is_java_class_magic as _is_java_class_magic,
    is_lnk_magic as _is_lnk_magic,
    is_minidump_magic as _is_minidump_magic,
    is_windows_dfir_magic as _is_windows_dfir_magic,
    read_head_and_tail,
)
from .adapters import (
    SCRIPT_EXTENSIONS,
    inspect_apk,
    inspect_delivery_artifact,
    inspect_electron_app,
    inspect_elf,
    inspect_firmware_image,
    inspect_go_binary,
    inspect_il2cpp_metadata,
    inspect_java_archive,
    inspect_macho,
    inspect_minidump,
    inspect_pcap,
    inspect_pe,
    inspect_python_bundle,
    inspect_rust_binary,
    inspect_script_artifact,
    inspect_shellcode,
    inspect_wasm,
    inspect_windows_dfir,
    is_script_stager_bytes,
    is_shellcode_bytes,
)

PLUGIN_API_VERSION = "1"
ADAPTER_ENTRYPOINT_GROUP = "reverselab.adapters"
MCP_TOOL_ENTRYPOINT_GROUP = "reverselab.mcp_tools"

_PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class AdapterPlugin:
    """Declarative contract for a static/format binary analyzer plugin."""

    name: str
    formats: tuple[str, ...]
    inspect_fn: Callable[[Path], dict[str, Any]]
    description: str = ""
    version: str = "builtin"
    source: str = "builtin"
    priority: int = 50

    def to_metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "formats": list(self.formats),
            "description": self.description,
            "version": self.version,
            "source": self.source,
            "priority": self.priority,
        }


def _inspect_electron_path(path: Path) -> dict[str, Any]:
    return inspect_electron_app(str(path))


def _inspect_go_path(path: Path) -> dict[str, Any]:
    return inspect_go_binary(str(path))


def get_builtin_adapters() -> tuple[AdapterPlugin, ...]:
    """Return built-in zero-dependency native adapters bundled in `reverselab_core`."""
    return (
        AdapterPlugin(
            name="apk",
            formats=(".apk", ".xapk", ".dex"),
            inspect_fn=inspect_apk,
            description="Zero-dependency Android APK/AXML/DEX/JNI/packer analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="elf",
            formats=(".elf", ".so", ".o", ".ko"),
            inspect_fn=inspect_elf,
            description="Zero-dependency ELF32/ELF64 checksec, symbols, and high-entropy section analyzer",
            version="builtin",
            source="builtin",
            priority=50,
        ),
        AdapterPlugin(
            name="python_bundle",
            formats=(".pyc", ".pyz"),
            inspect_fn=inspect_python_bundle,
            description="Non-executing .pyc / PyInstaller CArchive+PYZ / Nuitka / Cython inspector",
            version="builtin",
            source="builtin",
            priority=55,
        ),
        AdapterPlugin(
            name="electron",
            formats=(".asar",),
            inspect_fn=_inspect_electron_path,
            description="Electron ASAR & application tree security posture + IPC analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="go",
            formats=(".go-bin",),
            inspect_fn=_inspect_go_path,
            description="Go binary buildinfo, module graph, and pclntab symbol analyzer",
            version="builtin",
            source="builtin",
            priority=58,
        ),
        AdapterPlugin(
            name="macho",
            formats=(".macho", ".dylib", ".ipa"),
            inspect_fn=inspect_macho,
            description="Zero-dependency Mach-O 32/64, Universal Fat, and iOS IPA entitlements/FairPlay analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="rust",
            formats=(".rust-bin",),
            inspect_fn=inspect_rust_binary,
            description="Zero-dependency Rust binary rustc version, Cargo crate dependency & panic site analyzer",
            version="builtin",
            source="builtin",
            priority=56,
        ),
        AdapterPlugin(
            name="pe",
            formats=(".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".efi"),
            inspect_fn=inspect_pe,
            description="Zero-dependency PE32/PE32+ header, sections/entropy, IAT/EAT/imphash, Rich/TLS/CLR/overlay analyzer",
            version="builtin",
            source="builtin",
            priority=55,
        ),
        AdapterPlugin(
            name="firmware",
            formats=(".fw", ".rom", ".squashfs", ".dtb", ".uimage"),
            inspect_fn=inspect_firmware_image,
            description="Zero-dependency firmware magic carver (U-Boot/SquashFS/DTB/Android Boot) & entropy map scanner",
            version="builtin",
            source="builtin",
            priority=54,
        ),
        AdapterPlugin(
            name="wasm",
            formats=(".wasm",),
            inspect_fn=inspect_wasm,
            description="Zero-dependency WebAssembly binary section, type, import/export, and runtime-hint analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="pcap",
            formats=(".pcap", ".pcapng", ".cap"),
            inspect_fn=inspect_pcap,
            description="Zero-dependency PCAP/PCAPNG capture, protocol hierarchy, HTTP/DNS/TLS SNI analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="java_jar",
            formats=(".jar", ".war", ".ear", ".class"),
            inspect_fn=inspect_java_archive,
            description="Zero-dependency JVM .class bytecode constant-pool & JAR/WAR/Spring Boot archive static analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="maldoc",
            formats=(
                ".lnk",
                ".docx",
                ".docm",
                ".xlsx",
                ".xlsm",
                ".pptx",
                ".pptm",
                ".dotm",
                ".doc",
                ".xls",
                ".ppt",
                ".msi",
                ".pdf",
            ),
            inspect_fn=inspect_delivery_artifact,
            description="Zero-dependency Windows LNK, Office OOXML/OLE2/MSI & PDF initial-access delivery analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="script_stager",
            formats=SCRIPT_EXTENSIONS,
            inspect_fn=inspect_script_artifact,
            description="Zero-dependency PowerShell/Batch/VBScript/HTA/JScript/Shell static deobfuscation & stager analyzer",
            version="builtin",
            source="builtin",
            priority=59,
        ),
        AdapterPlugin(
            name="minidump",
            formats=(".dmp", ".mdmp"),
            inspect_fn=inspect_minidump,
            description="Zero-dependency Windows Minidump (MDMP) module, exception, RWX memory & in-memory payload carver",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="il2cpp",
            formats=(".dat", ".dartsnap"),
            inspect_fn=inspect_il2cpp_metadata,
            description="Zero-dependency Unity IL2CPP global-metadata.dat & Flutter Dart AOT snapshot analyzer",
            version="builtin",
            source="builtin",
            priority=58,
        ),
        AdapterPlugin(
            name="win_dfir",
            formats=(".evtx", ".pf", ".hiv", ".hve", ".regf"),
            inspect_fn=inspect_windows_dfir,
            description="Zero-dependency Windows DFIR Registry hive (regf), Event Log (.evtx) & Prefetch (.pf / MAM) analyzer",
            version="builtin",
            source="builtin",
            priority=60,
        ),
        AdapterPlugin(
            name="shellcode",
            formats=(".sc", ".shellcode", ".bin", ".raw"),
            inspect_fn=inspect_shellcode,
            description="Zero-dependency x86/x64/ARM64 raw shellcode PIC pattern, WinAPI hash (ROR13/DJB2/CRC32/FNV-1a) & decoder stub analyzer",
            version="builtin",
            source="builtin",
            priority=45,
        ),
    )


def _select_entry_points(
    group: str,
    entry_points_fn: Callable[..., Any] | None = None,
) -> list[Any]:
    fn = entry_points_fn or importlib_metadata.entry_points
    raw = fn(group=group)
    return list(raw)


def _validate_adapter(candidate: Any, *, ep_name: str, dist_label: str) -> AdapterPlugin:
    if not isinstance(candidate, AdapterPlugin):
        raise TypeError(f"entry point {ep_name!r} did not yield an AdapterPlugin (got {type(candidate).__name__})")
    if not _PLUGIN_NAME_RE.fullmatch(candidate.name):
        raise ValueError(f"invalid adapter plugin name {candidate.name!r} from {ep_name!r}")
    if not callable(candidate.inspect_fn):
        raise TypeError(f"adapter plugin {candidate.name!r} has non-callable inspect_fn")
    if isinstance(candidate.priority, bool) or not isinstance(candidate.priority, int):
        raise TypeError(
            f"adapter plugin {candidate.name!r} priority must be an integer (got {type(candidate.priority).__name__})"
        )
    if not isinstance(candidate.formats, (tuple, list)) or any(
        not isinstance(f, str) for f in candidate.formats
    ):
        raise TypeError(
            f"adapter plugin {candidate.name!r} formats must be a tuple/list of strings"
        )
    formats = tuple(f.strip().lower() for f in candidate.formats if f.strip())
    source = candidate.source if candidate.source and candidate.source != "builtin" else f"entry_point:{dist_label}"
    return AdapterPlugin(
        name=candidate.name,
        formats=formats,
        inspect_fn=candidate.inspect_fn,
        description=candidate.description,
        version=candidate.version or "0.0.0",
        source=source,
        priority=candidate.priority,
    )


def discover_adapter_plugins(
    *,
    include_builtins: bool = True,
    entry_points_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Discover built-in and `entry_points(group='reverselab.adapters')` format adapters."""
    plugins: dict[str, AdapterPlugin] = {}
    loaded: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    if include_builtins:
        for plugin in get_builtin_adapters():
            plugins[plugin.name] = plugin
            loaded.append(plugin.to_metadata())

    try:
        eps = _select_entry_points(ADAPTER_ENTRYPOINT_GROUP, entry_points_fn=entry_points_fn)
    except Exception as exc:
        errors.append({"entry_point": ADAPTER_ENTRYPOINT_GROUP, "error": str(exc)})
        eps = []

    for ep in eps:
        ep_name = str(getattr(ep, "name", "<unknown>"))
        dist_obj = getattr(ep, "dist", None)
        dist_label = str(getattr(dist_obj, "name", ep_name)) if dist_obj is not None else ep_name
        try:
            loaded_obj = ep.load()
            items: list[Any]
            if isinstance(loaded_obj, AdapterPlugin):
                items = [loaded_obj]
            elif callable(loaded_obj):
                produced = loaded_obj()
                items = list(produced) if isinstance(produced, (list, tuple)) else [produced]
            else:
                raise TypeError(
                    f"entry point {ep_name!r} must resolve to AdapterPlugin or zero-arg factory, got {type(loaded_obj).__name__}"
                )
            for item in items:
                validated = _validate_adapter(item, ep_name=ep_name, dist_label=dist_label)
                existing = plugins.get(validated.name)
                if existing is None or validated.priority >= existing.priority:
                    plugins[validated.name] = validated
                loaded.append(validated.to_metadata())
        except Exception as exc:
            errors.append({"entry_point": ep_name, "error": str(exc)})

    return {
        "api_version": PLUGIN_API_VERSION,
        "group": ADAPTER_ENTRYPOINT_GROUP,
        "plugins": plugins,
        "loaded": loaded,
        "errors": errors,
    }


def discover_mcp_tool_plugins(
    *,
    entry_points_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Discover opt-in `reverselab.mcp_tools` entry points without executing them."""
    discovered: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    try:
        eps = _select_entry_points(MCP_TOOL_ENTRYPOINT_GROUP, entry_points_fn=entry_points_fn)
    except Exception as exc:
        return {
            "api_version": PLUGIN_API_VERSION,
            "group": MCP_TOOL_ENTRYPOINT_GROUP,
            "plugins": [],
            "errors": [{"entry_point": MCP_TOOL_ENTRYPOINT_GROUP, "error": str(exc)}],
        }

    for ep in eps:
        ep_name = str(getattr(ep, "name", "<unknown>"))
        ep_value = str(getattr(ep, "value", ""))
        dist_obj = getattr(ep, "dist", None)
        dist_name = str(getattr(dist_obj, "name", "")) if dist_obj is not None else ""
        dist_ver = str(getattr(dist_obj, "version", "")) if dist_obj is not None else ""
        discovered.append(
            {
                "name": ep_name,
                "value": ep_value,
                "distribution": dist_name,
                "version": dist_ver,
                "entry_point": ep,
            }
        )

    return {
        "api_version": PLUGIN_API_VERSION,
        "group": MCP_TOOL_ENTRYPOINT_GROUP,
        "plugins": discovered,
        "errors": errors,
    }


def detect_adapter_for_file(
    path: Path,
    plugins: dict[str, AdapterPlugin] | None = None,
) -> AdapterPlugin | None:
    """Auto-detect the best matching adapter using extension, magic bytes, and plugin priority."""
    registry = plugins if plugins is not None else discover_adapter_plugins()["plugins"]
    suffix = path.suffix.lower()

    # 1. Explicit custom extension match with high priority (>= 70) wins first
    high_prio_ext = sorted(
        (p for p in registry.values() if suffix and suffix in p.formats and p.priority >= 70),
        key=lambda p: (-p.priority, p.name),
    )
    if high_prio_ext:
        return high_prio_ext[0]

    # 2. Directory sniffing (unpacked Electron app trees)
    if path.is_dir() and "electron" in registry:
        if (
            (path / "resources" / "app.asar").is_file()
            or (path / "app.asar").is_file()
            or ((path / "package.json").is_file() and ((path / "resources").is_dir() or (path / "main.js").is_file()))
        ):
            return registry["electron"]

    # 3. Magic/content sniffing for built-in binary/archive formats
    if path.is_file():
        head, tail, _size = read_head_and_tail(path, head_size=4096, tail_size=65536)

        if head.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    znames = zf.namelist()
                    if "AndroidManifest.xml" in znames and "apk" in registry:
                        return registry["apk"]
                    if (
                        "apk" in registry
                        and any(n.lower().endswith(".apk") for n in znames)
                        and ("manifest.json" in znames or any(Path(n).name.lower() == "base.apk" for n in znames))
                    ):
                        return registry["apk"]
                    if any(n.startswith("Payload/") and n.endswith("/Info.plist") for n in znames) and "macho" in registry:
                        return registry["macho"]
                    if "maldoc" in registry and "[Content_Types].xml" in znames:
                        return registry["maldoc"]
                    if "java_jar" in registry and (
                        "META-INF/MANIFEST.MF" in znames
                        or any(
                            n.lower().endswith(".class") or n.startswith(("BOOT-INF/", "WEB-INF/"))
                            for n in znames
                        )
                    ):
                        return registry["java_jar"]
            except (zipfile.BadZipFile, OSError):
                pass

        if _is_lnk_magic(head) and "maldoc" in registry:
            return registry["maldoc"]

        if _is_minidump_magic(head) and "minidump" in registry:
            return registry["minidump"]

        if _is_windows_dfir_magic(head) and "win_dfir" in registry:
            return registry["win_dfir"]

        if (_is_il2cpp_metadata_magic(head) or "global-metadata" in path.name.lower()) and "il2cpp" in registry:
            return registry["il2cpp"]

        if len(head) >= 8 and head[:8] == _OLE2_MAGIC and "maldoc" in registry:
            return registry["maldoc"]

        if _PDF_MAGIC in head[:1024] and "maldoc" in registry:
            return registry["maldoc"]

        if _is_java_class_magic(head) and "java_jar" in registry:
            return registry["java_jar"]

        if len(head) >= 8 and head[:4] == b"dex\n" and head[4:7].isdigit() and head[7:8] == b"\x00" and "apk" in registry:
            return registry["apk"]

        if _PYINSTALLER_COOKIE_MAGIC in tail and "python_bundle" in registry:
            return registry["python_bundle"]

        if len(head) >= 16 and head[2:4] == b"\r\n" and suffix == ".pyc" and "python_bundle" in registry:
            return registry["python_bundle"]

        if suffix == ".asar" and "electron" in registry:
            return registry["electron"]

        if _GO_BUILDINFO_MAGIC in head and "go" in registry:
            return registry["go"]

        if "macho" in registry and (
            head[:4] in _MACHO_MAGICS
            or (head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and 1 <= int.from_bytes(head[4:8], "big") <= 32)
        ):
            return registry["macho"]

        if head.startswith(b"\x7fELF") and "elf" in registry:
            return registry["elf"]

        if head.startswith(b"MZ") and "pe" in registry and len(head) >= 0x40:
            pe_off = int.from_bytes(head[0x3C:0x40], "little")
            sig = b""
            if 0x40 <= pe_off and pe_off + 4 <= len(head):
                sig = head[pe_off : pe_off + 4]
            elif pe_off >= 0x40:
                try:
                    with path.open("rb") as fh:
                        fh.seek(pe_off)
                        sig = fh.read(4)
                except OSError:
                    sig = b""
            if sig == b"PE\x00\x00":
                return registry["pe"]

        if len(head) >= 8 and head[:4] == _WASM_MAGIC and "wasm" in registry:
            return registry["wasm"]

        if len(head) >= 4 and head[:4] in _PCAP_MAGICS and "pcap" in registry:
            return registry["pcap"]

        if "firmware" in registry and any(head.startswith(m) for m in _FIRMWARE_HEAD_MAGICS):
            return registry["firmware"]

        if "script_stager" in registry and is_script_stager_bytes(head, name=path.name):
            return registry["script_stager"]

        if "shellcode" in registry and is_shellcode_bytes(head):
            return registry["shellcode"]

    # 3. Fallback to any registered plugin matching file extension by (-priority, name)
    ext_matches = sorted(
        (p for p in registry.values() if suffix and suffix in p.formats),
        key=lambda p: (-p.priority, p.name),
    )
    return ext_matches[0] if ext_matches else None


def inspect_with_adapter(
    path: str | Path,
    *,
    adapter_name: str = "",
    include_entry_points: bool = True,
    entry_points_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Inspect `path` with an explicit or auto-detected AdapterPlugin."""
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"target path does not exist: {target}")

    discovery = discover_adapter_plugins(
        include_builtins=True,
        entry_points_fn=entry_points_fn if include_entry_points else (lambda group="": []),
    )
    plugins: dict[str, AdapterPlugin] = discovery["plugins"]

    clean_name = adapter_name.strip().lower()
    if clean_name:
        if clean_name not in plugins:
            available = ", ".join(sorted(plugins))
            raise ValueError(f"unknown adapter {adapter_name!r}; available: {available}")
        selected = plugins[clean_name]
    else:
        detected = detect_adapter_for_file(target, plugins)
        if detected is None:
            available = ", ".join(sorted(plugins))
            raise ValueError(
                f"could not auto-detect adapter for {target.name}; specify --adapter ({available})"
            )
        selected = detected

    findings = selected.inspect_fn(target)
    return {
        "schema": "reverselab.adapter_result.v1",
        "adapter": selected.name,
        "source": selected.source,
        "version": selected.version,
        "path": str(target),
        "findings": findings,
    }
