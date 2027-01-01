"""Zero-dependency pure-Python Mach-O, Universal Fat, and iOS IPA static analyzer.

Parses Mach-O 32/64 headers (LE/BE), Universal Fat slices, Load Commands
(`LC_SEGMENT*`, `LC_LOAD*_DYLIB`, `LC_RPATH`, `LC_ID_DYLIB`, `LC_UUID`, `LC_MAIN`,
`LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO*`), ObjC/Swift metadata sections, embedded
code-signature XML entitlements, and iOS `.ipa` ZIP `Info.plist` + main binary.
"""

from __future__ import annotations

import datetime as _dt
import plistlib
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .._binary import DART_SNAPSHOT_MAGIC, read_cstr, sha256_file

_MAX_FILE_BYTES = 128 * 1024 * 1024
_MAX_PLIST_BYTES = 4 * 1024 * 1024
_MAX_CODESIG_BYTES = 4 * 1024 * 1024
_MAX_ENTITLEMENTS_XML_BYTES = 256 * 1024

_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBAFECA

_CPU_TYPES: dict[int, str] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}

_FILE_TYPES: dict[int, str] = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    3: "MH_FVMLIB",
    4: "MH_CORE",
    5: "MH_PRELOAD",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
}

# Mach-O header flags
_MH_ALLOW_STACK_EXECUTION = 0x00020000
_MH_PIE = 0x00200000
_MH_NO_HEAP_EXECUTION = 0x01000000

# Load commands
_LC_SEGMENT = 0x1
_LC_UUID = 0x1B
_LC_SEGMENT_64 = 0x19
_LC_LOAD_DYLIB = 0xC
_LC_ID_DYLIB = 0xD
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_REEXPORT_DYLIB = 0x8000001F
_LC_LAZY_LOAD_DYLIB = 0x20
_LC_LOAD_UPWARD_DYLIB = 0x80000023
_LC_RPATH = 0x8000001C
_LC_CODE_SIGNATURE = 0x1D
_LC_ENCRYPTION_INFO = 0x21
_LC_ENCRYPTION_INFO_64 = 0x2C
_LC_MAIN = 0x80000028

_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
_CSMAGIC_EMBEDDED_ENTITLEMENTS_DER = 0xFADE7172

_CS_ADHOC = 0x00000002
_CS_RUNTIME = 0x00010000
_CS_LINKER_SIGNED = 0x00020000

_DANGEROUS_ENTITLEMENTS = frozenset(
    {
        "com.apple.security.get-task-allow",
        "get-task-allow",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.private.security.no-container",
    }
)

_PLIST_XML_RE = re.compile(rb"<\?xml[\s\S]*?</plist>", re.IGNORECASE)


def _json_safe_plist(obj: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        return str(obj)[:120]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)[:128].hex()
    if isinstance(obj, (_dt.datetime, _dt.date)):
        return obj.isoformat()
    if isinstance(obj, plistlib.UID):
        return int(obj.data)
    if isinstance(obj, dict):
        return {str(k): _json_safe_plist(v, depth=depth + 1) for k, v in list(obj.items())[:64]}
    if isinstance(obj, (list, tuple)):
        return [_json_safe_plist(v, depth=depth + 1) for v in obj[:64]]
    return str(obj)[:200]


def _read_zip_member_bounded(zf: zipfile.ZipFile, member: str, max_bytes: int, label: str) -> bytes:
    info = zf.getinfo(member)
    if info.file_size > max_bytes:
        raise ValueError(f"IPA {label} exceeds {max_bytes} byte cap: {info.file_size}")
    try:
        with zf.open(info, "r") as fh:
            blob = fh.read(max_bytes + 1)
    except (RuntimeError, NotImplementedError, zlib.error, zipfile.BadZipFile, EOFError, OSError) as exc:
        raise ValueError(f"IPA {label} could not be extracted: {exc}") from exc
    if len(blob) > max_bytes:
        raise ValueError(f"IPA {label} decompressed stream exceeds {max_bytes} byte cap")
    return blob


def _cstr(blob: bytes, offset: int, limit: int) -> str:
    return read_cstr(blob, offset, end_limit=limit, strip=True)


def _extract_entitlements_from_codesig(blob: bytes) -> dict[str, Any]:
    """Parse CSMAGIC_EMBEDDED_SIGNATURE SuperBlob to extract CodeDirectory flags and entitlements."""
    out: dict[str, Any] = {
        "present": False,
        "entitlements": {},
        "dangerous_entitlements": [],
        "code_signature": {
            "signing_id": "",
            "flags_hex": "",
            "adhoc_signed": False,
            "hardened_runtime": False,
            "linker_signed": False,
            "has_der_entitlements": False,
        },
    }
    if len(blob) < 12:
        return out
    magic, _length, count = struct.unpack_from(">III", blob, 0)
    if magic != _CSMAGIC_EMBEDDED_SIGNATURE:
        # Fallback: direct XML plist scan inside code signature region
        m = _PLIST_XML_RE.search(blob[:262144])
        if m:
            try:
                parsed = plistlib.loads(m.group(0))
                if isinstance(parsed, dict):
                    out["present"] = True
                    out["entitlements"] = _json_safe_plist(parsed)
                    out["dangerous_entitlements"] = sorted(
                        k for k, v in parsed.items() if k in _DANGEROUS_ENTITLEMENTS and bool(v)
                    )
            except Exception:
                pass
        return out

    out["present"] = True
    cs_info = out["code_signature"]
    for i in range(min(count, 32)):
        idx_off = 12 + i * 8
        if idx_off + 8 > len(blob):
            break
        _slot_type, sub_off = struct.unpack_from(">II", blob, idx_off)
        if sub_off + 8 > len(blob):
            continue
        sub_magic, sub_len = struct.unpack_from(">II", blob, sub_off)
        sub_end = min(len(blob), sub_off + sub_len)
        if sub_magic == _CSMAGIC_CODEDIRECTORY and sub_len >= 24 and sub_off + 24 <= len(blob):
            _version, cs_flags, _hash_off, ident_off = struct.unpack_from(">IIII", blob, sub_off + 8)
            signing_id = ""
            if 24 <= ident_off < sub_len:
                signing_id = _cstr(blob, sub_off + ident_off, sub_end)
            cs_info["signing_id"] = signing_id
            cs_info["flags_hex"] = f"0x{cs_flags:08x}"
            cs_info["adhoc_signed"] = bool(cs_flags & _CS_ADHOC)
            cs_info["hardened_runtime"] = bool(cs_flags & _CS_RUNTIME)
            cs_info["linker_signed"] = bool(cs_flags & _CS_LINKER_SIGNED)
        elif sub_magic == _CSMAGIC_EMBEDDED_ENTITLEMENTS and 8 <= sub_len <= _MAX_ENTITLEMENTS_XML_BYTES:
            xml_bytes = blob[sub_off + 8 : sub_end]
            try:
                parsed = plistlib.loads(xml_bytes)
                if isinstance(parsed, dict):
                    out["entitlements"] = _json_safe_plist(parsed)
                    out["dangerous_entitlements"] = sorted(
                        k for k, v in parsed.items() if k in _DANGEROUS_ENTITLEMENTS and bool(v)
                    )
            except Exception:
                pass
        elif sub_magic == _CSMAGIC_EMBEDDED_ENTITLEMENTS_DER:
            cs_info["has_der_entitlements"] = True
    return out


def _parse_macho_slice(data: bytes, offset: int = 0, size: int | None = None) -> dict[str, Any]:
    end_limit = len(data) if size is None else min(len(data), offset + size)
    if end_limit - offset < 28:
        raise ValueError("Mach-O slice too small")

    raw_magic_be = struct.unpack_from(">I", data, offset)[0]
    raw_magic_le = struct.unpack_from("<I", data, offset)[0]
    if raw_magic_le == _MH_MAGIC_64:
        endian, is_64 = "<", True
    elif raw_magic_be == _MH_MAGIC_64:
        endian, is_64 = ">", True
    elif raw_magic_le == _MH_MAGIC:
        endian, is_64 = "<", False
    elif raw_magic_be == _MH_MAGIC:
        endian, is_64 = ">", False
    else:
        raise ValueError(f"unsupported Mach-O magic: 0x{raw_magic_be:08x}")

    hdr_size = 32 if is_64 else 28
    if offset + hdr_size > end_limit:
        raise ValueError("truncated Mach-O header")

    if is_64:
        _m, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
            f"{endian}IIIIIIII", data, offset
        )
    else:
        _m, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
            f"{endian}IIIIIII", data, offset
        )

    arch = _CPU_TYPES.get(cputype, f"cpu_0x{cputype:x}")
    if cputype == 0x0100000C and (cpusubtype & 0xFF) == 2:
        arch = "arm64e"

    segments: list[dict[str, Any]] = []
    dylibs: list[str] = []
    rpaths: list[str] = []
    id_dylib = ""
    uuid_str = ""
    entry_offset: int | None = None
    has_restrict = False
    objc_sections: list[str] = []
    swift_sections: list[str] = []
    has_codesig = False
    entitlements_info: dict[str, Any] = {
        "present": False,
        "entitlements": {},
        "dangerous_entitlements": [],
        "code_signature": {
            "signing_id": "",
            "flags_hex": "",
            "adhoc_signed": False,
            "hardened_runtime": False,
            "linker_signed": False,
            "has_der_entitlements": False,
        },
    }
    encryption: dict[str, Any] = {"present": False, "cryptid": 0, "encrypted": False}

    pos = offset + hdr_size
    cmds_end = min(end_limit, pos + sizeofcmds)
    for _ in range(min(ncmds, 512)):
        if pos + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            break

        if cmd == _LC_SEGMENT_64 and cmdsize >= 72:
            segname = _cstr(data, pos + 8, pos + 24)
            vmaddr, vmsize, fileoff, filesize, _maxprot, _initprot, nsects, _sflags = struct.unpack_from(
                f"{endian}QQQQIIII", data, pos + 24
            )
            if segname == "__RESTRICT":
                has_restrict = True
            sec_names: list[str] = []
            spos = pos + 72
            for _s in range(min(nsects, 256)):
                if spos + 80 > pos + cmdsize:
                    break
                sname = _cstr(data, spos, spos + 16)
                sec_names.append(sname)
                if sname.startswith("__objc_"):
                    objc_sections.append(sname)
                elif sname.startswith("__swift"):
                    swift_sections.append(sname)
                spos += 80
            segments.append(
                {
                    "name": segname,
                    "vmaddr": hex(vmaddr),
                    "vmsize": vmsize,
                    "fileoff": hex(fileoff),
                    "filesize": filesize,
                    "sections": sec_names[:40],
                }
            )
        elif cmd == _LC_SEGMENT and cmdsize >= 56:
            segname = _cstr(data, pos + 8, pos + 24)
            vmaddr, vmsize, fileoff, filesize, _maxprot, _initprot, nsects, _sflags = struct.unpack_from(
                f"{endian}IIIIIIII", data, pos + 24
            )
            if segname == "__RESTRICT":
                has_restrict = True
            sec_names = []
            spos = pos + 56
            for _s in range(min(nsects, 256)):
                if spos + 68 > pos + cmdsize:
                    break
                sname = _cstr(data, spos, spos + 16)
                sec_names.append(sname)
                if sname.startswith("__objc_"):
                    objc_sections.append(sname)
                elif sname.startswith("__swift"):
                    swift_sections.append(sname)
                spos += 68
            segments.append(
                {
                    "name": segname,
                    "vmaddr": hex(vmaddr),
                    "vmsize": vmsize,
                    "fileoff": hex(fileoff),
                    "filesize": filesize,
                    "sections": sec_names[:40],
                }
            )
        elif cmd in (
            _LC_LOAD_DYLIB,
            _LC_LOAD_WEAK_DYLIB,
            _LC_REEXPORT_DYLIB,
            _LC_LAZY_LOAD_DYLIB,
            _LC_LOAD_UPWARD_DYLIB,
        ) and cmdsize >= 24:
            str_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            if 24 <= str_off < cmdsize:
                name = _cstr(data, pos + str_off, pos + cmdsize)
                if name and len(dylibs) < 200:
                    dylibs.append(name)
        elif cmd == _LC_ID_DYLIB and cmdsize >= 24:
            str_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            if 24 <= str_off < cmdsize:
                id_dylib = _cstr(data, pos + str_off, pos + cmdsize)
        elif cmd == _LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            if 12 <= str_off < cmdsize:
                rp = _cstr(data, pos + str_off, pos + cmdsize)
                if rp:
                    rpaths.append(rp)
        elif cmd == _LC_UUID and cmdsize >= 24:
            raw_u = data[pos + 8 : pos + 24]
            hx = raw_u.hex().upper()
            uuid_str = f"{hx[:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:]}"
        elif cmd == _LC_MAIN and cmdsize >= 24:
            entry_offset = struct.unpack_from(f"{endian}Q", data, pos + 8)[0]
        elif cmd == _LC_CODE_SIGNATURE and cmdsize >= 16 and not has_codesig:
            has_codesig = True
            dataoff, datasize = struct.unpack_from(f"{endian}II", data, pos + 8)
            cs_start = offset + dataoff
            cs_end = min(end_limit, cs_start + min(datasize, _MAX_CODESIG_BYTES))
            if cs_start < cs_end:
                entitlements_info = _extract_entitlements_from_codesig(data[cs_start:cs_end])
        elif cmd in (_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}III", data, pos + 8)
            encryption = {
                "present": True,
                "cryptoff": hex(cryptoff),
                "cryptsize": cryptsize,
                "cryptid": cryptid,
                "encrypted": cryptid != 0,
            }

        pos += cmdsize

    cs_summary = entitlements_info["code_signature"]
    hardening = {
        "pie": bool(flags & _MH_PIE),
        "allow_stack_execution": bool(flags & _MH_ALLOW_STACK_EXECUTION),
        "no_heap_execution": bool(flags & _MH_NO_HEAP_EXECUTION),
        "restrict_segment": has_restrict,
        "code_signed": has_codesig,
        "adhoc_signed": bool(cs_summary["adhoc_signed"]),
        "hardened_runtime": bool(cs_summary["hardened_runtime"]),
    }
    return {
        "arch": arch,
        "bits": 64 if is_64 else 32,
        "endian": "little" if endian == "<" else "big",
        "filetype": _FILE_TYPES.get(filetype, f"0x{filetype:x}"),
        "uuid": uuid_str,
        "entry_offset": hex(entry_offset) if entry_offset is not None else "",
        "id_dylib": id_dylib,
        "hardening": hardening,
        "code_signature": cs_summary,
        "encryption": encryption,
        "entitlements": entitlements_info["entitlements"],
        "dangerous_entitlements": entitlements_info["dangerous_entitlements"],
        "segments": segments,
        "dylibs": dylibs,
        "rpaths": rpaths,
        "has_objc": bool(objc_sections),
        "has_swift": bool(swift_sections),
        "objc_sections": sorted(set(objc_sections)),
        "swift_sections": sorted(set(swift_sections)),
    }


def _parse_macho_or_fat_bytes(data: bytes) -> dict[str, Any]:
    if len(data) < 12:
        raise ValueError("file is too small to be a Mach-O or Fat binary")
    magic_be = struct.unpack_from(">I", data, 0)[0]

    # Universal Fat Binary (big-endian header by spec)
    if magic_be in (_FAT_MAGIC, _FAT_MAGIC_64):
        nfat_arch = struct.unpack_from(">I", data, 4)[0]
        # Disambiguate Java .class (0xCAFEBABE followed by minor/major class version >= 45)
        if nfat_arch == 0 or nfat_arch > 32:
            raise ValueError("0xCAFEBABE header looks like a Java class file, not a Universal Mach-O Fat binary")
        is_fat64 = magic_be == _FAT_MAGIC_64
        ent_size = 32 if is_fat64 else 20
        min_slice_off = 8 + nfat_arch * ent_size
        slices: list[dict[str, Any]] = []
        skipped_slices: list[str] = []
        seen_ranges: set[tuple[int, int]] = set()
        for i in range(nfat_arch):
            ep = 8 + i * ent_size
            if ep + ent_size > len(data):
                skipped_slices.append(f"slice {i}: truncated arch table entry")
                break
            if is_fat64:
                _cpu, _sub, s_off, s_size, _align, _res = struct.unpack_from(">IIQQII", data, ep)
            else:
                _cpu, _sub, s_off, s_size, _align = struct.unpack_from(">IIIII", data, ep)
            if s_off < min_slice_off or s_off + s_size > len(data):
                skipped_slices.append(f"slice {i} at {hex(s_off)}: out-of-bounds range (size={s_size})")
                continue
            if (s_off, s_size) in seen_ranges:
                skipped_slices.append(f"slice {i} at {hex(s_off)}: duplicate slice range skipped")
                continue
            seen_ranges.add((s_off, s_size))
            try:
                slices.append(_parse_macho_slice(data, offset=s_off, size=s_size))
            except ValueError as exc:
                skipped_slices.append(f"slice {i} at {hex(s_off)}: {exc}")
                continue
        if not slices:
            raise ValueError("Universal Mach-O Fat container had no valid slices")
        return {"is_fat": True, "slice_count": len(slices), "slices": slices, "skipped_slices": skipped_slices}

    single = _parse_macho_slice(data, offset=0)
    return {"is_fat": False, "slice_count": 1, "slices": [single], "skipped_slices": []}


def inspect_macho(path: str | Path) -> dict[str, Any]:
    """Statically inspect a Mach-O binary, Universal Fat binary, or iOS `.ipa` archive."""
    file_path = Path(path).expanduser().resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"Mach-O/IPA file does not exist: {file_path}")
    file_size = file_path.stat().st_size
    if file_size > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte static inspection cap: {file_size}")

    sha256 = sha256_file(file_path)
    unknowns: list[dict[str, str]] = []
    ipa_info: dict[str, Any] = {"is_ipa": False}
    il2cpp_metadata: dict[str, Any] | None = None
    flutter_snapshot: dict[str, Any] | None = None

    with file_path.open("rb") as fh:
        head4 = fh.read(4)

    if head4 == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                plist_candidates = [
                    n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)
                ]
                if not plist_candidates:
                    raise ValueError("ZIP archive is not an iOS .ipa (missing Payload/*.app/Info.plist)")
                plist_path = plist_candidates[0]
                app_dir = plist_path.rsplit("/", 1)[0]
                plist_bytes = _read_zip_member_bounded(zf, plist_path, _MAX_PLIST_BYTES, "Info.plist")
                try:
                    plist_obj = plistlib.loads(plist_bytes)
                except Exception as exc:
                    raise ValueError(f"invalid IPA Info.plist: {exc}") from exc
                if not isinstance(plist_obj, dict):
                    raise ValueError("IPA Info.plist root is not a dictionary")
                bundle_exec = str(plist_obj.get("CFBundleExecutable") or "")
                ipa_info = {
                    "is_ipa": True,
                    "bundle_id": str(plist_obj.get("CFBundleIdentifier") or ""),
                    "bundle_name": str(plist_obj.get("CFBundleName") or ""),
                    "version": str(plist_obj.get("CFBundleShortVersionString") or ""),
                    "executable": bundle_exec,
                    "min_os_version": str(plist_obj.get("MinimumOSVersion") or ""),
                }
                exec_member = f"{app_dir}/{bundle_exec}" if bundle_exec else ""
                if not exec_member or exec_member not in names:
                    raise ValueError(f"IPA main executable not found in archive: {exec_member!r}")
                binary_bytes = _read_zip_member_bounded(zf, exec_member, _MAX_FILE_BYTES, "main executable")

                meta_candidates = [
                    n for n in names if n.startswith(f"{app_dir}/") and n.lower().endswith("global-metadata.dat")
                ]
                canonical_ipa_meta = f"{app_dir}/Data/Managed/Metadata/global-metadata.dat".lower()
                meta_candidates.sort(key=lambda n: (0 if n.lower() == canonical_ipa_meta else 1, len(n)))
                for meta_member in meta_candidates[:4]:
                    from .il2cpp import inspect_il2cpp_metadata_bytes

                    try:
                        meta_bytes = _read_zip_member_bounded(
                            zf, meta_member, 32 * 1024 * 1024, "IL2CPP global-metadata.dat"
                        )
                        il2cpp_res = inspect_il2cpp_metadata_bytes(meta_bytes, name=meta_member)
                        il2cpp_metadata = {
                            "source_entry": meta_member,
                            "is_il2cpp_metadata": bool(il2cpp_res.get("is_il2cpp_metadata")),
                            "encrypted_or_obfuscated": bool(il2cpp_res.get("encrypted_or_obfuscated")),
                            "metadata_version": il2cpp_res.get("metadata_version"),
                            "counts": il2cpp_res.get("counts") or {},
                            "user_assemblies": il2cpp_res.get("user_assemblies") or [],
                            "suspicious_methods": (il2cpp_res.get("suspicious_methods") or [])[:40],
                            "high_signal_literals": (il2cpp_res.get("high_signal_literals") or [])[:40],
                            "urls": il2cpp_res.get("urls") or [],
                            "ips": il2cpp_res.get("ips") or [],
                        }
                        unknowns.extend(il2cpp_res.get("unknowns") or [])
                        break
                    except ValueError as exc:
                        unknowns.append({"scope": "il2cpp_metadata", "detail": f"{meta_member}: {exc}"})

                app_fw_member = next(
                    (n for n in names if n == f"{app_dir}/Frameworks/App.framework/App"),
                    None,
                )
                if app_fw_member is not None:
                    from .il2cpp import inspect_il2cpp_metadata_bytes

                    try:
                        fw_bytes = _read_zip_member_bounded(
                            zf, app_fw_member, 32 * 1024 * 1024, "Flutter App.framework"
                        )
                        dart_res = inspect_il2cpp_metadata_bytes(fw_bytes, name=app_fw_member)
                        if dart_res.get("is_flutter_snapshot"):
                            flutter_snapshot = {
                                "source_entry": app_fw_member,
                                **(dart_res.get("flutter_snapshot") or {}),
                                "urls": dart_res.get("urls") or [],
                            }
                            unknowns.extend(dart_res.get("unknowns") or [])
                    except ValueError as exc:
                        unknowns.append({"scope": "flutter_snapshot", "detail": f"{app_fw_member}: {exc}"})
        except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError) as exc:
            raise ValueError(f"file is not a valid ZIP/IPA: {file_path} ({exc})") from exc
    else:
        binary_bytes = file_path.read_bytes()
        if DART_SNAPSHOT_MAGIC in binary_bytes[: 32 * 1024 * 1024]:
            from .il2cpp import inspect_il2cpp_metadata_bytes

            try:
                dart_res = inspect_il2cpp_metadata_bytes(binary_bytes, name=file_path.name)
                if dart_res.get("is_flutter_snapshot"):
                    flutter_snapshot = {
                        "source_entry": file_path.name,
                        **(dart_res.get("flutter_snapshot") or {}),
                        "urls": dart_res.get("urls") or [],
                    }
                    unknowns.extend(dart_res.get("unknowns") or [])
            except ValueError:
                pass

    parsed = _parse_macho_or_fat_bytes(binary_bytes)
    primary = parsed["slices"][0]
    skipped = parsed.get("skipped_slices") or []
    if skipped:
        unknowns.append(
            {
                "scope": "macho_fat_slices",
                "detail": f"Skipped {len(skipped)} invalid Fat slice(s): {'; '.join(skipped[:4])}",
            }
        )

    for sl in parsed["slices"]:
        if (sl.get("encryption") or {}).get("encrypted"):
            unknowns.append(
                {
                    "scope": "macho_fairplay",
                    "detail": (
                        f"Slice {sl['arch']} has LC_ENCRYPTION_INFO cryptid={sl['encryption']['cryptid']} "
                        "(App Store FairPlay encrypted); decrypt on device before disassembly."
                    ),
                }
            )
        if not (sl.get("hardening") or {}).get("code_signed"):
            unknowns.append(
                {
                    "scope": "macho_signature",
                    "detail": f"Slice {sl['arch']} has no LC_CODE_SIGNATURE load command.",
                }
            )

    out: dict[str, Any] = {
        "file": str(file_path),
        "file_size": file_size,
        "sha256": sha256,
        "format": "ipa" if ipa_info["is_ipa"] else ("macho_fat" if parsed["is_fat"] else "macho"),
        "ipa": ipa_info,
        "is_fat": parsed["is_fat"],
        "slice_count": parsed["slice_count"],
        "archs": [s["arch"] for s in parsed["slices"]],
        "primary": primary,
        "slices": parsed["slices"],
        "unknowns": unknowns,
    }
    if il2cpp_metadata is not None:
        out["il2cpp_metadata"] = il2cpp_metadata
    if flutter_snapshot is not None:
        out["flutter_snapshot"] = flutter_snapshot
    return out
