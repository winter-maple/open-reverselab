"""Universal zero-dependency Binary Autonomous RE Loop (`reverselab.re_loop.v1`).

Chains the complete offline reverse-engineering lifecycle for any supported binary,
mobile package, desktop bundle, or firmware image:
  1. Target fingerprinting & multi-layer adapter planning (built-in + `entry_points`)
  2. Fault-isolated zero-dependency static inspection across planned adapters
  3. Domain-specific signal mining (packers, hardening, FairPlay, crypto crates, entropy, IPC)
  4. Automatic KB attack-network routing across all 4 KB boards
  5. Evidence-grounded Case Investigation Ledger persistence (anti-hallucination invariant)
  6. Next-action planning (`STATUS: CONTINUE | DONE`) & Markdown provenance report export
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .boards import kb_board_dirs
from .case_ledger import (
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    summarize_case_ledger,
    upsert_claim,
)
from .kb_search import search_board_dir
from .manifest import build_base_manifest, load_manifest, save_manifest
from .plugins import (
    AdapterPlugin,
    detect_adapter_for_file,
    discover_adapter_plugins,
)

RE_LOOP_SCHEMA = "reverselab.re_loop.v1"

_X64_SYSCALL_STUB_RE = re.compile(rb"\x4c\x8b\xd1\xb8....\x0f\x05", re.DOTALL)
_RUST_QUICK_MARKERS = (b"RUST_BACKTRACE", b"core::panicking::", b"/cargo/registry/src/", b"rustc ")
_GO_QUICK_MARKERS = (b"\xff Go buildinf:", b"go.buildid", b"runtime.main")
_PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

_ADAPTER_TO_BOARD: dict[str, str] = {
    "apk": "android",
    "elf": "general",
    "macho": "general",
    "python_bundle": "general",
    "electron": "general",
    "go": "general",
    "rust": "general",
    "firmware": "general",
    "pe_dotnet_lite": "windows",
}


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _repo_root_default() -> Path:
    return Path(__file__).resolve().parents[1]


def _make_evidence_id(adapter: str, target_name: str, findings: dict[str, Any]) -> str:
    raw = json.dumps({"target": target_name, "adapter": adapter, "findings": findings}, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    safe = "".join(c if c.isalnum() else "_" for c in adapter).strip("_")[:32] or "adapter"
    return f"ev_auto_{safe}_{digest}"


def _inspect_pe_lite(path: Path) -> dict[str, Any]:
    """Minimal pure-Python PE32/PE32+ triage fallback when no specialized container matched."""
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    if len(data) < 0x80 or data[:2] != b"MZ":
        return {"is_pe": False, "sha256": sha256, "unknowns": []}
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return {"is_pe": False, "sha256": sha256, "unknowns": []}
    machine, num_sections = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    is_64 = opt_magic == 0x20B
    dd_off = opt_off + (112 if is_64 else 96)
    is_managed = False
    if dd_off + 15 * 8 <= len(data):
        cli_rva, cli_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
        is_managed = cli_rva > 0 and cli_size >= 72

    has_syscall_stub = bool(_X64_SYSCALL_STUB_RE.search(data))
    anti_debug_hits = [
        name.decode("ascii")
        for name in (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess", b"VirtualProtect")
        if name in data
    ]
    arch_map = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "arm64"}
    unknowns: list[dict[str, str]] = []
    if not is_managed:
        unknowns.append(
            {
                "scope": "pe_decompilation",
                "detail": "Native PE binary requires IDA/Ghidra headless summary (static_headless_analyze) for function-level CFG/decompilation.",
            }
        )
    return {
        "is_pe": True,
        "sha256": sha256,
        "file_size": len(data),
        "arch": arch_map.get(machine, hex(machine)),
        "bits": 64 if is_64 else 32,
        "section_count": num_sections,
        "opt_size": opt_size,
        "is_managed": is_managed,
        "has_syscall_stub": has_syscall_stub,
        "anti_debug_markers": anti_debug_hits,
        "unknowns": unknowns,
    }


def _plan_adapters(
    target: Path,
    plugins: dict[str, AdapterPlugin],
    explicit_adapters: list[str] | None = None,
) -> list[str]:
    """Select primary + layered secondary zero-dependency adapters for `target`."""
    if explicit_adapters:
        planned: list[str] = []
        for raw_name in explicit_adapters:
            clean = raw_name.strip().lower()
            if not clean:
                continue
            if clean != "pe_dotnet_lite" and clean not in plugins:
                available = ", ".join(sorted(plugins))
                raise ValueError(f"unknown adapter {raw_name!r}; available: {available}")
            if clean not in planned:
                planned.append(clean)
        return planned

    planned = []
    primary = detect_adapter_for_file(target, plugins)
    if primary is not None:
        planned.append(primary.name)

    # Probe cheap content markers for layered binary toolchains (Rust / Go / PyInstaller / PE)
    sample_bytes = b""
    if target.is_file():
        try:
            with target.open("rb") as fh:
                head = fh.read(2 * 1024 * 1024)
                fh.seek(0, 2)
                size = fh.tell()
                tail = b""
                if size > len(head):
                    fh.seek(max(0, size - 65536))
                    tail = fh.read(65536)
            sample_bytes = head + tail
        except OSError:
            sample_bytes = b""

    if not planned and sample_bytes.startswith(b"MZ"):
        planned.append("pe_dotnet_lite")

    if "rust" in plugins and "rust" not in planned:
        if sum(1 for m in _RUST_QUICK_MARKERS if m in sample_bytes) >= 2:
            planned.append("rust")

    if "go" in plugins and "go" not in planned:
        if any(m in sample_bytes for m in _GO_QUICK_MARKERS):
            planned.append("go")

    if "python_bundle" in plugins and "python_bundle" not in planned:
        if _PYINSTALLER_MAGIC in sample_bytes:
            planned.append("python_bundle")

    if not planned and "firmware" in plugins and target.is_file():
        planned.append("firmware")

    return planned


def _mine_signals_and_claims(
    adapter_name: str,
    findings: dict[str, Any],
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[str]]:
    """Extract (signals, confirmed_claims, next_actions) deterministically from adapter findings."""
    signals: list[dict[str, str]] = []
    claims: list[dict[str, str]] = []
    actions: list[str] = []

    def _sig(board: str, query: str, category: str, severity: str, summary: str) -> None:
        signals.append(
            {
                "board": board,
                "query": query,
                "category": category,
                "severity": severity,
                "summary": summary,
            }
        )

    if adapter_name == "apk":
        manifest = findings.get("manifest") or {}
        pkg = str(manifest.get("package") or "")
        if pkg:
            claims.append({"text": f"APK package identified as {pkg} (ABIs: {findings.get('abis') or []})", "confidence": "high"})
        packers = findings.get("packers") or []
        if packers:
            pnames = [str(p.get("name") or "") for p in packers]
            _sig("apk-reverse", "脱壳 加固 Frida", "packer", "high", f"APK packer indicators detected: {', '.join(pnames)}")
            claims.append({"text": f"APK exhibits packer signatures: {', '.join(pnames)}", "confidence": "high"})
            actions.append("Run Frida memory DEX dump / android_crypto_unpack_recipe to bypass packer before static decompilation.")
        if manifest.get("debuggable") is True or (manifest.get("exported_components") or []):
            _sig("apk-reverse", "AndroidManifest 导出 组件", "attack_surface", "medium", "Debuggable or exported Android components detected")
            actions.append("Audit exported Android components and intent filters for authentication bypass or IPC abuse.")
        if any(lib.get("java_jni_exports") for lib in (findings.get("native_libs") or [])):
            _sig("apk-reverse", "JNI Native so Frida", "native", "medium", "Native JNI exports detected in bundled .so libraries")
            actions.append("Analyze native .so JNI exports with static_headless_analyze or Frida Interceptor hooks.")

    elif adapter_name == "elf":
        cs = findings.get("checksec") or {}
        arch = str(findings.get("arch") or "unknown")
        claims.append(
            {
                "text": (
                    f"ELF {arch} checksec posture: RELRO={cs.get('relro')}, Canary={cs.get('canary')}, "
                    f"NX={cs.get('nx')}, PIE={cs.get('pie')}, Stripped={cs.get('stripped')}"
                ),
                "confidence": "high",
            }
        )
        if cs.get("nx") is False or cs.get("canary") is False or cs.get("relro") == "none":
            _sig("general", "checksec ELF", "hardening", "high", "Weak ELF memory mitigations detected (NX/Canary/RELRO)")
            actions.append("Generate GDB/pwndbg breakpoints via triage_elf(write_gdb_script=True) and inspect dangerous sinks.")
        if findings.get("high_entropy_sections"):
            secs = ", ".join(str(s) for s in findings["high_entropy_sections"])
            _sig("pe-reverse", "脱壳 高熵", "packing", "high", f"High-entropy ELF section(s): {secs}")
            actions.append(f"Inspect high-entropy ELF section(s) ({secs}) for custom unpacking or encrypted payloads.")
        if findings.get("dangerous_imports"):
            imps = ", ".join(str(x) for x in findings["dangerous_imports"][:8])
            actions.append(f"Trace dangerous ELF imports ({imps}) via static_headless_analyze or GDB breakpoints.")

    elif adapter_name == "macho":
        prim = findings.get("primary") or {}
        archs = findings.get("archs") or []
        hard = prim.get("hardening") or {}
        claims.append(
            {
                "text": f"Mach-O/IPA format={findings.get('format')} archs={archs} PIE={hard.get('pie')} signed={hard.get('code_signed')}",
                "confidence": "high",
            }
        )
        if (prim.get("encryption") or {}).get("encrypted"):
            _sig("general", "iOS Mach-O Frida", "encryption", "high", "Mach-O LC_ENCRYPTION_INFO indicates FairPlay encryption (cryptid != 0)")
            actions.append("Decrypt FairPlay-encrypted Mach-O slice on a jailbroken device (frida-ios-dump) before disassembly.")
        if prim.get("dangerous_entitlements"):
            ents = ", ".join(prim["dangerous_entitlements"])
            _sig("general", "Entitlements Mach-O", "entitlements", "medium", f"High-risk entitlements present: {ents}")
            claims.append({"text": f"Mach-O embeds dangerous entitlements: {ents}", "confidence": "high"})
        if prim.get("has_objc") or prim.get("has_swift"):
            actions.append("Inspect ObjC/Swift metadata sections and dynamic dylib hooks via Frida or IDA/Ghidra.")

    elif adapter_name == "rust":
        if findings.get("is_rust"):
            ver = findings.get("rustc_version") or "unknown"
            claims.append(
                {
                    "text": f"Rust binary confirmed (rustc={ver}, crates={findings.get('crate_count', 0)}, posture={findings.get('strip_posture')})",
                    "confidence": "high",
                }
            )
            if findings.get("crypto_crates"):
                cc = ", ".join(findings["crypto_crates"])
                _sig("general", "AES 加密 算法", "crypto", "medium", f"Rust crypto crates recovered: {cc}")
                actions.append(f"Cross-reference Rust crypto crates ({cc}) and local panic paths ({findings.get('local_sources', [])[:3]}) in disassembler.")
            if findings.get("async_crates"):
                ac = ", ".join(findings["async_crates"])
                _sig("general", "协议 网络", "network", "low", f"Rust network/async crates recovered: {ac}")

    elif adapter_name == "firmware":
        fs = findings.get("filesystems") or []
        boots = findings.get("bootloaders") or []
        claims.append(
            {
                "text": (
                    f"Firmware scan found {findings.get('signature_count', 0)} signatures "
                    f"(bootloaders={boots}, filesystems={fs}, overall_entropy={findings.get('overall_entropy')})"
                ),
                "confidence": "high",
            }
        )
        if fs or boots:
            _sig("general", "固件 firmware", "firmware", "medium", f"Firmware bootloaders={boots} filesystems={fs}")
            actions.append("Extract detected firmware filesystem/bootloader partitions by offset and audit embedded init/auth scripts.")
        if findings.get("unexplained_high_entropy_count", 0) > 0:
            _sig("general", "加密 算法", "encryption", "high", "Unexplained high-entropy firmware partition detected")
            actions.append("Analyze bootloader/updater binary to recover decryption routine for unexplained high-entropy firmware blocks.")
        if findings.get("pem_blocks"):
            actions.append("Inspect embedded PEM certificates/keys for hardcoded trust anchors or private key material.")

    elif adapter_name == "python_bundle":
        btype = str(findings.get("bundle_type") or "unknown")
        if findings.get("is_python_bundle"):
            claims.append({"text": f"Python bundle identified as {btype}", "confidence": "high"})
            _sig("general", "Python PyInstaller pyc", "python_bundle", "medium", f"Python bundle ({btype}) detected")
            if btype == "pyinstaller" and (findings.get("pyinstaller") or {}).get("has_crypto_key"):
                actions.append("Extract pyimod00_crypto_key from PyInstaller CArchive before decrypting PYZ bytecode entries.")
            else:
                actions.append("Decompile recovered .pyc / PYZ modules and audit embedded constants and network/crypto calls.")

    elif adapter_name == "electron":
        if findings.get("is_electron"):
            sec_cnt = len(findings.get("security_findings") or [])
            claims.append(
                {
                    "text": f"Electron app ({(findings.get('metadata') or {}).get('name')}) with {sec_cnt} security findings and {findings.get('ipc_channel_count', 0)} IPC channels",
                    "confidence": "high",
                }
            )
            if sec_cnt > 0:
                _sig("general", "Electron IPC contextIsolation", "electron_security", "high", f"{sec_cnt} Electron BrowserWindow security issues detected")
                actions.append("Audit Electron preload/IPC handlers and insecure webPreferences (nodeIntegration/contextIsolation/webSecurity).")

    elif adapter_name == "go":
        if findings.get("is_go"):
            claims.append(
                {
                    "text": f"Go binary ({findings.get('compiler_version')}, module={findings.get('module_path')})",
                    "confidence": "high",
                }
            )
            _sig("general", "Go", "go_binary", "low", f"Go binary module={findings.get('module_path')}")
            actions.append("Use recovered pclntab user function symbols to focus static_headless_analyze on business logic.")

    elif adapter_name == "pe_dotnet_lite":
        if findings.get("is_pe"):
            claims.append(
                {
                    "text": f"PE {findings.get('arch')} binary (managed={findings.get('is_managed')}, syscall_stub={findings.get('has_syscall_stub')})",
                    "confidence": "high",
                }
            )
            if findings.get("is_managed"):
                _sig("pe-reverse", ".NET C# dnSpy", "dotnet", "medium", "Managed .NET PE assembly detected")
                actions.append("Run dotnet_list_types / dotnet_decompile_type to inspect managed IL logic.")
            if findings.get("has_syscall_stub") or findings.get("anti_debug_markers"):
                _sig("pe-reverse", "反调试 YARA", "evasion", "high", "PE anti-debug or direct syscall stub indicators detected")
                actions.append("Run static_headless_analyze -> extract_iocs_from_summary -> make_yara_stub / make_sigma_stub.")

    return signals, claims, actions


def _route_kb_signals(
    signals: list[dict[str, str]],
    repo_root: Path,
    *,
    max_hits_per_signal: int = 3,
) -> list[dict[str, Any]]:
    """Query ReverseLab's KB index across boards for each mined signal."""
    board_dirs = kb_board_dirs(repo_root)
    routed: list[dict[str, Any]] = []
    seen_ids: set[tuple[str, str]] = set()

    for sig in signals:
        board = sig["board"]
        query = sig["query"]
        tech_dir = board_dirs.get(board)
        if tech_dir is None or not tech_dir.is_dir():
            continue
        hits, _err = search_board_dir(query, board, tech_dir)
        for hit in hits[:max_hits_per_signal]:
            key = (board, str(hit.get("id") or ""))
            if key in seen_ids:
                continue
            seen_ids.add(key)
            routed.append(
                {
                    "board": board,
                    "id": hit.get("id", ""),
                    "score": hit.get("score", 0),
                    "signal_category": sig["category"],
                    "query": query,
                    "files": hit.get("files") or [],
                }
            )
    routed.sort(key=lambda item: (-int(item.get("score") or 0), item["board"], item["id"]))
    return routed[:25]


def run_autonomous_re_loop(
    target_path: str | Path,
    *,
    workspace_root: Path | None = None,
    repo_root: Path | None = None,
    case_slug: str = "",
    adapters: list[str] | None = None,
    write_report: bool = True,
    include_entry_points: bool = True,
    evidence_recorder: Any | None = None,
) -> dict[str, Any]:
    """Run one complete zero-dependency autonomous reverse-engineering round on any binary/archive.

    Parameters
    ----------
    target_path:
        Path to the target binary/APK/IPA/Mach-O/ELF/PE/PyInstaller/ASAR/firmware file.
    workspace_root:
        Directory where `cases/<slug>/ai_manifest.json` and `reports/` are persisted.
        Defaults to `repo_root` when omitted.
    repo_root:
        Repository root containing `kb/*/techniques/kb-index.json` for KB signal routing.
    case_slug:
        Optional explicit case slug; auto-derived from target stem if omitted.
    adapters:
        Optional explicit adapter names; auto-planned (primary + layered) when omitted.
    write_report:
        When True, exports a Markdown provenance report under `<workspace_root>/reports/`.
    evidence_recorder:
        Optional callback `(target_name, operation, data, metadata) -> evidence_id` so the
        MCP server can persist adapter payloads directly into `evidence_ledger`.
    """
    resolved_target = Path(target_path).expanduser().resolve()
    if not resolved_target.is_file():
        raise FileNotFoundError(f"target file does not exist: {resolved_target}")

    resolved_repo = (repo_root or _repo_root_default()).resolve()
    resolved_ws = (workspace_root or resolved_repo).resolve()

    discovery = discover_adapter_plugins(
        include_builtins=True,
        entry_points_fn=None if include_entry_points else (lambda group="": []),
    )
    plugins: dict[str, AdapterPlugin] = discovery["plugins"]
    planned = _plan_adapters(resolved_target, plugins, explicit_adapters=adapters)

    raw_slug = case_slug.strip() if case_slug else f"auto-{resolved_target.stem}"
    safe_slug_raw = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_slug).strip(".-_") or "auto-sample"
    clean_slug = normalize_case_slug(safe_slug_raw[:64])

    primary_board = _ADAPTER_TO_BOARD.get(planned[0], "general") if planned else "general"
    manifest_path = resolved_ws / "cases" / clean_slug / "ai_manifest.json"
    if manifest_path.is_file():
        manifest = load_manifest(manifest_path)
        ensure_case_ledger(manifest)
    else:
        manifest = build_base_manifest(
            board=primary_board,
            case=clean_slug,
            name=clean_slug,
            slug=clean_slug,
            paths={"case_dir": f"cases/{clean_slug}", "manifest": f"cases/{clean_slug}/ai_manifest.json"},
            target={"sample": str(resolved_target)},
        )

    adapter_runs: list[dict[str, Any]] = []
    all_signals: list[dict[str, str]] = []
    all_next_actions: list[str] = []
    attached_evidence_ids: list[str] = []

    for adapter_name in planned:
        try:
            if adapter_name == "pe_dotnet_lite":
                findings = _inspect_pe_lite(resolved_target)
            else:
                findings = plugins[adapter_name].inspect_fn(resolved_target)
        except Exception as exc:
            adapter_runs.append({"adapter": adapter_name, "status": "error", "error": str(exc)})
            continue

        op_name = f"re_loop_{adapter_name}"
        if evidence_recorder is not None:
            ev_id = str(
                evidence_recorder(
                    target=resolved_target.name,
                    operation=op_name,
                    data=findings,
                    metadata={"adapter": adapter_name, "case": clean_slug, "sha256": findings.get("sha256", "")},
                )
            )
        else:
            ev_id = _make_evidence_id(adapter_name, resolved_target.name, findings)

        attached_evidence_ids.append(ev_id)
        unknowns_from_adapter = [
            u for u in (findings.get("unknowns") or []) if isinstance(u, dict)
        ]
        attach_evidence(
            manifest,
            evidence_id=ev_id,
            source="reverselab",
            operation=op_name,
            summary=f"Autonomous RE Loop static inspection via `{adapter_name}` on {resolved_target.name}",
            target=resolved_target.name,
            unknowns=unknowns_from_adapter,
        )

        sigs, claims, actions = _mine_signals_and_claims(adapter_name, findings)
        all_signals.extend(sigs)
        all_next_actions.extend(actions)

        existing_statements = {
            str(h.get("statement") or "")
            for h in (manifest.get("hypotheses") or [])
            if isinstance(h, dict)
        }
        for cl in claims:
            if cl["text"] not in existing_statements:
                upsert_claim(
                    manifest,
                    kind="hypothesis",
                    action="add",
                    text=cl["text"],
                    status="confirmed",
                    evidence_ids=[ev_id],
                    confidence=cl.get("confidence", "high"),
                )
                existing_statements.add(cl["text"])

        adapter_runs.append(
            {
                "adapter": adapter_name,
                "status": "ok",
                "evidence_id": ev_id,
                "unknown_count": len(unknowns_from_adapter),
                "signals_found": len(sigs),
            }
        )

    kb_hits = _route_kb_signals(all_signals, resolved_repo)

    # Deduplicate and persist next_actions + autopilot checkpoint metadata
    dedup_actions = list(dict.fromkeys([*(manifest.get("next_actions") or []), *all_next_actions]))
    manifest["next_actions"] = dedup_actions[:20]

    ledger_summary = summarize_case_ledger(manifest)
    open_unknowns = int(ledger_summary["counts"]["unknowns"]["open"])
    loop_status = "DONE" if (open_unknowns == 0 and not all_next_actions and attached_evidence_ids) else "CONTINUE"
    round_id = datetime.now(UTC).strftime("re-%Y%m%dT%H%M%S%fZ")
    autopilot = manifest.setdefault("autopilot", {})
    if isinstance(autopilot, dict):
        autopilot["last_round_id"] = round_id
        autopilot["status"] = loop_status
        autopilot["adapters_executed"] = [r["adapter"] for r in adapter_runs if r["status"] == "ok"]
        autopilot["kb_hits_count"] = len(kb_hits)

    save_manifest(manifest_path, manifest)

    report_path_str = ""
    if write_report:
        report_dir = resolved_ws / "reports" / primary_board
        report_dir.mkdir(parents=True, exist_ok=True)
        report_file = report_dir / f"{clean_slug}_re_report.md"
        md_sections = [render_case_report(manifest).rstrip()]
        if kb_hits:
            md_sections.append("\n## Recommended KB Attack-Network Guides\n")
            for hit in kb_hits[:10]:
                first_file = hit["files"][0] if hit["files"] else ""
                md_sections.append(
                    f"- **[{hit['board']}] `{hit['id']}`** (score={hit['score']}, signal=`{hit['signal_category']}`): `{first_file}`"
                )
        _atomic_write_text(report_file, "\n".join(md_sections) + "\n")
        report_path_str = str(report_file)

    return {
        "schema": RE_LOOP_SCHEMA,
        "status": loop_status,
        "round_id": round_id,
        "case": clean_slug,
        "board": primary_board,
        "target": str(resolved_target),
        "manifest_path": str(manifest_path),
        "report_path": report_path_str,
        "planned_adapters": planned,
        "adapter_runs": adapter_runs,
        "evidence_ids": attached_evidence_ids,
        "signals": all_signals,
        "kb_hits": kb_hits,
        "next_actions": manifest["next_actions"],
        "ledger_counts": ledger_summary["counts"],
    }
