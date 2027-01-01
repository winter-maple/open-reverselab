"""Subcommand handlers for the `open-reverselab` zero-clone CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

from ..batch_scan import render_campaign_markdown, scan_directory
from ..binary_diff import diff_binary_artifacts, render_binary_diff_markdown
from ..bench import (
    BENCH_TASKS,
    export_benchmark_pack,
    grade_submissions,
    render_ablation_markdown,
    render_run_markdown,
    run_ablation_suite,
    run_benchmark,
)
from ..boards import KB_BOARDS, WORKSPACE_BOARDS, resolve_kb_board, resolve_kb_board_dirs
from ..carve import carve_payloads_file
from ..case_ledger import (
    attach_evidence,
    ensure_case_ledger,
    normalize_case_slug,
    render_case_report,
    render_case_report_html,
    summarize_case_ledger,
    upsert_claim,
)
from ..crypto_solve import render_crypto_replay_script, solve_crypto_trace_file
from ..ioc import (
    extract_iocs_from_artifact,
    render_sigma_stub,
    render_yara_stub,
)
from ..kb_search import search_board_dir
from ..manifest import build_base_manifest, load_manifest, manifest_lock, save_manifest
from ..patch import _is_same_target_file, apply_cow_patch
from ..plugins import (
    discover_adapter_plugins,
    discover_mcp_tool_plugins,
    inspect_with_adapter,
)
from ..re_loop import run_autonomous_re_loop
from ..standards_export import export_sarif_log, export_stix_bundle
from ..strings_extract import (
    build_ioc_payload_from_strings_result,
    extract_obfuscated_strings,
)
from ..summary_diff import diff_static_summaries
from ..winlinks import has_reparse_ancestor, is_reparse_point
from ..workspace import has_workspace_markers
from ..yara_eval import evaluate_yara_bytes, verify_yara_rule_file


def _stdout_is_utf8() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower().replace("_", "-")
    return enc in {"utf-8", "utf8", "utf-8-sig"}


def _print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=not _stdout_is_utf8(), indent=2))


def _emit_error(args: argparse.Namespace, message: str, *, code: int = 2) -> int:
    if bool(getattr(args, "json", False)):
        _print_json({"error": message})
    else:
        print(f"error: {message}", file=sys.stderr)
    return code


_CLI_BOARD_ALIASES: dict[str, str] = {
    "web": "ctf-website",
    "ctf": "ctf-website",
    "ctf-website": "ctf-website",
    "apk": "android",
    "apk-reverse": "android",
    "android": "android",
    "pe": "windows",
    "pe-reverse": "windows",
    "windows": "windows",
    "general": "general",
    "misc": "misc",
}


def _normalize_cli_board(raw_board: str) -> str:
    cleaned = str(raw_board or "general").strip().lower()
    mapped = _CLI_BOARD_ALIASES.get(cleaned, cleaned)
    if mapped not in WORKSPACE_BOARDS:
        valid = ", ".join(sorted(WORKSPACE_BOARDS))
        raise ValueError(f"unsupported board {raw_board!r}; expected one of: {valid}")
    return mapped


def _stop_at_for_cli_write(raw_dest: Path, stop_at: Path | None) -> Path | None:
    if stop_at is not None:
        return stop_at
    if not raw_dest.is_absolute():
        return Path.cwd()
    cand_norm = os.path.normcase(os.path.normpath(str(raw_dest)))
    for base in (Path.cwd(), Path(tempfile.gettempdir()), Path(tempfile.gettempdir()).resolve()):
        b_norm = os.path.normcase(os.path.normpath(str(base)))
        if cand_norm == b_norm or cand_norm.startswith(b_norm + os.sep):
            return base
    return raw_dest.parent.parent if len(raw_dest.parents) >= 2 else raw_dest.parent


def _atomic_write_text(
    path: Path,
    text: str,
    *,
    protected_inputs: tuple[Path, ...] = (),
    allow_manifest: bool = False,
    stop_at: Path | None = None,
) -> Path:
    raw_dest = path.expanduser()
    resolved_stop = _stop_at_for_cli_write(raw_dest, stop_at)
    if is_reparse_point(raw_dest) or has_reparse_ancestor(raw_dest, stop_at=resolved_stop):
        raise ValueError(f"refusing to write through symlink/reparse point: {raw_dest}")
    resolved = raw_dest.resolve()
    if not allow_manifest and resolved.name.lower() in {"ai_manifest.json", ".ai_manifest.json.lock"}:
        raise ValueError(f"refusing to overwrite protected case manifest file: {resolved}")
    for src in protected_inputs:
        if _is_same_target_file(src, resolved):
            raise ValueError(f"refusing to overwrite input file in place: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp = resolved.with_name(f".{resolved.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_bytes(text.encode("utf-8"))
        os.replace(tmp, resolved)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return resolved


def _attach_cli_evidence_to_case(
    *,
    case_slug: str,
    root: Path,
    board: str,
    target: str,
    evidence_id: str,
    operation: str,
    summary: str,
    artifact_path: str = "",
    unknowns: list[Any] | None = None,
) -> dict[str, Any]:
    slug = normalize_case_slug(case_slug)
    manifest_path = root / "cases" / slug / "ai_manifest.json"
    with manifest_lock(manifest_path):
        if manifest_path.is_file():
            manifest = load_manifest(manifest_path)
            ensure_case_ledger(manifest)
        else:
            manifest = build_base_manifest(
                board=board,
                case=slug,
                name=slug,
                slug=slug,
                paths={"case_dir": f"cases/{slug}", "manifest": f"cases/{slug}/ai_manifest.json"},
                target={"sample": target},
            )
        ev_res = attach_evidence(
            manifest,
            evidence_id=evidence_id,
            summary=summary,
            operation=operation,
            source="reverselab",
            artifact_path=artifact_path,
            target=target,
            unknowns=unknowns,
        )
        save_manifest(manifest_path, manifest)
    return {
        "case": slug,
        "manifest_path": str(manifest_path),
        "evidence_id": evidence_id,
        "created": bool(ev_res["created"]),
    }


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        result = inspect_with_adapter(
            args.path,
            adapter_name=args.adapter,
            include_entry_points=not args.no_plugins,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    ev_digest = hashlib.sha256(
        json.dumps(
            {"adapter": result["adapter"], "path": Path(result["path"]).name, "findings": result["findings"]},
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:16]
    evidence_id = f"ev_inspect_{result['adapter']}_{ev_digest}"
    result["evidence_id"] = evidence_id

    case_slug = str(getattr(args, "case", "") or "").strip()
    if case_slug:
        findings_dict = result["findings"] if isinstance(result.get("findings"), dict) else {}
        fmt_lbl = str(findings_dict.get("format") or findings_dict.get("artifact_type") or result["adapter"])
        risk_lbl = str(findings_dict.get("risk_level") or "")
        summary_text = f"Static {result['adapter']} inspect on {Path(result['path']).name} (format={fmt_lbl}" + (
            f", risk={risk_lbl})" if risk_lbl else ")"
        )
        try:
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="windows" if result["adapter"] in {"pe", "maldoc", "script_stager", "minidump", "win_dfir", "shellcode"} else (
                    "android" if result["adapter"] in {"apk", "il2cpp"} else "general"
                ),
                target=Path(result["path"]).name,
                evidence_id=evidence_id,
                operation=f"inspect_{result['adapter']}",
                summary=summary_text,
                artifact_path=str(result["path"]),
                unknowns=findings_dict.get("unknowns") if isinstance(findings_dict.get("unknowns"), list) else None,
            )
        except (ValueError, OSError) as exc:
            return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0

    print(f"Adapter: {result['adapter']} ({result['source']}, version={result['version']}) [{evidence_id}]")
    print(f"Target:  {result['path']}")
    findings = result["findings"]
    if isinstance(findings, dict):
        for key in (
            "format",
            "file_size",
            "sha256",
            "arch",
            "bits",
            "bundle_type",
            "is_pe",
            "is_managed",
            "clr_version",
            "is_rust",
            "is_electron",
            "is_go",
            "is_wasm",
            "is_pcap",
            "is_dex",
            "is_java",
            "is_spring_boot",
            "is_java_agent",
            "is_delivery_artifact",
            "is_script_artifact",
            "is_minidump",
            "is_il2cpp_metadata",
            "is_flutter_snapshot",
            "is_windows_dfir",
            "is_shellcode",
            "artifact_type",
            "metadata_version",
            "encrypted_or_obfuscated",
            "language",
            "risk_level",
            "has_macros",
            "decoded_layer_count",
            "obfuscation_techniques",
            "behavior_categories",
            "lolbins",
            "urls",
            "ips",
            "registry_keys",
            "com_objects",
            "main_class",
            "start_class",
            "spring_boot_version",
            "class_count",
            "sink_categories",
            "size",
            "architecture",
            "compiler_version",
            "module_path",
            "rustc_version",
            "rustc_commit",
            "strip_posture",
            "crate_count",
            "packet_count",
            "export_count",
            "overall_entropy",
            "signature_count",
            "target_type",
            "ipc_channel_count",
        ):
            if key in findings:
                if key == "clr_version" and not findings.get("is_managed"):
                    continue
                print(f"  {key}: {findings[key]}")
        if findings.get("is_pe"):
            print(
                f"  pe_summary: dll={bool(findings.get('is_dll'))}, imports={findings.get('import_count', 0)}, "
                f"delay_imports={findings.get('delay_import_count', 0)}, "
                f"syscall_stub={bool(findings.get('has_syscall_stub'))}, "
                f"imphash={findings.get('imphash', '') or '-'}"
            )
            if findings.get("pdb_path"):
                print(f"  pdb_path: {findings['pdb_path']}")
            if findings.get("tls_callbacks"):
                print(f"  tls_callbacks: {findings['tls_callbacks'][:6]}")
            if findings.get("high_entropy_sections"):
                print(f"  high_entropy_sections: {findings['high_entropy_sections'][:8]}")
        if isinstance(findings.get("checksec"), dict):
            cs = findings["checksec"]
            cs_str = ", ".join(f"{k}={v}" for k, v in cs.items())
            print(f"  checksec: {cs_str}")
            secs = findings.get("sections") or []
            print(f"  elf_summary: sections={len(secs)}, needed_libs={(findings.get('needed_libs') or [])[:6]}")
            if findings.get("dangerous_imports"):
                print(f"  dangerous_imports: {(findings.get('dangerous_imports') or [])[:10]}")
            if findings.get("high_entropy_sections"):
                print(f"  high_entropy_sections: {findings['high_entropy_sections'][:8]}")
        if isinstance(findings.get("dotnet"), dict) and findings["dotnet"].get("has_tables"):
            dn = findings["dotnet"]
            asm = dn.get("assembly") or {}
            if asm.get("name"):
                print(f"  dotnet_assembly: {asm.get('name')} v{asm.get('version', '')}")
            print(
                f"  dotnet_tables: types={dn.get('type_count', 0)}, methods={dn.get('method_count', 0)}, "
                f"pinvokes={len(dn.get('pinvoke_imports') or [])}, user_strings={dn.get('user_string_count', 0)}"
            )
            if dn.get("type_defs"):
                tprev = [
                    f"{t.get('namespace', '')}.{t.get('name', '')}".lstrip(".")
                    for t in dn["type_defs"][:8]
                    if isinstance(t, dict) and t.get("name")
                ]
                if tprev:
                    print(f"  dotnet_types: {tprev}")
            if dn.get("pinvoke_imports"):
                pv = [f"{p.get('dll', '')}!{p.get('import_name', '')}" for p in dn["pinvoke_imports"][:8]]
                print(f"  dotnet_pinvokes: {pv}")
            if dn.get("user_strings"):
                print(f"  dotnet_user_strings: {[str(s)[:80] for s in dn['user_strings'][:6]]}")
            if dn.get("obfuscators"):
                print(f"  dotnet_obfuscators: {dn['obfuscators']}")
        rsrc = findings.get("resources")
        if isinstance(rsrc, dict) and rsrc.get("present"):
            vinfo = rsrc.get("version_info") if isinstance(rsrc.get("version_info"), dict) else {}
            mft = rsrc.get("manifest") if isinstance(rsrc.get("manifest"), dict) else {}
            susp_rsrc = rsrc.get("suspicious_resources") or []
            print(
                f"  pe_resources: count={rsrc.get('entry_count', 0)}, "
                f"orig_filename={vinfo.get('OriginalFilename', '')!r}, "
                f"masquerade={bool(rsrc.get('masquerade_suspected'))}, "
                f"uac={mft.get('execution_level', '')!r}, "
                f"auto_elevate={bool(mft.get('auto_elevate'))}, "
                f"suspicious={len(susp_rsrc)}"
            )
            if susp_rsrc:
                preview = [
                    f"{s.get('type', '')}/{s.get('name', '')}({','.join(s.get('reasons') or [])})"
                    for s in susp_rsrc[:6]
                    if isinstance(s, dict)
                ]
                print(f"  suspicious_resources: {preview}")
        auth = findings.get("authenticode")
        if isinstance(auth, dict) and auth.get("present"):
            print(
                f"  authenticode: signer={auth.get('signer_cn', '')!r}, "
                f"certs={auth.get('certificate_count', 0)}, "
                f"algs={auth.get('digest_algorithms') or []}, "
                f"padding={auth.get('trailing_padding_bytes', 0)}B, "
                f"anomalies={auth.get('anomalies') or []}"
            )
        if findings.get("is_minidump"):
            sys_i = findings.get("system_info") if isinstance(findings.get("system_info"), dict) else {}
            misc_i = findings.get("misc_info") if isinstance(findings.get("misc_info"), dict) else {}
            exc_i = findings.get("exception") if isinstance(findings.get("exception"), dict) else {}
            susp_mods = findings.get("suspicious_modules") or []
            carved_pl = findings.get("carved_payloads") or []
            print(
                f"  minidump: arch={sys_i.get('arch', '')}, os={sys_i.get('os_version', '')}, "
                f"pid={misc_i.get('pid', '')}, modules={findings.get('module_count', 0)} "
                f"(suspicious={len(susp_mods)}), "
                f"rwx={len(findings.get('rwx_regions') or [])}, "
                f"unbacked_exec={len(findings.get('unbacked_exec_regions') or [])}, "
                f"carved={len(carved_pl)}"
            )
            if exc_i:
                print(f"  exception: {exc_i.get('code_name', '')} @ {exc_i.get('address_hex', '')} (tid={exc_i.get('thread_id')})")
            if susp_mods:
                print(f"  suspicious_modules: {[str(m.get('name') or m.get('path') or '') for m in susp_mods[:8]]}")
            if carved_pl:
                c_prev = [
                    (
                        f"{c.get('kind', '')}/{c.get('encoding', '')}"
                        + (f":{c.get('xor_key')}" if c.get("xor_key") else "")
                        + f"@{c.get('memory_va_hex') or c.get('file_offset_hex', '')}"
                    )
                    for c in carved_pl[:8]
                    if isinstance(c, dict)
                ]
                print(f"  carved_payloads: {c_prev}")
            hstrs = findings.get("high_signal_strings") or []
            if hstrs:
                print(f"  high_signal_strings: {hstrs[:6]}")
        if findings.get("is_delivery_artifact") and findings.get("format") == "lnk":
            if findings.get("show_command"):
                print(f"  show_command: {findings['show_command']}")
            if findings.get("target_path"):
                print(f"  target_path: {findings['target_path']}")
            if findings.get("arguments"):
                print(f"  arguments: {str(findings['arguments'])[:180]}")
            trk = findings.get("tracker") if isinstance(findings.get("tracker"), dict) else {}
            if trk.get("machine_id") or trk.get("mac_address"):
                print(f"  tracker: machine_id={trk.get('machine_id', '')!r}, mac={trk.get('mac_address', '')!r}")
        if findings.get("is_il2cpp_metadata"):
            cnts = findings.get("counts") or {}
            print(
                f"  il2cpp: version=v{findings.get('metadata_version')}, "
                f"images={cnts.get('images', 0)}, user_assemblies={findings.get('user_assemblies') or []}, "
                f"types={cnts.get('type_definitions', 0)}, methods={cnts.get('method_definitions', 0)}, "
                f"literals={cnts.get('string_literals', 0)}"
            )
            if findings.get("suspicious_methods"):
                print(f"  suspicious_methods: {(findings.get('suspicious_methods') or [])[:8]}")
            if findings.get("high_signal_literals"):
                print(f"  high_signal_literals: {(findings.get('high_signal_literals') or [])[:6]}")
        if findings.get("is_flutter_snapshot") and isinstance(findings.get("flutter_snapshot"), dict):
            fs = findings["flutter_snapshot"]
            print(
                f"  flutter_snapshot: kind={fs.get('primary_kind')}, "
                f"hash={fs.get('primary_version_hash')}, "
                f"app_packages={fs.get('app_packages') or []}"
            )
        if findings.get("is_windows_dfir"):
            atype = str(findings.get("artifact_type") or "")
            if atype == "registry_hive" and isinstance(findings.get("registry"), dict):
                reg = findings["registry"]
                print(
                    f"  registry: hive={reg.get('hive_name') or findings.get('name')}, "
                    f"keys={reg.get('keys_parsed', 0)}, values={reg.get('values_parsed', 0)}, "
                    f"dirty={bool(reg.get('dirty_hive'))}, "
                    f"persistence={len(findings.get('persistence_entries') or [])}, "
                    f"execution_artifacts={len(findings.get('execution_artifacts') or [])}"
                )
                for p_ent in (findings.get("persistence_entries") or [])[:6]:
                    if isinstance(p_ent, dict):
                        print(f"    persistence: {p_ent.get('value_name', '')} = {str(p_ent.get('value_data', ''))[:160]}")
                for ex in (findings.get("execution_artifacts") or [])[:6]:
                    if isinstance(ex, dict):
                        print(
                            f"    exec[{ex.get('source', '')}]: {ex.get('decoded_target', '')} "
                            f"(runs={ex.get('run_count', 0)})"
                        )
            elif atype == "evtx" and isinstance(findings.get("evtx"), dict):
                ev = findings["evtx"]
                print(
                    f"  evtx: chunks={ev.get('chunks_parsed', 0)}, records={ev.get('total_records', 0)}, "
                    f"event_ids={ev.get('event_id_counts') or {}}, "
                    f"suspicious_events={len(findings.get('suspicious_events') or [])}"
                )
                for sev in (findings.get("suspicious_events") or [])[:6]:
                    if isinstance(sev, dict):
                        ed = sev.get("event_data") if isinstance(sev.get("event_data"), dict) else {}
                        ed_prev = ", ".join(f"{k}={str(v)[:80]}" for k, v in list(ed.items())[:3])
                        print(f"    event[{sev.get('event_id')}]: {sev.get('category', '')} ({ed_prev})")
            elif atype == "prefetch" and isinstance(findings.get("prefetch"), dict):
                pf = findings["prefetch"]
                print(
                    f"  prefetch: exe={pf.get('executable_name', '')}, v{pf.get('version')}, "
                    f"mam={bool(pf.get('compressed_mam'))}, runs={pf.get('run_count', 0)}, "
                    f"hash={pf.get('prefetch_hash', '')}, "
                    f"referenced_files={pf.get('referenced_file_count', 0)}, "
                    f"suspicious_paths={pf.get('suspicious_paths') or []}"
                )
        if isinstance(findings.get("manifest"), dict) and findings["manifest"].get("package"):
            mft_apk = findings["manifest"]
            print(
                f"  package: {mft_apk['package']} (debuggable={bool(mft_apk.get('debuggable'))}, "
                f"abis={findings.get('abis') or []}, frameworks={findings.get('frameworks') or []})"
            )
            if mft_apk.get("high_risk_permissions"):
                print(f"  high_risk_permissions: {mft_apk['high_risk_permissions'][:8]}")
            if findings.get("packers"):
                pnames = [str(p.get("name") or p) if isinstance(p, dict) else str(p) for p in findings["packers"][:6]]
                print(f"  packers: {pnames}")
        if isinstance(findings.get("primary"), dict) and findings.get("format") in {"macho", "fat_macho", "ipa"}:
            prim = findings["primary"]
            print(
                f"  macho_primary: arch={prim.get('arch', '')}, hardening={prim.get('hardening') or {}}, "
                f"objc={bool(prim.get('has_objc'))}, swift={bool(prim.get('has_swift'))}"
            )
            if prim.get("dangerous_entitlements"):
                print(f"  dangerous_entitlements: {prim['dangerous_entitlements'][:8]}")
        if findings.get("bundle_type") in {"pyc", "pyinstaller"}:
            pyc_info = findings.get("pyc") if isinstance(findings.get("pyc"), dict) else {}
            pyi_info = findings.get("pyinstaller") if isinstance(findings.get("pyinstaller"), dict) else {}
            if pyc_info:
                print(
                    f"  pyc: python={pyc_info.get('python_version', '')}, "
                    f"consts={len(pyc_info.get('const_strings') or [])}, names={len(pyc_info.get('names') or [])}"
                )
            if pyi_info:
                print(
                    f"  pyinstaller: python={pyi_info.get('python_version', '')}, "
                    f"entry_scripts={pyi_info.get('entry_scripts') or []}, "
                    f"has_crypto_key={bool(pyi_info.get('has_crypto_key'))}"
                )
        if findings.get("is_electron"):
            meta_el = findings.get("metadata") if isinstance(findings.get("metadata"), dict) else {}
            sfind = findings.get("security_findings") or []
            print(
                f"  electron: app={meta_el.get('name', '')!r}, security_findings={len(sfind)}, "
                f"ipc_channels={(findings.get('ipc_channels') or [])[:8]}"
            )
        if findings.get("is_wasm"):
            print(
                f"  wasm: v{findings.get('version', 1)}, imports={findings.get('import_count', 0)}, "
                f"interesting_exports={(findings.get('interesting_exports') or [])[:6]}, "
                f"runtime_hints={findings.get('runtime_hints') or []}"
            )
        if findings.get("is_pcap"):
            print(
                f"  pcap: dns={(findings.get('dns_queries') or [])[:6]}, "
                f"tls_sni={(findings.get('tls_sni') or [])[:6]}, "
                f"http_requests={len(findings.get('http_requests') or [])}"
            )
        if findings.get("is_rust"):
            print(
                f"  rust: crates={[c.get('name') if isinstance(c, dict) else c for c in (findings.get('crates') or [])[:8]]}, "
                f"crypto_crates={findings.get('crypto_crates') or []}, "
                f"local_sources={(findings.get('local_sources') or [])[:5]}"
            )
        if "bootloaders" in findings or "filesystems" in findings:
            print(
                f"  firmware: bootloaders={findings.get('bootloaders') or []}, "
                f"filesystems={findings.get('filesystems') or []}, "
                f"hints={findings.get('embedded_hints') or []}"
            )
        if findings.get("is_delivery_artifact") and findings.get("format") in {"ooxml", "ole2"}:
            print(
                f"  office: kind={findings.get('ooxml_kind') or findings.get('format')}, "
                f"vba_autoexec={findings.get('vba_autoexec') or []}, "
                f"external_relations={len(findings.get('external_relations') or [])}"
            )
        if findings.get("format") == "shellcode_raw" or "resolved_api_names" in findings:
            stubs = findings.get("decoder_stubs") or []
            stub_desc = [
                f"{st.get('operation', '')}:{st.get('key', '')}@{st.get('offset_hex', '')}"
                for st in stubs[:4]
                if isinstance(st, dict)
            ]
            print(
                f"  shellcode: arch={findings.get('arch', 'unknown')}, confidence={findings.get('confidence', 'low')}, "
                f"techniques={findings.get('techniques') or []}, "
                f"hash_algorithms={findings.get('hash_algorithms') or []}"
            )
            if findings.get("resolved_apis"):
                api_prev = [
                    f"{a.get('dll', '')}!{a.get('api', '')}({a.get('algorithm', '')}:{a.get('hash_hex', '')})"
                    for a in (findings.get("resolved_apis") or [])[:8]
                    if isinstance(a, dict)
                ]
                print(f"  resolved_apis ({len(findings.get('resolved_api_names') or [])}): {api_prev}")
            if stub_desc:
                print(f"  decoder_stubs ({len(stubs)}): {stub_desc}")
            if findings.get("stack_strings"):
                print(f"  stack_strings: {(findings.get('stack_strings') or [])[:6]}")
            if findings.get("urls"):
                print(f"  urls: {(findings.get('urls') or [])[:6]}")
            if findings.get("recovered_configs"):
                cfg_prev = [
                    f"[{c.get('format', '')}/{c.get('method', '')}] {json.dumps(c.get('fields') or {}, ensure_ascii=False)[:100]}"
                    for c in (findings.get("recovered_configs") or [])[:3]
                    if isinstance(c, dict)
                ]
                print(f"  recovered_configs ({len(findings['recovered_configs'])}): {cfg_prev}")
        unknowns = findings.get("unknowns")
        if isinstance(unknowns, list) and unknowns:
            scopes = [str(u.get("scope") or "") for u in unknowns if isinstance(u, dict) and u.get("scope")]
            scope_suffix = f" ({', '.join(scopes[:6])})" if scopes else ""
            print(f"  unknowns: {len(unknowns)}{scope_suffix}")
        if "case_attachment" in result:
            print(f"  case: {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0


def _looks_like_summary_json_pair(before_path: Path, after_path: Path) -> bool:
    """Return True when both files are `.json` files intended for static summary diffing."""
    if before_path.suffix.lower() == ".json" and after_path.suffix.lower() == ".json":
        return True
    for p in (before_path, after_path):
        try:
            with p.open("rb") as fh:
                head = fh.read(256).lstrip()
            if not head.startswith(b"{"):
                return False
        except OSError:
            return False
    return True


def _cmd_diff(args: argparse.Namespace) -> int:
    if int(args.max_items) < 1:
        return _emit_error(args, f"--max-items must be >= 1, got {args.max_items}")
    before_path = Path(args.before).expanduser().resolve()
    after_path = Path(args.after).expanduser().resolve()
    if not before_path.is_file() or not after_path.is_file():
        return _emit_error(args, "both before and after input files must exist")

    mode = str(getattr(args, "mode", "auto") or "auto").strip().lower()
    explicit_adapter = str(getattr(args, "adapter", "") or "").strip()
    if mode == "auto":
        if explicit_adapter:
            mode = "binary"
        elif _looks_like_summary_json_pair(before_path, after_path):
            mode = "summary"
        else:
            mode = "binary"

    if mode == "binary":
        try:
            diff = diff_binary_artifacts(
                before_path,
                after_path,
                adapter_name=explicit_adapter,
                max_items=args.max_items,
                include_entry_points=not bool(getattr(args, "no_plugins", False)),
            )
            out_report = str(getattr(args, "report", "") or "").strip()
            if out_report:
                saved_rep = _atomic_write_text(
                    Path(out_report),
                    render_binary_diff_markdown(diff),
                    protected_inputs=(before_path, after_path),
                )
                diff["report_path"] = str(saved_rep)

            case_slug = str(getattr(args, "case", "") or "").strip()
            if case_slug:
                counts = diff["counts"]
                bm = diff["before_meta"]
                am = diff["after_meta"]
                summary_text = (
                    f"Binary structural diff {bm['name']} ({bm['adapter']}) -> {am['name']} ({am['adapter']}): "
                    f"risk_delta={diff['risk_delta']}, highlights={counts['highlights_total']} "
                    f"(high={counts['highlights_high']}), added_iocs={counts['added_iocs']}"
                )
                diff["case_attachment"] = _attach_cli_evidence_to_case(
                    case_slug=case_slug,
                    root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                    board="general",
                    target=f"{bm['name']} -> {am['name']}",
                    evidence_id=str(diff["evidence_id"]),
                    operation="diff_binary_artifacts",
                    summary=summary_text,
                    artifact_path=str(diff.get("report_path") or after_path),
                    unknowns=diff.get("unknowns") if isinstance(diff.get("unknowns"), list) else None,
                )
        except (FileNotFoundError, ValueError, OSError) as exc:
            return _emit_error(args, str(exc))

        if args.json:
            _print_json(diff)
            return 0

        bm = diff["before_meta"]
        am = diff["after_meta"]
        counts = diff["counts"]
        print(
            f"Binary Structural Diff [{diff['evidence_id']}]: {bm['name']} ({bm['adapter']}) -> "
            f"{am['name']} ({am['adapter']}) | identical={diff['identical_bytes']} | "
            f"risk_delta={diff['risk_delta']} (score={counts['change_score']}, size_delta={diff['size_delta']:+d}B)"
        )
        sd = diff.get("structural_diff") if isinstance(diff.get("structural_diff"), dict) else {}
        secs = sd.get("sections") if isinstance(sd.get("sections"), dict) else {}
        if secs:
            add_s = [str(s.get("name") or "") for s in (secs.get("added") or []) if isinstance(s, dict)]
            rem_s = [str(s.get("name") or "") for s in (secs.get("removed") or []) if isinstance(s, dict)]
            mod_s = [str(s.get("name") or "") for s in (secs.get("modified") or []) if isinstance(s, dict)]
            print(
                f"  sections: +{len(add_s)} added"
                + (f" ({', '.join(add_s[:5])})" if add_s else "")
                + f", -{len(rem_s)} removed"
                + (f" ({', '.join(rem_s[:5])})" if rem_s else "")
                + f", ~{len(mod_s)} modified"
                + (f" ({', '.join(mod_s[:5])})" if mod_s else "")
            )
        rsrc = sd.get("resources") if isinstance(sd.get("resources"), dict) else {}
        if rsrc:
            print(
                f"  pe_resources: masquerade={rsrc.get('masquerade_before')}->{rsrc.get('masquerade_after')}, "
                f"uac={rsrc.get('uac_before', '')!r}->{rsrc.get('uac_after', '')!r}, "
                f"auto_elevate={rsrc.get('auto_elevate_before')}->{rsrc.get('auto_elevate_after')}"
            )
        auth = sd.get("authenticode") if isinstance(sd.get("authenticode"), dict) else {}
        if auth and (auth.get("signed_before") or auth.get("signed_after")):
            print(
                f"  authenticode: signed={auth.get('signed_before')}->{auth.get('signed_after')}, "
                f"signer={auth.get('signer_before', '')!r}->{auth.get('signer_after', '')!r}, "
                f"padding={auth.get('trailing_padding_before', 0)}B->{auth.get('trailing_padding_after', 0)}B"
            )
        cs_chg = sd.get("checksec_changes") if isinstance(sd.get("checksec_changes"), dict) else {}
        if cs_chg:
            pairs = [f"{k}:{v.get('before')}->{v.get('after')}" for k, v in sorted(cs_chg.items())]
            print(f"  checksec_changes: {', '.join(pairs)}")
        for hl in (diff.get("highlights") or [])[:12]:
            print(f"  [{hl['severity']}] {hl['category']}: {hl['summary']}")
        ioc_d = diff.get("ioc_diff") or {}
        if ioc_d.get("added_total") or ioc_d.get("removed_total"):
            print(f"  IOC delta: +{ioc_d.get('added_total', 0)} / -{ioc_d.get('removed_total', 0)}")
            for cat, vals in sorted((ioc_d.get("added_by_category") or {}).items()):
                print(f"    +{cat}: {', '.join(vals[:5])}")
        btags = ioc_d.get("behavior_tags") if isinstance(ioc_d.get("behavior_tags"), dict) else {}
        if btags.get("added") or btags.get("removed"):
            print(f"  behavior_tags: +{btags.get('added') or []} / -{btags.get('removed') or []}")
        unknowns = diff.get("unknowns") or []
        if unknowns:
            scopes = [str(u.get("scope") or "") for u in unknowns if isinstance(u, dict) and u.get("scope")]
            print(f"  unknowns ({len(unknowns)}): {', '.join(scopes[:6])}")
        if diff.get("report_path"):
            print(f"  report: {diff['report_path']}")
        if "case_attachment" in diff:
            print(f"  Attached to case: {diff['case_attachment']['case']} ({diff['case_attachment']['manifest_path']})")
        return 0

    try:
        before = json.loads(before_path.read_text(encoding="utf-8"))
        after = json.loads(after_path.read_text(encoding="utf-8"))
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("summary JSON root must be an object")
        diff = diff_static_summaries(before, after, max_items=args.max_items)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    fp_blob = json.dumps(
        {
            "before": diff.get("before_meta", {}),
            "after": diff.get("after_meta", {}),
            "counts": diff.get("counts", {}),
            "modified": [m.get("name", "") for m in (diff.get("modified_functions") or [])[:20]],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    evidence_id = f"ev_diff_{hashlib.sha256(fp_blob).hexdigest()[:16]}"
    diff["evidence_id"] = evidence_id

    case_slug = str(getattr(args, "case", "") or "").strip()
    if case_slug:
        counts = diff["counts"]
        top_mod = ", ".join(m["name"] for m in (diff.get("modified_functions") or [])[:3])
        summary_text = (
            f"Static diff {before_path.name} vs {after_path.name}: "
            f"+{counts['added_functions']}/-{counts['removed_functions']}/~{counts['modified_functions']} funcs"
            + (f" (top: {top_mod})" if top_mod else "")
        )
        try:
            diff["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="general",
                target=f"{before_path.name} -> {after_path.name}",
                evidence_id=evidence_id,
                operation="diff_static_summaries",
                summary=summary_text,
                artifact_path=str(after_path),
                unknowns=diff.get("unknowns") if isinstance(diff.get("unknowns"), list) else None,
            )
        except (ValueError, OSError) as exc:
            return _emit_error(args, str(exc))

    if args.json:
        _print_json(diff)
        return 0

    counts = diff["counts"]
    print(
        f"Static Summary Diff [{evidence_id}]: +{counts['added_functions']} added, "
        f"-{counts['removed_functions']} removed, "
        f"~{counts['modified_functions']} modified, "
        f"={counts['unchanged_functions']} unchanged"
    )
    for mod in (diff.get("modified_functions") or [])[:10]:
        print(f"  [score={mod.get('relevance_score', 0)}] {mod['name']} ({', '.join(mod.get('reasons') or [])})")
    added_fns = [str(f.get("name") or f) if isinstance(f, dict) else str(f) for f in (diff.get("added_functions") or [])[:8]]
    if added_fns:
        print(f"  added_functions: {', '.join(added_fns)}")
    added_imps = [str(im) for im in (diff.get("added_imports") or [])[:8]]
    if added_imps:
        print(f"  added_imports: {', '.join(added_imps)}")
    if "case_attachment" in diff:
        print(f"  Attached to case: {diff['case_attachment']['case']} ({diff['case_attachment']['manifest_path']})")
    return 0


def _cmd_strings(args: argparse.Namespace) -> int:
    min_length = int(getattr(args, "min_length", 4))
    max_strings = int(getattr(args, "max_strings", 200))
    if min_length < 4:
        return _emit_error(args, f"--min-length must be >= 4, got {min_length}")
    if max_strings < 1:
        return _emit_error(args, f"--max-strings must be >= 1, got {max_strings}")
    try:
        src_path = Path(args.path).expanduser().resolve()
        result = extract_obfuscated_strings(
            src_path,
            min_length=min_length,
            max_strings=max_strings,
            enable_xor=not bool(getattr(args, "no_xor", False)),
            enable_add=not bool(getattr(args, "no_add", False)),
            enable_rol=not bool(getattr(args, "no_rol", False)),
            enable_stack=not bool(getattr(args, "no_stack", False)),
            enable_encoded=not bool(getattr(args, "no_encoded", False)),
        )
        protected = (src_path,)
        written: dict[str, str] = {}
        out_ioc = str(getattr(args, "ioc", "") or "").strip()
        out_yara = str(getattr(args, "yara", "") or "").strip()
        out_sigma = str(getattr(args, "sigma", "") or "").strip()
        out_stix = str(getattr(args, "stix", "") or "").strip()
        if out_ioc or out_yara or out_sigma or out_stix:
            ioc_payload = build_ioc_payload_from_strings_result(result)
            if out_ioc:
                saved_ioc = _atomic_write_text(
                    Path(out_ioc),
                    json.dumps(ioc_payload, ensure_ascii=False, indent=2) + "\n",
                    protected_inputs=protected,
                )
                written["ioc_json_path"] = str(saved_ioc)
            if out_yara:
                saved_yara = _atomic_write_text(
                    Path(out_yara),
                    render_yara_stub(ioc_payload),
                    protected_inputs=protected,
                )
                written["yara_path"] = str(saved_yara)
            if out_sigma:
                saved_sigma = _atomic_write_text(
                    Path(out_sigma),
                    render_sigma_stub(ioc_payload),
                    protected_inputs=protected,
                )
                written["sigma_path"] = str(saved_sigma)
            if out_stix:
                stix_bundle = export_stix_bundle(ioc_payload)
                saved_stix = _atomic_write_text(
                    Path(out_stix),
                    json.dumps(stix_bundle, ensure_ascii=False, indent=2) + "\n",
                    protected_inputs=protected,
                )
                written["stix_path"] = str(saved_stix)
                objs = stix_bundle.get("objects") or []
                result["stix_summary"] = {
                    "bundle_id": stix_bundle.get("id", ""),
                    "indicator_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "indicator"),
                    "relationship_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "relationship"),
                }
        if written:
            result["artifacts"] = written

        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            c = result["counts"]
            summary_text = (
                f"Obfuscated string extraction on {result['filename']}: "
                f"obfuscated={c['obfuscated_strings']}, stack={c['stack_strings']}, "
                f"encoded={c['encoded_strings']}, configs={c['recovered_configs']}, iocs={c['total_iocs']}"
            )
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="pe-reverse",
                target=str(result["filename"]),
                evidence_id=str(result["evidence_id"]),
                operation="extract_obfuscated_strings",
                summary=summary_text,
                artifact_path=written.get("ioc_json_path") or str(result.get("path") or ""),
                unknowns=result.get("unknowns") if isinstance(result.get("unknowns"), list) else None,
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0

    c = result["counts"]
    print(
        f"Obfuscated Strings [{result['evidence_id']}] file={result['filename']} format={result['artifact_format']} "
        f"static={c['static_total']} obfuscated={c['obfuscated_strings']} stack={c['stack_strings']} "
        f"encoded={c['encoded_strings']} configs={c['recovered_configs']} iocs={c['total_iocs']}"
    )
    if result.get("method_counts"):
        mc_str = ", ".join(f"{k}={v}" for k, v in sorted(result["method_counts"].items()))
        print(f"  methods: {mc_str}")
    for label, key in (
        ("Obfuscated", "obfuscated_strings"),
        ("Stack", "stack_strings"),
        ("Encoded", "encoded_strings"),
    ):
        items = result.get(key) or []
        if items:
            print(f"  {label} ({len(items)}):")
            for it in items[:12]:
                k_suf = f":{it['key']}" if it.get("key") else ""
                if it.get("key_ascii"):
                    k_suf += f" ({it['key_ascii']!r})"
                print(f"    - [{it['method']}{k_suf}@{it['offset_hex']}] {it['value'][:120]}")
    if not (result.get("obfuscated_strings") or result.get("stack_strings") or result.get("encoded_strings")):
        static_preview = result.get("static_strings") or []
        if static_preview:
            print(f"  Top Static Strings ({len(static_preview)} shown of {c['static_total']}):")
            for it in static_preview[:10]:
                print(f"    - [{it['method']}@{it['offset_hex']}] {it['value'][:120]}")
    configs = result.get("recovered_configs") or []
    if configs:
        print(f"  Recovered Configs ({len(configs)}):")
        for cfg in configs[:5]:
            print(f"    - [{cfg['format']}/{cfg['method']}@{cfg['offset_hex']}] {json.dumps(cfg['fields'], ensure_ascii=False)[:140]}")
    for cat, entries in sorted((result.get("extracted_iocs") or {}).items()):
        if entries:
            prev = ", ".join(str(e["value"]) for e in entries[:5])
            print(f"  IOC {cat} ({len(entries)}): {prev}")
    unknowns = result.get("unknowns") or []
    if unknowns:
        scopes = [str(u.get("scope") or "") for u in unknowns if isinstance(u, dict) and u.get("scope")]
        print(f"  unknowns ({len(unknowns)}): {', '.join(scopes[:6])}")
    if isinstance(result.get("stix_summary"), dict):
        ss = result["stix_summary"]
        print(
            f"  stix_bundle: id={ss['bundle_id']}, indicators={ss['indicator_count']}, "
            f"relationships={ss['relationship_count']}"
        )
    for label, path_str in (result.get("artifacts") or {}).items():
        print(f"  wrote {label}: {path_str}")
    if "case_attachment" in result:
        print(f"  attached to case: {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0


def _cmd_ioc(args: argparse.Namespace) -> int:
    try:
        src_path = Path(args.summary_json).expanduser().resolve()
        payload = extract_iocs_from_artifact(
            args.summary_json,
            adapter_name=str(getattr(args, "adapter", "") or ""),
            sample_name=str(getattr(args, "sample_name", "") or ""),
            include_obfuscated=bool(getattr(args, "obfuscated", False)),
        )
        protected = (src_path,)
        written: dict[str, str] = {}
        out_json = str(getattr(args, "output", "") or "").strip()
        if out_json:
            saved_json = _atomic_write_text(
                Path(out_json),
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                protected_inputs=protected,
            )
            written["json_path"] = str(saved_json)
        out_yara = str(getattr(args, "yara", "") or "").strip()
        verify_yara = bool(getattr(args, "verify_yara", False))
        yara_text = ""
        if out_yara or verify_yara:
            yara_text = render_yara_stub(payload)
            if out_yara:
                saved_yara = _atomic_write_text(Path(out_yara), yara_text, protected_inputs=protected)
                written["yara_path"] = str(saved_yara)
            if verify_yara:
                yara_eval = evaluate_yara_bytes(yara_text, src_path.read_bytes(), filename=src_path.name)
                eval_pe_imports: list[dict[str, Any]] = []
                matched_str_ids: list[str] = []
                for rule_r in yara_eval.get("rules") or []:
                    if not isinstance(rule_r, dict):
                        continue
                    for imp in rule_r.get("evaluated_pe_imports") or []:
                        if isinstance(imp, dict):
                            eval_pe_imports.append(imp)
                    for ms in rule_r.get("matched_strings") or []:
                        if isinstance(ms, dict) and ms.get("id"):
                            matched_str_ids.append(f"{ms['id']}({ms.get('match_count', 0)})")
                payload["yara_verification"] = {
                    "syntax_valid": yara_eval["syntax_valid"],
                    "matched": yara_eval["matched"],
                    "matched_rules": yara_eval["matched_rules"],
                    "matched_strings": matched_str_ids,
                    "evaluated_pe_imports": eval_pe_imports,
                    "evidence_id": yara_eval["evidence_id"],
                }
        out_sigma = str(getattr(args, "sigma", "") or "").strip()
        if out_sigma:
            sigma_text = render_sigma_stub(payload)
            saved_sigma = _atomic_write_text(Path(out_sigma), sigma_text, protected_inputs=protected)
            written["sigma_path"] = str(saved_sigma)
        out_stix = str(getattr(args, "stix", "") or "").strip()
        if out_stix:
            stix_bundle = export_stix_bundle(payload)
            saved_stix = _atomic_write_text(
                Path(out_stix),
                json.dumps(stix_bundle, ensure_ascii=False, indent=2) + "\n",
                protected_inputs=protected,
            )
            written["stix_path"] = str(saved_stix)
            objs = stix_bundle.get("objects") or []
            payload["stix_summary"] = {
                "bundle_id": stix_bundle.get("id", ""),
                "indicator_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "indicator"),
                "relationship_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "relationship"),
            }
        if written:
            payload["artifacts"] = written

        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            tags_str = ", ".join(payload.get("behavior_tags") or []) or "none"
            summary_text = (
                f"IOC extraction on {payload['sample_name']}: "
                f"{payload['counts'].get('total_iocs', 0)} IOCs, behaviors=[{tags_str}]"
            )
            case_root = Path(getattr(args, "root", ".")).expanduser().resolve()
            payload["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=case_root,
                board="pe-reverse",
                target=str(payload["sample_name"]),
                evidence_id=str(payload["evidence_id"]),
                operation="extract_iocs",
                summary=summary_text,
                artifact_path=written.get("json_path")
                or str(payload.get("summary_path") or payload.get("artifact_path") or ""),
            )
            yv = payload.get("yara_verification")
            if isinstance(yv, dict) and yv.get("evidence_id"):
                payload["yara_case_attachment"] = _attach_cli_evidence_to_case(
                    case_slug=case_slug,
                    root=case_root,
                    board="pe-reverse",
                    target=str(payload["sample_name"]),
                    evidence_id=str(yv["evidence_id"]),
                    operation="verify_yara_rule",
                    summary=(
                        f"Offline YARA self-verification on {payload['sample_name']}: "
                        f"matched={yv['matched']}, rules={yv['matched_rules']}"
                    ),
                    artifact_path=written.get("yara_path") or str(src_path),
                )
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(payload)
        return 0

    print(
        f"IOC Extraction [{payload['evidence_id']}] sample={payload['sample_name']} "
        f"schema={payload['export_schema']} total_iocs={payload['counts'].get('total_iocs', 0)}"
    )
    if payload.get("behavior_tags"):
        print(f"  behavior_tags: {', '.join(payload['behavior_tags'])}")
    for cat, items in (payload.get("categories") or {}).items():
        if items:
            preview = ", ".join(str(it["value"]) for it in items[:5])
            print(f"  {cat} ({len(items)}): {preview}")
    top_imports = payload.get("top_imports") or []
    if top_imports:
        imp_preview = ", ".join(
            f"{it['library']}!{it['name']}" if it.get("library") else str(it["name"])
            for it in top_imports[:8]
            if isinstance(it, dict) and it.get("name")
        )
        print(f"  top_imports ({len(top_imports)}): {imp_preview}")
    if isinstance(payload.get("yara_verification"), dict):
        yv = payload["yara_verification"]
        pe_imps = yv.get("evaluated_pe_imports") or []
        pe_imp_txt = ""
        if pe_imps:
            pe_imp_txt = " pe_imports=[" + ", ".join(
                f"{it.get('dll', '')}!{it.get('function', '')}={it.get('matched')}"
                for it in pe_imps[:6]
                if isinstance(it, dict)
            ) + "]"
        print(
            f"  yara_verification: matched={yv['matched']}, rules={yv['matched_rules']}, "
            f"evidence_id={yv['evidence_id']}{pe_imp_txt}"
        )
    if isinstance(payload.get("stix_summary"), dict):
        ss = payload["stix_summary"]
        print(
            f"  stix_bundle: id={ss['bundle_id']}, indicators={ss['indicator_count']}, "
            f"relationships={ss['relationship_count']}"
        )
    for label, path_str in (payload.get("artifacts") or {}).items():
        print(f"  wrote {label}: {path_str}")
    if "case_attachment" in payload:
        print(f"  attached to case: {payload['case_attachment']['case']} ({payload['case_attachment']['manifest_path']})")
    if "yara_case_attachment" in payload:
        print(f"  attached yara verification to case: {payload['yara_case_attachment']['evidence_id']}")
    return 0


def _cmd_yara(args: argparse.Namespace) -> int:
    max_files = int(getattr(args, "max_files", 100))
    if max_files < 1:
        return _emit_error(args, f"--max-files must be >= 1, got {max_files}")
    try:
        result = verify_yara_rule_file(
            args.rule_path,
            args.target,
            recursive=not bool(getattr(args, "no_recursive", False)),
            max_files=max_files,
        )
        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            summary_text = (
                f"Offline YARA verification ({Path(result['rule_path']).name} on {Path(result['target_path']).name}): "
                f"matched={result['matched']} ({result['matched_targets']}/{result['targets_scanned']} target(s), "
                f"rules={result['matched_rules']})"
            )
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="windows",
                target=Path(result["target_path"]).name,
                evidence_id=str(result["evidence_id"]),
                operation="verify_yara_rule",
                summary=summary_text,
                artifact_path=str(result["rule_path"]),
                unknowns=result.get("unknowns") if isinstance(result.get("unknowns"), list) else None,
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0 if result["matched"] else 1

    status = "MATCH" if result["matched"] else "NO_MATCH"
    print(
        f"Offline YARA Verifier [{status} | {result['evidence_id']}] "
        f"rules={result['rule_count']} targets={result['matched_targets']}/{result['targets_scanned']} "
        f"matched_rules={result['matched_rules']}"
    )
    if result.get("target_type") == "file":
        for rule in result.get("rules") or []:
            mark = "MATCH" if rule["matched"] else "miss "
            sids = ", ".join(f"{s['id']}({s['match_count']})" for s in (rule.get("matched_strings") or [])[:6])
            pe_imps = rule.get("evaluated_pe_imports") or []
            p_txt = ""
            if pe_imps:
                p_txt = " pe_imports=[" + ", ".join(
                    f"{it.get('dll', '')}!{it.get('function', '')}={it.get('matched')}"
                    for it in pe_imps[:6]
                    if isinstance(it, dict)
                ) + "]"
            print(f"  [{mark}] {rule['rule']}" + (f" strings=[{sids}]" if sids else "") + p_txt)
    else:
        for hit in (result.get("hits") or [])[:20]:
            print(f"  [MATCH] {hit['file']} -> {', '.join(hit['matched_rules'])}")
    if result.get("unknowns"):
        scopes = [str(u.get("scope") or "") for u in result["unknowns"] if isinstance(u, dict)]
        print(f"  unknowns ({len(scopes)}): {', '.join(scopes[:6])}")
    if "case_attachment" in result:
        print(f"  attached to case: {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0 if result["matched"] else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    max_files = int(getattr(args, "max_files", 100))
    max_depth = int(getattr(args, "max_depth", 5))
    if max_files < 1:
        return _emit_error(args, f"--max-files must be >= 1, got {max_files}")
    if max_depth < 0:
        return _emit_error(args, f"--max-depth must be >= 0, got {max_depth}")
    try:
        result = scan_directory(
            args.directory,
            recursive=not bool(getattr(args, "no_recursive", False)),
            max_files=max_files,
            max_depth=max_depth,
            include_entry_points=not bool(getattr(args, "no_plugins", False)),
            campaign_name=str(getattr(args, "campaign", "") or ""),
        )
        written: dict[str, str] = {}
        merged_ioc = result["merged_ioc"]
        out_json = str(getattr(args, "output", "") or "").strip()
        if out_json:
            saved_json = _atomic_write_text(Path(out_json), json.dumps(merged_ioc, ensure_ascii=False, indent=2) + "\n")
            written["ioc_json_path"] = str(saved_json)
        out_yara = str(getattr(args, "yara", "") or "").strip()
        if out_yara:
            saved_yara = _atomic_write_text(Path(out_yara), render_yara_stub(merged_ioc))
            written["yara_path"] = str(saved_yara)
        out_sigma = str(getattr(args, "sigma", "") or "").strip()
        if out_sigma:
            saved_sigma = _atomic_write_text(Path(out_sigma), render_sigma_stub(merged_ioc))
            written["sigma_path"] = str(saved_sigma)
        out_stix = str(getattr(args, "stix", "") or "").strip()
        if out_stix:
            stix_bundle = export_stix_bundle(merged_ioc, campaign_name=str(result["campaign"]))
            saved_stix = _atomic_write_text(
                Path(out_stix),
                json.dumps(stix_bundle, ensure_ascii=False, indent=2) + "\n",
            )
            written["stix_path"] = str(saved_stix)
            objs = stix_bundle.get("objects") or []
            result["stix_summary"] = {
                "bundle_id": stix_bundle.get("id", ""),
                "indicator_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "indicator"),
                "relationship_count": sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "relationship"),
            }
        out_report = str(getattr(args, "report", "") or "").strip()
        if out_report:
            saved_report = _atomic_write_text(Path(out_report), render_campaign_markdown(result))
            written["report_path"] = str(saved_report)
        if written:
            result["artifacts_written"] = written

        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            c = result["counts"]
            summary_text = (
                f"Campaign scan '{result['campaign']}': analyzed={c['artifacts_analyzed']} artifacts, "
                f"shared_indicators={c['shared_indicators']}, total_iocs={c['total_merged_iocs']}"
            )
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="general",
                target=str(result["campaign"]),
                evidence_id=str(result["evidence_id"]),
                operation="scan_sample_directory",
                summary=summary_text,
                artifact_path=written.get("report_path") or written.get("ioc_json_path") or str(result["directory"]),
                unknowns=result.get("unknowns") if isinstance(result.get("unknowns"), list) else None,
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0

    c = result["counts"]
    print(
        f"Campaign Scan [{result['evidence_id']}] campaign={result['campaign']} "
        f"analyzed={c['artifacts_analyzed']}/{c['files_seen']} "
        f"shared_indicators={c['shared_indicators']} total_iocs={c['total_merged_iocs']}"
    )
    if c.get("by_adapter"):
        print(f"  adapters_used: {c['by_adapter']}")
    for art in result["artifacts"][:15]:
        print(
            f"  [{art['risk_level']:6s}] {art['file']} ({art['adapter']}/{art['format']}, "
            f"iocs={art['ioc_count']}, behaviors={art['behavior_tags']})"
        )
    if result["shared_indicators"]:
        print("  Shared Cross-File Indicators:")
        for sh in result["shared_indicators"][:10]:
            print(f"    {sh['category']}: {sh['value']} -> {', '.join(sh['files'])}")
    if result["related_file_pairs"]:
        print(f"  Related File Pairs ({len(result['related_file_pairs'])}):")
        for pair in result["related_file_pairs"][:8]:
            print(f"    {pair['file_a']} <-> {pair['file_b']} ({pair['shared_count']} shared)")
    if isinstance(result.get("stix_summary"), dict):
        ss = result["stix_summary"]
        print(
            f"  stix_bundle: id={ss['bundle_id']}, indicators={ss['indicator_count']}, "
            f"relationships={ss['relationship_count']}"
        )
    for label, p_str in (result.get("artifacts_written") or {}).items():
        print(f"  wrote {label}: {p_str}")
    if "case_attachment" in result:
        print(f"  attached to case: {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0


def _cmd_crypto(args: argparse.Namespace) -> int:
    try:
        src_trace = Path(args.trace_file).expanduser().resolve()
        solved = solve_crypto_trace_file(args.trace_file)
        replay_out = str(getattr(args, "replay", "") or "").strip()
        if replay_out:
            script_text = render_crypto_replay_script(solved)
            saved_replay = _atomic_write_text(Path(replay_out), script_text, protected_inputs=(src_trace,))
            solved["replay_script_path"] = str(saved_replay)

        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            best = solved.get("best_match") or {}
            summary_text = (
                f"Crypto trace solve on {Path(solved['trace_path']).name}: "
                + (
                    f"verified {best.get('algorithm')} output={str(best.get('output_hex') or '')[:16]}..."
                    if solved["solved"]
                    else f"unsolved ({solved['event_count']} events)"
                )
            )
            solved["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="general",
                target=Path(solved["trace_path"]).name,
                evidence_id=str(solved["evidence_id"]),
                operation="solve_crypto_trace",
                summary=summary_text,
                artifact_path=str(solved.get("replay_script_path") or solved["trace_path"]),
                unknowns=solved.get("unknowns") if isinstance(solved.get("unknowns"), list) else None,
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(solved)
        return 0 if solved["solved"] else 1

    best = solved.get("best_match")
    status = "SOLVED" if solved["solved"] else "UNSOLVED"
    print(
        f"Crypto Trace Solver [{status} | {solved['evidence_id']}] "
        f"events={solved['event_count']} matches={len(solved.get('matches') or [])}"
    )
    if isinstance(best, dict):
        print(f"  best_match: {best['algorithm']} (verified={best['verified']}, stage={best.get('source_stage') or 'default'})")
        if best.get("key_hex"):
            print(f"  key_hex:    {best['key_hex']}")
        if best.get("input_hex"):
            print(f"  input_hex:  {best['input_hex'][:80]}")
        print(f"  output_hex: {best['output_hex']}")
    if solved.get("replay_script_path"):
        print(f"  replay:     {solved['replay_script_path']}")
    if "case_attachment" in solved:
        print(f"  case:       {solved['case_attachment']['case']} ({solved['case_attachment']['manifest_path']})")
    return 0 if solved["solved"] else 1


def _cmd_carve(args: argparse.Namespace) -> int:
    min_size = int(getattr(args, "min_size", 256))
    max_candidates = int(getattr(args, "max_candidates", 25))
    if min_size < 0:
        return _emit_error(args, f"--min-size must be >= 0, got {min_size}")
    if max_candidates < 1:
        return _emit_error(args, f"--max-candidates must be >= 1, got {max_candidates}")
    try:
        kinds_list = [k.strip().lower() for k in str(getattr(args, "kinds", "") or "").split(",") if k.strip()] or None
        result = carve_payloads_file(
            args.source,
            kinds=kinds_list,
            decode_xor=bool(getattr(args, "decode_xor", False)),
            decompress_zlib=bool(getattr(args, "decompress_zlib", False)),
            skip_offset_zero=bool(getattr(args, "skip_self", False)),
            min_size=min_size,
            max_candidates=max_candidates,
            output_dir=str(getattr(args, "out_dir", "") or "").strip() or None,
            auto_inspect=bool(getattr(args, "auto_inspect", False)),
        )
        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            summary_text = (
                f"Carved {result['candidate_count']} payload(s) from {result['source_name']} "
                f"(by_kind={result['by_kind']}, by_encoding={result['by_encoding']})"
            )
            first_carved = next((c["carved_path"] for c in result["candidates"] if c.get("carved_path")), "")
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="general",
                target=result["source_name"],
                evidence_id=str(result["evidence_id"]),
                operation="carve_payloads",
                summary=summary_text,
                artifact_path=first_carved or str(result.get("source_path") or ""),
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0

    print(
        f"Payload Carver [{result['evidence_id']}] source={result['source_name']} "
        f"candidates={result['candidate_count']} by_kind={result['by_kind']} by_encoding={result['by_encoding']}"
    )
    for idx, cand in enumerate(result["candidates"][:20], start=1):
        enc_lbl = f"{cand['encoding']}:{cand['xor_key']}" if cand.get("xor_key") else cand["encoding"]
        dest_suffix = f" -> {cand['carved_path']}" if cand.get("carved_path") else ""
        print(
            f"  {idx:2d}. [{cand['kind']:5s} | {enc_lbl:20s}] off={cand['offset_hex']} "
            f"size={cand['size']} sha256={cand['sha256'][:16]}...{dest_suffix}"
        )
    if "case_attachment" in result:
        print(f"  case: {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0


def _cmd_patch(args: argparse.Namespace) -> int:
    try:
        result = apply_cow_patch(
            args.sample,
            args.output or None,
            offset=args.offset,
            rva=args.rva,
            va=args.va,
            patch_hex=args.patch_hex,
            expected_orig_hex=str(getattr(args, "verify_orig", "") or ""),
            overwrite=bool(getattr(args, "overwrite", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
        )
        case_slug = str(getattr(args, "case", "") or "").strip()
        if case_slug:
            mode_lbl = "dry-run CoW patch" if result["dry_run"] else "CoW patch"
            loc_lbl = result.get("va_hex") or result.get("rva_hex") or result["file_offset_hex"]
            summary_text = (
                f"{mode_lbl} at {result['address_type']}={loc_lbl} "
                f"(file {result['file_offset_hex']}): {result['before_hex']} -> {result['after_hex']} "
                f"(original_untouched={result['original_untouched']})"
            )
            result["case_attachment"] = _attach_cli_evidence_to_case(
                case_slug=case_slug,
                root=Path(getattr(args, "root", ".")).expanduser().resolve(),
                board="pe-reverse",
                target=Path(result["sample_path"]).name,
                evidence_id=str(result["evidence_id"]),
                operation="cow_patch",
                summary=summary_text,
                artifact_path=str(result.get("output_path") or result["sample_path"]),
            )
    except (FileNotFoundError, FileExistsError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    if args.json:
        _print_json(result)
        return 0

    tag = "DRY-RUN" if result["dry_run"] else "PATCHED"
    print(
        f"Copy-on-Write Patch [{tag} | {result['evidence_id']}]: "
        f"{result['before_hex']} -> {result['after_hex']} @ {result['file_offset_hex']}"
        + (f" (section={result['section']})" if result.get("section") else "")
    )
    print(f"  source:  {result['sample_path']} (sha256={result['orig_sha256'][:16]}..., untouched={result['original_untouched']})")
    if result.get("output_path"):
        print(f"  output:  {result['output_path']} (sha256={result['patched_sha256'][:16]}...)")
    if "case_attachment" in result:
        print(f"  case:    {result['case_attachment']['case']} ({result['case_attachment']['manifest_path']})")
    return 0


def _cmd_plugins(args: argparse.Namespace) -> int:
    adapters = discover_adapter_plugins()
    mcp_plugins = discover_mcp_tool_plugins()
    payload = {
        "api_version": adapters["api_version"],
        "adapters": adapters["loaded"],
        "adapter_errors": adapters["errors"],
        "mcp_tools": [
            {k: v for k, v in item.items() if k != "entry_point"}
            for item in mcp_plugins["plugins"]
        ],
        "mcp_tool_errors": mcp_plugins["errors"],
    }
    if args.json:
        _print_json(payload)
        return 0

    print(f"Open-ReverseLab Plugin Registry (API v{payload['api_version']})")
    print(f"\nAdapters ({len(payload['adapters'])}):")
    for item in payload["adapters"]:
        fmts = ", ".join(item["formats"]) or "(magic)"
        print(f"  - {item['name']:16s} [{item['source']}] formats={fmts} — {item['description']}")
    if payload["adapter_errors"]:
        print(f"\nAdapter load errors ({len(payload['adapter_errors'])}):")
        for err in payload["adapter_errors"]:
            print(f"  ! {err['entry_point']}: {err['error']}")
    print(f"\nOpt-in MCP Tool Plugins ({len(payload['mcp_tools'])}):")
    if not payload["mcp_tools"]:
        print("  (none installed; register under [project.entry-points.'reverselab.mcp_tools'])")
    else:
        for item in payload["mcp_tools"]:
            print(f"  - {item['name']:16s} -> {item['value']} ({item['distribution']} {item['version']})")
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    task_ids = [t.strip() for t in args.tasks.split(",") if t.strip()] or None
    if args.list_tasks:
        if args.json:
            _print_json([t.public_spec() for t in BENCH_TASKS])
        else:
            for i, t in enumerate(BENCH_TASKS, 1):
                print(f"{i:2d}. {t.task_id:32s} [{t.domain:10s} | {t.tier}] {t.title}")
        return 0

    if args.export_tasks is not None:
        try:
            meta = export_benchmark_pack(Path(args.export_tasks), task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            return _emit_error(args, str(exc))
        if args.json:
            _print_json(meta)
        else:
            print(f"Exported {meta['task_count']} tasks to {meta['output_dir']}")
        return 0

    if args.grade is not None:
        try:
            payload = json.loads(Path(args.grade).read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("grade submission JSON root must be an object")
            report = grade_submissions(payload, task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            return _emit_error(args, str(exc))
        if args.json:
            _print_json(report)
        else:
            print(render_run_markdown(report), end="")
        return 0 if report["summary"]["pass_rate"] == 1.0 else 1

    if args.ablation:
        try:
            report = run_ablation_suite(task_ids=task_ids)
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            return _emit_error(args, str(exc))
        if args.json:
            _print_json(report)
        else:
            print(render_ablation_markdown(report), end="")
        full_rows = [r for r in report["comparison"] if r["preset"] == "full_reverselab"]
        return 0 if (not full_rows or full_rows[0]["pass_rate"] == 1.0) else 1

    try:
        report = run_benchmark(preset_name=args.preset, task_ids=task_ids)
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
        return _emit_error(args, str(exc))
    if args.json:
        _print_json(report)
    else:
        print(render_run_markdown(report), end="")
    return 0 if report["summary"]["pass_rate"] == 1.0 else 1


def _cmd_case(args: argparse.Namespace) -> int:
    raw_slug = getattr(args, "slug", None)
    raw_report_html = str(getattr(args, "report_html", "") or "").strip()
    raw_report_html_out = str(getattr(args, "report_html_out", "") or "").strip()
    raw_report_sarif = str(getattr(args, "report_sarif", "") or "").strip()
    raw_report_sarif_out = str(getattr(args, "report_sarif_out", "") or "").strip()
    if raw_report_html and raw_report_html_out:
        return _emit_error(args, "--report-html and --report-html-out are mutually exclusive")
    if raw_report_sarif and raw_report_sarif_out:
        return _emit_error(args, "--report-sarif and --report-sarif-out are mutually exclusive")
    # Recover slug when `--report-html <slug>` or `--report-sarif <slug>` was placed before the positional slug
    if raw_slug is None and raw_report_html and raw_report_html != "__stdout__":
        raw_slug = raw_report_html
        raw_report_html = "__stdout__"
    elif raw_slug is None and raw_report_sarif and raw_report_sarif != "__stdout__":
        raw_slug = raw_report_sarif
        raw_report_sarif = "__stdout__"
    if not raw_slug or not str(raw_slug).strip():
        return _emit_error(args, "case slug is required")
    effective_report_html = raw_report_html_out or raw_report_html
    effective_report_sarif = raw_report_sarif_out or raw_report_sarif

    try:
        slug = normalize_case_slug(str(raw_slug))
    except ValueError as exc:
        return _emit_error(args, str(exc))
    try:
        norm_board = _normalize_cli_board(getattr(args, "board", "general"))
    except ValueError as exc:
        return _emit_error(args, str(exc))
    root = Path(args.root).expanduser().resolve()
    manifest_path = root / "cases" / slug / "ai_manifest.json"
    mutated = False
    mutation_detail: dict[str, Any] = {}

    attach_ev = str(getattr(args, "attach_evidence", "") or "").strip()
    add_claim = bool(getattr(args, "add_claim", False))
    update_claim_id = str(getattr(args, "update_claim", "") or "").strip()
    if add_claim and update_claim_id:
        return _emit_error(args, "--add-claim and --update-claim are mutually exclusive")

    needs_write = bool(args.create or attach_ev or add_claim or update_claim_id)

    def _run_case_body() -> int:
        nonlocal mutated
        if not manifest_path.is_file():
            if not args.create:
                return _emit_error(args, f"case manifest not found: {manifest_path} (pass --create to initialize)")
            manifest = build_base_manifest(
                board=norm_board,
                case=slug,
                name=slug,
                slug=slug,
                paths={"case_dir": f"cases/{slug}", "manifest": f"cases/{slug}/ai_manifest.json"},
                target={"sample": args.target},
            )
            mutated = True
        else:
            try:
                manifest = load_manifest(manifest_path)
                ensure_case_ledger(manifest)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
                return _emit_error(args, str(exc))

        if attach_ev:
            try:
                ev_res = attach_evidence(
                    manifest,
                    evidence_id=attach_ev,
                    summary=str(getattr(args, "summary", "") or ""),
                    operation=str(getattr(args, "operation", "") or "cli_attach"),
                    source=str(getattr(args, "source", "") or "manual"),
                    artifact_path=str(getattr(args, "artifact_path", "") or ""),
                    target=str(getattr(args, "target", "") or ""),
                )
            except ValueError as exc:
                return _emit_error(args, str(exc))
            mutated = True
            mutation_detail["attached_evidence"] = ev_res

        if add_claim or update_claim_id:
            raw_ev_ids = str(getattr(args, "evidence_ids", "") or "")
            ev_id_list = [x.strip() for x in raw_ev_ids.split(",") if x.strip()]
            claim_kind = str(getattr(args, "kind", "") or "").strip().lower()
            if not claim_kind:
                if update_claim_id:
                    in_unknowns = any(
                        isinstance(item, dict) and str(item.get("id", "")).strip() == update_claim_id
                        for item in (manifest.get("unknowns") or [])
                    )
                    in_hyps = any(
                        isinstance(item, dict) and str(item.get("id", "")).strip() == update_claim_id
                        for item in (manifest.get("hypotheses") or [])
                    )
                    if in_unknowns and not in_hyps:
                        claim_kind = "unknown"
                    elif update_claim_id.lower().startswith("unk_"):
                        claim_kind = "unknown"
                    else:
                        claim_kind = "hypothesis"
                else:
                    claim_kind = "hypothesis"
            scope_arg = str(getattr(args, "scope", "") or "")
            try:
                claim_res = upsert_claim(
                    manifest,
                    kind=claim_kind,
                    action="update" if update_claim_id else "add",
                    claim_id=update_claim_id,
                    text=str(getattr(args, "text", "") or ""),
                    scope=scope_arg if scope_arg.strip() else None,
                    resolution=str(getattr(args, "resolution", "") or ""),
                    status=str(getattr(args, "status", "") or ""),
                    evidence_ids=ev_id_list or None,
                    confidence=str(getattr(args, "confidence", "") or ""),
                )
            except ValueError as exc:
                return _emit_error(args, str(exc))
            mutated = True
            mutation_detail["claim"] = claim_res
            if isinstance(claim_res.get("entry"), dict) and claim_res["entry"].get("id"):
                mutation_detail["claim_id"] = str(claim_res["entry"]["id"])

        if mutated:
            try:
                save_manifest(manifest_path, manifest)
            except OSError as exc:
                return _emit_error(args, str(exc))

        summary = summarize_case_ledger(manifest)
        report_html_arg = effective_report_html
        report_sarif_arg = effective_report_sarif
        if report_sarif_arg and not report_html_arg:
            sarif_doc = export_sarif_log(manifest)
            sarif_text = json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n"
            if report_sarif_arg == "__stdout__":
                if args.json:
                    payload = {"manifest_path": str(manifest_path), **summary, **mutation_detail, "report_sarif": sarif_doc}
                    if args.report:
                        payload["report_markdown"] = render_case_report(manifest)
                    _print_json(payload)
                else:
                    print(sarif_text, end="")
                return 0
            try:
                saved_sarif = _atomic_write_text(Path(report_sarif_arg), sarif_text, protected_inputs=(manifest_path,))
            except (ValueError, OSError) as exc:
                return _emit_error(args, str(exc))
            sarif_bytes = len(sarif_text.encode("utf-8"))
            if args.json:
                payload = {
                    "manifest_path": str(manifest_path),
                    **summary,
                    **mutation_detail,
                    "sarif_report_path": str(saved_sarif),
                    "sarif_bytes": sarif_bytes,
                    "sarif_result_count": len(sarif_doc["runs"][0]["results"]),
                }
                if args.report:
                    payload["report_markdown"] = render_case_report(manifest)
                _print_json(payload)
            else:
                if args.report:
                    print(render_case_report(manifest), end="")
                print(f"SARIF 2.1.0 report written: {saved_sarif} ({sarif_bytes} bytes)")
            return 0
        if report_html_arg:
            html_doc = render_case_report_html(manifest)
            sarif_extra: dict[str, Any] = {}
            if report_sarif_arg and report_sarif_arg != "__stdout__":
                sarif_doc = export_sarif_log(manifest)
                sarif_text = json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n"
                try:
                    saved_sarif = _atomic_write_text(Path(report_sarif_arg), sarif_text, protected_inputs=(manifest_path,))
                except (ValueError, OSError) as exc:
                    return _emit_error(args, str(exc))
                sarif_extra = {
                    "sarif_report_path": str(saved_sarif),
                    "sarif_bytes": len(sarif_text.encode("utf-8")),
                }
            if report_html_arg == "__stdout__":
                if args.json:
                    payload = {"manifest_path": str(manifest_path), **summary, **mutation_detail, **sarif_extra, "report_html": html_doc}
                    if args.report:
                        payload["report_markdown"] = render_case_report(manifest)
                    _print_json(payload)
                else:
                    print(html_doc, end="")
                return 0
            try:
                saved_html = _atomic_write_text(Path(report_html_arg), html_doc, protected_inputs=(manifest_path,))
            except (ValueError, OSError) as exc:
                return _emit_error(args, str(exc))
            html_bytes = len(html_doc.encode("utf-8"))
            if args.json:
                payload = {
                    "manifest_path": str(manifest_path),
                    **summary,
                    **mutation_detail,
                    **sarif_extra,
                    "html_report_path": str(saved_html),
                    "html_bytes": html_bytes,
                }
                if args.report:
                    payload["report_markdown"] = render_case_report(manifest)
                _print_json(payload)
            else:
                if args.report:
                    print(render_case_report(manifest), end="")
                print(f"HTML report written: {saved_html} ({html_bytes} bytes)")
                if sarif_extra.get("sarif_report_path"):
                    print(f"SARIF 2.1.0 report written: {sarif_extra['sarif_report_path']} ({sarif_extra['sarif_bytes']} bytes)")
            return 0
        if args.report:
            report_md = render_case_report(manifest)
            if args.json:
                _print_json({"manifest_path": str(manifest_path), **summary, **mutation_detail, "report_markdown": report_md})
            else:
                print(report_md, end="")
            return 0
        if args.json:
            _print_json({"manifest_path": str(manifest_path), **summary, **mutation_detail})
        else:
            print(f"Case: {slug} ({manifest_path})")
            print(f"  counts: {summary['counts']}")
            ev_ids = [
                str(e.get("evidence_id") or e.get("id") or "")
                for e in (manifest.get("evidence") or [])
                if isinstance(e, dict) and (e.get("evidence_id") or e.get("id"))
            ]
            if ev_ids:
                print(f"  evidence_ids: {', '.join(ev_ids[:10])}")
            for hyp in (summary.get("confirmed_hypotheses") or [])[:6]:
                if isinstance(hyp, dict):
                    print(f"  [CONFIRMED {hyp.get('id', '-')}] {hyp.get('statement', '')}")
            for hyp in (summary.get("open_hypotheses") or [])[:4]:
                if isinstance(hyp, dict):
                    print(f"  [OPEN {hyp.get('id', '-')}] {hyp.get('statement', '')}")
            for unk in (summary.get("open_unknowns") or [])[:4]:
                if isinstance(unk, dict):
                    print(f"  [UNKNOWN {unk.get('id', '-')}] ({unk.get('scope', 'general')}) {unk.get('question', '')}")
            if summary.get("invariant_violations"):
                print(f"  invariant_violations: {len(summary['invariant_violations'])}")
        return 0

    try:
        if needs_write:
            with manifest_lock(manifest_path):
                return _run_case_body()
        return _run_case_body()
    except (ValueError, OSError) as exc:
        return _emit_error(args, str(exc))


def _cmd_auto(args: argparse.Namespace) -> int:
    adapters = [a.strip() for a in args.adapters.split(",") if a.strip()] or None
    try:
        result = run_autonomous_re_loop(
            args.path,
            workspace_root=Path(args.root).expanduser().resolve(),
            case_slug=args.case,
            adapters=adapters,
            write_report=not args.no_report,
            include_entry_points=not args.no_plugins,
            include_findings=bool(getattr(args, "include_findings", False)),
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))

    all_failed = bool(result["adapter_runs"]) and all(
        r.get("status") == "error" for r in result["adapter_runs"]
    )
    if args.json:
        _print_json(result)
        return 1 if all_failed else 0

    print(f"Autonomous RE Loop [{result['status']}] case={result['case']} board={result['board']}")
    print(f"  Target:   {result['target']}")
    print(f"  Adapters: {', '.join(r['adapter'] + ':' + r['status'] for r in result['adapter_runs'])}")
    print(f"  Evidence: {len(result['evidence_ids'])} attached | KB hits: {len(result['kb_hits'])}")
    if result["evidence_ids"]:
        print(f"  Ev IDs:   {', '.join(str(e) for e in result['evidence_ids'][:8])}")
    if result["kb_hits"]:
        kb_preview = ", ".join(f"{h.get('board', '')}/{h.get('id', '')}" for h in result["kb_hits"][:6])
        print(f"  KB Top:   {kb_preview}")
    print(f"  Manifest: {result['manifest_path']}")
    if result["report_path"]:
        print(f"  Report:   {result['report_path']}")
    if result["next_actions"]:
        print("  Next Actions:")
        for act in result["next_actions"][:6]:
            print(f"    - {act}")
    return 1 if all_failed else 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    """Delegate to packaged `reverselab_mcp.server`."""
    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.root:
            os.environ["REVERSELAB_ROOT"] = str(Path(args.root).expanduser().resolve())
        elif args.list_profiles and not prior_env_root:
            if not has_workspace_markers(Path.cwd().resolve()) and not any(
                has_workspace_markers(p) for p in Path(__file__).resolve().parents
            ):
                temp_ctx = tempfile.TemporaryDirectory(prefix="reverselab-profiles-")
                os.environ["REVERSELAB_ROOT"] = temp_ctx.name

        try:
            from reverselab_mcp import server as mcp_server
        except ImportError as exc:
            print(
                "MCP server dependencies are not installed in this environment.\n"
                "Install with the `mcp` extra or run from the ReverseLabToolsMCP uv project:\n"
                "  uvx --from 'open-reverselab[mcp]' open-reverselab mcp --profile core\n"
                f"Details: {exc}",
                file=sys.stderr,
            )
            return 2

        forwarded: list[str] = []
        if args.profile is not None:
            if not str(args.profile).strip():
                print("error: --profile must not be empty", file=sys.stderr)
                return 2
            forwarded.extend(["--profile", str(args.profile).strip()])
        if args.list_profiles:
            forwarded.append("--list-profiles")
        if args.enable_plugins:
            forwarded.append("--enable-plugins")
        try:
            mcp_server.main(forwarded)
        except SystemExit as exc:
            if exc.code is None:
                return 0
            if isinstance(exc.code, int):
                return exc.code
            print(str(exc.code), file=sys.stderr)
            return 1
        except ImportError as exc:
            print(
                "MCP server runtime dependencies are missing (install the `mcp` extra):\n"
                "  uvx --from 'open-reverselab[mcp]' open-reverselab mcp --profile core\n"
                f"Details: {exc}",
                file=sys.stderr,
            )
            return 2
        return 0
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
        if args.root or temp_ctx is not None:
            if prior_env_root is None:
                os.environ.pop("REVERSELAB_ROOT", None)
            else:
                os.environ["REVERSELAB_ROOT"] = prior_env_root


def _cmd_profile(args: argparse.Namespace) -> int:
    """List or persist the active local MCP tool profile under `.reverselab-local/mcp-profile`."""
    try:
        from reverselab_mcp.profiles import VALID_PROFILES, normalize_profile
    except ImportError as exc:
        return _emit_error(args, f"MCP profile metadata unavailable: {exc}")

    if bool(getattr(args, "list", False)) and getattr(args, "set_profile", None) is not None:
        return _emit_error(args, "--list and --set are mutually exclusive")

    root = Path(args.root).expanduser().resolve()
    profile_file = root / ".reverselab-local" / "mcp-profile"

    if args.set_profile is not None:
        raw_profile = str(args.set_profile).strip()
        if not raw_profile:
            return _emit_error(args, "--set profile name must not be empty")
        canonical = normalize_profile(raw_profile)
        if canonical != "all" and canonical not in VALID_PROFILES:
            valid_list = ", ".join([*sorted(VALID_PROFILES), "all"])
            return _emit_error(args, f"unknown profile {args.set_profile!r}; valid: {valid_list}")
        try:
            _atomic_write_text(profile_file, canonical + "\n", stop_at=root)
        except (ValueError, OSError) as exc:
            return _emit_error(args, str(exc))
        payload = {"active_profile": canonical, "profile_file": str(profile_file), "updated": True}
        if args.json:
            _print_json(payload)
        else:
            print(f"Set MCP profile to {canonical} ({profile_file})")
        return 0

    prior_env_root = os.environ.get("REVERSELAB_ROOT")
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        explicit_profile: str | None = None
        if not os.environ.get("REVERSELAB_MCP_PROFILE", "").strip():
            if profile_file.is_file():
                explicit_profile = profile_file.read_text(encoding="utf-8", errors="replace").strip() or "all"
            elif args.root and args.root != ".":
                explicit_profile = "all"

        if args.root and args.root != ".":
            os.environ["REVERSELAB_ROOT"] = str(root)
        elif not prior_env_root and not has_workspace_markers(Path.cwd().resolve()):
            temp_ctx = tempfile.TemporaryDirectory(prefix="reverselab-profiles-")
            os.environ["REVERSELAB_ROOT"] = temp_ctx.name

        from reverselab_mcp.registry import profile_summary

        summary = profile_summary(profile=explicit_profile)
    except (ImportError, ValueError, OSError) as exc:
        return _emit_error(args, str(exc))
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
        if (args.root and args.root != ".") or temp_ctx is not None:
            if prior_env_root is None:
                os.environ.pop("REVERSELAB_ROOT", None)
            else:
                os.environ["REVERSELAB_ROOT"] = prior_env_root

    if args.json:
        _print_json(summary)
        return 0
    print(f"Active MCP Profile: {summary['active_profile']} ({summary['active_tool_count']}/{summary['total_tool_count']} tools)")
    for name, meta in summary["profiles"].items():
        print(f"  - {name:12s} {meta['tool_count']:3d} tools (-{meta['reduction_pct']:4.1f}%) — {meta['description']}")
    return 0


def _cmd_kb(args: argparse.Namespace) -> int:
    """Search KB attack-network indices (repo or bundled fallback) or list available boards."""
    root = Path(args.root).expanduser().resolve() if args.root else None
    board_dirs = resolve_kb_board_dirs(root)

    if args.list_boards:
        boards_info = []
        for board in KB_BOARDS:
            tech_dir = board_dirs.get(board)
            index_path = (tech_dir / "kb-index.json") if tech_dir is not None else None
            boards_info.append(
                {
                    "board": board,
                    "path": str(tech_dir) if tech_dir is not None else "",
                    "source": "bundled" if (tech_dir is not None and "_bundled_kb" in tech_dir.parts) else "repo",
                    "index_exists": bool(index_path and index_path.is_file()),
                }
            )
        if args.json:
            _print_json({"boards": boards_info})
        else:
            print(f"KB Boards ({len(boards_info)}):")
            for item in boards_info:
                status = "OK" if item["index_exists"] else "MISSING"
                print(f"  - {item['board']:14s} [{item['source']:7s} | {status}] {item['path']}")
        return 0

    query = (args.query or "").strip()
    if not query:
        return _emit_error(args, "query is required (or pass --list-boards)")
    limit = int(args.limit)
    if limit < 1:
        return _emit_error(args, f"--limit must be >= 1, got {limit}")

    board_filter = ""
    if args.board:
        try:
            resolved = resolve_kb_board(args.board)
        except ValueError as exc:
            return _emit_error(args, str(exc))
        if not resolved or resolved not in KB_BOARDS:
            return _emit_error(
                args,
                f"unknown KB board {args.board!r}; valid: {', '.join(KB_BOARDS)}",
            )
        board_filter = resolved
        target_boards = (resolved,)
    else:
        target_boards = KB_BOARDS

    all_hits: list[dict[str, Any]] = []
    index_errors: list[str] = []
    for board in target_boards:
        tech_dir = board_dirs.get(board)
        if tech_dir is None or not tech_dir.is_dir():
            continue
        hits, err = search_board_dir(query, board, tech_dir)
        if err:
            index_errors.append(f"{board}: {err}")
        for hit in hits:
            all_hits.append({**hit, "board": board})

    if index_errors and not all_hits and len(index_errors) >= len(target_boards):
        return _emit_error(args, "KB index error(s): " + "; ".join(index_errors))

    all_hits.sort(
        key=lambda item: (
            -int(item.get("score") or 0),
            -int(item.get("priority") or 0),
            item["board"],
            str(item.get("id") or ""),
        )
    )
    selected = all_hits[:limit]

    ev_fp = hashlib.sha256(
        json.dumps(
            {
                "query": query,
                "board": board_filter or "all",
                "hits": [(h.get("board", ""), h.get("id", "")) for h in selected],
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()[:16]
    kb_evidence_id = f"ev_kb_{ev_fp}"

    if args.json:
        out_obj: dict[str, Any] = {
            "evidence_id": kb_evidence_id,
            "query": query,
            "board": board_filter or "all",
            "hit_count": len(selected),
            "hits": selected,
        }
        if index_errors:
            out_obj["warnings"] = index_errors
        _print_json(out_obj)
        return 0

    print(f"KB Search [{kb_evidence_id}]: {query!r} (board={board_filter or 'all'}, hits={len(selected)})")
    for hit in selected:
        files = ", ".join(str(f) for f in (hit.get("files") or [])[:2])
        print(f"  - [{int(hit.get('score') or 0):3d}] {hit['board']}/{hit.get('id', '')} {files}".rstrip())
    for warn in index_errors:
        print(f"warning: {warn}", file=sys.stderr)
    return 0
