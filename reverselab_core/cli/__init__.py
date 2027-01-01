"""Zero-clone CLI entrypoint for `open-reverselab` (`uvx open-reverselab ...`)."""

from __future__ import annotations

import argparse

from ..bench import ABLATION_PRESETS
from ._commands import (
    _cmd_auto,
    _cmd_bench,
    _cmd_carve,
    _cmd_case,
    _cmd_crypto,
    _cmd_diff,
    _cmd_inspect,
    _cmd_ioc,
    _cmd_kb,
    _cmd_mcp,
    _cmd_patch,
    _cmd_plugins,
    _cmd_profile,
    _cmd_scan,
    _cmd_strings,
    _cmd_yara,
    _print_json,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="open-reverselab",
        description="Open-ReverseLab zero-clone CLI: native binary adapters, static diff, IOC/rules, CoW patch, bench, case ledger & MCP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="inspect APK/ELF/PE(.NET)/Mach-O/Rust/Firmware/Python/Electron/Go/WASM/PCAP/Java/Maldoc/Script/Minidump/IL2CPP/WinDFIR/Shellcode artifacts")
    p_ins.add_argument("path", help="path to binary/archive")
    p_ins.add_argument("--adapter", default="", help="explicit adapter name (auto-detected if omitted)")
    p_ins.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters")
    p_ins.add_argument("--case", default="", help="optional case slug to attach inspect evidence_id")
    p_ins.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_ins.add_argument("--json", action="store_true", help="emit JSON output")
    p_ins.set_defaults(func=_cmd_inspect)

    p_diff = sub.add_parser("diff", help="diff two IDA/Ghidra static summary JSONs OR two raw native binary artifacts directly")
    p_diff.add_argument("before", help="baseline static summary JSON or raw binary artifact")
    p_diff.add_argument("after", help="updated/patched static summary JSON or raw binary artifact")
    p_diff.add_argument("--mode", default="auto", choices=("auto", "summary", "binary"), help="diff mode: auto (default), summary (IDA/Ghidra JSON), or binary (zero-dep native structural diff)")
    p_diff.add_argument("--adapter", default="", help="optional explicit adapter name for native binary diff")
    p_diff.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters during binary diff")
    p_diff.add_argument("--report", default="", help="optional output path for Markdown diff report (binary mode)")
    p_diff.add_argument("--max-items", type=int, default=100, help="maximum entries per category")
    p_diff.add_argument("--case", default="", help="optional case slug to attach diff evidence_id")
    p_diff.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_diff.add_argument("--json", action="store_true", help="emit JSON output")
    p_diff.set_defaults(func=_cmd_diff)

    p_str = sub.add_parser("strings", help="extract static, x86/x64 stack, XOR/rolling-XOR/ADD/ROL, Base64/Hex obfuscated strings and C2 configs")
    p_str.add_argument("path", help="path to binary, dump, or payload artifact")
    p_str.add_argument("--min-length", dest="min_length", type=int, default=4, help="minimum string length (default: 4)")
    p_str.add_argument("--max-strings", dest="max_strings", type=int, default=200, help="maximum strings per bucket (default: 200)")
    p_str.add_argument("--no-xor", dest="no_xor", action="store_true", help="disable single-byte and rolling-key XOR recovery")
    p_str.add_argument("--no-add", dest="no_add", action="store_true", help="disable single-byte ADD shift recovery")
    p_str.add_argument("--no-rol", dest="no_rol", action="store_true", help="disable bitwise ROL rotation recovery")
    p_str.add_argument("--no-stack", dest="no_stack", action="store_true", help="disable x86/x64 stack-string decoding")
    p_str.add_argument("--no-encoded", dest="no_encoded", action="store_true", help="disable inline Base64/Hex decoding")
    p_str.add_argument("--ioc", default="", help="optional output path to write reverselab-ioc-v1 JSON from extracted strings")
    p_str.add_argument("--yara", default="", help="optional output path for YARA detection stub (.yar)")
    p_str.add_argument("--sigma", default="", help="optional output path for Sigma YAML stub (.yml)")
    p_str.add_argument("--stix", default="", help="optional output path for STIX 2.1 Bundle JSON")
    p_str.add_argument("--case", default="", help="optional case slug to attach strings evidence_id")
    p_str.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_str.add_argument("--json", action="store_true", help="emit JSON output")
    p_str.set_defaults(func=_cmd_strings)

    p_ioc = sub.add_parser("ioc", help="extract IOCs and optional YARA/Sigma stubs from an IDA/Ghidra summary JSON or any supported raw artifact")
    p_ioc.add_argument("summary_json", metavar="target", help="path to static summary JSON, adapter JSON, strings JSON, or raw sample artifact")
    p_ioc.add_argument("--adapter", default="", help="optional explicit adapter name when extracting directly from a raw artifact")
    p_ioc.add_argument("--obfuscated", action="store_true", help="also run obfuscated/stack/XOR/Base64 string recovery and merge extracted IOCs")
    p_ioc.add_argument("--sample-name", dest="sample_name", default="", help="optional sample name override")
    p_ioc.add_argument("-o", "--output", default="", help="optional path to write reverselab-ioc-v1 JSON")
    p_ioc.add_argument("--yara", default="", help="optional output path for YARA detection stub (.yar)")
    p_ioc.add_argument("--verify-yara", dest="verify_yara", action="store_true", help="self-verify generated YARA stub offline against the target sample")
    p_ioc.add_argument("--sigma", default="", help="optional output path for Sigma YAML stub (.yml)")
    p_ioc.add_argument("--stix", default="", help="optional output path for STIX 2.1 Bundle JSON")
    p_ioc.add_argument("--case", default="", help="optional case slug to attach IOC evidence_id")
    p_ioc.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_ioc.add_argument("--json", action="store_true", help="emit JSON output")
    p_ioc.set_defaults(func=_cmd_ioc)

    p_yara = sub.add_parser(
        "yara",
        help="validate and match YARA rules offline against a sample file or directory (exit: 0=match, 1=no match, 2=error)",
    )
    p_yara.add_argument("rule_path", help="path to YARA rule file (.yar/.yara)")
    p_yara.add_argument("target", help="path to sample file or directory to scan")
    p_yara.add_argument("--no-recursive", action="store_true", help="scan only top-level directory entries when target is a directory")
    p_yara.add_argument("--max-files", dest="max_files", type=int, default=100, help="maximum files to scan in directory mode (default: 100)")
    p_yara.add_argument("--case", default="", help="optional case slug to attach YARA verification evidence_id")
    p_yara.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_yara.add_argument("--json", action="store_true", help="emit JSON output")
    p_yara.set_defaults(func=_cmd_yara)

    p_scan = sub.add_parser("scan", help="junction-safe multi-artifact directory triage & cross-file IOC campaign correlation")
    p_scan.add_argument("directory", help="directory of dropped samples/artifacts to scan")
    p_scan.add_argument("--no-recursive", action="store_true", help="scan only top-level directory entries")
    p_scan.add_argument("--max-files", dest="max_files", type=int, default=100, help="maximum files to inspect (default: 100)")
    p_scan.add_argument("--max-depth", dest="max_depth", type=int, default=5, help="maximum directory recursion depth")
    p_scan.add_argument("--campaign", default="", help="optional campaign name label")
    p_scan.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters")
    p_scan.add_argument("-o", "--output", default="", help="optional path to write merged reverselab-ioc-v1 JSON")
    p_scan.add_argument("--yara", default="", help="optional output path for campaign YARA detection stub (.yar)")
    p_scan.add_argument("--sigma", default="", help="optional output path for campaign Sigma YAML stub (.yml)")
    p_scan.add_argument("--stix", default="", help="optional output path for campaign STIX 2.1 Bundle JSON")
    p_scan.add_argument("--report", default="", help="optional output path for Markdown campaign correlation report")
    p_scan.add_argument("--case", default="", help="optional case slug to attach campaign scan evidence_id")
    p_scan.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_scan.add_argument("--json", action="store_true", help="emit JSON output")
    p_scan.set_defaults(func=_cmd_scan)

    p_cry = sub.add_parser("crypto", help="solve & verify Frida JSON/JSONL crypto traces (MD5/SHA/HMAC/XOR/RC4 + optional AES/ChaCha20)")
    p_cry.add_argument("trace_file", help="path to Frida crypto trace (.json/.jsonl/.ndjson)")
    p_cry.add_argument("--replay", default="", help="optional output path for standalone Python replay script (.py)")
    p_cry.add_argument("--case", default="", help="optional case slug to attach crypto evidence_id")
    p_cry.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_cry.add_argument("--json", action="store_true", help="emit JSON output")
    p_cry.set_defaults(func=_cmd_crypto)

    p_carve = sub.add_parser("carve", help="carve embedded raw, zlib/gzip-compressed, or single-byte XOR PE/ELF/DEX/Mach-O/ZIP payloads")
    p_carve.add_argument("source", help="path to memory dump, minidump (.dmp), decrypted buffer, or container binary")
    p_carve.add_argument("-o", "--out-dir", dest="out_dir", default="", help="optional output directory to write carved payloads (CoW)")
    p_carve.add_argument("--kinds", default="", help="comma-separated payload types (pe,elf,dex,macho,zip)")
    p_carve.add_argument("--xor", dest="decode_xor", action="store_true", help="enable single-byte XOR recovery (0x01..0xFF) for PE/ELF/DEX")
    p_carve.add_argument("--zlib", dest="decompress_zlib", action="store_true", help="enable zlib/gzip stream decompression carving")
    p_carve.add_argument("--skip-self", dest="skip_self", action="store_true", help="skip payload header starting at offset 0 (useful when carving outer containers)")
    p_carve.add_argument("--min-size", dest="min_size", type=int, default=256, help="minimum carved payload size in bytes (default: 256)")
    p_carve.add_argument("--max-candidates", dest="max_candidates", type=int, default=25, help="maximum carved payloads to return (default: 25)")
    p_carve.add_argument("--inspect", dest="auto_inspect", action="store_true", help="automatically inspect carved payloads with built-in adapters")
    p_carve.add_argument("--case", default="", help="optional case slug to attach carve evidence_id")
    p_carve.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_carve.add_argument("--json", action="store_true", help="emit JSON output")
    p_carve.set_defaults(func=_cmd_carve)

    p_patch = sub.add_parser("patch", help="apply Copy-on-Write (CoW) byte patch to a binary/PE without modifying original")
    p_patch.add_argument("sample", help="path to input binary or PE sample (never modified in place)")
    addr_grp = p_patch.add_mutually_exclusive_group(required=True)
    addr_grp.add_argument("--offset", default=None, help="file offset (decimal or 0x hex)")
    addr_grp.add_argument("--rva", default=None, help="PE RVA (decimal or 0x hex)")
    addr_grp.add_argument("--va", default=None, help="PE virtual address (decimal or 0x hex)")
    p_patch.add_argument("--hex", dest="patch_hex", required=True, help="replacement hex bytes (e.g. 9090)")
    p_patch.add_argument("-o", "--output", default="", help="destination copy path (required unless --dry-run)")
    p_patch.add_argument("--verify-orig", dest="verify_orig", default="", help="expected original bytes hex (fail-closed guard)")
    p_patch.add_argument("--overwrite", action="store_true", help="allow replacing an existing distinct output file")
    p_patch.add_argument("--dry-run", dest="dry_run", action="store_true", help="preview patch & simulated sha256 without writing")
    p_patch.add_argument("--case", default="", help="optional case slug to attach patch evidence_id")
    p_patch.add_argument("--root", default=".", help="workspace root containing cases/ when --case is used")
    p_patch.add_argument("--json", action="store_true", help="emit JSON output")
    p_patch.set_defaults(func=_cmd_patch)

    p_plg = sub.add_parser("plugins", help="list built-in and entry_points-discovered plugins")
    p_plg.add_argument("--json", action="store_true", help="emit JSON output")
    p_plg.set_defaults(func=_cmd_plugins)

    p_bench = sub.add_parser("bench", help="run ReverseLab-Bench v1 offline synthetic RE benchmark")
    p_bench.add_argument("--ablation", action="store_true", help="run all 5 ablation presets")
    p_bench.add_argument("--preset", default="full_reverselab", choices=sorted(ABLATION_PRESETS.keys()))
    p_bench.add_argument("--tasks", default="", help="comma-separated task IDs")
    p_bench.add_argument("--list-tasks", action="store_true", help="list benchmark tasks")
    p_bench.add_argument("--export-tasks", default=None, help="export clean agent-facing benchmark pack")
    p_bench.add_argument("--grade", default=None, help="grade an external agent submissions JSON file")
    p_bench.add_argument("--json", action="store_true", help="emit JSON output")
    p_bench.set_defaults(func=_cmd_bench)

    p_case = sub.add_parser("case", help="inspect, initialize, update, or render a Case Investigation Ledger")
    p_case.add_argument("slug", nargs="?", default=None, help="case slug (e.g. demo-case)")
    p_case.add_argument("--root", default=".", help="workspace root containing cases/")
    p_case.add_argument("--board", default="general", help="board name when creating a new case")
    p_case.add_argument("--target", default="", help="target sample label when creating a new case")
    p_case.add_argument("--create", action="store_true", help="create case manifest if missing")
    p_case.add_argument("--attach-evidence", dest="attach_evidence", default="", help="attach an evidence_id to the case ledger")
    p_case.add_argument("--source", default="manual", help="evidence source (reverselab/ida/ghidra/frida/manual/external)")
    p_case.add_argument("--operation", default="cli_attach", help="operation label when attaching evidence")
    p_case.add_argument("--summary", default="", help="evidence summary text (required with --attach-evidence)")
    p_case.add_argument("--artifact-path", dest="artifact_path", default="", help="optional artifact path for attached evidence")
    claim_grp = p_case.add_mutually_exclusive_group()
    claim_grp.add_argument("--add-claim", dest="add_claim", action="store_true", help="add a hypothesis or unknown claim")
    claim_grp.add_argument("--update-claim", dest="update_claim", default="", help="update an existing claim by claim_id")
    p_case.add_argument("--kind", default="", choices=("", "hypothesis", "unknown"), help="claim kind (defaults to hypothesis on add; auto-inferred on update)")
    p_case.add_argument("--text", default="", help="claim statement or unknown question")
    p_case.add_argument("--scope", default="", help="optional unknown scope label")
    p_case.add_argument("--resolution", default="", help="optional unknown resolution note when updating/resolving an unknown")
    p_case.add_argument("--status", default="", help="claim status (open/confirmed/refuted for hypothesis; open/resolved/blocked for unknown)")
    p_case.add_argument("--evidence-ids", dest="evidence_ids", default="", help="comma-separated registered evidence_ids backing the claim")
    p_case.add_argument("--confidence", default="", choices=("", "low", "medium", "high"), help="optional hypothesis confidence")
    p_case.add_argument("--report", action="store_true", help="render Markdown provenance report")
    p_case.add_argument(
        "--report-html",
        dest="report_html",
        nargs="?",
        const="__stdout__",
        default="",
        help="render interactive single-file offline HTML provenance report (stdout if no path, or write atomically to file)",
    )
    p_case.add_argument(
        "--report-html-out",
        dest="report_html_out",
        default="",
        help="explicit output path for interactive single-file offline HTML provenance report",
    )
    p_case.add_argument(
        "--report-sarif",
        dest="report_sarif",
        nargs="?",
        const="__stdout__",
        default="",
        help="render SARIF 2.1.0 report from case ledger (stdout if no path, or write atomically to file)",
    )
    p_case.add_argument(
        "--report-sarif-out",
        dest="report_sarif_out",
        default="",
        help="explicit output path for SARIF 2.1.0 case investigation report",
    )
    p_case.add_argument("--json", action="store_true", help="emit JSON output")
    p_case.set_defaults(func=_cmd_case)

    p_auto = sub.add_parser("auto", help="run zero-dependency Autonomous RE Loop on any binary/archive/firmware/WASM/PCAP/Java/Maldoc/Script/IL2CPP/WinDFIR artifact")
    p_auto.add_argument("path", help="path to sample binary/APK/IPA/Mach-O/ELF/PE(.NET)/ASAR/JAR/Maldoc/Script/firmware")
    p_auto.add_argument("--case", default="", help="explicit case slug (auto-derived from filename if omitted)")
    p_auto.add_argument("--root", default=".", help="workspace root for cases/ and reports/")
    p_auto.add_argument("--adapters", default="", help="optional comma-separated adapter override")
    p_auto.add_argument("--no-report", action="store_true", help="skip writing Markdown provenance report")
    p_auto.add_argument("--no-plugins", action="store_true", help="ignore third-party entry_points adapters")
    p_auto.add_argument("--include-findings", action="store_true", help="include raw per-adapter findings inside adapter_runs")
    p_auto.add_argument("--json", action="store_true", help="emit JSON output")
    p_auto.set_defaults(func=_cmd_auto)

    p_mcp = sub.add_parser("mcp", help="start reverse_lab_tools MCP server (requires mcp extra)")
    p_mcp.add_argument("--root", default="", help="workspace root for REVERSELAB_ROOT allowlist")
    p_mcp.add_argument("--profile", default=None, help="MCP tool profile (core, ctf, ops, pe, pe-full, general, android, android-full, all)")
    p_mcp.add_argument("--list-profiles", action="store_true", help="list MCP profiles as JSON and exit")
    p_mcp.add_argument("--enable-plugins", action="store_true", help="load opt-in reverselab.mcp_tools plugins")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_prof = sub.add_parser("profile", help="list or set active local MCP tool profile")
    prof_grp = p_prof.add_mutually_exclusive_group()
    prof_grp.add_argument("--list", action="store_true", help="list all profiles and tool counts")
    prof_grp.add_argument("--set", dest="set_profile", default=None, help="write active profile to .reverselab-local/mcp-profile")
    p_prof.add_argument("--root", default=".", help="workspace root containing .reverselab-local/")
    p_prof.add_argument("--json", action="store_true", help="emit JSON output")
    p_prof.set_defaults(func=_cmd_profile)

    p_kb = sub.add_parser("kb", help="search executable KB attack-network indices (repo or bundled fallback)")
    p_kb.add_argument("query", nargs="?", default="", help="signal or technique query (e.g. 'JWT alg none', 'WASM WebAssembly')")
    p_kb.add_argument("--board", default="", help="optional board filter/alias (ctf-website, apk-reverse, pe-reverse, general, windows)")
    p_kb.add_argument("--limit", type=int, default=5, help="maximum hits to return")
    p_kb.add_argument("--list-boards", action="store_true", help="list available KB boards and index sources")
    p_kb.add_argument("--root", default="", help="optional workspace root containing kb/ (falls back to bundled KB index)")
    p_kb.add_argument("--json", action="store_true", help="emit JSON output")
    p_kb.set_defaults(func=_cmd_kb)

    return parser


def main(argv: list[str] | None = None) -> int:
    import sys

    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(errors="replace")
            except (OSError, ValueError, AttributeError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


__all__ = [
    "_cmd_auto",
    "_cmd_bench",
    "_cmd_carve",
    "_cmd_case",
    "_cmd_crypto",
    "_cmd_diff",
    "_cmd_inspect",
    "_cmd_ioc",
    "_cmd_kb",
    "_cmd_mcp",
    "_cmd_patch",
    "_cmd_plugins",
    "_cmd_profile",
    "_cmd_scan",
    "_cmd_strings",
    "_cmd_yara",
    "_print_json",
    "build_parser",
    "main",
]
