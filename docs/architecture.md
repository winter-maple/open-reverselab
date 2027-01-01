# Open-ReverseLab Architecture Guide

This document summarizes the modular layout, design invariants, and developer workflow introduced across `v3.2`, expanded in `v3.3` with zero-dependency WASM/PCAP adapters, inline MCP metadata, and an expanded benchmark suite, hardened in `v3.4` with XAPK split-APK bundles, AXML resource-map fallback, PE delay-load imports/NB10 PDB, Mach-O CodeDirectory signing metadata, and sectionless ELF `PT_DYNAMIC` fallback, extended in `v3.5` with a 210-article KB, APK framework routing, and a 20-task benchmark catalog, expanded in `v3.6` with the zero-dependency JVM `.class`/JAR/WAR/Spring Boot adapter (`java_jar` / `inspect_java_archive`), extended in `v3.7` with the zero-dependency initial-access delivery/maldoc engine (`maldoc` / `inspect_delivery_artifact`), full CLI Case Ledger lifecycle, 213 KB articles, 138 MCP tools, and a 24-task benchmark catalog, hardened in `v3.8` with fail-closed `export_schema` versioning across all four structured MCP artifact families (`summary`, `ioc`, `workup-manifest`, `frida-crypto`), edge format validation in `validate_metadata_consistency()`, and an end-to-end 11-subcommand zero-clone CLI loop (`ioc`, `patch`, `diff --case`, structured `case --json` errors & `--report --json`), expanded in `v3.9` with the zero-execution multi-layer script stager deobfuscation adapter (`script_stager` / `inspect_script_artifact`, 14th built-in adapter & 139th MCP tool), pure-Python `.NET` ECMA-335 `#~`/`ImplMap`/`#US` parsing with automatic `dotnet_list_types` fallback, 214 KB articles, and a 26-task benchmark catalog, expanded in `v3.10` with universal direct-artifact `reverselab-ioc-v1` + format-aware YARA/Sigma extraction across all 14 adapters, a junction-safe multi-artifact batch scanner & campaign IOC correlator (`reverselab_core/batch_scan.py`, `open-reverselab scan`, 140th MCP tool `scan_sample_directory`), a zero-dependency Frida JSON/JSONL crypto trace solver & replay generator (`reverselab_core/crypto_solve.py`, `open-reverselab crypto`, 13 CLI subcommands total), 215 KB articles, and a 28-task benchmark catalog, and expanded in `v3.11` with zero-dependency PE `.rsrc` (`RT_VERSION` masquerading / `RT_MANIFEST` UAC / high-entropy `RT_RCDATA`) and Authenticode PKCS#7 ASN.1 DER parsing (including cert-table padding bloat detection), a universal zero-dependency binary/XOR/zlib payload carver (`reverselab_core/carve.py`, 14th CLI subcommand `open-reverselab carve`, upgraded MCP `carve_payloads_from_dump` wired into a 50-node / 107-edge graph), the 15th built-in adapter for Windows Minidump (`MDMP`) RWX/unbacked memory forensics (`reverselab_core/adapters/minidump.py`), 217 KB articles, and a 30-task benchmark catalog, and expanded in `v3.12` with FLOSS-lite obfuscated/stack/XOR/rolling-XOR/ADD/ROL/Base64 string & C2 config extraction (`reverselab_core/strings_extract.py`, 15th CLI subcommand `open-reverselab strings`, 141st MCP tool `extract_obfuscated_strings`), zero-dependency native binary direct structural diffing (`reverselab_core/binary_diff.py`, upgraded `open-reverselab diff`, 142nd MCP tool `diff_binary_artifacts`, 52-node / 115-edge graph), `pe` / `pe-full` MCP profile slimming (`pe` reduced to 59/142 = 58.5% pruned), 219 KB articles, and a 32-task benchmark catalog, and expanded in `v3.13` with the 16th built-in adapter for Unity IL2CPP `global-metadata.dat` & Flutter Dart AOT snapshots (`reverselab_core/adapters/il2cpp.py`, auto-nested in APK/XAPK/IPA, 143rd MCP tool `inspect_il2cpp_metadata`), the 17th built-in adapter for Windows DFIR binary artifacts (`reverselab_core/adapters/win_dfir.py` covering `regf`, `.evtx` BinXML, and Win10/11 `MAM\x04` XPRESS Huffman Prefetch, 144th MCP tool `inspect_windows_dfir`, 54-node / 119-edge graph), interactive single-file offline HTML Case investigation reports (`reverselab_core/_case_html.py`, CLI `case --report-html`, MCP `case_export_report(include_html=True)`), `inspect --case` evidence auto-attachment, 221 KB articles, and a 35-task benchmark catalog including the first **L4** multi-stage composite chain, and expanded in `v3.14` with the 18th built-in adapter for raw x86/x64/ARM64 shellcode/PIC static analysis (`reverselab_core/adapters/shellcode.py` with PEB/GetPC/syscall, ~150-API WinAPI hash lookup across ROR13/DJB2/CRC32/FNV-1a & XOR/ADD/SUB decoder stubs, 145th MCP tool `inspect_shellcode`), a zero-dependency offline YARA-lite parser/matcher/verifier (`reverselab_core/yara_eval.py`, 16th CLI subcommand `open-reverselab yara`, `ioc --verify-yara`, 146th MCP tool `verify_yara_rule`, 56-node / 124-edge graph), STIX 2.1 Bundle & SARIF 2.1.0 standard exporters (`reverselab_core/standards_export.py`), 223 KB articles, and a 37-task benchmark catalog.

## 1. Layered Module Layout

| Layer | Path | Responsibility |
|---|---|---|
| **Zero-dep kernel** | [reverselab_core/](../reverselab_core/__init__.py) | Pure-Python standard-library runtime powering CLI, Bench, KB search, Case Ledger, and MCP |
| **Native format adapters (18)** | [reverselab_core/adapters/](../reverselab_core/adapters/__init__.py) | `apk`, `elf`, `pe` (`address`/`tables`/`dotnet`/`resources`/`authenticode`/`inspector`), `macho`, `rust`, `firmware`, `python_bundle`, `electron`, `go`, `wasm`, `pcap`, `java_jar`, `maldoc`, `script_stager`, `minidump`, `il2cpp`, `win_dfir`, `shellcode` |
| **Autonomous RE loop** | [reverselab_core/re_loop/](../reverselab_core/re_loop/__init__.py) | Target planner (`_planner.py`), deterministic signal mining + KB routing (`_signals.py`), checkpointed runner (`_runner.py`) |
| **Workspace & helpers** | [reverselab_core/workspace.py](../reverselab_core/workspace.py) | `WorkspacePaths`, `discover_workspace_root`, `is_linked_worktree`; paired with `stdio.py`, `http_safety.py`, `kb_index_sync.py`, `boards.py`, `yara_eval.py`, `standards_export.py` |
| **Offline benchmark** | [reverselab_core/bench/](../reverselab_core/bench/__init__.py) | 37-task deterministic synthetic benchmark (L1–L4) & 5-preset ablation harness (`_fixtures_binary`, `_fixtures_bundles`, `_task_catalog`, `_solvers`, `_render`) |
| **CLI (`open-reverselab`)** | [reverselab_core/cli/](../reverselab_core/cli/__init__.py) | `auto`, `inspect`, `strings`, `scan`, `diff`, `ioc`, `yara`, `crypto`, `carve`, `patch`, `case`, `kb`, `bench`, `plugins`, `profile`, `mcp` |
| **MCP server (top-level)** | [reverselab_mcp/](../reverselab_mcp/__init__.py) | `server.py`, `registry.py`, `effects.py`, `profiles.py`, `artifact_edges.py`, `contracts/metadata.py` unified facade |
| **MCP tool modules** | [reverselab_mcp/tools/](../reverselab_mcp/tools/__init__.py) | Auto-discovered via `pkgutil.iter_modules` (`load_all_tools()`), modular subpackages: `android_mumu/`, `toolbox/`, `unpack_intake/`, `web_ctf/`, `workflow/`, plus `evidence_views.py` |
| **Standalone proxy tools** | `tools/proxy_pool/`, `tools/mitmproxy_capture/`, `tools/proxy-pipeline/` | Script-loadable modular CLI utilities with unique sibling module prefixes (`_pool_*`, `_mitm_*`, `_pipe_*`) |
| **Domain test suite** | `tests/` | 5 domains: `tests/core/`, `tests/mcp_server/`, `tests/ctf/`, `tests/kb_and_site/`, `tests/ops_and_release/`; registered `slow` & `mcp_live` markers in [pytest.ini](../pytest.ini) |

> Backward compatibility shims (`reverselab_core/*_inspect.py`) and `tools/skills/mcp/ReverseLabToolsMCP/reverse_lab_tools_mcp.py` remain intact so existing `.mcp.json` and third-party imports keep working unchanged.

## 2. Core Design Invariants

1. **Zero-heavy-dependency default + progressive enhancement**:
   - All 18 built-in adapters work offline using Python stdlib only.
   - Heavy external tools (IDA Pro, Ghidra, `diec`, `rz-bin`, `ilspycmd`, `tshark`/`capinfos`, WABT) enhance output when present.
   - When absent from `PATH`, `triage_pe`, `dotnet_list_types`, `wasm_info`, `pcap_summary`, and `pcap_extract_http` automatically fall back to the pure-Python adapters (`fallback_used=True`, `missing_external_tools=[...]`). Explicit invalid environment overrides (`TSHARK_COMMAND`, `CAPINFOS_COMMAND`, `WASM_OBJDUMP`, `WASM2WAT`, `ILSPYCMD_COMMAND`) always **fail closed** with `error.kind = "missing_engine"`.
2. **Unified MCP contract metadata (Single Source of Truth)**:
   - All 146 tools declare `effects=` and `profiles=` inline on their `@_tool(...)` decorator in `reverselab_mcp/tools/`.
   - `effects.EFFECTS` and `profiles.TOOL_PROFILES` are derived mechanically via `load_inline_effects()` / `load_inline_profiles()` (AST evaluation, zero execution), and runtime imports populate `_INLINE_EFFECTS` / `_INLINE_PROFILES` identically. Annotations derive mechanically from effects.
   - [reverselab_mcp/contracts/metadata.py](../reverselab_mcp/contracts/metadata.py) aggregates `ToolMetadata` (`effects`, `annotations`, `profiles`, `consumes`, `produces`) and exposes `validate_metadata_consistency()`.
3. **Anti-hallucination evidence ledger**:
   - [reverselab_core/case_ledger.py](../reverselab_core/case_ledger.py) enforces that `confirmed` hypotheses and `resolved` unknowns must cite a registered `evidence_id`.
4. **Workspace isolation & Junction safety**:
   - Always scope searches to tracked source directories or `git ls-files`; never traverse unfiltered across `tools/`, `samples/`, `exports/`, `projects/`, `patches/`, or `work/`.
   - Local `tests/mcp_server/` intentionally avoids naming the directory `tests/mcp/` so it cannot shadow the PyPI `mcp` SDK under `pytest.ini`'s `pythonpath = . tests`.
5. **MCP SDK `1.x` compatibility pin (`mcp>=1.2.0,<2`)**:
   - All three manifests intentionally pin `mcp>=1.2.0,<2`. An isolated audit against `mcp 2.4.1` confirmed `mcp.server.fastmcp` and `ToolManager` were removed in `mcp 2.x` in favor of `mcp.server.mcpserver.MCPServer`, whereas `ToolAnnotations`, `ClientSession`, `StdioServerParameters`, and `stdio_client` remain compatible. Upgrading to `mcp 2.x` requires coordinated migration of `reverselab_mcp/registry.py`, `reverselab_mcp/input_guard.py`, and `ExaPoolMCP`.

## 3. Developer Workflow

```bash
# Fast inner-loop verification (pytest -m "not slow", skips live MCP & site build)
python scripts/misc/prepush_check.py --fast

# Full 17-gate pre-push verification (matches CI + VitePress build)
python scripts/misc/prepush_check.py

# Inspect MCP profiles and tool counts from the CLI
open-reverselab profile --list

# Run the 37-task offline ReverseLab-Bench ablation study
python scripts/misc/run_bench.py --ablation

# Check and sync generated KB/site docs (llms.txt, sidebar, mcp-server-tools.json, counts)
python scripts/misc/sync_generated_docs.py --fix
python scripts/misc/sync_generated_docs.py --check
```

## 4. Related Docs

- [plugins-and-distribution.md](plugins-and-distribution.md) — `entry_points` plugins, zero-clone CLI (`uvx`), and PyPI OIDC publishing
- [reverselab-bench.md](reverselab-bench.md) — 37-task benchmark catalog (L1–L4) and ablation protocol
- [static-analysis-backends.md](static-analysis-backends.md) — IDA-first + Ghidra fallback static summary contract
- [mcp-metadata-layer.md](mcp-metadata-layer.md) — MCP effect annotations, output schemas, and artifact edge graph
