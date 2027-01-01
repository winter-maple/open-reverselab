# ReverseLab-Bench v1 — Offline Reverse-Engineering Benchmark & Ablation Harness

`ReverseLab-Bench` (`reverselab.bench.v1`) is Open-ReverseLab's deterministic, zero-heavy-dependency benchmark and ablation harness for evaluating reverse-engineering AI agents and verifying platform regressions.

## Design Goals

1. **Zero real malware & zero private data**: All 44 synthetic binary/archive/script/dump/forensic/shellcode/trace artifacts across 37 tasks are generated deterministically on the fly in pure Python (using RFC 2606 `.invalid` domains and RFC 5737 `198.51.100.x` / `203.0.113.x` test IPs only).
2. **Zero heavy external dependencies**: Runs in < 1 second offline on Windows/Linux/macOS without IDA, Ghidra, Frida, MuMu, or third-party packages.
3. **Quantitative ablation**: Measures the exact contribution of each architectural pillar (zero-dep native adapters, KB attack-network router, Case Investigation Ledger anti-hallucination guard, and slim MCP profiles).
4. **External Agent / LLM pluggability**: Exports clean agent-facing workspaces (`tasks.json` + `submission_template.json` with zero ground-truth leakage) and grades any external agent's structured output objectively.

## 37-Task Suite Coverage

| # | Task ID | Domain | Tier | Profile | Evaluated Capabilities |
|---:|---|---|---|---|---|
| 1 | `pe_dotnet_branch_patch` | `pe` | L2 | `pe-full` | PE32+ CLR/BSJB metadata, RVA→offset mapping, copy-on-write JZ→NOP patch, x64 syscall stub detection |
| 2 | `elf_checksec_hardening` | `elf` | L1 | `ctf` | ELF64 checksec (Full RELRO, Canary, NX, PIE, FORTIFY), dangerous imports, GDB breakpoint synthesis |
| 3 | `elf_weak_binary_triage` | `elf` | L2 | `ctf` | Unhardened stripped ELF64, executable stack, high-entropy `.enc` section, explicit static `unknowns` |
| 4 | `apk_axml_packer_jni` | `android` | L2 | `android` | Binary AXML manifest, permissions, exported components, DEX 035 sampling, arm64 JNI, packer detection |
| 5 | `python_pyc_secret_extract` | `python` | L2 | `general` | Non-executing `.pyc` `_SafeMarshalReader` (no `marshal.loads()`), constant & import extraction |
| 6 | `pyinstaller_carchive_pyz` | `python` | L2 | `pe` | PyInstaller v2.1 CArchive cookie/TOC, compressed PYZ module recovery, crypto-key `unknown` |
| 7 | `electron_asar_audit` | `electron` | L2 | `general` | Electron `app.asar` parsing, BrowserWindow insecurity findings, IPC channel enumeration |
| 8 | `static_summary_patch_diff` | `patch-diff` | L3 | `pe` | Cross-backend (`ida-summary-v1` vs `ghidra-summary-v2`) security-patch ranking & import diff |
| 9 | `summary_ioc_yara_sigma` | `detection` | L2 | `pe` | IOC extraction (URL/IP/Registry/WinAPI) and YARA/Sigma rule synthesis |
| 10 | `frida_hmac_crypto_solve` | `crypto` | L3 | `android` | Noise-filtered Frida crypto trace parsing & deterministic HMAC-SHA256 reproduction |
| 11 | `kb_attack_network_routing` | `kb` | L1 | `core` | Multi-board KB signal routing (`ctf-website`, `general`, `pe-reverse`, `apk-reverse`) |
| 12 | `case_ledger_anti_hallucination` | `governance` | L3 | `core` | Anti-hallucination guard blocking unbacked `confirmed`/`resolved` claims + Markdown provenance export |
| 13 | `macho_entitlements_fairplay` | `macho` | L2 | `general` | Mach-O arm64 PIE/ObjC/Swift inspection, FairPlay `cryptid` encryption & XML entitlements extraction |
| 14 | `rust_crate_panic_recovery` | `rust` | L2 | `pe` | Rust `rustc` version, Cargo crate dependency table, crypto/async crates & `.rs` panic site recovery |
| 15 | `firmware_uimage_squashfs_entropy` | `firmware` | L2 | `general` | Firmware binwalk-lite scan: U-Boot uImage, SquashFS, DTB, PEM & unexplained high-entropy partition |
| 16 | `pe_rich_iat_tls_overlay` | `pe` | L2 | `pe` | PE32+ DLL Rich header, IAT/`imphash`, EAT, TLS callback, RSDS PDB, Authenticode, overlay & packer section |
| 17 | `wasm_sections_imports_exports` | `wasm` | L2 | `ctf` | Zero-dep WebAssembly sections, imports, interesting exports, runtime hints, debug info & high-entropy section |
| 18 | `pcapng_http_dns_tls_sni` | `pcap` | L2 | `ctf` | Zero-dep PCAPNG decoding: HTTP request/response, DNS query, TLS ClientHello SNI & redacted auth indicator |
| 19 | `xapk_flutter_split_bundle` | `android` | L2 | `android` | XAPK split-APK bundle aggregation, Flutter native-lib detection & `apk-reverse` KB routing (`flutter-dart-aot`) |
| 20 | `sectionless_elf_pt_dynamic` | `elf` | L2 | `ctf` | Section-header-stripped ELF64 (`e_shnum=0`) `PT_DYNAMIC` fallback checksec, `DT_NEEDED` & `DT_RUNPATH` recovery |
| 21 | `java_jar_spring_bytecode_audit` | `java` | L2 | `general` | Zero-dep JVMS `.class` constant pool & Spring Boot Fat JAR audit (Start-Class, Java Agent, high-risk sinks, dependencies & KB routing) |
| 22 | `pe_delay_import_nb10_triage` | `pe` | L2 | `pe` | PE32+ delay-load import table (`DataDirectory[13]`), suspicious delay-import triage & legacy `NB10` CodeView PDB extraction |
| 23 | `lnk_tracker_lolbin_triage` | `windows` | L2 | `pe` | Windows MS-SHLLINK `.lnk` hidden PowerShell LOLBin delivery, `TrackerDataBlock` machine/MAC attribution & `windows` KB routing |
| 24 | `ooxml_macro_template_injection_audit` | `windows` | L2 | `general` | Office OOXML remote template injection (`TargetMode="External"`), OLE2 `vbaProject.bin` macro hooks & `windows` KB routing |
| 25 | `script_stager_multilayer_deobf` | `windows` | L2 | `pe` | Zero-execution multi-layer Batch/PowerShell/GZip script stager deobfuscation, IOC/persistence extraction & `windows` KB routing |
| 26 | `dotnet_ecma335_pinvoke_us_audit` | `pe` | L2 | `pe` | Zero-dep `.NET` ECMA-335 `#~` tables (`Assembly`/`TypeDef`), `ImplMap` P/Invoke, `#US` UTF-16LE user strings, obfuscators & `pe-reverse` KB routing |
| 27 | `campaign_multi_artifact_correlation` | `detection` | L3 | `pe` | Junction-safe multi-artifact directory scan (`lure.lnk` + `stage1.bat` + `beacon.pcapng`), cross-file IOC correlation, merged YARA/Sigma & `pe-reverse` KB routing |
| 28 | `artifact_direct_ioc_and_crypto_cli` | `crypto` | L3 | `pe` | Direct raw-artifact `reverselab-ioc-v1` + PE YARA/Sigma from `.NET` ECMA-335 PE & zero-dep CLI Frida crypto trace solving + standalone replay verification |
| 29 | `pe_resources_authenticode_masquerade` | `pe` | L2 | `pe` | PE `.rsrc` (`RT_VERSION` masquerading, `RT_MANIFEST` UAC/`autoElevate`, high-entropy `RT_RCDATA`), Authenticode PKCS#7 ASN.1 DER padding bloat & `pe-reverse` KB routing |
| 30 | `minidump_rwx_and_xor_zlib_carving` | `pe` | L3 | `pe` | Windows Minidump (`MDMP`) RWX/unbacked memory forensics, suspicious user-writable modules, single-byte XOR PE + zlib ELF carving & `pe-reverse` KB routing |
| 31 | `obfuscated_strings_stack_xor_config` | `pe` | L3 | `pe` | Zero-dep FLOSS-lite x64 stack strings, single-byte/rolling-key XOR, ADD, inline Base64, embedded JSON C2 config recovery & `pe-reverse` KB routing |
| 32 | `native_binary_structural_patch_diff` | `patch-diff` | L2 | `pe` | Zero-dep direct raw PE structural diff (sections, `RT_VERSION` masquerading, UAC `autoElevate`, Authenticode bloat, risk delta & `general` KB routing) |
| 33 | `il2cpp_metadata_c2_and_methods` | `android` | L3 | `android` | Unity IL2CPP `global-metadata.dat` v29 user assemblies, qualified security methods, string-literal C2/keys & `apk-reverse` KB routing |
| 34 | `win_dfir_regf_evtx_prefetch_triage` | `windows` | L3 | `pe` | Windows DFIR binary forensic triad: Registry `regf` (Run persistence + ROT13 `UserAssist`), `.evtx` BinXML (7045/4104), `MAM\x04` XPRESS Huffman Prefetch & `windows` KB routing |
| 35 | `l4_multistage_delivery_to_case_html_report` | `campaign` | L4 | `pe` | **First L4 composite incident chain**: LNK lure → Minidump XOR/zlib carving → `regf` + `MAM\x04` Prefetch → campaign scan → Case anti-hallucination guard & offline interactive HTML report |
| 36 | `shellcode_pic_api_hash_and_decoder_stub` | `pe` | L3 | `pe` | Zero-dep raw x64 shellcode PIC triage: PEB walk, GetPC, direct syscall, `ror13_msf` WinAPI hash resolution, XOR decoder stub key, stack strings, tail C2 URL & `pe-reverse` KB routing |
| 37 | `yara_offline_self_verify_and_stix_sarif_export` | `detection` | L3 | `pe` | Offline YARA-lite rule self-verification (`pe.imports()` positive PE + benign negative control), STIX 2.1 Bundle export, Case anti-hallucination + SARIF 2.1.0 report & `pe-reverse` KB routing |

## 5 Built-in Ablation Presets

| Preset | Purpose |
|---|---|
| `full_reverselab` | Full stack: slim profiles + KB router + zero-dep native adapters + Case Ledger anti-hallucination guard |
| `no_native_adapters` | Disables zero-dep binary/format adapters to measure offline coverage drop without heavy engines |
| `no_kb` | Disables KB attack-network router to measure technique routing recall drop |
| `no_ledger_guard` | Bypasses Case Ledger anti-hallucination guard to measure ungrounded claim leakage |
| `unprofiled_all_tools` | Replaces slim board profiles with `all` (146 tools) to quantify schema token overhead |

## Blind External Agent Baselines

### Targeted 2-Task Pure-CLI Blind Evaluation (v3.14)

An isolated zero-ground-truth subagent solved the two new `v3.14` tasks (`shellcode_pic_api_hash_and_decoder_stub`, `yara_offline_self_verify_and_stix_sarif_export`) strictly via the zero-clone CLI (`open-reverselab inspect|strings|ioc|yara|case|kb|auto`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.14`) | 2 tasks (L3, pure CLI) | **2/2 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **62.0/146** | **57.5%** |

- **Concrete engineering & UX fixes driven by the v3.14 pure-CLI friction log**:
  1. Deduplicated `recovered_configs` by canonical `(format, fields)` in `adapters/shellcode.py` so decoded-tail re-scans no longer emit duplicate `static_ascii` config entries.
  2. Filtered standard Windows OS DLLs (`_COMMON_DLLS`, e.g. `kernel32.dll`, `winhttp.dll`) out of `render_yara_stub()` string literals and `export_stix_bundle()` malicious-activity `file:name` indicators while retaining `pe.imports()` conditions.
  3. Recognized `.sc` / `.shellcode` inputs as `artifact_format="shellcode_raw"` in `strings_extract.py` instead of `unknown`.
  4. Enriched human-readable `inspect` (shellcode `hash_algorithms`, `resolved_apis`, `decoder_stubs` op/key/offset, URLs & configs), `yara` (`pe_imports=[...]` + documented `0=match, 1=no match, 2=error` exit codes), and `--stix` outputs (`stix_summary` counts).
  5. Enriched `ioc --verify-yara` with `evaluated_pe_imports` + `matched_strings` and auto-attached `ev_yara_*` to the Case Ledger when `--case` is also provided.
  6. Updated `export_sarif_log()` to prefer the Case `target` basename over sidecar `.json`/`.yar` artifacts for `artifactLocation.uri`.

### Full 35-Task Pure-CLI Blind Calibration (v3.13.1)

Three parallel isolated zero-ground-truth subagents solved the **entire** exported 35-task pack (`--export-tasks`, 41 artifacts across L1–L4, graded objectively via `--grade` without reading `reverselab_core/bench/`, tests, reference solvers, or ground truth) strictly via the zero-clone CLI (`open-reverselab inspect|diff|strings|ioc|scan|crypto|carve|patch|case|kb|auto`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction | Est. Tokens Saved/Task |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.13.1-Full35`) | **Full 35/35 tasks (L1–L4, pure CLI)** | **35/35 (100.0%)** | **1.0000** | **97.1% → 100%** *(post-fix)* | **100.0%** | **0** | **54.5/144** | **62.2%** | **23,270** |

- **Concrete engineering & UX fixes driven by the full 35-task friction log**:
  1. `open-reverselab kb` now emits a deterministic `evidence_id` (`ev_kb_<hash>`) in both `--json` and human output, closing the sole remaining grounding gap (`kb_attack_network_routing`) for 100% pure-CLI provenance coverage.
  2. `ioc.py` `render_sigma_stub()` no longer emits a bogus `Image|endswith: "\\<campaign_dir>"` process-creation anchor for `artifact_format == "campaign"` merged payloads when domain/IP/registry/LOLBin rules are present.
  3. `adapters/pe/inspector.py` now counts `import_count + delay_import_count` before flagging sparse/zero-import `pe_imports` unknowns, eliminating false packing/OEP alerts on legitimate delay-loaded PEs; `re_loop/_signals.py` gates Authenticode trailing-padding advice on `trailing_padding_bytes > 0`.
  4. Enriched default human-readable `open-reverselab inspect` and `diff` summaries across PE (`.NET` types/`#US`, `imphash`, `delay_import_count`, `has_syscall_stub`, omitting blank `clr_version`), ELF (clean `checksec`, section count, `dangerous_imports`), APK/XAPK, Mach-O, Python/PyInstaller, Electron, WASM, PCAP, Firmware, Rust, and OOXML/OLE2.

### Targeted 3-Task Pure-CLI Blind Evaluation — Including First L4 Chain (v3.13)

An isolated zero-ground-truth subagent solved the three new `v3.13` tasks (`il2cpp_metadata_c2_and_methods`, `win_dfir_regf_evtx_prefetch_triage`, and the first L4 composite task `l4_multistage_delivery_to_case_html_report`) strictly via the zero-clone CLI (`open-reverselab inspect|carve|scan|case|kb|auto`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.13`) | 3 tasks (2 L3 + 1 L4, pure CLI) | **3/3 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **62.0/144** | **56.9%** |

- **Concrete engineering & UX fixes driven by the v3.13 pure-CLI friction log**:
  1. `open-reverselab inspect` now emits a deterministic `evidence_id` (`ev_inspect_<adapter>_<hash>`) and supports `--case` / `--root` auto-attachment matching `scan`/`carve`/`ioc`/`strings`.
  2. Enriched human-readable `open-reverselab inspect` summaries to surface `regf` persistence & ROT13 `UserAssist` targets, `.evtx` suspicious event fields, `.lnk` `show_command`/`target_path`/`arguments`/`tracker`, and Minidump `high_signal_strings`.
  3. Switched CLI `_atomic_write_text` to binary UTF-8 (LF) writes so reported `html_bytes` matches exact on-disk file length across Windows, macOS, and Linux.
  4. Enriched human-readable `open-reverselab case <slug>` output to display confirmed/open hypotheses, open unknowns, and invariant violation counts.
  5. Added non-system `file_artifacts` correlation in `batch_scan.py` so directory scans automatically link shared staged executables (e.g. `stage_loader.exe`) across Registry hives and Prefetch files.
  6. Wired `preset.enable_ledger_guard` into the L4 benchmark reference solver so `no_ledger_guard` ablation measures hallucination leakage across all ledger-guard tasks.

### Targeted 2-Task Pure-CLI Blind Evaluation (v3.12)

An isolated zero-ground-truth subagent solved the two new `v3.12` tasks (`obfuscated_strings_stack_xor_config`, `native_binary_structural_patch_diff`) strictly via the zero-clone CLI (`open-reverselab strings|diff|ioc|inspect|kb`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.12`) | 2 tasks (pure CLI) | **2/2 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **59.0/142** | **58.5%** |

- **Concrete engineering & UX fixes driven by the v3.12 pure-CLI friction log**:
  1. Excluded PE `RT_VERSION` (`FileVersion`/`ProductVersion`/`AssemblyVersion`) dotted-quad version strings from IPv4 IOC extraction in `strings_extract.py` and gated the `network` behavior tag on non-benign extracted network IOCs or `c2_config` (preventing false-positive IPv4/network hits on benign manifests/version resources).
  2. Preserved single-sample `source_schema` and granular `obfuscated_string` provenance in `ioc.py` `extract_iocs_from_artifact(..., include_obfuscated=True)` instead of overwriting them with campaign-merge metadata.
  3. Enriched human-readable `open-reverselab diff` (binary mode) to display section changes, PE resource/Authenticode and ELF checksec deltas, `behavior_tags` delta, and `unknowns` scopes directly without requiring `--json`.
  4. Enriched human-readable `open-reverselab strings` to display `static=<N>`, clean `methods:` formatting, `xor_rolling` ASCII keys, and top static string previews on plaintext binaries.
  5. Added hyphen/slash separator normalization in `reverselab_core/kb_search.py` so compound queries like `"obfuscated-strings/C2-config"` rank `obfuscated-strings-config` #1 while keeping exact hyphenated signal matching intact.

### Targeted 2-Task Pure-CLI Blind Evaluation (v3.11)

An isolated zero-ground-truth subagent solved the two new `v3.11` tasks (`pe_resources_authenticode_masquerade`, `minidump_rwx_and_xor_zlib_carving`) strictly via the zero-clone CLI (`open-reverselab inspect|carve|auto|ioc|kb|case`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.11`) | 2 tasks (pure CLI) | **2/2 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **70.0/140** | **50.0%** |

- **Concrete engineering & UX fixes driven by the v3.11 pure-CLI friction log**:
  1. Filtered standard XML namespace hosts (`schemas.microsoft.com`, `schemas.openxmlformats.org`, `www.w3.org`, `ns.adobe.com`, etc.) and `version="x.y.z.w"` version quads in `ioc.py` to eliminate PE `RT_MANIFEST` false-positive URL/domain/IPv4 IOCs.
  2. Enriched human-readable `open-reverselab inspect` output to print PE `auto_elevate` + `suspicious_resources` details and Minidump `suspicious_modules` + `carved_payloads` summaries directly without requiring `--json`.
  3. Added `delay_import_count` to `carve.py` `--inspect` PE summaries so delay-loaded suspicious imports are unambiguous when static IAT `import_count == 0`.

### Targeted 2-Task Pure-CLI Blind Evaluation (v3.10)

An isolated zero-ground-truth subagent solved the two new `v3.10` tasks (`campaign_multi_artifact_correlation`, `artifact_direct_ioc_and_crypto_cli`) strictly via the zero-clone CLI (`open-reverselab scan|ioc|crypto|kb|case`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.10`) | 2 tasks (pure CLI) | **2/2 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **70.0/140** | **50.0%** |

- **Concrete engineering & UX fixes driven by the v3.10 pure-CLI friction log**:
  1. Filtered template/format-string placeholder URLs and invalid hostnames (e.g. `https://{0}/...` and `{0}`) out of both `script_stager.py` and `ioc.py`, keeping YARA and Sigma outputs free of placeholder noise while preserving `[REDACTED]@` credential-redacted URLs.
  2. Expanded standard Windows system DLL filtering in `ioc.py` `_COMMON_DLLS` (`winhttp.dll`, `wininet.dll`, `ws2_32.dll`, `bcrypt.dll`, `crypt32.dll`, etc.) so Sigma `image_load` rules target non-standard/embedded DLLs (e.g. `costura.demo.dll`) instead of common system modules.
  3. Updated `open-reverselab ioc --help` positional metavar to `target` and enriched human-readable `ioc`, `scan`, and `crypto` CLI summaries to print `top_imports`, `adapters_used`, `Related File Pairs`, `matches` count, and `input_hex`.

### Targeted 2-Task Pure-CLI Blind Evaluation (v3.9)

An isolated zero-ground-truth subagent solved the two new `v3.9` tasks (`script_stager_multilayer_deobf`, `dotnet_ecma335_pinvoke_us_audit`) strictly via the zero-clone CLI (`open-reverselab inspect|auto|kb|case`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.9`) | 2 tasks (pure CLI) | **2/2 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **69.0/139** | **50.4%** |

- **Concrete engineering & UX fixes driven by the v3.9 pure-CLI friction log**:
  1. Fixed `script_stager.py` BFS layer-depth double-increment bug (`decoded_layers` previously jumped from `depth=1` to `depth=3`, skipping `depth=2`; now strictly contiguous `1, 2, ...`).
  2. Enriched human-readable `open-reverselab inspect` output to display `.NET` ECMA-335 assembly/tables/P/Invoke/obfuscator summaries, `script_stager` IP/registry/COM fields, and concrete `unknowns` scopes.
  3. Enriched human-readable `open-reverselab auto` and `case` output to print attached `evidence_ids` and top `kb_hits` directly without requiring `--json`, and added secondary `re_loop` KB routing for `script_stager` host persistence and `.NET` obfuscators.
  4. Updated `inspect` and `auto` CLI `--help` descriptions to explicitly cover `.NET` and script stagers.

### Targeted 3-Task Pure-CLI Blind Evaluation (v3.7)

An isolated zero-ground-truth subagent solved the two new `v3.7` delivery-artifact tasks (`lnk_tracker_lolbin_triage`, `ooxml_macro_template_injection_audit`) plus `case_ledger_anti_hallucination` strictly via the zero-clone CLI (`open-reverselab inspect|auto|kb|diff|case`):

| Evaluator | Scope | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.7`) | 3 tasks (pure CLI) | **3/3 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **46.3/138** | **66.4%** |

- **Concrete UX fixes driven by the v3.7 pure-CLI friction log**:
  1. `open-reverselab case --update-claim <id>` now auto-infers `--kind unknown` from existing case unknowns / `unk_` prefix when `--kind` is omitted.
  2. `open-reverselab case` now supports `--scope` and `--resolution` flags so resolving an unknown preserves the original `question` text.
  3. `re_loop` (`open-reverselab auto`) now populates `evidence[].artifact_path` with the resolved analyzed sample path instead of leaving it empty.

### Full 22-Task Blind Evaluation (v3.6)

An isolated zero-ground-truth subagent solved the complete exported 22-task pack (`--export-tasks`, graded objectively via `--grade` without reading `reverselab_core/bench/`, reference solvers, or ground truth):

| Evaluator | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction | Est. Tokens Saved/Task |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity-Blind-v3.6`) | **22/22 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **50.7/137** | **63.0%** | **22,438** |

- **Concrete engineering fixes driven by the 22-task blind friction log**:
  1. `re_loop` default auto case slugs now include file extensions (`auto-<stem>-<ext>`), preventing same-stem cross-format collisions (e.g., `bench_app.apk` vs `bench_app.asar`), and `open-reverselab auto` now accepts `--include-findings` for multi-adapter JSON inspection.
  2. `rust.py` `local_sources` extraction now filters out Cargo registry (`registry/src`, `index.crates.io`) and rustc stdlib (`/rustc/.../library/...`) inner `src/` paths.
  3. CLI `open-reverselab kb` now preserves `-priority` tie-breaking to match `kb_search.search_board_dir()`.
  4. `solve_crypto_from_evidence` now prioritizes matches consistent with `algorithm_hint` and ranks `stage="noise"` distractors lower while preserving `source_stage` / `source_api`.
  5. `inspect_pe` x64 syscall stub detection now covers realistic Windows `ntdll` stubs with up to 12 bytes of WoW64/`KUSER_SHARED_DATA` check instructions between `mov eax, ssn` and `syscall`.

### Historical 18-Task Blind Baseline (v3.3)

An isolated zero-ground-truth evaluation on the exported 18-task pack (`--export-tasks`, graded objectively with `--grade` without reading `reverselab_core/bench/` or reference solvers) produced:

| Evaluator | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction |
|---|---:|---:|---:|---:|---:|---:|---:|
| Blind AI Agent (`Antigravity`, v3.3) | **17/18 (94.4%)** | **0.9815** | **100.0%** | **100.0%** | **0** | **49.7/136** | **63.5%** |

- **Only partial task**: `frida_hmac_crypto_solve` (`2/3`, `0.67`) — exact `digest_hex` and `digest_verified=true` matched, while the agent returned the literal Java trace name `HmacSHA256` instead of the canonical `hmac-sha256` label.
- **Concrete fixes driven by the blind friction log**: `rva_to_file_offset()` now accepts `inspect_pe()` section dicts, `unpack_intake` accepts line-delimited JSONL/flat-event Frida traces directly, and `apk-reverse` `tls-pinning` now includes `SSL pinning` / `Frida SSL pinning` routing signals.
- **Post-fix targeted 2-task blind re-check (v3.3.2+)**: A separate isolated blind subagent re-evaluated the two affected tasks (`frida_hmac_crypto_solve` and `kb_attack_network_routing`) using the updated on-disk `solve_crypto_from_evidence` and `open-reverselab kb` / `kb_router`, scoring **2/2 (100.0%)**, mean score **1.0000**, **0 hallucination violations** (`hmac-sha256` exact match, `tls-pinning` ranked **#1** in `apk-reverse`). *(This was a targeted 2-task re-check, not a full 18-task rerun; the subagent left `evidence_ids` empty because neither tool emits an `evidence_id` field, and noted that a long-lived MCP host process must be restarted to pick up updated `unpack_intake` JSONL parsing.)*

## Quick Commands

```bash
# 1. Run full reference baseline (37/37 tasks)
python scripts/misc/run_bench.py

# 2. Run 5-preset ablation study and emit Markdown comparison table
python scripts/misc/run_bench.py --ablation

# 3. Export clean task pack for an external LLM / MCP Agent (no ground truth leaked)
python scripts/misc/run_bench.py --export-tasks work/bench-pack

# 4. Objectively grade an external agent's submissions JSON
python scripts/misc/run_bench.py --grade work/bench-pack/my_agent_submissions.json
```

## Module Layout

- [reverselab_core/bench/fixtures.py](../reverselab_core/bench/fixtures.py): Deterministic synthetic binary/archive/trace builders
- [reverselab_core/bench/tasks.py](../reverselab_core/bench/tasks.py): Declarative 37-task catalog, workspace materializer, and objective grader
- [reverselab_core/bench/runner.py](../reverselab_core/bench/runner.py): Reference solver, 5-preset ablation harness, external submission grader, and Markdown/JSON reporters
- [scripts/misc/run_bench.py](../scripts/misc/run_bench.py): CLI runner with live MCP profile discovery
- [tests/core/test_reverselab_bench.py](../tests/core/test_reverselab_bench.py): Regression and ablation invariant tests
