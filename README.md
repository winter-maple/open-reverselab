<div align="center">

# Open-ReverseLab — AI Reverse Engineering Agent & MCP Lab

**Open-source AI-powered reverse-engineering platform for autonomous binary analysis, built for Claude Code, Codex, OpenCode and any MCP-compatible agent.**

Ghidra · Frida · x64dbg · Rizin · PE · APK · Malware Analysis · CTF · Binary Analysis

---

**An open-source reverse-engineering lab — executable knowledge base, 144 MCP tools, Autonomous RE Loop, Case Investigation Ledger, and zero-clone CLI.**

*From an input signal to an evidence chain, every step is runnable.*

<br />

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/winter-maple/open-reverselab)
[![License: GPL-3.0](https://img.shields.io/github/license/winter-maple/open-reverselab?style=flat-square&color=blue)](LICENSE)

**English** · [简体中文](README.zh.md)

</div>

---

## What is ReverseLab

ReverseLab is an opinionated, runnable attack-knowledge base for reverse engineers, security researchers, CTF players, and AI Agents. Every article is structured as **`Scenario → Input signal → Method → Attack chain → MCP tool mapping`**, so a human or an Agent can pick up at any entry signal and walk the chain to evidence.

- **5 boards** spanning web, mobile, Windows, and cross-domain reverse work.
- **221 articles** organized by attack surface, not by tooling.
- **144 MCP tools** exposed through `reverse_lab_tools` across 8 slim pruning profiles (up to 93.1% tool-surface reduction; `pe` slimmed to 60/144 = 58.3% pruned with `pe-full` for patching/Procmon) — `re_autopilot_run`, `triage_apk`, `triage_elf`, `triage_macho`, `inspect_il2cpp_metadata`, `inspect_windows_dfir`, `inspect_rust_binary`, `inspect_firmware_image`, `inspect_java_archive`, `inspect_delivery_artifact`, `inspect_script_artifact`, `inspect_python_bundle`, `scan_sample_directory`, `extract_obfuscated_strings`, `diff_binary_artifacts`, `dotnet_metadata` / `dotnet_list_types`, `diff_static_summaries`, `case_*`, Frida, IDA/Ghidra, Rizin, YARA/Sigma, `kb_router`, … all callable from Claude Code, Codex, or any MCP-aware Agent.
- **Directory-as-convention**: every artifact has a fixed home (`samples/`, `exports/`, `patches/`, `kb/`, `reports/`). Drop-in a sample, follow the chain, ship the report.

The lab is built to be run, not browsed. If a step can't be executed, it doesn't belong in the KB.

## Architecture & Benchmarks (v3.13)

Open-ReverseLab pairs **zero-heavy-dependency native engines** (80% of triage & analysis works offline out of the box) with **progressive enhancement** when heavy backends (IDA Pro, Ghidra, Frida, MuMu) are present, governed by four platform pillars:

1. **Universal Binary Autonomous RE Loop** — One-shot zero-dependency closed loop (`re_autopilot_run` MCP tool / `open-reverselab auto <sample>`) chaining container + layered toolchain detection (`ELF + Rust`, `APK/XAPK`, `Mach-O/IPA`, `Unity IL2CPP global-metadata.dat / Flutter Dart AOT Snapshot`, `Windows DFIR regf/EVTX/Prefetch MAM`, `Java/JAR/Spring Boot`, `Windows LNK/OOXML/OLE2/PDF`, `PowerShell/Batch/HTA/VBS/JScript/Shell Stagers`, `Windows Minidump MDMP`, `Firmware`, `Electron`, `Python`, `Go`, `PE/.NET ECMA-335 + .rsrc + Authenticode`), deterministic signal mining, multi-board KB attack-network routing, Case Ledger persistence, checkpointed resume (`DONE | CONTINUE`), and Markdown provenance reporting.
2. **Case Investigation Ledger (Anti-Hallucination Guard & Offline HTML Report)** — Cross-session `ai_manifest.json` ledger (`case_state`, `case_attach_evidence`, `case_record_claim`, `case_export_report(..., include_html=True)`, plus full CLI `open-reverselab case --attach-evidence/--add-claim/--update-claim/--report-html` and `inspect --case`) enforcing that `confirmed` hypotheses and `resolved` unknowns **must cite a registered `evidence_id`**, emitting both Markdown and interactive single-file offline HTML provenance reports (strict CSP + XSS escaping).
3. **17 Zero-Dependency Native Adapters, Obfuscated Strings, Payload Carving & Binary Structural Diff** — 17 pure-Python static engines covering Unity IL2CPP `global-metadata.dat` (v16–v31 assemblies/types/methods/literals & encrypted-header detection) + Flutter Dart AOT Snapshots (`0xF5F5DCDC`, auto-nested inside APK/XAPK/IPA), Windows DFIR binary artifacts (Registry `regf` persistence + ROT13 `UserAssist`/BAM, `.evtx` BinXML 7045/4104/4688/1102, and Win10/11 `MAM\x04` XPRESS Huffman Prefetch), PE/.NET (delay-load imports, NB10 PDB, ECMA-335 `#~`/`ImplMap`/`#US` with zero-dep `dotnet_list_types` fallback, `.rsrc` `RT_VERSION` masquerading / `RT_MANIFEST` UAC / high-entropy `RT_RCDATA`, and Authenticode PKCS#7 ASN.1 DER signer & padding-bloat detection), Windows Minidump (`MDMP` RWX/unbacked memory & in-memory carving), ELF32/64 (`checksec` + sectionless `PT_DYNAMIC` + GDB script), Mach-O/Universal Fat/iOS IPA, Rust, Firmware binwalk-lite, Android APK/XAPK/AXML/DEX/JNI, Java `.class`/JAR/WAR/Spring Boot, Windows LNK/OOXML/OLE2/MSI/PDF delivery artifacts, multi-stage Script Stagers (`script_stager`), non-executing `.pyc`/PyInstaller, Electron ASAR, Go, PCAP, WASM, plus FLOSS-lite obfuscated/stack/XOR/rolling-XOR/ADD/ROL/Base64 string & C2 config extraction (`open-reverselab strings` / `extract_obfuscated_strings`), direct native binary structural diffing (`open-reverselab diff` / `diff_binary_artifacts`), universal raw/zlib/gzip/single-byte XOR payload carving (`open-reverselab carve` / `carve_payloads_from_dump`), junction-safe campaign scanning (`scan_sample_directory` / `open-reverselab scan`), universal direct-artifact `reverselab-ioc-v1` + format-aware YARA/Sigma (`ioc --obfuscated`), zero-dep Frida crypto trace solving (`open-reverselab crypto`), and cross-backend IDA/Ghidra patch diffing ([docs/static-analysis-backends.md](docs/static-analysis-backends.md)).
4. **Zero-Clone CLI, Versioned Artifact Contracts & Plugins** — Run all 15 subcommands (`open-reverselab auto|inspect|strings|diff|ioc|scan|crypto|carve|patch|case|kb|bench|plugins|profile|mcp`) via `uvx` for a 100% zero-dependency loop (including `inspect --case`, `case --report-html`, obfuscated/stack string & C2 config recovery, direct raw binary structural diffing, direct-artifact `reverselab-ioc-v1` + format-aware YARA/Sigma stubs, multi-artifact campaign correlation, raw/XOR/zlib payload carving, Frida crypto trace solving + replay generation, and Copy-on-Write PE RVA/VA/offset patching), backed by fail-closed `export_schema` versioning across all 4 structured MCP artifact families (`summary`, `ioc`, `workup-manifest`, `frida-crypto`), Python `entry_points` plugins ([docs/plugins-and-distribution.md](docs/plugins-and-distribution.md)), [docs/architecture.md](docs/architecture.md), and the 54-node / 119-edge interactive tool graph.

### ReverseLab-Bench v1 Ablation (`python scripts/misc/run_bench.py --ablation`)

Reproducible 35-task offline synthetic benchmark ([docs/reverselab-bench.md](docs/reverselab-bench.md)) quantifying each architectural pillar (including the first **L4** multi-stage composite incident chain and `v3.13` pure-CLI blind external agent baselines):

| Preset | Pass Rate | Mean Score | Grounded | Halluc. Block | Violations | Avg Tools | Tool Reduction | Est. Tokens Saved/Task |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `full_reverselab` | **35/35 (100.0%)** | **1.0000** | **100.0%** | **100.0%** | **0** | **54.5** | **62.2%** | **23,270** |
| `no_native_adapters` | 4/35 (11.4%) | 0.1143 | 11.4% | 100.0% | 1 | 54.5 | 62.2% | 23,270 |
| `no_kb` | 20/35 (57.1%) | 0.5714 | 57.1% | 100.0% | 1 | 54.5 | 62.2% | 23,270 |
| `no_ledger_guard` | 33/35 (94.3%) | 0.9662 | 94.3% | **0.0%** | **3** | 54.5 | 62.2% | 23,270 |
| `unprofiled_all_tools` | 35/35 (100.0%) | 1.0000 | 100.0% | 100.0% | 0 | 144.0 | **0.0%** | **0** |

## Who is this for

| You are … | Start here |
| --- | --- |
| A **CTF player** stuck on a web/Android/PE challenge | Browse the [CTF Website](kb/ctf-website/README.md), [APK Reverse](kb/apk-reverse/README.md), or [PE Reverse](kb/pe-reverse/README.md) board |
| A **security researcher** triaging a sample | [Quick start](#quick-start) → `boards/<board>/AI-USAGE.md` → `sample_full_workup` MCP tool |
| A **reverse engineer** who wants a workspace, not a tutorial | [Repository layout](#repository-layout) — clone and start |
| An **AI Agent** developer wiring up reverse-engineering tools | [For AI Agents](#for-ai-agents) — context chain, MCP smoke test, env snapshot protocol |

## Quick links

<div align="center">

[ :book: Knowledge Base ](#knowledge-at-a-glance)
&nbsp;&nbsp;[ :rocket: Quick start ](#quick-start)
&nbsp;&nbsp;[ :handshake: Contributing ](.github/CONTRIBUTING.md)

</div>

---

## Knowledge at a glance

```
kb/                                221 articles, 5 boards
├── ctf-website/techniques/        25 categories, 118 articles — Web attack surface
├── apk-reverse/techniques/         8 categories,  27 articles — Android reverse
├── pe-reverse/techniques/         10 categories,  37 articles — Windows PE / binary
├── general/techniques/            11 categories,  31 articles — Crypto · Protocol · Cheat · Kernel · Languages · Firmware · Hardware · Radio · AI
└── windows/techniques/             7 articles — config injection · persistence · component abuse · LNK/OOXML/OLE2/PDF delivery · script stagers
```

| Board | Trigger signals | MCP entry points |
| --- | --- | --- |
| `ctf-website` | URL · HTTP · JWT · SQLi · SSRF · CVE · API · CSP · OAuth · CAPTCHA · Cloudflare · ReDoS · Slowloris · DoS · Paywall | `http_probe`, `run_ctf_tool`, `kb_router` |
| `apk-reverse` | APK · DEX · adb · Frida · jadx · smali · SO · native | `android_app_baseline`, `android_crypto_unpack_recipe`, `android_frida_*` |
| `pe-reverse` | PE · EXE · DLL · x64dbg · Ghidra · Procmon · packer · malware | `triage_pe`, `ghidra_headless_analyze`, `make_x64dbg_breakpoint_script`, `sample_full_workup` |
| `general` | AES · DES · RSA · protobuf · game cheat · EAC / BE / Vanguard · firmware · JTAG · SDR | `die_scan`, `ghidra_*`, `rizin_*`, `python_re_tool_*` |
| `windows` | Notepad++ / app config injection · Windows persistence · component abuse | `kb_router(board="windows")`, `procmon_*`, `make_sigma_stub` |
| `misc` | MCP config · skill install · tool wiring · env health check | `mcp_update_audit`, `mcp_tool_graph`, `project_skills_status` |

The complete directory tree is available under [kb/](kb/).

---

## Quick start

Pick the path that matches your role, not your platform — the platform differences are below the role split.

> **New here?** Read **[USAGE.md](USAGE.md)** first — the human-facing manual: two ways to use the lab, directory conventions, command reference, and troubleshooting.

### For humans

**Windows (recommended for first run)** — double-click `START_HERE.bat` in the repo root. It checks Python, `uv`, Git, the `reverse_lab_tools` MCP server, runs real MCP smoke calls, and writes `reports/misc/first-run-report.json` plus `reports/misc/mcp-smoke-report.json`.

**macOS / Linux** — run `./START_HERE.sh` from the repo root. It does the same first-run checks using POSIX shell wrappers under `tools/bin/`. Windows-only GUI/PE tools are skipped or reported as such.

**Zero-clone CLI (`uvx`)** — inspect APK/ELF/Python/Electron/Go binaries, diff static summaries, or run `ReverseLab-Bench` without cloning the repository:

```bash
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab plugins
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab auto sample.elf --case demo-auto
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect sample.elf --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab bench --ablation
```

**1-minute zero-dependency walkthrough** — try 6 real analysis chains (KB routing, .NET PE copy-on-write patch + evasion scan, Electron ASAR + evidence slicing, static summary → IOC → YARA/Sigma, Frida HMAC-SHA256 solver, and Case Investigation Ledger anti-hallucination + provenance report) in an isolated temp sandbox before installing IDA/Ghidra/MuMu:

```bash
python scripts/misc/demo_walkthrough.py
# Optional: persist generated synthetic samples, patched binary, YARA/Sigma rules & replay script
python scripts/misc/demo_walkthrough.py --keep-dir work/demo-walkthrough
```

<details>
<summary><b>Per-board install (after first-run passes)</b></summary>

```powershell
# Pick the boards you actually need — the lab is modular.
.\scripts\misc\bootstrap.ps1                # core script wrappers (no downloads)
.\scripts\misc\install_tools.ps1 -CTF       # Web tools (sqlmap, dirsearch, jwt_tool, tplmap, exploitdb; nmap/Burp hints)
.\scripts\misc\install_tools.ps1 -GoTools   # Go recon/fuzz tools (ffuf, gobuster, httpx, nuclei, katana)
.\scripts\misc\install_tools.ps1 -Android   # APK tools (apktool, jadx, uber-apk-signer)
.\scripts\misc\install_tools.ps1 -Windows   # PE tools (Cutter, PE-bear, DiE, Procmon, ProcDump, frida-tools; x64dbg/HxD/Scylla hints)
.\scripts\misc\install_tools.ps1 -Common    # Maven (+ Ghidra manual download hint)
```

macOS / Linux equivalent:

```sh
./scripts/misc/bootstrap.sh
export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"
python scripts/misc/ai_toolcheck.py --board misc    # verify the fresh-clone core
```

Install only the boards you need. Don't dump the full toolchain if you're only doing web CTF.

</details>

<details>
<summary><b>Windows Defender / antivirus note</b></summary>

After installing CTF / ExploitDB tools, Windows Defender may flag exploit samples or payload documentation — e.g. `tools/ctf-website/exploitdb`, `kb/ctf-website/techniques/24-database/03-nosql-injection.md`, `site/public/llms-full.txt`. These contain security test payloads, webshells, shellcode, or ExploitDB samples and are **expected components**.

We recommend **minimal path exclusions** rather than excluding the entire repo:

```powershell
Add-MpPreference -ExclusionPath "<workspace>\tools\ctf-website\exploitdb"
```

If individual documents are flagged, handle them case-by-case.

</details>

### For AI Agents

1. Clone into a dedicated local directory, e.g. `<workspace>/open-reverselab`.
2. **Claude Code**: `cd <workspace>/open-reverselab`, then start your session.
3. **Codex APP**: Open the existing `open-reverselab` folder directly (no re-clone needed).
4. Automated AI install: send the contents of [`templates/prompts/ai-install.en.md`](templates/prompts/ai-install.en.md) to your Agent.
5. Create a task: `python scripts/misc/new_task.py --board ctf-website --name <name>`.
6. Verify real MCP invocation whenever switching machines or updating configs:
   ```sh
   uv run --project tools/skills/mcp/ReverseLabToolsMCP \
     python scripts/misc/mcp_smoke_check.py --write-report
   ```

**Context chain** — Agents load context through this sequence:

```
CLAUDE.md → CODEX.md (Codex model_instructions) → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
```

Point Codex at the committed instructions file:

```bash
python scripts/misc/configure_codex_model_instructions.py
```

Use [codex-session-patcher](https://github.com/ryfineZ/codex-session-patcher) for one-click configuration of project-level `.codex/` and MCP servers.

<details>
<summary><b>Environment snapshot protocol (host-level, shared across projects)</b></summary>

When first opening this project with an AI Agent, it inspects your local environment (OS, toolchains, reverse-engineering libraries, devices, sanitized env vars, network, workspace) following the protocol in [AGENTS.md](AGENTS.md), and caches a snapshot at `~/.open-reverselab/env/env.md` (`%USERPROFILE%\.open-reverselab\env\env.md` on Windows).

This file is **host-level** and **shared across sessions**: subsequent sessions read it directly without re-probing, unless 7 days have passed or the protocol version has bumped. It remains local and is never committed. Sensitive variables are redacted (keys marked "SET", proxies stripped of credentials).

</details>

### Post-install verification

```sh
python scripts/misc/lab_healthcheck.py
python scripts/misc/ai_toolcheck.py --board misc
python scripts/misc/public_release_check.py
```

`--board misc` checks the fresh-clone core Agent scripts and lightweight tools. Run full `python scripts/misc/ai_toolcheck.py` only after installing Android / Windows / CTF boards.

---

## Repository layout

The repository uses **directory-as-convention**. Put artifacts where they belong and the tooling finds them automatically.

```
samples/      Original samples + _quarantine/ + unpacked/   — never modified
exports/      Tool outputs (triage / IOC / YARA / Sigma / Procmon / Ghidra summaries)
patches/      Patch artifacts (originals are never modified)
notes/        Analysis notes
reports/      Final reports
scripts/      Automation scripts
projects/     Ghidra project files
templates/    Note / report / rule templates · AI install prompts
kb/           Reusable attack knowledge base — see "Knowledge at a glance"
tools/        Toolchain (binaries, wrappers, registry, MCP)
cases/        Lightweight index — no large file copies
```

> Don't commit large samples, full PCAPs, or memory dumps. Index them in `cases/` and link to a private store.

---

## Community & contributing

- **Security issues** — read [SECURITY policy](SECURITY.md) before opening a public issue.
- **Contributing** — see [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md). Bug reports, KB article PRs, new MCP tool wrappers, and board additions are all welcome.
- **Code of Conduct** — [`.github/CODE_OF_CONDUCT.md`](.github/CODE_OF_CONDUCT.md) (Contributor Covenant).
- **Publication guidance** — [PUBLICATION.md](PUBLICATION.md) covers what is OK to publish, what stays in private cases, sensitive-data leak scanning, and the offline smoke / fresh-clone release checklist.

---

## License

**GPL-3.0-only.** See [LICENSE](LICENSE). By contributing, you agree your contributions are licensed under the same terms.

> **Upstream attribution**: Originally derived from `LING71671/open-reverselab` under GPL-3.0-only and now maintained independently at `winter-maple/open-reverselab`.
