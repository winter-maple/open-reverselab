---
title: FAQ
description: "Frequently asked questions about ReverseLab: what it is, how the MCP tools and knowledge base are organized, and how to contribute."
---

# Frequently Asked Questions

Answers to common questions about the ReverseLab project, its MCP tools, the knowledge base, and contributing.

## 1. What is ReverseLab?

ReverseLab is an open-source reverse engineering lab that combines a knowledge base of **204 in-depth technical articles**, **100+ MCP (Model Context Protocol) automation tools**, and end-to-end automated workflows for CTF / APK / PE analysis. The project follows a "conventions as contracts" design and is built for AI-agent-assisted analysis.

## 2. Which areas does the ReverseLab knowledge base cover?

- **CTF Website** (25 categories, 118 articles): JWT / SQLi / SSRF / XSS / CVE / DoS / Payment / Paywall / Signature attacks / API / OAuth / Cloud-native / IAM
- **APK Reverse** (8 categories, 24 articles): DEX / Native / JNI / IL2CPP / Frida / Pinning / Unpacking / VMP / Repackaging
- **PE Reverse** (10 categories, 32 articles): Ghidra static analysis / x64dbg dynamic debugging / TLS Callbacks / API Resolvers / VMP virtualization / IOC / YARA / Sigma / Patch / AV evasion
- **General** (11 categories, 26 articles): Linux kernel exploitation / crypto algorithm identification / PRNG cracking / game cheating and anti-cheat / protocol reversing / firmware / hardware
- **Windows** (4 articles): Windows platform specifics — config injection / persistence / component hijacking / Native Messaging

## 3. What are MCP tools, and why do they matter?

MCP (Model Context Protocol) is the **standard protocol** for AI models to interact with external tools. ReverseLab's MCP tools let an AI agent **directly invoke** reverse engineering tooling without manual intervention. For example: the AI spots a JWT token → automatically calls `kb_router` to look up the technique → `kb_read_file` to read the attack method → `http_probe` to send a probe request → decides whether a vulnerability exists. This is rare in the open-source ecosystem and is ReverseLab's core differentiator.

## 4. How does an AI agent use ReverseLab for automated analysis?

After loading the project, the agent walks the context chain (`CLAUDE.md` / `CODEX.md` → `AGENTS.md` → `AI-USAGE.md` → `boards/<board>/AI-USAGE.md`) to learn the conventions. When a signal is detected:

1. Call `kb_router` to find relevant technique articles
2. Call `kb_read_file` to read the article and its runnable code
3. Follow the **MCP tool mapping table** in each article to invoke the matching tools automatically
4. Collect evidence, record notes, and generate reports

## 5. How do I install and use ReverseLab?

```powershell
git clone https://github.com/winter-maple/open-reverselab.git
cd open-reverselab

# 1-minute zero-dependency walkthrough (no IDA/Ghidra/MuMu required)
python scripts/misc/demo_walkthrough.py

.\scripts\misc\bootstrap.ps1
.\scripts\misc\install_tools.ps1 -CTF       # Web tools (sqlmap, dirsearch, jwt_tool, tplmap, exploitdb; nmap/Burp hints)
.\scripts\misc\install_tools.ps1 -GoTools   # Go tools (ffuf, gobuster, httpx, nuclei, katana)
.\scripts\misc\install_tools.ps1 -Android   # APK tools (apktool, jadx, uber-apk-signer)
.\scripts\misc\install_tools.ps1 -Windows   # PE tools (Cutter, PE-bear, DiE, Procmon, ProcDump, frida-tools; x64dbg/HxD/Scylla hints)
.\scripts\misc\install_tools.ps1 -Common    # Maven (+ Ghidra manual download hint)

# Verify
python scripts/misc/lab_healthcheck.py
python scripts/misc/verify_engines.py
python scripts/misc/ai_toolcheck.py --board misc
```

## 6. Does ReverseLab include built-in execution guardrails / blocking?

No. ReverseLab provides technical documentation, directory conventions, and an automated toolchain; whether a given request is executed is handled by the AI model provider, hosting platform, or organizational policy you connect to.

## 7. How does ReverseLab relate to IDA / Ghidra / x64dbg / Frida and similar tools?

ReverseLab is a **knowledge base and automation orchestration layer** — it integrates, but does not bundle, these external tools. Headless static analysis follows an **IDA-first + Ghidra fallback** architecture (auto-detecting local IDA Pro `idat`/`ida` first and falling back cleanly to Ghidra with an isomorphic summary contract), complemented by native format adapters for `.NET` (zero-dep metadata + `ilspycmd`), `PCAP` (`tshark`/`capinfos`), and `WASM` (`wasm-objdump`/`wasm2wat`). Other supported tooling includes x64dbg (Windows debugger), Frida (dynamic instrumentation), JADX/Apktool (APK reversing), sqlmap, Burp Suite, nmap, DirSearch, ffuf/nuclei, Cheat Engine, PE-bear, DiE, Procmon, HxD, Cutter/Rizin, and Python reverse-engineering/CTF libraries.

## 8. How can I contribute to ReverseLab?

See [.github/CONTRIBUTING.md](https://github.com/winter-maple/open-reverselab/blob/main/.github/CONTRIBUTING.md). After adding or changing content, run `public_release_check.py`, `lab_healthcheck.py`, and `kb_doc_audit.py` to keep the directory structure, indexes, and documentation consistent.
