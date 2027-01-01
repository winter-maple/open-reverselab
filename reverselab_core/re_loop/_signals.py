"""Deterministic signal mining and multi-board KB attack-network routing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..boards import resolve_kb_board_dirs
from ..kb_search import search_board_dir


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
        if findings.get("is_dex"):
            dex_list = findings.get("dex_files") or []
            dex = dex_list[0] if dex_list and isinstance(dex_list[0], dict) else {}
            dex_ver = dex.get("version", "?")
            claims.append(
                {
                    "text": (
                        f"Standalone DEX v{dex_ver} parsed "
                        f"(classes={dex.get('class_count', 0)}, methods={dex.get('method_count', 0)}, "
                        f"strings={dex.get('string_count', 0)})"
                    ),
                    "confidence": "high",
                }
            )
            _sig("apk-reverse", "DEX 反编译 smali jadx", "dex_bytecode", "medium", f"Standalone DEX v{dex_ver} bytecode detected")
            interesting = [str(s) for s in (dex.get("interesting_strings") or [])]
            if any(token in s for s in interesting for token in ("AES/", "RSA/", "Cipher", "SecretKeySpec")):
                _sig(
                    "apk-reverse",
                    "加密 Cipher AES",
                    "crypto",
                    "medium",
                    "Cryptographic API or cipher string markers found in standalone DEX",
                )
                actions.append(
                    "Inspect DEX cryptographic strings/classes and hook javax.crypto.Cipher via android_crypto_unpack_recipe if dynamic validation is available."
                )
            actions.append("Decompile standalone DEX with jadx/baksmali and review sample classes and high-signal strings.")
        else:
            manifest = findings.get("manifest") or {}
            pkg = str(manifest.get("package") or "")
            if pkg:
                if findings.get("format") == "xapk":
                    splits = findings.get("split_apks") or []
                    claims.append(
                        {
                            "text": f"XAPK split bundle package identified as {pkg} (splits={len(splits)}, ABIs: {findings.get('abis') or []})",
                            "confidence": "high",
                        }
                    )
                else:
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
            has_hybrid_sig = False
            for fw in findings.get("frameworks") or []:
                if not isinstance(fw, dict):
                    continue
                fw_name = str(fw.get("name") or "")
                if fw_name == "Flutter":
                    claims.append(
                        {"text": "APK uses Flutter (Dart AOT) framework (libflutter.so/libapp.so)", "confidence": "high"}
                    )
                    _sig(
                        "apk-reverse",
                        "Flutter Dart blutter libapp.so",
                        "framework_flutter",
                        "medium",
                        "Flutter/Dart AOT framework libraries detected",
                    )
                    actions.append(
                        "Recover Dart AOT symbols from libapp.so with blutter and hook libflutter.so BoringSSL verify callbacks for TLS inspection."
                    )
                elif fw_name.startswith("Unity"):
                    claims.append({"text": f"APK uses {fw_name} framework", "confidence": "high"})
                    _sig(
                        "apk-reverse",
                        "IL2CPP Unity libil2cpp.so global-metadata.dat",
                        "framework_unity",
                        "medium",
                        f"{fw_name} runtime libraries detected",
                    )
                    actions.append(
                        "Extract Unity metadata (libil2cpp.so / global-metadata.dat or managed assemblies) to recover class/method offsets."
                    )
                elif fw_name in {"React Native", "Cordova / Capacitor"}:
                    has_hybrid_sig = True
                    claims.append({"text": f"APK uses {fw_name} hybrid framework", "confidence": "high"})
                    _sig(
                        "apk-reverse",
                        "WebView JSBridge JavaScript",
                        "framework_hybrid",
                        "medium",
                        f"{fw_name} hybrid/JS runtime detected",
                    )
                    actions.append(
                        "Inspect bundled JavaScript assets (index.android.bundle / assets/www) and WebView/JSBridge interfaces."
                    )
                elif fw_name == "Xamarin / .NET MAUI":
                    claims.append({"text": f"APK uses {fw_name} framework", "confidence": "high"})
                    _sig(
                        "pe-reverse",
                        ".NET C# dnSpy ilspycmd",
                        "framework_dotnet",
                        "medium",
                        f"{fw_name} managed runtime detected",
                    )
                    actions.append(
                        "Extract bundled .NET assemblies from assemblies/ and decompile with ilspycmd/dnSpy."
                    )
            if not has_hybrid_sig:
                dex_tokens = ("webview", "addjavascriptinterface", "javascriptinterface")
                found_webview = False
                for dex in findings.get("dex_files") or []:
                    if not isinstance(dex, dict) or not dex.get("valid_dex", True):
                        continue
                    haystack = [
                        *(str(c).lower() for c in (dex.get("sample_classes") or [])),
                        *(str(s).lower() for s in (dex.get("interesting_strings") or [])),
                    ]
                    if any(tok in item for item in haystack for tok in dex_tokens):
                        found_webview = True
                        break
                if found_webview:
                    _sig(
                        "apk-reverse",
                        "WebView JSBridge addJavascriptInterface",
                        "webview",
                        "medium",
                        "Android WebView/JSBridge markers found in DEX metadata",
                    )
                    actions.append(
                        "Audit WebView settings, @JavascriptInterface bridges, and exported DeepLink intent filters."
                    )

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
        slices = [s for s in (findings.get("slices") or []) if isinstance(s, dict)] or (
            [prim] if isinstance(prim, dict) and prim else []
        )
        archs = findings.get("archs") or []
        hard = prim.get("hardening") or {}
        cs = prim.get("code_signature") or {}
        sid = str(cs.get("signing_id") or "")
        signed_suffix = ""
        if hard.get("code_signed"):
            signed_suffix = f" adhoc={hard.get('adhoc_signed')} hardened_runtime={hard.get('hardened_runtime')}"
            if sid:
                signed_suffix += f" signing_id={sid}"
        claims.append(
            {
                "text": (
                    f"Mach-O/IPA format={findings.get('format')} archs={archs} "
                    f"PIE={hard.get('pie')} signed={hard.get('code_signed')}{signed_suffix}"
                ),
                "confidence": "high",
            }
        )
        if any((sl.get("encryption") or {}).get("encrypted") for sl in slices):
            _sig("general", "iOS Mach-O Frida", "encryption", "high", "Mach-O LC_ENCRYPTION_INFO indicates FairPlay encryption (cryptid != 0)")
            actions.append("Decrypt FairPlay-encrypted Mach-O slice on a jailbroken device (frida-ios-dump) before disassembly.")
        dangerous_entitlements = sorted(
            {str(ent) for sl in slices for ent in (sl.get("dangerous_entitlements") or []) if str(ent)}
        )
        if dangerous_entitlements:
            ents = ", ".join(dangerous_entitlements)
            _sig("general", "Entitlements Mach-O", "entitlements", "medium", f"High-risk entitlements present: {ents}")
            claims.append({"text": f"Mach-O embeds dangerous entitlements: {ents}", "confidence": "high"})
        if any(sl.get("has_objc") or sl.get("has_swift") for sl in slices):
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

    elif adapter_name == "pe":
        if findings.get("is_pe"):
            clr_suffix = f", clr={findings.get('clr_version')}" if findings.get("clr_version") else ""
            delay_cnt = int(findings.get("delay_import_count") or 0)
            delay_suffix = f", delay_imports={delay_cnt}" if delay_cnt > 0 else ""
            imphash = findings.get("imphash") or "none"
            claims.append(
                {
                    "text": (
                        f"PE {findings.get('arch')} ({findings.get('bits')}-bit, sections={findings.get('section_count', 0)}, "
                        f"imphash={imphash}, managed={findings.get('is_managed')}{clr_suffix}{delay_suffix})"
                    ),
                    "confidence": "high",
                }
            )
            if delay_cnt > 0 and findings.get("suspicious_imports"):
                actions.append("Review delay-loaded DLL imports alongside the primary IAT for deferred API usage.")
            pe_sig_count_before = len(signals)
            if findings.get("is_managed"):
                dotnet_meta = findings.get("dotnet") if isinstance(findings.get("dotnet"), dict) else {}
                _sig("pe-reverse", ".NET C# dnSpy ilspycmd", "dotnet", "medium", "Managed .NET PE assembly detected")
                if dotnet_meta.get("has_tables"):
                    asm_name = str((dotnet_meta.get("assembly") or {}).get("name") or dotnet_meta.get("module_name") or "")
                    pinvokes = dotnet_meta.get("pinvoke_imports") or []
                    obfs = dotnet_meta.get("obfuscators") or []
                    claims.append(
                        {
                            "text": (
                                f".NET ECMA-335 metadata parsed (assembly={asm_name or 'unnamed'}, "
                                f"types={dotnet_meta.get('type_count', 0)}, methods={dotnet_meta.get('method_count', 0)}, "
                                f"pinvokes={len(pinvokes)}, user_strings={dotnet_meta.get('user_string_count', 0)}, "
                                f"obfuscators={obfs})"
                            ),
                            "confidence": "high",
                        }
                    )
                    if pinvokes:
                        pv_preview = ", ".join(
                            f"{p.get('dll', '')}!{p.get('import_name', '')}" for p in pinvokes[:6]
                        )
                        actions.append(
                            f"Audit .NET P/Invoke native calls ({pv_preview}) and cross-check managed callers with dotnet_list_types / dotnet_decompile_type."
                        )
                    if obfs:
                        _sig(
                            "pe-reverse",
                            "脱壳 加壳 packer",
                            "dotnet_obfuscation",
                            "medium",
                            f".NET obfuscator/packer markers detected: {', '.join(obfs)}",
                        )
                        actions.append(
                            f".NET obfuscator/packer indicators detected ({', '.join(obfs)}); dump decrypted runtime assemblies if IL decompilation is obscured."
                        )
                actions.append("Run dotnet_metadata / dotnet_list_types / dotnet_decompile_type to inspect managed IL logic.")
            if findings.get("tls_callbacks"):
                _sig("pe-reverse", "TLS Callback", "tls_callback", "high", f"{len(findings['tls_callbacks'])} PE TLS callback(s) detected")
                actions.append("Set early breakpoints on LdrpCallTlsInitializers to capture pre-EntryPoint TLS callbacks.")
            if findings.get("packed_indicators"):
                _sig("pe-reverse", "脱壳 加壳 packer", "packing", "high", "; ".join(findings["packed_indicators"][:3]))
                actions.append("Run make_pe_crypto_unpack_plan to prepare dynamic OEP/dump breakpoints.")
            if findings.get("has_syscall_stub") or findings.get("anti_debug_markers"):
                _sig("pe-reverse", "反调试 direct syscall", "evasion", "high", "PE anti-debug or direct syscall stub indicators detected")
                actions.append("Run static_headless_analyze -> extract_iocs_from_summary -> make_yara_stub / make_sigma_stub.")
            rsrc = findings.get("resources") if isinstance(findings.get("resources"), dict) else {}
            auth = findings.get("authenticode") if isinstance(findings.get("authenticode"), dict) else {}
            if rsrc.get("masquerade_suspected"):
                claims.append(
                    {
                        "text": f"PE RT_VERSION masquerading suspected: {rsrc.get('masquerade_detail', '')}",
                        "confidence": "high",
                    }
                )
                _sig(
                    "pe-reverse",
                    "PE resources RT_VERSION Authenticode masquerade",
                    "pe_resources_authenticode",
                    "high",
                    str(rsrc.get("masquerade_detail") or "PE RT_VERSION OriginalFilename mismatch"),
                )
                actions.append("Verify PE RT_VERSION OriginalFilename vs on-disk filename and compare against authentic vendor hashes.")
            rsrc_manifest = rsrc.get("manifest") if isinstance(rsrc.get("manifest"), dict) else {}
            if rsrc_manifest.get("execution_level") in {"requireAdministrator", "highestAvailable"} or rsrc_manifest.get("auto_elevate"):
                claims.append(
                    {
                        "text": (
                            f"PE RT_MANIFEST privilege request: execution_level={rsrc_manifest.get('execution_level', '')!r}, "
                            f"auto_elevate={bool(rsrc_manifest.get('auto_elevate'))}"
                        ),
                        "confidence": "high",
                    }
                )
            if rsrc.get("suspicious_resources"):
                _sig(
                    "pe-reverse",
                    "PE resources RT_RCDATA embedded payload Authenticode",
                    "pe_resources_authenticode",
                    "high",
                    f"{len(rsrc['suspicious_resources'])} high-entropy or embedded-payload PE resource(s) detected",
                )
                actions.append("Carve and inspect embedded/high-entropy .rsrc payloads via open-reverselab carve --xor --zlib --skip-self.")
            if auth.get("present"):
                if auth.get("anomalies"):
                    anom_str = ", ".join(str(a) for a in auth["anomalies"])
                    claims.append(
                        {
                            "text": (
                                f"PE Authenticode PKCS#7 present (signer={auth.get('signer_cn') or 'unknown'}) "
                                f"with anomalies: {anom_str}"
                            ),
                            "confidence": "high",
                        }
                    )
                    _sig(
                        "pe-reverse",
                        "PE Authenticode PKCS#7 padding bloat cert_table_padding_bloat",
                        "pe_resources_authenticode",
                        "high",
                        f"PE Authenticode anomalies detected: {anom_str}",
                    )
                    if int(auth.get("trailing_padding_bytes") or 0) > 0:
                        actions.append(
                            "Audit Authenticode PKCS#7 trailing padding bytes for hidden payloads and validate certificate trust offline."
                        )
                    else:
                        actions.append(
                            "Validate Authenticode PKCS#7 certificate chain and DER structure offline."
                        )
                elif auth.get("signer_cn"):
                    claims.append(
                        {
                            "text": (
                                f"PE Authenticode signer={auth['signer_cn']!r} "
                                f"(algs={auth.get('digest_algorithms') or []}, timestamp={bool(auth.get('has_timestamp'))})"
                            ),
                            "confidence": "high",
                        }
                    )
            if len(signals) == pe_sig_count_before:
                _sig("pe-reverse", "PE header import table", "pe_structure", "low", "Standard PE header and import table extracted")
                actions.append("Run static_headless_analyze to build a function-level call graph and decompilation summary.")

    elif adapter_name == "wasm":
        if findings.get("is_wasm"):
            hints = findings.get("runtime_hints") or []
            hint_str = ", ".join(str(h) for h in hints) if hints else "none"
            claims.append(
                {
                    "text": (
                        f"WASM v{findings.get('version', 1)} module (defined_funcs={findings.get('defined_function_count', 0)}, "
                        f"imports={findings.get('import_count', 0)}, exports={findings.get('export_count', 0)}, "
                        f"debug={findings.get('has_debug_info')}, runtime_hints={hint_str})"
                    ),
                    "confidence": "high",
                }
            )
            _sig("ctf-website", "WASM WebAssembly", "wasm_module", "medium", f"WebAssembly module detected (hints={hint_str})")
            if "go" in hints:
                _sig("general", "Go", "go_binary", "low", "Go runtime markers detected in WebAssembly module")
            if findings.get("high_entropy_sections"):
                secs = ", ".join(str(s) for s in findings["high_entropy_sections"])
                _sig("general", "加密 算法", "encryption", "high", f"High-entropy WASM section(s): {secs}")
                actions.append(f"Inspect high-entropy WASM section(s) ({secs}) for embedded encrypted payloads or tables.")
            if findings.get("interesting_exports"):
                exps = ", ".join(str(e) for e in findings["interesting_exports"][:8])
                actions.append(f"Disassemble interesting WASM export(s) ({exps}) via wasm_info / WABT wasm2wat.")
            else:
                actions.append("Run wasm_info (or WABT wasm2wat) to review exported entry points and imported host calls.")

    elif adapter_name == "pcap":
        if findings.get("is_pcap"):
            protos = findings.get("protocols") or {}
            http_reqs = findings.get("http_requests") or []
            http_resps = findings.get("http_responses") or []
            dns_qs = findings.get("dns_queries") or []
            sni_list = findings.get("tls_sni") or []
            claims.append(
                {
                    "text": (
                        f"Capture ({findings.get('format')}) packets={findings.get('packet_count', 0)}, "
                        f"protocols={protos}, http_req={len(http_reqs)}, http_resp={len(http_resps)}, "
                        f"dns={len(dns_qs)}, tls_sni={len(sni_list)}"
                    ),
                    "confidence": "high",
                }
            )
            _sig("general", "PCAP Wireshark 流量", "network_capture", "medium", f"Network capture ({findings.get('format')}) with {findings.get('packet_count', 0)} packets")
            if http_reqs or http_resps:
                _sig("ctf-website", "HTTP API", "http_traffic", "medium", f"Cleartext HTTP traffic detected ({len(http_reqs)} req / {len(http_resps)} resp)")
                actions.append("Run pcap_extract_http(kind='both') to audit cleartext HTTP requests, responses, and API endpoints.")
            if sni_list or protos.get("tls"):
                _sig("general", "TLS 流量 协议", "tls_traffic", "low", f"TLS traffic detected ({len(sni_list)} SNI hostnames)")
                actions.append("Inspect TLS SNI hosts and capture SSLKEYLOGFILE or hook TLS APIs if payload inspection is needed.")
            if findings.get("suspicious_indicators"):
                actions.append("Review flagged capture indicators (e.g. cleartext Authorization headers) and correlate with endpoints.")
            elif not actions:
                actions.append("Inspect DNS queries, conversations, and top ports via pcap_summary / tshark.")

    elif adapter_name == "java_jar":
        if findings.get("is_java"):
            fmt = str(findings.get("format") or "jar")
            main_cls = str(findings.get("start_class") or findings.get("main_class") or "none")
            sb_ver = str(findings.get("spring_boot_version") or "")
            sb_suffix = f", spring_boot={sb_ver}" if sb_ver else (
                ", spring_boot=True" if findings.get("is_spring_boot") else ""
            )
            sink_cats = [str(c) for c in (findings.get("sink_categories") or [])]
            claims.append(
                {
                    "text": (
                        f"Java archive ({fmt}) classes={findings.get('class_count', 0)}, "
                        f"versions={findings.get('java_versions') or []}, entry={main_cls}{sb_suffix}, "
                        f"sink_categories={sink_cats}"
                    ),
                    "confidence": "high",
                }
            )
            _sig("general", "Java JAR bytecode class Spring Boot", "java_bytecode", "medium", f"JVM bytecode artifact ({fmt}) parsed")
            if findings.get("is_java_agent"):
                claims.append(
                    {
                        "text": (
                            f"Java Agent manifest entry detected "
                            f"(Premain-Class={(findings.get('manifest') or {}).get('Premain-Class', '')!r}, "
                            f"Agent-Class={(findings.get('manifest') or {}).get('Agent-Class', '')!r})"
                        ),
                        "confidence": "high",
                    }
                )
                actions.append(
                    "Inspect Java Agent Premain-Class/Agent-Class bytecode transformers for runtime class redefinition or hooking."
                )
            high_risk_cats = set(sink_cats) & {"command_execution", "deserialization", "jndi_lookup", "dynamic_code_loading"}
            if high_risk_cats:
                cats_str = ", ".join(sorted(high_risk_cats))
                _sig(
                    "ctf-website",
                    "Java 反序列化 JNDI RCE",
                    "java_high_risk_sinks",
                    "high",
                    f"High-risk JVM API sink categories detected: {cats_str}",
                )
                actions.append(
                    f"Decompile classes referencing high-risk JVM sinks ({cats_str}) with CFR/Vineflower/JADX and trace untrusted inputs."
                )
            if "crypto" in sink_cats:
                _sig("general", "AES 加密 算法", "crypto", "medium", "JVM cryptographic API calls (Cipher/SecretKeySpec/Mac/MessageDigest) detected")
            if findings.get("notable_dependencies"):
                dep_names = ", ".join(str(d.get("name") or "") for d in findings["notable_dependencies"][:6])
                actions.append(f"Audit notable bundled Java dependencies ({dep_names}) for known CVEs and gadget chains.")
            if findings.get("native_libs"):
                actions.append("Extract bundled JNI native libraries (.so/.dll/.dylib) and inspect with ELF/PE/Mach-O adapters.")
            if not actions:
                actions.append("Decompile target .class entries with CFR/Vineflower/JADX to audit core business logic.")

    elif adapter_name == "maldoc":
        if findings.get("is_delivery_artifact"):
            fmt = str(findings.get("format") or "unknown")
            risk = str(findings.get("risk_level") or "low")
            lolbins = [str(x) for x in (findings.get("lolbins") or [])]
            ext_rels = findings.get("external_relations") or []
            tracker = findings.get("tracker") or {}
            claims.append(
                {
                    "text": (
                        f"Delivery artifact ({fmt}) risk={risk}, has_macros={bool(findings.get('has_macros'))}, "
                        f"lolbins={lolbins}, external_relations={len(ext_rels)}, urls={len(findings.get('urls') or [])}"
                    ),
                    "confidence": "high",
                }
            )
            if fmt == "lnk":
                if tracker.get("machine_id"):
                    claims.append(
                        {
                            "text": (
                                f"LNK TrackerDataBlock forensics recovered machine_id={tracker.get('machine_id')!r} "
                                f"mac={tracker.get('mac_address', '')!r}"
                            ),
                            "confidence": "high",
                        }
                    )
                _sig(
                    "windows",
                    "LNK 快捷方式 MS-SHLLINK TrackerDataBlock LOLBin",
                    "lnk_delivery",
                    "high" if risk == "high" else "medium",
                    f"Windows LNK shortcut delivery artifact detected (lolbins={lolbins})",
                )
                actions.append(
                    "Decode staged LNK command-line arguments and correlate TrackerDataBlock machine_id/MAC with IOCs."
                )
            elif fmt in {"ooxml", "ole2", "msi"}:
                _sig(
                    "windows",
                    "Office OOXML OLE2 VBA 宏 模板注入 MSI",
                    "office_maldoc",
                    "high" if risk == "high" else "medium",
                    f"Office/OLE2/MSI delivery artifact ({fmt}) detected (macros={bool(findings.get('has_macros'))}, ext_rels={len(ext_rels)})",
                )
                if findings.get("has_macros"):
                    actions.append("Extract and deobfuscate VBA macro modules with olevba/pcodedmp before dynamic execution.")
                if ext_rels:
                    actions.append("Inspect external relationship/template URLs in isolated sandbox without auto-fetching on host.")
                if fmt == "msi":
                    actions.append("Extract MSI tables and embedded CAB streams to audit CustomAction scripts and dropped PE payloads.")
            elif fmt == "pdf":
                _sig(
                    "windows",
                    "PDF JavaScript OpenAction Launch 恶意文档",
                    "pdf_delivery",
                    "high" if risk == "high" else "medium",
                    f"PDF delivery artifact detected (actions={findings.get('pdf_actions') or []})",
                )
                actions.append("Decompress PDF FlateDecode/ObjStm streams and extract embedded JavaScript or files for static audit.")
            if not actions:
                actions.append("Review extracted indicators and URLs, and inspect any dropped second-stage binaries.")

    elif adapter_name == "script_stager":
        if findings.get("is_script_artifact"):
            lang = str(findings.get("language") or findings.get("format") or "unknown")
            risk = str(findings.get("risk_level") or "low")
            obf_techs = [str(t) for t in (findings.get("obfuscation_techniques") or [])]
            behaviors = [str(b) for b in (findings.get("behavior_categories") or [])]
            lolbins = [str(x) for x in (findings.get("lolbins") or [])]
            layers = int(findings.get("decoded_layer_count") or 0)
            embeds = findings.get("embedded_payloads") or []
            claims.append(
                {
                    "text": (
                        f"Script stager ({lang}) risk={risk}, decoded_layers={layers}, "
                        f"obfuscation={obf_techs}, behaviors={behaviors}, "
                        f"urls={len(findings.get('urls') or [])}, ips={len(findings.get('ips') or [])}, "
                        f"lolbins={lolbins}"
                    ),
                    "confidence": "high",
                }
            )
            if lang in {"powershell", "batch", "vbscript", "hta", "jscript"}:
                _sig(
                    "windows",
                    "PowerShell Batch HTA VBScript 脚本 去混淆 Stager AMSI",
                    "script_stager",
                    "high" if risk == "high" else "medium",
                    f"Windows script stager ({lang}) analyzed (layers={layers}, behaviors={behaviors})",
                )
            else:
                _sig(
                    "general",
                    "Shell 脚本 协议 载荷",
                    "shell_stager",
                    "high" if risk == "high" else "medium",
                    f"Shell script stager analyzed (layers={layers}, behaviors={behaviors})",
                )
            if "persistence" in behaviors and lang in {"powershell", "batch", "vbscript", "hta", "jscript"}:
                _sig(
                    "windows",
                    "persistence run key schtasks 持久化",
                    "script_persistence",
                    "medium",
                    "Windows script stager contains host persistence markers (Run key / scheduled task / startup)",
                )
            if "amsi_etw_bypass" in behaviors or "memory_injection" in behaviors:
                _sig(
                    "pe-reverse",
                    "AMSI 反调试 注入 VirtualAlloc",
                    "script_evasion_injection",
                    "high",
                    "Script stager contains AMSI/ETW bypass or in-memory injection API markers",
                )
            if any(str(ep.get("magic") or "") == "pe" for ep in embeds if isinstance(ep, dict)):
                _sig(
                    "pe-reverse",
                    "脱壳 PE header import table",
                    "embedded_pe_payload",
                    "high",
                    "Script stager statically decoded an embedded PE payload",
                )
                actions.append(
                    "Extract statically decoded PE payload from decoded_layers and inspect with triage_pe / static_headless_analyze."
                )
            if "download_cradle" in behaviors or findings.get("urls"):
                actions.append(
                    "Do not fetch remote stage URLs on host; capture or analyze remote second-stage payloads inside an isolated sandbox."
                )
            if "dynamic_execution" in behaviors or obf_techs:
                actions.append(
                    "Inspect decoded_layers via inspect_analysis_view and validate dynamic evaluation with PowerShell ScriptBlock Logging (Event 4104) if needed."
                )
            if not actions:
                actions.append("Review extracted script indicators, COM objects, and LOLBins.")

    elif adapter_name == "minidump":
        if findings.get("is_minidump"):
            sys_info = findings.get("system_info") if isinstance(findings.get("system_info"), dict) else {}
            misc = findings.get("misc_info") if isinstance(findings.get("misc_info"), dict) else {}
            exc = findings.get("exception") if isinstance(findings.get("exception"), dict) else {}
            rwx = findings.get("rwx_regions") or []
            unbacked_exec = findings.get("unbacked_exec_regions") or []
            carved = findings.get("carved_payloads") or []
            susp_mods = findings.get("suspicious_modules") or []
            claims.append(
                {
                    "text": (
                        f"Windows Minidump (arch={sys_info.get('arch', 'unknown')}, os={sys_info.get('os_version', '')}, "
                        f"pid={misc.get('pid', 'unknown')}, modules={findings.get('module_count', 0)}, "
                        f"rwx_regions={len(rwx)}, unbacked_exec={len(unbacked_exec)}, carved_payloads={len(carved)})"
                    ),
                    "confidence": "high",
                }
            )
            _sig(
                "pe-reverse",
                "Minidump MDMP RWX memory carving XOR zlib",
                "minidump_forensics",
                "high" if findings.get("risk_level") == "high" else "medium",
                f"Windows Minidump parsed (rwx={len(rwx)}, unbacked_exec={len(unbacked_exec)}, carved={len(carved)})",
            )
            if exc:
                claims.append(
                    {
                        "text": f"Minidump exception {exc.get('code_name', '')} @ {exc.get('address_hex', '')} (tid={exc.get('thread_id')})",
                        "confidence": "high",
                    }
                )
            if susp_mods:
                mod_names = ", ".join(str(m.get("name") or "") for m in susp_mods[:6])
                claims.append(
                    {
                        "text": f"Minidump loaded suspicious module(s) from user-writable/temp paths: {mod_names}",
                        "confidence": "high",
                    }
                )
                actions.append(f"Extract and analyze suspicious module(s) ({mod_names}) loaded from user-writable paths.")
            if rwx or unbacked_exec or carved:
                actions.append(
                    "Run open-reverselab carve <dump> --xor --zlib --out-dir carved/ --inspect (or carve_payloads_from_dump) to extract injected PE/ELF/DEX payloads."
                )
            if not actions:
                actions.append("Inspect loaded module list, exception address, and thread stacks in WinDbg or IDA/Ghidra.")

    elif adapter_name == "il2cpp":
        if findings.get("is_il2cpp_metadata"):
            ver = findings.get("metadata_version")
            cnts = findings.get("counts") or {}
            user_asms = findings.get("user_assemblies") or []
            susp_m = findings.get("suspicious_methods") or []
            claims.append(
                {
                    "text": (
                        f"Unity IL2CPP global-metadata.dat v{ver} parsed "
                        f"(assemblies={cnts.get('images', 0)}, user_assemblies={user_asms[:5]}, "
                        f"types={cnts.get('type_definitions', 0)}, methods={cnts.get('method_definitions', 0)}, "
                        f"literals={cnts.get('string_literals', 0)})"
                    ),
                    "confidence": "high",
                }
            )
            _sig(
                "apk-reverse",
                "IL2CPP global-metadata.dat Unity libil2cpp.so",
                "il2cpp_metadata",
                "high" if (susp_m or findings.get("urls")) else "medium",
                f"Unity IL2CPP global-metadata.dat v{ver} parsed ({len(susp_m)} security-relevant methods)",
            )
            if susp_m:
                actions.append(
                    f"Map high-signal IL2CPP methods ({', '.join(susp_m[:5])}) against libil2cpp.so offsets with Il2CppDumper/Frida."
                )
            if findings.get("urls"):
                actions.append("Correlate extracted IL2CPP string-literal URLs/endpoints and hook UnityWebRequest/HttpClient at runtime.")
            if not actions:
                actions.append("Pair global-metadata.dat with libil2cpp.so to recover method RVAs and dummy C# assemblies.")
        elif findings.get("is_flutter_snapshot"):
            snap = findings.get("flutter_snapshot") or {}
            claims.append(
                {
                    "text": (
                        f"Flutter Dart AOT snapshot parsed (kind={snap.get('primary_kind')}, "
                        f"version_hash={snap.get('primary_version_hash')}, "
                        f"app_packages={snap.get('app_packages') or []})"
                    ),
                    "confidence": "high",
                }
            )
            _sig(
                "apk-reverse",
                "Flutter Dart AOT snapshot libapp.so blutter BoringSSL",
                "flutter_dart_snapshot",
                "medium",
                f"Flutter Dart AOT snapshot (hash={snap.get('primary_version_hash')}) detected",
            )
            actions.append(
                "Run blutter/reFlutter with the recovered Dart snapshot hash and hook BoringSSL ssl_crypto_x509_session_verify_cert_chain."
            )
        elif findings.get("encrypted_or_obfuscated"):
            claims.append(
                {
                    "text": (
                        f"Unity global-metadata.dat header mismatch (magic=0x{str(findings.get('header_magic_hex') or '')[:8]}, "
                        f"entropy={findings.get('entropy')}); metadata is encrypted or obfuscated"
                    ),
                    "confidence": "high",
                }
            )
            _sig(
                "apk-reverse",
                "IL2CPP global-metadata.dat 加密 dump MetadataLoader",
                "il2cpp_encrypted_metadata",
                "high",
                "Encrypted/obfuscated IL2CPP global-metadata.dat detected",
            )
            actions.append(
                "Hook MetadataLoader::LoadMetadataFile in libil2cpp.so with Frida to dump decrypted global-metadata.dat from memory."
            )

    elif adapter_name == "win_dfir":
        if findings.get("is_windows_dfir"):
            atype = str(findings.get("artifact_type") or findings.get("format") or "unknown")
            risk = str(findings.get("risk_level") or "low")
            lolbins = [str(x) for x in (findings.get("lolbins") or [])]
            if atype == "registry_hive":
                reg = findings.get("registry") or {}
                pers = findings.get("persistence_entries") or []
                execs = findings.get("execution_artifacts") or []
                claims.append(
                    {
                        "text": (
                            f"Windows Registry hive ({reg.get('hive_name') or findings.get('name')}) parsed "
                            f"(keys={reg.get('keys_parsed', 0)}, values={reg.get('values_parsed', 0)}, "
                            f"persistence={len(pers)}, execution_artifacts={len(execs)}, dirty={bool(reg.get('dirty_hive'))})"
                        ),
                        "confidence": "high",
                    }
                )
                _sig(
                    "windows",
                    "Windows DFIR registry regf Run persistence UserAssist",
                    "win_dfir_registry",
                    "high" if risk == "high" else "medium",
                    f"Windows Registry hive analyzed (persistence={len(pers)}, exec_artifacts={len(execs)})",
                )
                if pers:
                    actions.append("Audit extracted Registry persistence keys/values (Run/Services/IFEO/Winlogon) and correlate target binaries.")
                if execs:
                    actions.append("Timeline ROT13-decoded UserAssist/BAM/MRU execution artifacts against Prefetch and Event Logs.")
            elif atype == "evtx":
                ev = findings.get("evtx") or {}
                susp_ev = findings.get("suspicious_events") or []
                claims.append(
                    {
                        "text": (
                            f"Windows Event Log (.evtx) parsed (chunks={ev.get('chunks_parsed', 0)}, "
                            f"records={ev.get('total_records', 0)}, suspicious_events={len(susp_ev)}, "
                            f"event_ids={ev.get('event_id_counts') or {}})"
                        ),
                        "confidence": "high",
                    }
                )
                _sig(
                    "windows",
                    "Windows DFIR EVTX Event Log 7045 4104 4688 1102",
                    "win_dfir_evtx",
                    "high" if risk == "high" else "medium",
                    f"Windows EVTX log analyzed ({len(susp_ev)} suspicious event(s), lolbins={lolbins})",
                )
                if susp_ev:
                    actions.append("Correlate suspicious EVTX EventIDs (7045/4104/4688/1102) with Registry persistence and Prefetch timestamps.")
            elif atype == "prefetch":
                pf = findings.get("prefetch") or {}
                claims.append(
                    {
                        "text": (
                            f"Windows Prefetch ({pf.get('executable_name', '')}, v{pf.get('version')}, "
                            f"mam_compressed={bool(pf.get('compressed_mam'))}) parsed "
                            f"(run_count={pf.get('run_count', 0)}, hash={pf.get('prefetch_hash', '')}, "
                            f"referenced_files={pf.get('referenced_file_count', 0)}, suspicious_paths={len(pf.get('suspicious_paths') or [])})"
                        ),
                        "confidence": "high",
                    }
                )
                _sig(
                    "windows",
                    "Windows DFIR Prefetch SCCA MAM XPRESS Huffman execution",
                    "win_dfir_prefetch",
                    "high" if risk == "high" else "medium",
                    f"Windows Prefetch {pf.get('executable_name', '')} analyzed (runs={pf.get('run_count', 0)}, suspicious_paths={len(pf.get('suspicious_paths') or [])})",
                )
                actions.append("Inspect referenced Prefetch DLLs/scripts in user-writable directories and pivot to disk/memory artifacts.")
            if not actions:
                actions.append("Correlate extracted Windows DFIR indicators across Registry, EVTX, and Prefetch timelines.")

    elif adapter_name == "shellcode":
        if findings.get("is_shellcode") or findings.get("techniques") or findings.get("resolved_apis"):
            arch = str(findings.get("arch") or "unknown")
            techs = findings.get("techniques") or []
            apis = findings.get("resolved_api_names") or []
            stubs = findings.get("decoder_stubs") or []
            claims.append(
                {
                    "text": (
                        f"Raw {arch} shellcode / PIC payload detected (confidence={findings.get('confidence', 'medium')}, "
                        f"techniques={techs[:8]}, resolved_apis={apis[:8]}, decoder_stubs={len(stubs)})"
                    ),
                    "confidence": "high" if findings.get("confidence") == "high" else "medium",
                }
            )
            _sig(
                "pe-reverse",
                "shellcode PIC PEB walk ROR13 API hash decoder stub",
                "shellcode_static",
                "high" if findings.get("risk_level") == "high" else "medium",
                f"Shellcode PIC primitives ({', '.join(str(t) for t in techs[:5])}) and {len(apis)} hashed WinAPI(s) identified",
            )
            if stubs:
                actions.append("Verify decoder stub loop bounds and extract/carve any secondary stage payload after the XOR/ADD decoder.")
            if apis:
                actions.append("Cross-check resolved WinAPI hashes against x64dbg/Unicorn emulation to confirm dynamic call targets and arguments.")
            if not actions:
                actions.append("Emulate or step through shellcode entry point in x64dbg/Speakeasy to confirm runtime payloads.")

    return signals, claims, actions


def _route_kb_signals(
    signals: list[dict[str, str]],
    repo_root: Path | None,
    *,
    max_hits_per_signal: int = 3,
) -> list[dict[str, Any]]:
    """Query ReverseLab's KB index across boards for each mined signal."""
    board_dirs = resolve_kb_board_dirs(repo_root)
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
