"""Unit, adversarial, MCP, re_loop, and real-JDK tests for the zero-dep Java/JAR adapter."""

from __future__ import annotations

import shutil
import struct
import subprocess
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from reverselab_core.adapters import (
    inspect_java_archive,
    inspect_java_class_bytes,
    is_java_class_magic,
)
from reverselab_core.bench.fixtures import (
    _build_minimal_java_class,
    build_java_spring_jar_fixture,
    build_macho_arm64_fixture,
)
from reverselab_core.plugins import detect_adapter_for_file, get_builtin_adapters
from reverselab_core.re_loop import run_autonomous_re_loop

ROOT = Path(__file__).resolve().parents[2]


def test_cafebabe_disambiguation_between_java_class_and_macho_fat(tmp_path: Path) -> None:
    builtins = {p.name: p for p in get_builtin_adapters()}

    cls_bytes = _build_minimal_java_class("com/example/Demo", major_version=65)
    assert is_java_class_magic(cls_bytes) is True
    cls_no_ext = tmp_path / "mystery_class"
    cls_no_ext.write_bytes(cls_bytes)
    assert detect_adapter_for_file(cls_no_ext, builtins) == builtins["java_jar"]

    # Mach-O Universal Fat binary: 0xCAFEBABE + nfat_arch=2 (major=2 < 45)
    fat_stub = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + (b"\x00" * 40)
    assert is_java_class_magic(fat_stub) is False
    fat_no_ext = tmp_path / "mystery_fat"
    fat_no_ext.write_bytes(fat_stub)
    assert detect_adapter_for_file(fat_no_ext, builtins) == builtins["macho"]

    # Normal single-arch Mach-O also stays macho
    m_path = tmp_path / "single_macho"
    m_path.write_bytes(build_macho_arm64_fixture())
    assert detect_adapter_for_file(m_path, builtins) == builtins["macho"]


def test_inspect_standalone_class_with_long_double_dual_slots_and_sinks(tmp_path: Path) -> None:
    # Build a class containing Long (tag 5, 2 slots), Double (tag 6, 2 slots), Methodref, String, native method
    cp: list[bytes] = []

    def add(b: bytes, slots: int = 1) -> int:
        idx = len(cp) + 1
        cp.append(b)
        if slots == 2:
            cp.append(b"")  # placeholder for 2-slot accounting
        return idx

    def utf8(text: bytes) -> int:
        return add(b"\x01" + struct.pack(">H", len(text)) + text)

    u_this = utf8(b"com/demo/Encrypt")
    u_super = utf8(b"java/lang/Object")
    c_this = add(b"\x07" + struct.pack(">H", u_this))
    c_super = add(b"\x07" + struct.pack(">H", u_super))
    add(b"\x05" + struct.pack(">Q", 0x1122334455667788), slots=2)  # CONSTANT_Long
    add(b"\x06" + struct.pack(">d", 3.14159), slots=2)             # CONSTANT_Double

    u_pb = utf8(b"java/lang/ProcessBuilder")
    c_pb = add(b"\x07" + struct.pack(">H", u_pb))
    u_start = utf8(b"start")
    u_start_d = utf8(b"()Ljava/lang/Process;")
    nat_start = add(b"\x0c" + struct.pack(">HH", u_start, u_start_d))
    add(b"\x0a" + struct.pack(">HH", c_pb, nat_start))

    secret_hdr = b"Authorization: Bearer topsecret123 https://c2.example.invalid/ping"
    u_str = utf8(secret_hdr)
    add(b"\x08" + struct.pack(">H", u_str))

    u_nat_m = utf8(b"nativeSign")
    u_nat_d = utf8(b"([B)V")
    u_src_attr = utf8(b"SourceFile")
    u_src_val = utf8(b"Encrypt.java")

    raw = bytearray(b"\xca\xfe\xba\xbe")
    raw += struct.pack(">HHH", 0, 52, len(cp) + 1)  # JDK 8 (major 52)
    for item in cp:
        raw += item
    raw += struct.pack(">HHHHH", 0x0021, c_this, c_super, 0, 0)
    # 1 native method
    raw += struct.pack(">HHHHH", 1, 0x0101, u_nat_m, u_nat_d, 0)
    # SourceFile attribute
    raw += struct.pack(">HHIH", 1, u_src_attr, 2, u_src_val)

    parsed = inspect_java_class_bytes(bytes(raw), name="Encrypt.class")
    assert parsed["is_class"] is True
    assert parsed["java_version"] == "8"
    assert parsed["this_class"] == "com/demo/Encrypt"
    assert parsed["source_file"] == "Encrypt.java"
    assert parsed["has_native_methods"] is True
    assert any(s["api"] == "ProcessBuilder.start" for s in parsed["sinks"])
    # Authorization token must be redacted
    assert any("[REDACTED]" in s and "topsecret123" not in s for s in parsed["interesting_strings"])

    cls_file = tmp_path / "Encrypt.class"
    cls_file.write_bytes(bytes(raw))
    full = inspect_java_archive(cls_file)
    assert full["is_java"] is True
    assert full["format"] == "class"
    assert full["native_method_classes"] == ["com/demo/Encrypt"]


def test_inspect_spring_boot_jar_and_war_and_obfuscation_and_signing(tmp_path: Path) -> None:
    jar_path = tmp_path / "bench_service.jar"
    jar_path.write_bytes(build_java_spring_jar_fixture())
    res = inspect_java_archive(jar_path)

    assert res["is_java"] is True
    assert res["format"] == "spring_boot_jar"
    assert res["is_spring_boot"] is True
    assert res["is_java_agent"] is True
    assert res["start_class"] == "com.example.bench.AuthServiceApplication"
    assert res["spring_boot_version"] == "3.3.4"
    assert res["java_versions"] == ["21"]
    assert {"command_execution", "deserialization", "jndi_lookup", "crypto"} <= set(res["sink_categories"])
    dep_names = {d["name"] for d in res["notable_dependencies"]}
    assert {"fastjson", "spring-boot"} <= dep_names
    assert res["native_libs"] == ["BOOT-INF/lib/native/libvault_jni.so"]
    scopes = {u["scope"] for u in res["unknowns"]}
    assert {"java_decompilation", "java_embedded_jars", "java_dynamic_loading", "java_native_code"} <= scopes

    # Auto-detect without extension
    no_ext = tmp_path / "mystery_spring"
    no_ext.write_bytes(build_java_spring_jar_fixture())
    builtins = {p.name: p for p in get_builtin_adapters()}
    assert detect_adapter_for_file(no_ext, builtins) == builtins["java_jar"]

    # Signed + obfuscated WAR archive with folded MANIFEST.MF line
    war_buf = BytesIO()
    folded_mf = (
        b"Manifest-Version: 1.0\r\n"
        b"Implementation-Title: Obfuscated\r\n"
        b" WebApp\r\n\r\n"
    )
    with zipfile.ZipFile(war_buf, "w") as wz:
        wz.writestr("META-INF/MANIFEST.MF", folded_mf)
        wz.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n")
        wz.writestr("META-INF/CERT.RSA", b"pkcs7-stub")
        wz.writestr("WEB-INF/web.xml", b"<web-app/>")
        for short_cls in ("a", "b", "c", "d", "e"):
            wz.writestr(
                f"WEB-INF/classes/pkg/{short_cls}.class",
                _build_minimal_java_class(f"pkg/{short_cls}", major_version=55, include_main=False),
            )
    war_path = tmp_path / "signed_obf.war"
    war_path.write_bytes(war_buf.getvalue())
    war_res = inspect_java_archive(war_path)
    assert war_res["format"] == "war"
    assert war_res["signed"] is True
    assert war_res["manifest"]["Implementation-Title"] == "ObfuscatedWebApp"
    assert any("high_short_class_name_ratio" in m for m in war_res["obfuscation_indicators"])
    assert any(u["scope"] == "java_obfuscation" for u in war_res["unknowns"])


def test_mcp_inspect_java_archive_and_re_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import evidence_ledger
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools import native_formats

    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    monkeypatch.setattr(evidence_ledger, "EVIDENCE_DIR", tmp_path / "exports" / "evidence")

    sample = tmp_path / "samples" / "service.jar"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_bytes(build_java_spring_jar_fixture())

    out = native_formats.inspect_java_archive(str(sample))
    assert out["ok"] is True
    assert out["is_java"] is True
    assert out["format"] == "spring_boot_jar"
    assert out["is_spring_boot"] is True
    assert out["is_java_agent"] is True
    assert out["class_count"] == 1
    assert out["evidence_id"].startswith("ev_inspect_java_archive_")

    # Verify view slicing via evidence_id
    sliced = evidence_ledger.inspect_analysis_view(out["evidence_id"], facet="sinks")
    assert sliced["total_available"] >= 4

    # Verify autonomous RE loop integration
    loop_res = run_autonomous_re_loop(sample, workspace_root=tmp_path, repo_root=ROOT, case_slug="java-loop")
    assert loop_res["planned_adapters"] == ["java_jar"]
    assert loop_res["board"] == "general"
    assert any(s["category"] == "java_bytecode" for s in loop_res["signals"])
    assert any(s["category"] == "java_high_risk_sinks" for s in loop_res["signals"])
    assert any(h["id"] == "java-jar" and h["board"] == "general" for h in loop_res["kb_hits"])


def test_java_jar_adversarial_malformed_inputs(tmp_path: Path) -> None:
    # Truncated / unknown constant-pool tag / huge attribute length must never crash
    bad_samples = [
        b"",
        b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x05\x01\x00\x99",            # truncated utf8
        b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x05\xfe\x00\x01",            # unknown cp tag 0xFE
        b"\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\x01" + (b"\x00" * 16) + b"\x00\x01\x00\x00\xff\xff\xff\xff",
    ]
    for blob in bad_samples:
        res = inspect_java_class_bytes(blob, name="bad.class")
        assert isinstance(res, dict)

    # Corrupt ZIP starting with PK header raises ValueError cleanly
    corrupt_zip = tmp_path / "corrupt.jar"
    corrupt_zip.write_bytes(b"PK\x03\x04not-a-valid-zip")
    with pytest.raises(ValueError, match="invalid Java archive"):
        inspect_java_archive(corrupt_zip)

    # Plain non-Java ZIP returns is_java=False cleanly
    plain_zip = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain_zip, "w") as pz:
        pz.writestr("readme.txt", "just plain text")
    plain_res = inspect_java_archive(plain_zip)
    assert plain_res["is_java"] is False


def test_java_jar_prioritizes_manifest_main_class_beyond_parse_cap(tmp_path: Path) -> None:
    # Even when >400 alphabetically earlier classes exist, Manifest Main-Class (`zzz.app.Entry`) must be parsed first.
    jar_buf = BytesIO()
    dummy_cls = _build_minimal_java_class("aaa/noise/Stub", major_version=65, include_main=False)
    entry_cls = _build_minimal_java_class(
        "zzz/app/Entry",
        major_version=65,
        source_file="Entry.java",
        method_refs=[("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;")],
        include_main=True,
    )
    with zipfile.ZipFile(jar_buf, "w", compression=zipfile.ZIP_STORED) as jz:
        jz.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: zzz.app.Entry\r\n\r\n")
        for i in range(420):
            jz.writestr(f"aaa/noise/C{i:04d}.class", dummy_cls)
        jz.writestr("zzz/app/Entry.class", entry_cls)

    jar_path = tmp_path / "large_fat.jar"
    jar_path.write_bytes(jar_buf.getvalue())
    res = inspect_java_archive(jar_path)
    assert res["truncated"] is True
    assert res["class_count"] == 421
    assert res["classes_parsed"] == 400
    assert res["sample_classes"][0]["class_name"] == "zzz/app/Entry"
    assert "zzz/app/Entry" in res["main_classes"]
    assert "command_execution" in res["sink_categories"]


def test_blind_eval_friction_fixes_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    from reverselab_core.adapters import inspect_pe_bytes, inspect_rust_binary
    from reverselab_core.bench.fixtures import (
        build_apk_fixture,
        build_electron_asar_fixture,
        build_frida_hmac_trace_fixture,
        build_pe_dotnet_fixture,
        build_rust_binary_fixture,
    )
    from reverselab_core.cli import main as cli_main
    from reverselab_mcp import config as mcp_config
    from reverselab_mcp import paths as mcp_paths
    from reverselab_mcp.tools.unpack_intake import _solver as solver_mod

    # 1. Default auto case slug includes extension so same-stem APK & ASAR never collide
    apk_f = tmp_path / "bench_app.apk"
    asar_f = tmp_path / "bench_app.asar"
    apk_f.write_bytes(build_apk_fixture())
    asar_f.write_bytes(build_electron_asar_fixture())
    r_apk = run_autonomous_re_loop(apk_f, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    r_asar = run_autonomous_re_loop(asar_f, workspace_root=tmp_path, repo_root=ROOT, write_report=False)
    assert r_apk["case"] != r_asar["case"]
    assert r_apk["case"].endswith("-apk")
    assert r_asar["case"].endswith("-asar")

    # 2. Rust local_sources excludes Cargo registry & rustc stdlib inner src/ segments
    rust_f = tmp_path / "bench_rust.elf"
    rust_f.write_bytes(build_rust_binary_fixture())
    rust_res = inspect_rust_binary(rust_f)
    assert rust_res["local_sources"] == ["src/vault_decrypt.rs"]

    # 3. CLI `auto --include-findings --json` surfaces raw findings for layered adapters
    assert cli_main(["auto", str(rust_f), "--root", str(tmp_path), "--no-report", "--include-findings", "--json"]) == 0
    auto_out = __import__("json").loads(capsys.readouterr().out)
    by_adp = {r["adapter"]: r for r in auto_out["adapter_runs"]}
    assert by_adp["rust"]["findings"]["rustc_version"] == "1.84.0"

    # 4. PE x64 syscall stub detection covers realistic ntdll WoW64 check gap between mov eax and syscall
    pe_blob = bytearray(build_pe_dotnet_fixture())
    # Replace tight stub with realistic 8-byte KUSER_SHARED_DATA check gap before syscall
    idx = pe_blob.find(b"\x4c\x8b\xd1\xb8")
    assert idx != -1
    spaced_stub = b"\x4c\x8b\xd1\xb8\x18\x00\x00\x00\xf6\x04\x25\x08\x03\xfe\x7f\x01\x0f\x05"
    pe_blob[idx : idx + len(spaced_stub)] = spaced_stub
    assert inspect_pe_bytes(bytes(pe_blob), name="ntdll_stub.exe")["has_syscall_stub"] is True

    # 5. solve_crypto_from_evidence ranks algorithm_hint match ahead of noise MD5 distractor
    monkeypatch.setattr(mcp_config, "REVERSE_ROOT", tmp_path)
    monkeypatch.setattr(mcp_paths, "ALLOWED_ROOTS", [tmp_path])
    trace = tmp_path / "exports" / "android" / "frida_crypto_trace.jsonl"
    trace.parent.mkdir(parents=True, exist_ok=True)
    trace.write_text(build_frida_hmac_trace_fixture(), encoding="utf-8")
    solved = solver_mod.solve_crypto_from_evidence(str(trace), carve_matches=False)
    assert solved["match_count"] >= 2
    assert solved["matches"][0]["label"] == "hmac-sha256"


def test_real_host_javac_compiled_class_and_jar_if_available(tmp_path: Path) -> None:
    javac = shutil.which("javac")
    jar_bin = shutil.which("jar")
    if not javac or not jar_bin:
        pytest.skip("host javac/jar not installed")

    src = tmp_path / "ProbeApp.java"
    src.write_text(
        'import javax.crypto.Cipher;\n'
        'public class ProbeApp {\n'
        '  public static void main(String[] args) throws Exception {\n'
        '    String url = "https://probe.example.invalid/check";\n'
        '    if (args.length == 999) {\n'
        '      Runtime.getRuntime().exec(new String[]{"echo", url});\n'
        '      Cipher.getInstance("AES/GCM/NoPadding");\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    comp = subprocess.run(
        [javac, str(src)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if comp.returncode != 0:
        pytest.skip(f"javac failed on host: {comp.stderr}")

    cls_file = tmp_path / "ProbeApp.class"
    assert cls_file.is_file()
    cls_res = inspect_java_archive(cls_file)
    assert cls_res["is_java"] is True
    assert cls_res["format"] == "class"
    assert cls_res["main_class"] == "ProbeApp"
    assert {"command_execution", "crypto"} <= set(cls_res["sink_categories"])
    assert any("probe.example.invalid" in s for s in cls_res["interesting_strings"])

    jar_file = tmp_path / "probe.jar"
    pkg = subprocess.run(
        [jar_bin, "--create", "--file", str(jar_file), "--main-class", "ProbeApp", "-C", str(tmp_path), "ProbeApp.class"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if pkg.returncode == 0 and jar_file.is_file():
        jar_res = inspect_java_archive(jar_file)
        assert jar_res["is_java"] is True
        assert jar_res["format"] == "jar"
        assert jar_res["main_class"] == "ProbeApp"
        assert jar_res["class_count"] == 1
        assert {"command_execution", "crypto"} <= set(jar_res["sink_categories"])
