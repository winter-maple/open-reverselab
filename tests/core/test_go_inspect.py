import shutil
import subprocess
import pytest
from conftest import go_command, load_script_module

go_inspect = load_script_module("scripts/general/go_inspect.py", "go_inspect_test")
inspect_go_binary = go_inspect.inspect_go_binary
parse_module_text = go_inspect.parse_module_text
read_uleb128 = go_inspect.read_uleb128


def test_read_uleb128():
    data = bytes([0x05, 0x80, 0x01])  # 5 and 128
    val1, n1 = read_uleb128(data, 0)
    assert val1 == 5
    assert n1 == 1

    val2, n2 = read_uleb128(data, 1)
    assert val2 == 128
    assert n2 == 2


def test_parse_module_text():
    text = (
        "path\tgithub.com/example/my-tool\n"
        "mod\tgithub.com/example/my-tool\tv1.0.0\thash123\n"
        "dep\tgithub.com/gin-gonic/gin\tv1.9.1\thash456\n"
        "build\tGOOS=windows\n"
        "build\tGOARCH=amd64\n"
    )
    parsed = parse_module_text(text)
    assert parsed["module_path"] == "github.com/example/my-tool"
    assert len(parsed["dependencies"]) == 1
    assert parsed["dependencies"][0]["path"] == "github.com/gin-gonic/gin"
    assert parsed["build_settings"]["GOOS"] == "windows"
    assert parsed["build_settings"]["GOARCH"] == "amd64"


def test_non_go_binary(tmp_path):
    dummy = tmp_path / "dummy.exe"
    dummy.write_bytes(b"MZ\x90\x00" + b"\x00" * 500)
    res = inspect_go_binary(str(dummy))
    assert res["is_go"] is False
    assert res["format"] == "pe"


def test_go_inspect_rejects_directory_and_oversized(tmp_path):
    dir_res = inspect_go_binary(str(tmp_path))
    assert dir_res["is_go"] is False
    assert "Not a regular file" in dir_res["error"]

    big = tmp_path / "big.bin"
    big.write_bytes(b"\x00" * 64)
    cap_res = inspect_go_binary(str(big), max_file_bytes=32)
    assert cap_res["is_go"] is False
    assert "exceeds limit" in cap_res["error"]


def test_go_inspect_pe_uses_e_lfanew_over_decoy(tmp_path):
    # Place a decoy PE\x00\x00 (x86) in the DOS stub, and real PE\x00\x00 (arm64) at e_lfanew=0x500
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x500).to_bytes(4, "little")
    buf[0x80:0x86] = b"PE\x00\x00" + (0x14C).to_bytes(2, "little")
    buf[0x500:0x506] = b"PE\x00\x00" + (0xAA64).to_bytes(2, "little")
    pe_file = tmp_path / "arm64.exe"
    pe_file.write_bytes(bytes(buf))

    res = inspect_go_binary(str(pe_file))
    assert res["format"] == "pe"
    assert res["architecture"] == "arm64"


@pytest.mark.parametrize(
    ("ei_class", "e_machine", "expected_arch"),
    [
        (2, 183, "arm64"),
        (2, 62, "x64"),
        (1, 3, "x86"),
        (1, 40, "arm"),
    ],
)
def test_go_inspect_elf_e_machine(tmp_path, ei_class, e_machine, expected_arch):
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = ei_class
    hdr[5] = 1  # little-endian
    hdr[18:20] = e_machine.to_bytes(2, "little")
    elf_file = tmp_path / f"sample_{expected_arch}.elf"
    elf_file.write_bytes(bytes(hdr))

    res = inspect_go_binary(str(elf_file))
    assert res["format"] == "elf"
    assert res["architecture"] == expected_arch


@pytest.mark.skipif(shutil.which("go") is None, reason="Go compiler not installed")
def test_live_go_compilation_and_triage(tmp_path):
    src = tmp_path / "main.go"
    src.write_text("""package main
import "fmt"
func CustomBackdoorCheck() { fmt.Println("active") }
func main() { CustomBackdoorCheck() }
""")
    exe = tmp_path / "target.exe"
    subprocess.run(go_command("build", "-o", str(exe), str(src)), check=True, cwd=str(tmp_path))

    res = inspect_go_binary(str(exe))
    assert res["is_go"] is True
    assert res["compiler_version"] is not None
    assert "go1." in res["compiler_version"]
    assert res["architecture"] in ("x64", "x86", "arm64")
    assert res["function_statistics"]["total_extracted"] > 0
    assert any("CustomBackdoorCheck" in f for f in res["user_functions"])


def test_go_decoy_buildinfo_strict_pclntab_pad_wasm_format_and_stdlib_filter(tmp_path):
    import struct

    buildinfo_magic = go_inspect.BUILDINFO_MAGIC
    # 1. Decoy buildinfo headers (bad ptr_size + bogus inline payload) followed by valid inline header
    decoy_bad_ptr = buildinfo_magic + bytes([0x20, 0x02]) + b"\x00" * 16
    decoy_bad_inline = (
        buildinfo_magic
        + bytes([8, 2])
        + b"\x00" * 16
        + bytes([4])
        + b"junk"
        + bytes([0])
    )
    ver = b"go1.27.4"
    mod = b"path\texample.com/real\n"
    real_inline = (
        buildinfo_magic
        + bytes([8, 2])
        + b"\x00" * 16
        + bytes([len(ver)])
        + ver
        + bytes([len(mod)])
        + mod
    )
    # 2. WASM container with inline buildinfo
    wasm_path = tmp_path / "app.wasm"
    wasm_path.write_bytes(b"\x00asm\x01\x00\x00\x00" + decoy_bad_ptr + decoy_bad_inline + real_inline)
    res = inspect_go_binary(str(wasm_path))
    assert res["is_go"] is True
    assert res["format"] == "wasm"
    assert res["architecture"] == "wasm32"
    assert res["compiler_version"] == "go1.27.4"
    assert res["module_path"] == "example.com/real"

    # 3. pclntab candidate with non-zero pad bytes must be rejected
    fake_pclntab = bytearray(256)
    struct.pack_into("<IHBB", fake_pclntab, 0, 0xFFFFFFF1, 1, 1, 8)  # pad=1 (invalid)
    struct.pack_into("<QQQQQQQQ", fake_pclntab, 8, 1, 1, 0, 72, 128, 160, 192, 224)
    fake_pclntab[72:88] = b"main.fakeFunc\x00\x00\x00"
    names, meta = go_inspect.parse_pclntab_functions(bytes(fake_pclntab))
    assert names == []
    assert meta is None

    # 4. Runtime/stdlib filter removes asm helpers, math/*, runtime/*, _.*, crypto/fips140*
    user_funcs, runtime_funcs = go_inspect.classify_functions(
        [
            "countbody",
            "indexbytebody",
            "math/bits.TrailingZeros",
            "runtime/trace.runtime_traceClockUnitsPerSecond",
            "runtime/debug.modinfo",
            "_.goready.func1",
            "crypto/fips140.setBypass",
            "crypto/aes.NewCipher",
            "main.DecryptConfig",
        ]
    )
    assert user_funcs == ["crypto/aes.NewCipher", "main.DecryptConfig"]
    assert set(runtime_funcs) == {
        "countbody",
        "indexbytebody",
        "math/bits.TrailingZeros",
        "runtime/trace.runtime_traceClockUnitsPerSecond",
        "runtime/debug.modinfo",
        "_.goready.func1",
        "crypto/fips140.setBypass",
    }
