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
