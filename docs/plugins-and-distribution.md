# Zero-Clone Distribution (`uvx` / PyPI) & Plugin Architecture

Open-ReverseLab v3.14 separates the zero-dependency `reverselab_core` runtime from heavy external reverse-engineering engines (IDA, Ghidra, Frida, MuMu) and exposes standard Python `importlib.metadata.entry_points` hooks so third-party adapters and opt-in MCP tools plug in cleanly without forking the repository.

## 1. Zero-Clone CLI Usage (`open-reverselab` / `uvx`)

Once published to PyPI (or installed directly from Git), users can run core workflows without cloning the entire repository:

```bash
# Run directly via uvx from Git (or PyPI once published)
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab plugins
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab auto sample.apk --case demo-auto
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect sample.apk --case demo-case --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect stage.sc --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect global-metadata.dat --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab inspect NTUSER.hiv --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab strings implant.exe --ioc obf_iocs.json --yara obf.yar --stix obf.stix.json --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab scan ./incident_dir --yara camp.yar --sigma camp.yml --stix camp.stix.json --report camp.md --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab diff v1.exe v2.exe --report diff.md --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab ioc sample.exe --obfuscated --yara rule.yar --verify-yara --sigma rule.yml --stix ioc.stix.json --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab yara rule.yar sample.exe --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab crypto frida_trace.jsonl --replay replay.py --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab carve crash.dmp --xor --zlib --out-dir carved/ --inspect --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab patch sample.exe --rva 0x2083 --hex 9090 --verify-orig 740A -o patched.exe --case demo-case
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab bench --ablation
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab case demo-case --create --report-html-out demo_case.html --report-sarif-out demo_case.sarif --json
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab profile --list
uvx --from git+https://github.com/winter-maple/open-reverselab open-reverselab kb "WASM WebAssembly" --board ctf-website

# Launch the MCP server with slim profiles (with mcp extra)
uvx --from "open-reverselab[mcp]" open-reverselab mcp --root /path/to/workspace --profile core
```

Available console scripts defined in [pyproject.toml](../pyproject.toml):
- `open-reverselab`
- `reverselab`

## 2. Writing a Format Adapter Plugin (`reverselab.adapters`)

Third-party Python packages can register custom binary/format analyzers (e.g. Mach-O, HarmonyOS HAP, Unity IL2CPP, proprietary firmware) under the `reverselab.adapters` entry-point group.

**In your plugin package's `pyproject.toml`**:

```toml
[project.entry-points."reverselab.adapters"]
my_firmware = "my_re_plugin:get_adapter"
```

**In `my_re_plugin.py`**:

```python
from pathlib import Path
from reverselab_core.plugins import AdapterPlugin

def inspect_my_firmware(path: Path) -> dict:
    raw = path.read_bytes()
    return {"magic": raw[:4].hex(), "size": len(raw)}

def get_adapter() -> AdapterPlugin:
    return AdapterPlugin(
        name="my_firmware",
        formats=(".fwimg",),
        inspect_fn=inspect_my_firmware,
        description="Custom firmware header analyzer",
        version="0.1.0",
        priority=80,
    )
```

Discovery is fault-isolated: broken third-party packages are reported in `discover_adapter_plugins()["errors"]` and never crash built-in adapters (`apk`, `elf`, `pe`, `macho`, `rust`, `firmware`, `python_bundle`, `electron`, `go`, `wasm`, `pcap`, `java_jar`, `maldoc`, `script_stager`, `minidump`, `il2cpp`, `win_dfir`, `shellcode`). The wheel also bundles synchronized `kb-index.json` routing indices under `reverselab_core/_bundled_kb/` and packages `reverselab_mcp` so `open-reverselab auto`, `bench`, and `mcp --list-profiles` work without cloning the repository.

## 3. Writing an Opt-In MCP Tool Plugin (`reverselab.mcp_tools`)

To prevent ambient packages in a Python environment from silently injecting executable MCP tools into an AI agent session, `reverselab.mcp_tools` plugins are **disabled by default** and load only when the user explicitly opts in via `--enable-plugins` or `REVERSELAB_ENABLE_PLUGINS=1`.

```toml
[project.entry-points."reverselab.mcp_tools"]
my_tools = "my_re_plugin:register_mcp_tools"
```

```python
def register_mcp_tools(server, safe_call) -> None:
    @server.tool(name="my_custom_probe")
    def my_custom_probe(path: str) -> dict:
        return safe_call(_impl, path)
```

## 4. Interactive MCP Tool Graph (VitePress Site)

Run `python scripts/misc/gen_vitepress_sidebar.py` (or `python scripts/misc/sync_generated_docs.py --fix`) to generate `site/.vitepress/mcp-tool-graph.json` alongside `mcp-server-tools.json`. The VitePress MCP Directory page ([McpToolsPage.vue](../site/.vitepress/theme/McpToolsPage.vue) + [McpToolGraph.vue](../site/.vitepress/theme/McpToolGraph.vue)) renders a live, profile-pruned 4-stage artifact-edge DAG with node inspector, keyboard directory, and accessible edge contract table.

## 5. Automated PyPI Trusted Publishing (OIDC)

[.github/workflows/publish-pypi.yml](../.github/workflows/publish-pypi.yml) publishes signed wheels and sdists directly via `uv publish --trusted-publishing always` with zero long-lived PyPI API tokens:

1. Register a PyPI Trusted Publisher for `winter-maple/open-reverselab`, workflow `publish-pypi.yml`, environment `pypi` (and optionally `testpypi` on TestPyPI).
2. Enable automatic publishing on GitHub Releases by setting repository variable `ENABLE_PYPI_PUBLISH=true`, or trigger the workflow manually via `workflow_dispatch`.
