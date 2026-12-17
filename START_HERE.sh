#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

if [ -n "${PYTHON:-}" ]; then
  PYTHON_BIN=$PYTHON
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN=python3
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN=python
else
  echo "Missing requirement: Python 3.11+ was not found in PATH." >&2
  echo "Install Python 3.11+ and re-run ./START_HERE.sh." >&2
  exit 1
fi

echo "ReverseLab first-run helper"
echo "Workspace: $SCRIPT_DIR"
echo ""
echo "This helper checks the workspace, creates POSIX wrappers, and runs MCP + lab checks."
echo "It will not install large Android/Windows/CTF toolchains."

echo ""
echo "== 1. Check workspace and MCP =="
"$PYTHON_BIN" scripts/misc/first_run_check.py --write-report

echo ""
echo "== 2. Create core POSIX command wrappers =="
sh ./scripts/misc/bootstrap.sh

MCP_SMOKE_FAILED=0
echo ""
echo "== 3. Run real MCP smoke check =="
if command -v uv >/dev/null 2>&1; then
  if ! uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py --write-report; then
    MCP_SMOKE_FAILED=1
    echo "[WARN] MCP smoke check failed; see reports/misc/mcp-smoke-report.json for details." >&2
  fi
else
  echo "[WARN] uv not found; falling back to $PYTHON_BIN for MCP smoke check." >&2
  if ! "$PYTHON_BIN" scripts/misc/mcp_smoke_check.py --write-report; then
    MCP_SMOKE_FAILED=1
    echo "[WARN] MCP smoke check failed without uv. Install uv or run with the ReverseLabToolsMCP Python environment." >&2
  fi
fi

echo ""
echo "== 4. Run lightweight lab health check =="
"$PYTHON_BIN" scripts/misc/lab_healthcheck.py

echo ""
if [ "$MCP_SMOKE_FAILED" -ne 0 ]; then
  echo "[WARN] MCP smoke check did not pass — review $SCRIPT_DIR/reports/misc/mcp-smoke-report.json before relying on MCP tools." >&2
  echo ""
fi
echo "Next steps"
echo "现在可以用 Codex APP 打开这个文件夹，或在 Claude Code 中 cd 到这里。"
echo ""
echo "- 1-minute zero-dependency walkthrough: python scripts/misc/demo_walkthrough.py"
echo "- Optional engine check (IDA/Ghidra/.NET/PCAP/WASM): python scripts/misc/verify_engines.py"
echo "- Codex APP: open this folder directly: $SCRIPT_DIR"
echo "- Claude Code: cd into this folder before starting the session."
echo "- First-run report: $SCRIPT_DIR/reports/misc/first-run-report.json"
echo "- MCP smoke report: $SCRIPT_DIR/reports/misc/mcp-smoke-report.json"
echo "- Task guide: $SCRIPT_DIR/START.md"
echo "- Add POSIX wrappers to PATH for this shell:"
echo "  export PATH=\"$SCRIPT_DIR/tools/bin:$SCRIPT_DIR/tools/ctf-website/bin:\$PATH\""
