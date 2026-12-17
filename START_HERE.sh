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

echo ""
echo "== 3. Run real MCP smoke check =="
if command -v uv >/dev/null 2>&1; then
  uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py --write-report || {
    echo "MCP smoke check reported warnings or failures; see reports/misc/mcp-smoke-report.json for details." >&2
  }
else
  echo "uv not found; falling back to $PYTHON_BIN for MCP smoke check."
  "$PYTHON_BIN" scripts/misc/mcp_smoke_check.py --write-report || {
    echo "MCP smoke check failed without uv. Install uv or run with the ReverseLabToolsMCP Python environment." >&2
  }
fi

echo ""
echo "== 4. Run lightweight lab health check =="
"$PYTHON_BIN" scripts/misc/lab_healthcheck.py

echo ""
echo "Next steps"
echo "现在可以用 Codex APP 打开这个文件夹，或在 Claude Code 中 cd 到这里。"
echo ""
echo "- Codex APP: open this folder directly: $SCRIPT_DIR"
echo "- Claude Code: cd into this folder before starting the session."
echo "- First-run report: $SCRIPT_DIR/reports/misc/first-run-report.json"
echo "- MCP smoke report: $SCRIPT_DIR/reports/misc/mcp-smoke-report.json"
echo "- Task guide: $SCRIPT_DIR/START.md"
echo "- Add POSIX wrappers to PATH for this shell:"
echo "  export PATH=\"$SCRIPT_DIR/tools/bin:$SCRIPT_DIR/tools/ctf-website/bin:\$PATH\""
