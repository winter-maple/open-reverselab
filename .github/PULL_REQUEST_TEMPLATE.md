## Summary

<!-- Briefly describe what changed and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / MCP tool / format adapter
- [ ] Knowledge base (`kb/`) or documentation update
- [ ] Refactor / architecture / CI & governance

## Verification

Run the applicable local checks before submitting:

- [ ] `python scripts/misc/public_release_check.py` (PASS)
- [ ] `ruff check .`
- [ ] `python -m pytest -rs`
- [ ] `python scripts/misc/check_doc_counts.py` & `python scripts/misc/kb_doc_audit.py` (if touching docs/KB/MCP)
- [ ] `cd tools/skills/mcp/ReverseLabToolsMCP && uv run --locked pyrefly check` (if touching `reverselab_core` or `ReverseLabToolsMCP`, honoring `pyrefly.toml`)
- [ ] `cd tools/skills/mcp/ExaPoolMCP && uv run --locked pyrefly check` (if touching `ExaPoolMCP`)

## Public Release Boundary Checklist

Per [PUBLICATION.md](../PUBLICATION.md) and [CONTRIBUTING.md](CONTRIBUTING.md):

- [ ] No private samples, case folders, logs, credentials, real target URLs, or personal local machine paths.
- [ ] Commit email uses a GitHub noreply address.
- [ ] Added or updated unit tests for behavioral changes.
