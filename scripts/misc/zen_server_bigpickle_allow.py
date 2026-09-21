"""Allowlist big-pickle in zen-server model discovery. Idempotent, CRLF-safe.

1) discovery filter: add big-pickle to the free/zen allowlist
2) DEFAULT_FREE_MODELS: add big-pickle entry
3) pricing table: add big-pickle at $0
"""
import sys

p = '/opt/zen-proxy/app/server.py'
src = open(p, newline='').read()
orig = src

# 1) discovery filter
old_f = 'if "free" in m_id.lower() or "zen" in m_id.lower():'
new_f = 'if "free" in m_id.lower() or "zen" in m_id.lower() or m_id == "big-pickle":'
assert src.count(old_f) == 1, f'filter count={src.count(old_f)}'
src = src.replace(old_f, new_f)

# 2) DEFAULT_FREE_MODELS entry (anchor on nemotron-3-ultra-free line)
anchor = '    {"id": "nemotron-3-ultra-free", "name": "Nemotron 3 Ultra Free"},'
assert src.count(anchor) == 1, f'default anchor count={src.count(anchor)}'
src = src.replace(anchor, anchor + '\r\n    {"id": "big-pickle", "name": "Big Pickle"},')
assert src.count('"big-pickle", "name": "Big Pickle"') == 1

# 3) pricing entry (anchor on laguna line)
anchor_p = '    "laguna-s-2.1-free": {"input_per_1m": 0.20, "output_per_1m": 0.70},'
if '    "big-pickle": {' not in src:
    assert src.count(anchor_p) == 1, f'pricing anchor count={src.count(anchor_p)}'
    src = src.replace(anchor_p, anchor_p + '\r\n    "big-pickle": {"input_per_1m": 0.0, "output_per_1m": 0.0},')

open(p, 'w', newline='').write(src)
print('patched OK' if src != orig else 'already patched')