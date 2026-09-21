"""Patch zen-server 429 retry: drop dead WARP hardcode, respect retry-after, mark egress dead.

Idempotent: safe to run twice. Handles CRLF files.
"""
import sys

p = sys.argv[1] if len(sys.argv) > 1 else '/opt/zen-proxy/app/server.py'
lines = open(p, newline='').read().splitlines(keepends=True)
out = []
i = 0
n_retry = n_mark = 0
while i < len(lines):
    line = lines[i]
    s = line.strip()
    if s.startswith('forced_proxy = WARP_SOCKS'):
        log_line = lines[i + 1] if i + 1 < len(lines) else ''
        m = log_line.rstrip().rsplit('", ', 1)
        var = m[1].rstrip(')') if len(m) == 2 else 'current_model'
        indent = line[: len(line) - len(line.lstrip())]
        out.append(f'{indent}forced_proxy = None\r\n')
        out.append(f'{indent}try:\r\n')
        out.append(f'{indent}    raf = float(response.headers.get("retry-after", "0"))\r\n')
        out.append(f'{indent}except (TypeError, ValueError):\r\n')
        out.append(f'{indent}    raf = 0.0\r\n')
        out.append(f'{indent}if raf > 0:\r\n')
        out.append(f'{indent}    await asyncio.sleep(min(raf, 5.0))\r\n')
        out.append(f'{indent}log.info("429 for \'%s\': egress rotated, retrying via fresh outbound.", {var})\r\n')
        n_retry += 1
        i += 2
        continue
    if s.startswith('prom_requests_rate_limited.labels('):
        out.append(line)
        indent = line[: len(line) - len(line.lstrip())]
        out.append(f'{indent}mark_proxy_dead(proxies)\r\n')
        n_mark += 1
        i += 1
        continue
    if s.startswith('WARP_SOCKS ='):
        i += 1
        continue
    out.append(line)
    i += 1
open(p, 'w', newline='').write(''.join(out))
print(f'patched: retry_blocks={n_retry} marks={n_mark}')
