#!/usr/bin/env python3
"""Synchronize YAML frontmatter `signals` from KB markdown files into `kb-index.json`."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reverselab_core.boards import KB_BOARDS  # noqa: E402

BOARDS = KB_BOARDS

# Core Chinese domain aliases so `AGENTS.md` canonical Chinese queries hit across boards.
EXTRA_BOARD_SIGNALS: dict[tuple[str, str], list[str]] = {
    ("apk-reverse", "packer"): ["加固", "壳", "脱壳", "混淆"],
    ("apk-reverse", "03-vmp-dex2c-detection"): ["加固", "壳", "虚拟化"],
    ("apk-reverse", "04-vmp-dump-trace-recovery"): ["脱壳", "壳"],
    ("apk-reverse", "05-vmp-anti-debug-bypass"): ["反调试"],
    ("apk-reverse", "network"): ["网络协议", "协议", "抓包"],
    ("pe-reverse", "crypto-unpack"): ["壳", "加壳", "脱壳", "加密"],
    ("pe-reverse", "dynamic-analysis"): ["反调试", "注入"],
    ("general", "crypto"): ["加密", "加密算法", "密码学", "解密"],
    ("general", "prng"): ["随机数", "伪随机"],
    ("general", "protocol"): ["协议", "协议格式", "网络协议"],
    ("general", "cheating"): ["游戏作弊", "外挂", "反作弊"],
    ("general", "04-anti-cheat-bypass"): ["反作弊", "反作弊绕过"],
    ("general", "06-anti-cheat-detection-mechanisms"): ["反作弊", "反作弊检测"],
    ("general", "firmware"): ["固件", "固件逆向"],
    ("general", "hardware"): ["硬件", "硬件安全"],
    ("general", "radio"): ["无线电", "射频"],
}


def _extract_frontmatter_signals(md_path: Path) -> list[str]:
    text = md_path.read_text(encoding="utf-8", errors="replace").lstrip()
    if not text.startswith("---"):
        return []
    end = text.find("---", 3)
    if end == -1:
        return []
    fm = text[3:end]
    try:
        import yaml

        data = yaml.safe_load(fm)
        if isinstance(data, dict):
            raw = data.get("signals")
            if isinstance(raw, list):
                return [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
            return []
    except Exception:
        pass
    lines = fm.splitlines()
    signals: list[str] = []
    in_signals = False
    for line in lines:
        if re.match(r"^signals:\s*\[", line):
            inline = re.findall(r"""['"]([^'"]+)['"]""", line)
            signals.extend(s.strip() for s in inline if s.strip())
            in_signals = False
            continue
        if re.match(r"^signals:\s*$", line):
            in_signals = True
            continue
        if in_signals:
            m = re.match(r"^\s*-\s*(.+?)\s*$", line)
            if m:
                val = m.group(1).strip().strip("'\"")
                if val:
                    signals.append(val)
            elif re.match(r"^[A-Za-z0-9_-]+:", line):
                in_signals = False
    return signals


def sync_board(board: str, check: bool = False) -> int:
    tech_dir = ROOT / "kb" / board / "techniques"
    index_path = tech_dir / "kb-index.json"
    if not index_path.is_file():
        return 0
    raw = index_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    added_total = 0

    for entry in data.get("entries", []):
        if not isinstance(entry, dict):
            continue
        existing_raw = list(entry.get("signals") or [])
        existing: list[str] = []
        lower_seen: set[str] = set()
        for s in existing_raw:
            if not isinstance(s, str):
                continue
            norm = s.strip()
            if norm and norm.lower() not in lower_seen:
                existing.append(norm)
                lower_seen.add(norm.lower())
            elif norm:
                added_total += 1  # flag duplicate case-variant signals in --check too

        candidates: list[str] = list(EXTRA_BOARD_SIGNALS.get((board, str(entry.get("id", ""))), []))
        for rel in entry.get("files") or []:
            if not isinstance(rel, str):
                continue
            md_path = tech_dir / rel
            if md_path.is_file():
                candidates.extend(_extract_frontmatter_signals(md_path))

        for cand in candidates:
            norm = cand.strip()
            if norm and norm.lower() not in lower_seen:
                existing.append(norm)
                lower_seen.add(norm.lower())
                added_total += 1
        entry["signals"] = existing

    if added_total and not check:
        index_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return added_total


def _configure_stdio() -> None:
    """Force UTF-8 on pipes so CJK/dash output survives agent and CI capture."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main() -> int:
    _configure_stdio()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="exit 1 if any kb-index.json is missing frontmatter signals")
    args = ap.parse_args()

    total = 0
    for board in BOARDS:
        added = sync_board(board, check=args.check)
        if added:
            print(f"{board}: {'missing' if args.check else 'added'} {added} signal(s)")
        total += added

    if args.check and total > 0:
        return 1
    if total == 0:
        print("OK — all kb-index.json files include frontmatter signals")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
