"""Shared YAML frontmatter splitter and parser for ReverseLab KB & site markdown.

Handles UTF-8 BOM, CRLF/CR line endings, and line-anchored closing ``^---\\s*$``
delimiters so ``---`` inside YAML values never truncates the frontmatter block.
Uses PyYAML when installed and falls back to a lightweight pure-Python parser
so scripts keep working in zero-dependency host Python environments.
"""

from __future__ import annotations

import json
import re
from typing import Any

_OPEN_RE = re.compile(r"^\s*---[ \t]*(?:\n|$)")
_CLOSE_RE = re.compile(r"^---[ \t]*$", re.MULTILINE)
_BLOCK_SCALAR_RE = re.compile(r"^[>|][+-]?$")
_KEY_LINE_RE = re.compile(r"^([A-Za-z0-9_-]+):[ \t]*(.*)$")


def normalize_markdown_text(text: str) -> str:
    """Strip leading UTF-8 BOM and normalize line endings to LF."""
    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def starts_with_frontmatter(text: str) -> bool:
    """Return True when the document begins with an opening ``---`` fence."""
    normalized = normalize_markdown_text(text)
    return _OPEN_RE.match(normalized) is not None


def split_frontmatter(text: str) -> tuple[str | None, str]:
    """Split a markdown document into ``(raw_frontmatter, body)``.

    Returns ``(None, normalized_text)`` when the document has no valid
    frontmatter block (either missing an opening fence or missing a
    line-anchored closing ``^---\\s*$`` fence).
    """
    normalized = normalize_markdown_text(text)
    open_match = _OPEN_RE.match(normalized)
    if open_match is None:
        return None, normalized

    rest = normalized[open_match.end() :]
    close_match = _CLOSE_RE.search(rest)
    if close_match is None:
        return None, normalized

    fm_raw = rest[: close_match.start()]
    body = rest[close_match.end() :]
    if body.startswith("\n"):
        body = body[1:]
    return fm_raw, body


def strip_frontmatter(text: str) -> str:
    """Remove frontmatter if present and return the body with leading whitespace stripped."""
    fm_raw, body = split_frontmatter(text)
    if fm_raw is None:
        return body
    return body.lstrip()


def has_frontmatter(text: str) -> bool:
    """Return True iff the document contains a complete frontmatter block."""
    return split_frontmatter(text)[0] is not None


def _unquote_scalar(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        quote = val[0]
        inner = val[1:-1]
        if quote == '"':
            try:
                decoded = json.loads(val)
                if isinstance(decoded, str):
                    return decoded
            except json.JSONDecodeError:
                pass
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner.replace("''", "'")
    return val


def _parse_inline_list(raw: str) -> list[str]:
    text = raw.strip()
    if text == "[]":
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [str(item) for item in parsed if item is not None]
    except json.JSONDecodeError:
        pass

    inner = text[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            buf.append(ch)
            escaped = True
            continue
        if in_quote is not None:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == ",":
            token = "".join(buf).strip()
            if token:
                items.append(_unquote_scalar(token))
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(_unquote_scalar(tail))
    return items


def _parse_yaml_fallback(fm_raw: str) -> dict[str, Any]:
    """Zero-dependency fallback parser for simple YAML frontmatter."""
    data: dict[str, Any] = {}
    lines = fm_raw.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        m = _KEY_LINE_RE.match(line)
        if not m:
            idx += 1
            continue
        key, raw_val = m.group(1), m.group(2).strip()
        if _BLOCK_SCALAR_RE.match(raw_val):
            collected: list[str] = []
            idx += 1
            while idx < len(lines):
                cont = lines[idx]
                if not cont.strip():
                    idx += 1
                    continue
                if cont[0] not in (" ", "\t"):
                    break
                collected.append(cont.strip())
                idx += 1
            sep = "\n" if raw_val.startswith("|") else " "
            data[key] = sep.join(collected)
            continue

        if raw_val.startswith("[") and raw_val.endswith("]"):
            data[key] = _parse_inline_list(raw_val)
            idx += 1
            continue

        if raw_val == "":
            # Possibly a YAML block list under this key.
            items: list[str] = []
            next_idx = idx + 1
            while next_idx < len(lines):
                cont = lines[next_idx]
                if not cont.strip():
                    next_idx += 1
                    continue
                if cont[0] not in (" ", "\t"):
                    break
                item_m = re.match(r"^\s*-\s+(.*)$", cont)
                if item_m:
                    items.append(_unquote_scalar(item_m.group(1)))
                next_idx += 1
            if items:
                data[key] = items
                idx = next_idx
            else:
                data[key] = ""
                idx += 1
            continue

        data[key] = _unquote_scalar(raw_val)
        idx += 1
    return data


def parse_frontmatter(text: str) -> dict[str, Any]:
    """Parse YAML frontmatter from ``text`` into a dictionary.

    Returns ``{}`` when frontmatter is missing, malformed, or not a mapping.
    """
    fm_raw, _ = split_frontmatter(text)
    if fm_raw is None:
        return {}
    if not fm_raw.strip():
        return {}
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _parse_yaml_fallback(fm_raw)

    try:
        loaded = yaml.safe_load(fm_raw)
    except Exception:
        return {}
    return loaded if isinstance(loaded, dict) else {}
