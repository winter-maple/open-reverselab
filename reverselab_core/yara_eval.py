"""Zero-dependency offline YARA-lite parser, syntax validator, and rule matcher/self-verifier.

Enables the full offline detection loop (`extract IOC -> synthesize YARA -> self-verify on sample`)
without requiring native `libyara` / `yara-python` wheels:
  - Parses standard multi-rule `.yar` files (`import`, `meta:`, `strings:`, `condition:`)
  - Supports text strings (`ascii`, `wide`, `nocase`, `fullword`, `xor`), hex byte patterns
    with wildcards (`??`, `?A`, `A?`) and bounded jumps (`[N]`, `[min-max]`), and bounded regexes
  - Recursive-descent condition evaluator (zero `eval()`): `and`/`or`/`not`, comparisons,
    `filesize`, `uint8/16/32`, `uint16be/32be`, `$s`, `#s`, `@s`, `!s`, `$s at <off>`,
    `$s in (<lo>..<hi>)`, `all/any/none/<N> of them / ($prefix*) / ($a, $b)`
  - Built-in `pe` module backed by `reverselab_core.adapters.pe.inspect_pe_bytes()`
    (`pe.imports(dll, func)`, `pe.imports(dll)`, `pe.imphash()`, `pe.number_of_sections`,
    `pe.is_dll()`, `pe.is_64bit()`)
  - Single-file or junction-safe recursive directory scanning via `reverselab_core.winlinks`
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path
from typing import Any

from .adapters.pe import inspect_pe_bytes
from .winlinks import is_link_or_junction, is_reparse_point

YARA_EVAL_SCHEMA = "reverselab-yara-eval-v1"

_MAX_RULE_BYTES = 1 * 1024 * 1024
_MAX_TARGET_BYTES = 32 * 1024 * 1024
_MAX_MATCHES_PER_STRING = 64
_MAX_HEX_JUMP = 4096
_MAX_REGEX_LEN = 512
_MAX_EXPR_DEPTH = 64
_MAX_SCAN_FILES = 500
_MAX_SCAN_DEPTH = 8
_SUPPORTED_MODULES = frozenset({"pe"})
_DEFAULT_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules"})


def _strip_comments(text: str) -> str:
    """Strip YARA `//` line comments and `/* ... */` block comments while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_regex = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if i + 1 >= n:
                raise ValueError("unterminated block comment in YARA rule")
            i += 2
            continue
        if ch == "/" and out and "".join(out[-8:]).rstrip().endswith("="):
            in_regex = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _unescape_yara_string(raw: str) -> bytes:
    """Decode a YARA double-quoted string body into raw bytes."""
    buf = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                buf.append(0x0A)
                i += 2
            elif nxt == "r":
                buf.append(0x0D)
                i += 2
            elif nxt == "t":
                buf.append(0x09)
                i += 2
            elif nxt == "\\":
                buf.append(0x5C)
                i += 2
            elif nxt == '"':
                buf.append(0x22)
                i += 2
            elif nxt == "x" and i + 3 < n:
                hx = raw[i + 2 : i + 4]
                try:
                    buf.append(int(hx, 16))
                except ValueError as exc:
                    raise ValueError(f"invalid hex escape \\x{hx} in YARA string") from exc
                i += 4
            else:
                buf.extend(nxt.encode("utf-8"))
                i += 2
        else:
            buf.extend(ch.encode("utf-8"))
            i += 1
    return bytes(buf)


def _compile_hex_pattern(body: str) -> re.Pattern[bytes]:
    """Compile a YARA hex byte pattern `{ 4D 5A ?? ?C [1-4] 50 45 }` into a bounded bytes regex."""
    tokens = re.findall(r"\[[^\]]*\]|[0-9A-Fa-f?]{2}|\S", body)
    if not tokens:
        raise ValueError("empty YARA hex string pattern")
    parts: list[bytes] = []
    for tok in tokens:
        if tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1].strip()
            if "-" in inner:
                lo_s, hi_s = inner.split("-", 1)
                lo = int(lo_s.strip()) if lo_s.strip() else 0
                hi = int(hi_s.strip()) if hi_s.strip() else _MAX_HEX_JUMP
                if lo < 0 or hi < lo or hi > _MAX_HEX_JUMP:
                    raise ValueError(f"YARA hex jump out of bounds (0..{_MAX_HEX_JUMP}): {tok}")
                parts.append(f".{{{lo},{hi}}}".encode("ascii"))
            else:
                cnt = int(inner)
                if cnt < 0 or cnt > _MAX_HEX_JUMP:
                    raise ValueError(f"YARA hex jump out of bounds (0..{_MAX_HEX_JUMP}): {tok}")
                parts.append(f".{{{cnt}}}".encode("ascii"))
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF?" for c in tok):
            if tok == "??":
                parts.append(b".")
            elif "?" not in tok:
                parts.append(re.escape(bytes([int(tok, 16)])))
            else:
                # Nibble wildcard (?A or A?)
                hi_n, lo_n = tok[0], tok[1]
                allowed: list[int] = []
                for b in range(256):
                    if hi_n != "?" and ((b >> 4) != int(hi_n, 16)):
                        continue
                    if lo_n != "?" and ((b & 0xF) != int(lo_n, 16)):
                        continue
                    allowed.append(b)
                cls = b"[" + b"".join(re.escape(bytes([x])) for x in allowed) + b"]"
                parts.append(cls)
        else:
            raise ValueError(f"unsupported token in YARA hex string: {tok!r}")
    return re.compile(b"".join(parts), re.DOTALL)


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    in_str = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced '{' in YARA rule")


def _split_rule_sections(body: str) -> dict[str, str]:
    """Split a rule body into `meta`, `strings`, and `condition` sections outside string literals."""
    sections: dict[str, str] = {}
    markers: list[tuple[int, int, str]] = []
    # Match section labels at line start (or after whitespace) outside quotes
    in_str = False
    brace_depth = 0
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            i += 1
            continue
        if ch == "}":
            brace_depth = max(0, brace_depth - 1)
            i += 1
            continue
        if brace_depth == 0:
            for kw in ("meta", "strings", "condition"):
                klen = len(kw)
                if (
                    body.startswith(kw, i)
                    and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] == "_"))
                ):
                    j = i + klen
                    while j < n and body[j] in " \t":
                        j += 1
                    if j < n and body[j] == ":":
                        markers.append((i, j + 1, kw))
                        i = j + 1
                        break
            else:
                i += 1
            continue
        i += 1

    for idx, (_start, content_start, kw) in enumerate(markers):
        end = markers[idx + 1][0] if idx + 1 < len(markers) else n
        sections[kw] = body[content_start:end].strip()
    return sections


def _parse_meta_section(meta_text: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for line in meta_text.splitlines():
        s = line.strip()
        if not s or "=" not in s:
            continue
        key, val = s.split("=", 1)
        k = key.strip()
        v = val.strip()
        if not k:
            continue
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            meta[k] = _unescape_yara_string(v[1:-1]).decode("utf-8", errors="replace")
        elif v.lower() in {"true", "false"}:
            meta[k] = v.lower() == "true"
        else:
            try:
                meta[k] = int(v, 0)
            except ValueError:
                meta[k] = v
    return meta


def _parse_strings_section(strings_text: str) -> list[dict[str, Any]]:
    """Parse `$id = "..." [modifiers]` / `$id = { hex }` / `$id = /regex/[is]` entries."""
    entries: list[dict[str, Any]] = []
    i = 0
    n = len(strings_text)
    while i < n:
        while i < n and strings_text[i].isspace():
            i += 1
        if i >= n:
            break
        if strings_text[i] != "$":
            raise ValueError(f"expected '$' string identifier near: {strings_text[i : i + 32]!r}")
        m_id = re.match(r"\$[A-Za-z0-9_]*", strings_text[i:])
        if not m_id:
            raise ValueError(f"invalid string identifier near: {strings_text[i : i + 32]!r}")
        sid = m_id.group(0)
        i += len(sid)
        while i < n and strings_text[i].isspace():
            i += 1
        if i >= n or strings_text[i] != "=":
            raise ValueError(f"expected '=' after {sid}")
        i += 1
        while i < n and strings_text[i].isspace():
            i += 1
        if i >= n:
            raise ValueError(f"missing pattern for {sid}")

        kind = ""
        raw_val: Any = None
        mods: list[str] = []

        if strings_text[i] == '"':
            kind = "text"
            j = i + 1
            while j < n:
                if strings_text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if strings_text[j] == '"':
                    break
                j += 1
            if j >= n or strings_text[j] != '"':
                raise ValueError(f"unterminated string literal for {sid}")
            raw_val = _unescape_yara_string(strings_text[i + 1 : j])
            i = j + 1
        elif strings_text[i] == "{":
            kind = "hex"
            end_b = strings_text.find("}", i + 1)
            if end_b < 0:
                raise ValueError(f"unterminated hex pattern for {sid}")
            raw_val = _compile_hex_pattern(strings_text[i + 1 : end_b])
            i = end_b + 1
        elif strings_text[i] == "/":
            kind = "regex"
            j = i + 1
            while j < n:
                if strings_text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if strings_text[j] == "/":
                    break
                j += 1
            if j >= n or strings_text[j] != "/":
                raise ValueError(f"unterminated regex literal for {sid}")
            pat_str = strings_text[i + 1 : j]
            if len(pat_str) > _MAX_REGEX_LEN:
                raise ValueError(f"YARA regex {sid} exceeds {_MAX_REGEX_LEN} char cap")
            i = j + 1
            flags = 0
            while i < n and strings_text[i] in "is":
                if strings_text[i] == "i":
                    flags |= re.IGNORECASE
                elif strings_text[i] == "s":
                    flags |= re.DOTALL
                i += 1
            try:
                raw_val = re.compile(pat_str.encode("latin-1", errors="ignore"), flags)
            except re.error as exc:
                raise ValueError(f"invalid YARA regex {sid}: {exc}") from exc
        else:
            raise ValueError(f"unsupported pattern syntax for {sid} near: {strings_text[i : i + 24]!r}")

        # Collect trailing modifiers until next `$id` or end
        while i < n:
            while i < n and strings_text[i].isspace():
                i += 1
            if i >= n or strings_text[i] == "$":
                break
            m_mod = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?", strings_text[i:])
            if not m_mod:
                break
            mods.append(m_mod.group(0).lower())
            i += len(m_mod.group(0))

        entries.append({"id": sid, "kind": kind, "pattern": raw_val, "modifiers": mods})
    return entries


_IMPORT_RE = re.compile(r'^\s*import\s+"([A-Za-z0-9_]+)"', re.MULTILINE)
_RULE_HEADER_RE = re.compile(
    r"(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_\s]+))?\s*\{"
)


def parse_yara_rules(yara_text: str) -> dict[str, Any]:
    """Parse and validate a YARA rule source string into structured AST-ready rule definitions."""
    if not isinstance(yara_text, str) or not yara_text.strip():
        raise ValueError("YARA rule text must not be empty")
    if len(yara_text.encode("utf-8")) > _MAX_RULE_BYTES:
        raise ValueError(f"YARA rule text exceeds {_MAX_RULE_BYTES} byte cap")

    cleaned = _strip_comments(yara_text)
    imports = _IMPORT_RE.findall(cleaned)
    unsupported_modules = sorted({m for m in imports if m not in _SUPPORTED_MODULES})

    rules: list[dict[str, Any]] = []
    pos = 0
    n = len(cleaned)
    while pos < n:
        m = _RULE_HEADER_RE.search(cleaned, pos)
        if not m:
            break
        rname = m.group(1)
        tags = [t.strip() for t in (m.group(2) or "").split() if t.strip()]
        brace_open = m.end() - 1
        brace_close = _find_matching_brace(cleaned, brace_open)
        body = cleaned[brace_open + 1 : brace_close]
        sections = _split_rule_sections(body)
        if "condition" not in sections or not sections["condition"].strip():
            raise ValueError(f"YARA rule {rname!r} is missing a condition section")
        meta = _parse_meta_section(sections.get("meta", ""))
        strings = _parse_strings_section(sections.get("strings", ""))
        # Validate condition tokens early so syntax errors fail fast
        cond_tokens = _tokenize_condition(sections["condition"])
        if not cond_tokens:
            raise ValueError(f"YARA rule {rname!r} has an empty condition")
        rules.append(
            {
                "name": rname,
                "tags": tags,
                "meta": meta,
                "strings": strings,
                "condition": sections["condition"],
                "condition_tokens": cond_tokens,
            }
        )
        pos = brace_close + 1

    if not rules:
        raise ValueError("no valid YARA rules found in input")
    return {
        "imports": imports,
        "unsupported_modules": unsupported_modules,
        "rules": rules,
    }


def _match_text_needle(
    data: bytes,
    data_lower: bytes,
    needle: bytes,
    *,
    nocase: bool,
    fullword: bool,
    wide: bool,
) -> list[tuple[int, int]]:
    if not needle:
        return []
    target_needle = b"".join(bytes([b, 0]) for b in needle) if wide else needle
    haystack = data_lower if nocase else data
    pat = target_needle.lower() if nocase else target_needle
    if not pat:
        return []

    hits: list[tuple[int, int]] = []
    start = 0
    plen = len(pat)
    dlen = len(haystack)
    while len(hits) < _MAX_MATCHES_PER_STRING:
        pos = haystack.find(pat, start)
        if pos < 0:
            break
        start = pos + 1
        if fullword:
            step = 2 if wide else 1
            if pos >= step:
                prev_b = data[pos - step]
                if (0x30 <= prev_b <= 0x39) or (0x41 <= prev_b <= 0x5A) or (0x61 <= prev_b <= 0x7A) or prev_b == 0x5F:
                    continue
            if pos + plen < dlen:
                nxt_b = data[pos + plen]
                if (0x30 <= nxt_b <= 0x39) or (0x41 <= nxt_b <= 0x5A) or (0x61 <= nxt_b <= 0x7A) or nxt_b == 0x5F:
                    continue
        hits.append((pos, plen))
    return hits


def _evaluate_strings(strings: list[dict[str, Any]], data: bytes) -> dict[str, list[tuple[int, int]]]:
    data_lower = data.lower()
    matches: dict[str, list[tuple[int, int]]] = {}

    for entry in strings:
        sid = entry["id"]
        kind = entry["kind"]
        mods = set(entry["modifiers"])
        found: list[tuple[int, int]] = []

        if kind == "text":
            needle: bytes = entry["pattern"]
            nocase = "nocase" in mods
            fullword = "fullword" in mods
            has_wide = "wide" in mods
            has_ascii = "ascii" in mods or not has_wide
            xor_mod = next((m for m in mods if m == "xor" or m.startswith("xor(")), None)

            if xor_mod is not None:
                lo_k, hi_k = 0, 255
                if xor_mod.startswith("xor(") and xor_mod.endswith(")"):
                    rng = xor_mod[4:-1].strip()
                    if "-" in rng:
                        a, b = rng.split("-", 1)
                        lo_k, hi_k = max(0, int(a, 0)), min(255, int(b, 0))
                    else:
                        lo_k = hi_k = max(0, min(255, int(rng, 0)))
                for k in range(lo_k, hi_k + 1):
                    x_needle = bytes(b ^ k for b in needle)
                    if has_ascii:
                        found.extend(
                            _match_text_needle(data, data, x_needle, nocase=False, fullword=fullword, wide=False)
                        )
                    if has_wide:
                        w_x = bytes(b ^ k for b in b"".join(bytes([c, 0]) for c in needle))
                        found.extend(
                            _match_text_needle(data, data, w_x, nocase=False, fullword=fullword, wide=False)
                        )
                    if len(found) >= _MAX_MATCHES_PER_STRING:
                        break
            else:
                if has_ascii:
                    found.extend(
                        _match_text_needle(data, data_lower, needle, nocase=nocase, fullword=fullword, wide=False)
                    )
                if has_wide:
                    found.extend(
                        _match_text_needle(data, data_lower, needle, nocase=nocase, fullword=fullword, wide=True)
                    )
        elif kind in {"hex", "regex"}:
            compiled: re.Pattern[bytes] = entry["pattern"]
            for m in compiled.finditer(data):
                found.append((m.start(), m.end() - m.start()))
                if len(found) >= _MAX_MATCHES_PER_STRING:
                    break

        # Deduplicate and sort by offset
        matches[sid] = sorted(set(found))[:_MAX_MATCHES_PER_STRING]
    return matches


# ---------------------------------------------------------------------------
# Recursive-Descent Condition Lexer & Evaluator (Zero eval())
# ---------------------------------------------------------------------------

_COND_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    |(?P<OP>==|!=|<=|>=|<<|>>|\.\.|[()[\],+\-*&|^<>])
    |(?P<STR>"(?:\\.|[^"\\])*")
    |(?P<HEX>0[xX][0-9A-Fa-f]+)
    |(?P<NUM>\d+(?:KB|MB)?)
    |(?P<SREF>[$#@!][A-Za-z0-9_*]*)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_.]*)
    """,
    re.VERBOSE,
)


def _tokenize_condition(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _COND_TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"unexpected syntax in YARA condition near: {expr[pos : pos + 32]!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind == "WS":
            continue
        tokens.append((kind, val))
    return tokens


class _ConditionEvaluator:
    def __init__(
        self,
        tokens: list[tuple[str, str]],
        data: bytes,
        string_matches: dict[str, list[tuple[int, int]]],
        pe_cache: dict[str, Any],
    ) -> None:
        self.tokens = tokens
        self.pos = 0
        self.data = data
        self.matches = string_matches
        self.pe_cache = pe_cache
        self.depth = 0
        self.evaluated_pe_imports: list[dict[str, Any]] = []

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ValueError(f"unexpected end of YARA condition (expected {expected or 'token'})")
        if expected is not None and tok[1] != expected:
            raise ValueError(f"expected {expected!r} in YARA condition, got {tok[1]!r}")
        self.pos += 1
        return tok

    def _get_pe(self) -> dict[str, Any]:
        if "pe" not in self.pe_cache:
            self.pe_cache["pe"] = inspect_pe_bytes(self.data, name="target")
        return self.pe_cache["pe"]

    def evaluate(self) -> bool:
        val = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"unexpected trailing token in YARA condition: {self.tokens[self.pos][1]!r}")
        return bool(val)

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok == ("IDENT", "or"):
            self._consume()
            right = self._parse_and()
            left = bool(left) or bool(right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok == ("IDENT", "and"):
            self._consume()
            right = self._parse_not()
            left = bool(left) and bool(right)
        return left

    def _parse_not(self) -> Any:
        if (tok := self._peek()) is not None and tok == ("IDENT", "not"):
            self._consume()
            return not bool(self._parse_not())
        return self._parse_quantifier_or_cmp()

    def _parse_quantifier_or_cmp(self) -> Any:
        # Handle `<all|any|none|N> of <them | ($s*) | ($a, $b)>`
        saved = self.pos
        tok = self._peek()
        if tok is not None and (
            (tok[0] == "IDENT" and tok[1] in {"all", "any", "none"}) or tok[0] in {"NUM", "HEX"}
        ):
            if self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1] == ("IDENT", "of"):
                self._consume()
                self._consume("of")
                q_tok = tok
                target_ids = self._parse_string_set()
                matched_cnt = sum(1 for sid in target_ids if self.matches.get(sid))
                if q_tok[1] == "all":
                    return len(target_ids) > 0 and matched_cnt == len(target_ids)
                if q_tok[1] == "any":
                    return matched_cnt >= 1
                if q_tok[1] == "none":
                    return matched_cnt == 0
                threshold = self._parse_int_literal(q_tok[1])
                return matched_cnt >= threshold
        self.pos = saved

        left = self._parse_bitwise()
        tok = self._peek()
        if tok is not None and tok[0] == "OP" and tok[1] in {"==", "!=", "<", "<=", ">", ">="}:
            op = self._consume()[1]
            right = self._parse_bitwise()
            if left is None or right is None:
                return False
            if op == "==":
                return left == right
            if op == "!=":
                return left != right
            if op == "<":
                return left < right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            return left >= right
        return left

    def _parse_string_set(self) -> list[str]:
        tok = self._peek()
        if tok == ("IDENT", "them"):
            self._consume()
            return list(self.matches.keys())
        self._consume("(")
        selected: list[str] = []
        while True:
            st = self._consume()
            if st[0] != "SREF" or not st[1].startswith("$"):
                raise ValueError(f"expected string identifier in quantifier set, got {st[1]!r}")
            pat = st[1]
            if pat.endswith("*"):
                prefix = pat[:-1]
                for sid in self.matches:
                    if sid.startswith(prefix) and sid not in selected:
                        selected.append(sid)
            elif pat in self.matches and pat not in selected:
                selected.append(pat)
            if self._peek() == ("OP", ","):
                self._consume(",")
                continue
            break
        self._consume(")")
        return selected

    def _parse_bitwise(self) -> Any:
        left = self._parse_add()
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in {"&", "|", "^", "<<", ">>"}:
            op = self._consume()[1]
            right = self._parse_add()
            if left is None or right is None:
                left = None
            elif op == "&":
                left = int(left) & int(right)
            elif op == "|":
                left = int(left) | int(right)
            elif op == "^":
                left = int(left) ^ int(right)
            elif op == "<<":
                left = int(left) << min(64, max(0, int(right)))
            else:
                left = int(left) >> min(64, max(0, int(right)))
        return left

    def _parse_add(self) -> Any:
        left = self._parse_mul()
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in {"+", "-"}:
            op = self._consume()[1]
            right = self._parse_mul()
            if left is None or right is None:
                left = None
            elif op == "+":
                left = left + right
            else:
                left = left - right
        return left

    def _parse_mul(self) -> Any:
        left = self._parse_primary()
        while (tok := self._peek()) is not None and tok == ("OP", "*"):
            self._consume()
            right = self._parse_primary()
            left = None if (left is None or right is None) else (left * right)
        return left

    @staticmethod
    def _parse_int_literal(text: str) -> int:
        if text.endswith("KB"):
            return int(text[:-2]) * 1024
        if text.endswith("MB"):
            return int(text[:-2]) * 1024 * 1024
        return int(text, 0)

    def _parse_args(self) -> list[Any]:
        self._consume("(")
        args: list[Any] = []
        if self._peek() != ("OP", ")"):
            while True:
                args.append(self._parse_or())
                if self._peek() == ("OP", ","):
                    self._consume(",")
                    continue
                break
        self._consume(")")
        return args

    def _read_int_at(self, fn: str, off: Any) -> int | None:
        if off is None or not isinstance(off, int) or off < 0:
            return None
        fmt_map = {
            "uint8": ("<B", 1),
            "int8": ("<b", 1),
            "uint16": ("<H", 2),
            "int16": ("<h", 2),
            "uint32": ("<I", 4),
            "int32": ("<i", 4),
            "uint16be": (">H", 2),
            "uint32be": (">I", 4),
        }
        fmt, sz = fmt_map[fn]
        if off + sz > len(self.data):
            return None
        return int(struct.unpack_from(fmt, self.data, off)[0])

    def _eval_pe_call(self, member: str, args: list[Any]) -> Any:
        pe = self._get_pe()
        if not pe.get("is_pe"):
            return False if member in {"imports", "is_dll", "is_64bit"} else ""
        if member == "imports":
            raw_imps = pe.get("imports") if isinstance(pe.get("imports"), dict) else {}
            if len(args) == 2:
                dll_q = str(args[0]).strip().lower()
                fn_q = str(args[1]).strip()
                matched = False
                for dll, funcs in raw_imps.items():
                    if str(dll).strip().lower() == dll_q:
                        if any(str(f).strip().lower() == fn_q.lower() for f in (funcs or [])):
                            matched = True
                            break
                self.evaluated_pe_imports.append({"dll": str(args[0]), "function": fn_q, "matched": matched})
                return matched
            if len(args) == 1:
                dll_q = str(args[0]).strip().lower()
                matched = any(str(dll).strip().lower() == dll_q for dll in raw_imps)
                self.evaluated_pe_imports.append({"dll": str(args[0]), "function": "*", "matched": matched})
                return matched
            return False
        if member == "imphash":
            return str(pe.get("imphash") or "").lower()
        if member == "is_dll":
            return bool(pe.get("is_dll"))
        if member == "is_64bit":
            return bool(pe.get("bits") == 64)
        raise ValueError(f"unsupported pe module function: pe.{member}()")

    def _parse_primary(self) -> Any:
        self.depth += 1
        if self.depth > _MAX_EXPR_DEPTH:
            raise ValueError("YARA condition expression exceeds maximum nesting depth")
        try:
            tok = self._peek()
            if tok is None:
                raise ValueError("unexpected end of YARA condition expression")
            kind, val = tok

            if tok == ("OP", "("):
                self._consume("(")
                inner = self._parse_or()
                self._consume(")")
                return inner

            if tok == ("OP", "-"):
                self._consume("-")
                v = self._parse_primary()
                return None if v is None else -v

            if kind in {"NUM", "HEX"}:
                self._consume()
                return self._parse_int_literal(val)

            if kind == "STR":
                self._consume()
                return _unescape_yara_string(val[1:-1]).decode("utf-8", errors="replace")

            if kind == "SREF":
                self._consume()
                prefix, sid = val[0], "$" + val[1:]
                hits = self.matches.get(sid, [])
                if prefix == "#":
                    return len(hits)
                if prefix in {"@", "!"}:
                    idx = 1
                    if self._peek() == ("OP", "["):
                        self._consume("[")
                        idx = int(self._parse_or())
                        self._consume("]")
                    if idx < 1 or idx > len(hits):
                        return None
                    return hits[idx - 1][0] if prefix == "@" else hits[idx - 1][1]
                # `$s at <offset>` or `$s in (<lo>..<hi>)`
                if self._peek() == ("IDENT", "at"):
                    self._consume("at")
                    target_off = self._parse_add()
                    return target_off is not None and any(off == target_off for off, _ln in hits)
                if self._peek() == ("IDENT", "in"):
                    self._consume("in")
                    self._consume("(")
                    lo = self._parse_add()
                    self._consume("..")
                    hi = self._parse_add()
                    self._consume(")")
                    return lo is not None and hi is not None and any(lo <= off <= hi for off, _ln in hits)
                return len(hits) > 0

            if kind == "IDENT":
                self._consume()
                if val == "true":
                    return True
                if val == "false":
                    return False
                if val == "filesize":
                    return len(self.data)
                if val in {"uint8", "int8", "uint16", "int16", "uint32", "int32", "uint16be", "uint32be"}:
                    args = self._parse_args()
                    if len(args) != 1:
                        raise ValueError(f"{val}() expects 1 offset argument")
                    return self._read_int_at(val, args[0])
                if val.startswith("pe."):
                    member = val[3:]
                    if self._peek() == ("OP", "("):
                        return self._eval_pe_call(member, self._parse_args())
                    pe = self._get_pe()
                    if member == "number_of_sections":
                        return len(pe.get("sections") or []) if pe.get("is_pe") else 0
                    if member == "entry_point":
                        return int(pe.get("entry_point_rva") or 0) if pe.get("is_pe") else 0
                    raise ValueError(f"unsupported pe module attribute: {val}")
                raise ValueError(f"unsupported identifier in YARA condition: {val!r}")

            raise ValueError(f"unexpected token in YARA condition: {val!r}")
        finally:
            self.depth -= 1


def evaluate_yara_bytes(
    yara_text: str,
    data: bytes | bytearray | memoryview,
    *,
    filename: str = "target",
) -> dict[str, Any]:
    """Validate and evaluate YARA rules against raw bytes offline without libyara."""
    parsed = parse_yara_rules(yara_text)
    raw = bytes(data) if not isinstance(data, bytes) else data
    if len(raw) > _MAX_TARGET_BYTES:
        raise ValueError(f"target exceeds {_MAX_TARGET_BYTES} byte cap ({len(raw)} bytes): {filename}")

    sha256 = hashlib.sha256(raw).hexdigest()
    pe_cache: dict[str, Any] = {}
    rule_results: list[dict[str, Any]] = []
    unknowns: list[dict[str, str]] = []

    if parsed["unsupported_modules"]:
        unknowns.append(
            {
                "scope": "yara_unsupported_module",
                "detail": (
                    f"Rule imports external YARA module(s) not implemented in offline evaluator: "
                    f"{', '.join(parsed['unsupported_modules'])}"
                ),
            }
        )

    matched_rules: list[str] = []
    for rule in parsed["rules"]:
        str_matches = _evaluate_strings(rule["strings"], raw)
        ev = _ConditionEvaluator(rule["condition_tokens"], raw, str_matches, pe_cache)
        eval_error = ""
        try:
            is_match = ev.evaluate()
        except ValueError as exc:
            is_match = False
            eval_error = str(exc)
            unknowns.append(
                {
                    "scope": "yara_condition_eval",
                    "detail": f"Rule {rule['name']!r} condition could not be evaluated offline: {eval_error}",
                }
            )
        if is_match:
            matched_rules.append(rule["name"])

        matched_strings_detail = [
            {
                "id": sid,
                "match_count": len(hits),
                "offsets_hex": [hex(off) for off, _ln in hits[:8]],
            }
            for sid, hits in str_matches.items()
            if hits
        ]
        rule_results.append(
            {
                "rule": rule["name"],
                "tags": rule["tags"],
                "meta": rule["meta"],
                "matched": is_match,
                "matched_string_count": len(matched_strings_detail),
                "total_strings": len(rule["strings"]),
                "matched_strings": matched_strings_detail,
                "evaluated_pe_imports": ev.evaluated_pe_imports,
                "error": eval_error,
            }
        )

    fp_blob = json.dumps(
        {
            "filename": filename,
            "sha256": sha256,
            "matched_rules": matched_rules,
            "rule_count": len(rule_results),
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    evidence_id = f"ev_yara_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": YARA_EVAL_SCHEMA,
        "evidence_id": evidence_id,
        "syntax_valid": True,
        "filename": filename,
        "file_size": len(raw),
        "sha256": sha256,
        "imports": parsed["imports"],
        "rule_count": len(rule_results),
        "matched": len(matched_rules) > 0,
        "matched_rules": matched_rules,
        "rules": rule_results,
        "unknowns": unknowns,
    }


def _collect_scan_targets(
    root: Path,
    *,
    recursive: bool,
    max_files: int,
) -> tuple[list[Path], int, int]:
    files: list[Path] = []
    skipped_links = 0
    skipped_oversize = 0

    def _walk(cur: Path, depth: int) -> None:
        nonlocal skipped_links, skipped_oversize
        if len(files) >= max_files:
            return
        if depth > 0 and (is_link_or_junction(cur) or is_reparse_point(cur)):
            skipped_links += 1
            return
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            return
        for ent in entries:
            if len(files) >= max_files:
                return
            if is_link_or_junction(ent) or is_reparse_point(ent):
                skipped_links += 1
                continue
            try:
                is_dir = ent.is_dir(follow_symlinks=False)
                is_file = ent.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if ent.name.lower() in _DEFAULT_SKIP_DIRS:
                    continue
                if recursive and depth < _MAX_SCAN_DEPTH:
                    _walk(Path(ent.path), depth + 1)
                continue
            if not is_file:
                continue
            try:
                sz = ent.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if sz <= 0 or sz > _MAX_TARGET_BYTES:
                if sz > _MAX_TARGET_BYTES:
                    skipped_oversize += 1
                continue
            files.append(Path(ent.path))

    _walk(root, 0)
    return files, skipped_links, skipped_oversize


def verify_yara_rule_file(
    rule_path: str | Path,
    target_path: str | Path,
    *,
    recursive: bool = True,
    max_files: int = 100,
) -> dict[str, Any]:
    """Validate a `.yar` file and match it against a single file or directory (junction-safe)."""
    if isinstance(max_files, bool) or not isinstance(recursive, bool):
        raise ValueError("max_files must be an integer and recursive must be a boolean")
    bounded_files = max(1, min(_MAX_SCAN_FILES, int(max_files)))

    rpath = Path(rule_path).expanduser().resolve()
    if not rpath.is_file():
        raise FileNotFoundError(f"YARA rule file not found: {rpath}")
    if rpath.stat().st_size > _MAX_RULE_BYTES:
        raise ValueError(f"YARA rule file exceeds {_MAX_RULE_BYTES} byte cap: {rpath.name}")
    rule_text = rpath.read_text(encoding="utf-8", errors="replace")
    parsed = parse_yara_rules(rule_text)

    raw_target = Path(target_path).expanduser()
    if is_link_or_junction(raw_target) or is_reparse_point(raw_target):
        raise ValueError(f"refusing to scan symlink/NTFS junction target directly: {raw_target}")
    tpath = raw_target.resolve()
    if not tpath.exists():
        raise FileNotFoundError(f"YARA target does not exist: {tpath}")

    if tpath.is_file():
        res = evaluate_yara_bytes(rule_text, tpath.read_bytes(), filename=tpath.name)
        res["rule_path"] = str(rpath)
        res["target_path"] = str(tpath)
        res["target_type"] = "file"
        res["targets_scanned"] = 1
        res["matched_targets"] = 1 if res["matched"] else 0
        return res

    if not tpath.is_dir():
        raise ValueError(f"YARA target is neither a file nor directory: {tpath}")

    files, skipped_links, skipped_oversize = _collect_scan_targets(
        tpath,
        recursive=recursive,
        max_files=bounded_files,
    )
    target_hits: list[dict[str, Any]] = []
    matched_rule_names: set[str] = set()
    unknowns: list[dict[str, str]] = []
    if skipped_links > 0:
        unknowns.append(
            {
                "scope": "skipped_reparse_points",
                "detail": f"Skipped {skipped_links} symlink(s)/NTFS junction(s) during directory YARA scan.",
            }
        )
    if skipped_oversize > 0:
        unknowns.append(
            {
                "scope": "skipped_oversize_files",
                "detail": f"Skipped {skipped_oversize} file(s) exceeding {_MAX_TARGET_BYTES} byte cap.",
            }
        )
    if parsed["unsupported_modules"]:
        unknowns.append(
            {
                "scope": "yara_unsupported_module",
                "detail": f"External module(s) not emulated offline: {', '.join(parsed['unsupported_modules'])}",
            }
        )

    for fpath in files:
        rel = fpath.relative_to(tpath).as_posix()
        sub = evaluate_yara_bytes(rule_text, fpath.read_bytes(), filename=rel)
        if sub["matched"]:
            matched_rule_names.update(sub["matched_rules"])
            target_hits.append(
                {
                    "file": rel,
                    "sha256": sub["sha256"],
                    "matched_rules": sub["matched_rules"],
                    "rules": [r for r in sub["rules"] if r["matched"]],
                }
            )

    fp_blob = json.dumps(
        {
            "rule": rpath.name,
            "target": tpath.name,
            "scanned": len(files),
            "hits": [(h["file"], h["matched_rules"]) for h in target_hits[:50]],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    evidence_id = f"ev_yara_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    return {
        "schema": YARA_EVAL_SCHEMA,
        "evidence_id": evidence_id,
        "syntax_valid": True,
        "rule_path": str(rpath),
        "target_path": str(tpath),
        "target_type": "directory",
        "imports": parsed["imports"],
        "rule_count": len(parsed["rules"]),
        "targets_scanned": len(files),
        "matched_targets": len(target_hits),
        "matched": len(target_hits) > 0,
        "matched_rules": sorted(matched_rule_names),
        "hits": target_hits,
        "unknowns": unknowns,
    }


__all__ = [
    "YARA_EVAL_SCHEMA",
    "evaluate_yara_bytes",
    "parse_yara_rules",
    "verify_yara_rule_file",
]
