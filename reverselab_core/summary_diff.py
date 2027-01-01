"""Zero-dependency cross-version / patch diff engine for isomorphic static summaries.

Compares any two `reverselab-ida-summary-v1` or `reverselab-ghidra-summary-v2` JSON
summaries (IDA vs IDA, Ghidra vs Ghidra, or cross-backend IDA vs Ghidra) to surface
added/removed/modified functions, changed imports/strings, and security-patch relevance.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

_AUTO_NAME_RE = re.compile(r"^(?:FUN_|sub_|j_|thunk_FUN_)[0-9A-Fa-f]+$")
_HEX_ADDR_RE = re.compile(r"^(?:0x)?[0-9a-f]+$")
KNOWN_SUMMARY_SCHEMAS: frozenset[str] = frozenset(
    {
        "reverselab-ghidra-summary-v1",
        "reverselab-ghidra-summary-v2",
        "reverselab-ida-summary-v1",
        "legacy",
    }
)


def _validate_summary_schema(summary: dict[str, Any], label: str) -> str:
    if not isinstance(summary, dict):
        raise ValueError(f"{label} summary must be a JSON object")
    if "export_schema" not in summary:
        return "legacy"
    raw = summary.get("export_schema")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(
            f"unknown {label} summary export schema {raw!r}; expected one of {sorted(KNOWN_SUMMARY_SCHEMAS)}"
        )
    schema = raw.strip()
    if schema not in KNOWN_SUMMARY_SCHEMAS:
        raise ValueError(
            f"unknown {label} summary export schema {schema!r}; expected one of {sorted(KNOWN_SUMMARY_SCHEMAS)}"
        )
    return schema
_SECURITY_SIGNAL_RE = re.compile(
    r"(?:bounds|overflow|check|valid|auth|verify|token|jwt|sign|hmac|aes|crypt|decrypt|"
    r"memcpy|strcpy|sprintf|strncpy|snprintf|strlen|alloc|free|sandbox|priv|admin|permission)",
    re.IGNORECASE,
)


def _normalize_addr_token(raw: str) -> str:
    cleaned = raw.strip().lower()
    if _HEX_ADDR_RE.fullmatch(cleaned):
        return f"0x{int(cleaned, 16):x}"
    return cleaned


def _normalize_func_key(fn: dict[str, Any]) -> tuple[str, bool]:
    """Return (match_key, is_named_symbol)."""
    name = str(fn.get("name") or "").strip()
    if name and not _AUTO_NAME_RE.fullmatch(name):
        return f"name:{name}", True
    addr = str(fn.get("entry") or fn.get("address") or "").strip().lower()
    if addr:
        return f"addr:{_normalize_addr_token(addr)}", False
    return f"name:{name or 'unknown'}", False


def _extract_func_size(fn: dict[str, Any]) -> int:
    raw = fn.get("size")
    if raw is None:
        raw = fn.get("body_size")
    if isinstance(raw, bool):
        return 0
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _extract_calls(fn: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for field in (fn.get("callees") or fn.get("calls") or [], fn.get("import_refs") or []):
        for item in field:
            if isinstance(item, dict):
                val = str(item.get("name") or item.get("target") or "").strip()
            else:
                val = str(item or "").strip()
            if val:
                out.add(val)
    return out


def _extract_strings_for_fn(fn: dict[str, Any]) -> set[str]:
    raw = fn.get("strings") or fn.get("string_refs") or []
    out: set[str] = set()
    for item in raw:
        if isinstance(item, dict):
            val = str(item.get("value") or item.get("text") or "").strip()
        else:
            val = str(item or "").strip()
        if val:
            out.add(val)
    return out


def _decompile_fingerprint(fn: dict[str, Any]) -> str:
    raw = fn.get("decompile_preview")
    if not raw:
        dec = fn.get("decompile")
        if isinstance(dec, dict):
            raw = dec.get("preview") or dec.get("code") or ""
        elif dec:
            raw = dec
    if not raw:
        raw = fn.get("pseudocode") or ""
    text = str(raw).strip()
    if not text:
        return ""
    # Normalize hex address literals so minor relocations don't create false diffs
    normalized = re.sub(r"0x[0-9A-Fa-f]+", "0xADDR", text)
    normalized = re.sub(r"\s+", " ", normalized)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _extract_import_set(summary: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for item in summary.get("imports") or []:
        if isinstance(item, dict):
            lib = str(
                item.get("library")
                or item.get("module")
                or item.get("namespace")
                or item.get("libname")
                or ""
            ).strip()
            name = str(item.get("name") or item.get("symbol") or "").strip()
            if name:
                out.add(f"{lib}!{name}" if lib else name)
        elif isinstance(item, str) and item.strip():
            out.add(item.strip())
    return out


def _extract_string_set(summary: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for item in summary.get("strings") or []:
        if isinstance(item, dict):
            val = str(item.get("value") or item.get("text") or "").strip()
            if val:
                out.add(val)
        elif isinstance(item, str) and item.strip():
            out.add(item.strip())
    return out


def _score_function_change(
    *,
    name: str,
    size_delta: int,
    added_calls: list[str],
    removed_calls: list[str],
    added_strings: list[str],
    decompile_changed: bool,
    removed_strings: list[str] | None = None,
) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    if decompile_changed:
        score += 3
        reasons.append("decompile_changed")
    if added_calls or removed_calls:
        score += 2 + min(4, len(added_calls) + len(removed_calls))
        reasons.append(f"calls:+{len(added_calls)}/-{len(removed_calls)}")
    if added_strings:
        score += 2
        reasons.append(f"added_strings:{len(added_strings)}")
    if removed_strings:
        score += 2
        reasons.append(f"removed_strings:{len(removed_strings)}")
    if abs(size_delta) >= 16:
        score += 1
        reasons.append(f"size_delta:{size_delta:+d}")

    signal_corpus = " ".join([name, *added_calls, *removed_calls, *added_strings, *(removed_strings or ())])
    if _SECURITY_SIGNAL_RE.search(signal_corpus):
        score += 4
        reasons.append("security_relevant_signal")
    return score, reasons


def diff_static_summaries(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    max_items: int = 100,
) -> dict[str, Any]:
    """Compute structured behavioral & security-patch diff between two static summaries."""
    if isinstance(max_items, bool):
        raise ValueError("max_items must be an integer")
    before_schema = _validate_summary_schema(before, "before")
    after_schema = _validate_summary_schema(after, "after")
    limit = max(1, min(500, max_items))
    before_funcs = [f for f in (before.get("functions") or []) if isinstance(f, dict)]
    after_funcs = [f for f in (after.get("functions") or []) if isinstance(f, dict)]

    before_map: dict[str, dict[str, Any]] = {}
    after_map: dict[str, dict[str, Any]] = {}
    unnamed_before = 0
    unnamed_after = 0

    for fn in before_funcs:
        key, is_named = _normalize_func_key(fn)
        if not is_named:
            unnamed_before += 1
        before_map[key] = fn
    for fn in after_funcs:
        key, is_named = _normalize_func_key(fn)
        if not is_named:
            unnamed_after += 1
        after_map[key] = fn

    before_keys = set(before_map)
    after_keys = set(after_map)

    added_functions = [
        {
            "name": str(after_map[k].get("name") or k),
            "address": str(after_map[k].get("entry") or after_map[k].get("address") or ""),
            "size": _extract_func_size(after_map[k]),
            "callees": sorted(_extract_calls(after_map[k]))[:20],
        }
        for k in sorted(after_keys - before_keys)[:limit]
    ]

    removed_functions = [
        {
            "name": str(before_map[k].get("name") or k),
            "address": str(before_map[k].get("entry") or before_map[k].get("address") or ""),
            "size": _extract_func_size(before_map[k]),
        }
        for k in sorted(before_keys - after_keys)[:limit]
    ]

    modified_functions: list[dict[str, Any]] = []
    unchanged_count = 0
    for k in sorted(before_keys & after_keys):
        bf = before_map[k]
        af = after_map[k]
        b_size = _extract_func_size(bf)
        a_size = _extract_func_size(af)
        size_delta = a_size - b_size

        b_calls = _extract_calls(bf)
        a_calls = _extract_calls(af)
        added_calls = sorted(a_calls - b_calls)
        removed_calls = sorted(b_calls - a_calls)

        b_strs = _extract_strings_for_fn(bf)
        a_strs = _extract_strings_for_fn(af)
        added_strs = sorted(a_strs - b_strs)
        removed_strs = sorted(b_strs - a_strs)

        b_fp = _decompile_fingerprint(bf)
        a_fp = _decompile_fingerprint(af)
        decompile_changed = bool(b_fp and a_fp and b_fp != a_fp)

        if not (size_delta or added_calls or removed_calls or added_strs or removed_strs or decompile_changed):
            unchanged_count += 1
            continue

        fname = str(af.get("name") or bf.get("name") or k)
        score, reasons = _score_function_change(
            name=fname,
            size_delta=size_delta,
            added_calls=added_calls,
            removed_calls=removed_calls,
            added_strings=added_strs,
            decompile_changed=decompile_changed,
            removed_strings=removed_strs,
        )
        modified_functions.append(
            {
                "name": fname,
                "before_address": str(bf.get("entry") or bf.get("address") or ""),
                "after_address": str(af.get("entry") or af.get("address") or ""),
                "size_before": b_size,
                "size_after": a_size,
                "size_delta": size_delta,
                "decompile_changed": decompile_changed,
                "added_calls": added_calls[:30],
                "removed_calls": removed_calls[:30],
                "added_strings": added_strs[:20],
                "removed_strings": removed_strs[:20],
                "relevance_score": score,
                "reasons": reasons,
            }
        )

    modified_functions.sort(key=lambda item: (-item["relevance_score"], -abs(item["size_delta"]), item["name"]))

    before_imports = _extract_import_set(before)
    after_imports = _extract_import_set(after)
    added_imports = sorted(after_imports - before_imports)
    removed_imports = sorted(before_imports - after_imports)

    before_strings = _extract_string_set(before)
    after_strings = _extract_string_set(after)
    added_strings = sorted(after_strings - before_strings)
    removed_strings = sorted(before_strings - after_strings)

    unknowns: list[dict[str, str]] = []
    if unnamed_before > 0 or unnamed_after > 0:
        unknowns.append(
            {
                "scope": "function_matching",
                "detail": (
                    f"Summaries contain unnamed functions (before={unnamed_before}, after={unnamed_after}) "
                    "matched by address only; shifted addresses in stripped builds may appear as add/remove pairs"
                ),
            }
        )

    return {
        "before_meta": {
            "program": str(before.get("program_name") or (before.get("program") or {}).get("name") or ""),
            "schema": before_schema,
            "function_count": len(before_funcs),
            "import_count": len(before_imports),
            "string_count": len(before_strings),
        },
        "after_meta": {
            "program": str(after.get("program_name") or (after.get("program") or {}).get("name") or ""),
            "schema": after_schema,
            "function_count": len(after_funcs),
            "import_count": len(after_imports),
            "string_count": len(after_strings),
        },
        "counts": {
            "added_functions": len(after_keys - before_keys),
            "removed_functions": len(before_keys - after_keys),
            "modified_functions": len(modified_functions),
            "unchanged_functions": unchanged_count,
            "added_imports": len(added_imports),
            "removed_imports": len(removed_imports),
            "added_strings": len(added_strings),
            "removed_strings": len(removed_strings),
        },
        "added_functions": added_functions,
        "removed_functions": removed_functions,
        "modified_functions": modified_functions[:limit],
        "added_imports": added_imports[:limit],
        "removed_imports": removed_imports[:limit],
        "added_strings": added_strings[:limit],
        "removed_strings": removed_strings[:limit],
        "unknowns": unknowns,
    }
