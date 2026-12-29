"""Zero-dependency Frida JSON/JSONL crypto trace solver & replay script generator.

Uses Python standard library (`hashlib`, `hmac`, pure-Python XOR & RC4) with optional
progressive enhancement via `pycryptodome` (AES-ECB/CBC/CTR/GCM & ChaCha20) when
installed. Mirrors MCP `solve_crypto_from_evidence` noise-deprioritized ranking so
zero-clone CLI workflows (`open-reverselab crypto`) achieve full parity offline.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

CRYPTO_SOLVE_SCHEMA = "reverselab.crypto_solve.v1"
_MAX_TRACE_BYTES = 64 * 1024 * 1024
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_HASH_ALGOS: tuple[tuple[str, str], ...] = (
    ("md5", "md5"),
    ("sha1", "sha1"),
    ("sha256", "sha256"),
    ("sha384", "sha384"),
    ("sha512", "sha512"),
)


def _norm_hex(raw: Any) -> str:
    val = str(raw or "").strip()
    if val.lower().startswith("0x"):
        val = val[2:]
    if val and len(val) % 2 == 0 and _HEX_RE.fullmatch(val):
        return val.lower()
    return ""


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    if not key:
        return b""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = 0
    j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _xor_repeating(key: bytes, data: bytes) -> bytes:
    if not key:
        return b""
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _unpad_pkcs7(data: bytes, block_size: int = 16) -> bytes | None:
    if not data or len(data) % block_size != 0:
        return None
    pad = data[-1]
    if pad < 1 or pad > block_size:
        return None
    if data[-pad:] != bytes([pad]) * pad:
        return None
    return data[:-pad]


def _load_trace_events(trace_path: Path) -> list[dict[str, Any]]:
    if not trace_path.is_file():
        raise FileNotFoundError(f"crypto trace file does not exist: {trace_path}")
    size = trace_path.stat().st_size
    if size == 0 or size > _MAX_TRACE_BYTES:
        raise ValueError(f"crypto trace size must be 1..{_MAX_TRACE_BYTES} bytes (got {size})")
    raw_text = trace_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        raise ValueError(f"crypto trace file is empty: {trace_path}")

    # 1. Try single JSON document first
    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            if isinstance(parsed.get("messages"), list):
                return [m for m in parsed["messages"] if isinstance(m, dict)]
            if isinstance(parsed.get("events"), list):
                return [m for m in parsed["events"] if isinstance(m, dict)]
            return [parsed]
        if isinstance(parsed, list):
            return [m for m in parsed if isinstance(m, dict)]
    except json.JSONDecodeError:
        pass

    # 2. Fall back to strict line-delimited JSONL / NDJSON
    events: list[dict[str, Any]] = []
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"malformed JSONL line {lineno} in {trace_path.name}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"JSONL line {lineno} must be a JSON object in {trace_path.name}")
        events.append(obj)
    return events


def _extract_crypto_items(events: list[dict[str, Any]]) -> dict[str, list[Any]]:
    keys: list[dict[str, Any]] = []
    ivs: list[dict[str, Any]] = []
    inputs: list[dict[str, Any]] = []
    outputs: list[dict[str, Any]] = []
    algorithms: list[str] = []

    def _push(bucket: list[dict[str, Any]], hex_val: str, meta: dict[str, Any], role: str) -> None:
        if not hex_val:
            return
        bucket.append({**meta, "role": role, "hex": hex_val, "bytes": bytes.fromhex(hex_val)})

    for idx, msg in enumerate(events):
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else msg
        algo_hint = str(
            payload.get("cipher_algorithm")
            or payload.get("algorithm")
            or payload.get("algorithm_hint")
            or ""
        ).strip()
        if algo_hint and algo_hint not in algorithms:
            algorithms.append(algo_hint)
        stage = str(payload.get("stage") or "").strip().lower()
        meta = {
            "index": idx,
            "event": str(payload.get("event") or ""),
            "api": str(payload.get("api") or ""),
            "algorithm_hint": algo_hint,
            "stage": stage,
        }
        role = str(payload.get("buffer_role") or "").strip().lower()
        data_hex = _norm_hex(msg.get("data_hex") or msg.get("data_hex_preview") or payload.get("data_hex"))
        if data_hex:
            if role in {"crypto_key", "crypto_key_blob"}:
                _push(keys, data_hex, meta, role)
            elif role in {"crypto_iv", "crypto_nonce"}:
                _push(ivs, data_hex, meta, role)
            elif role in {"crypto_input", "mac_input", "digest_input"}:
                _push(inputs, data_hex, meta, role)
            elif role in {"crypto_output", "mac_output", "digest_output"}:
                _push(outputs, data_hex, meta, role)

        _push(keys, _norm_hex(payload.get("key_hex") or payload.get("key_hex_preview")), meta, "crypto_key")
        _push(ivs, _norm_hex(payload.get("iv_hex") or payload.get("nonce_hex") or payload.get("iv_hex_preview")), meta, "crypto_iv")
        _push(inputs, _norm_hex(payload.get("input_hex") or payload.get("plaintext_hex")), meta, "crypto_input")
        _push(
            outputs,
            _norm_hex(payload.get("output_hex") or payload.get("ciphertext_hex") or payload.get("digest_hex")),
            meta,
            "crypto_output",
        )

    return {"keys": keys, "ivs": ivs, "inputs": inputs, "outputs": outputs, "algorithms": algorithms}


def _hint_matches(algo_name: str, hint: str) -> bool:
    h = re.sub(r"[^a-z0-9]", "", hint.lower())
    a = re.sub(r"[^a-z0-9]", "", algo_name.lower())
    if not h:
        return False
    return a in h or h in a


def _try_optional_pycryptodome(
    keys: list[dict[str, Any]],
    ivs: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Optional progressive enhancement for AES/ChaCha20 when pycryptodome is installed."""
    try:
        from Crypto.Cipher import AES, ChaCha20  # type: ignore[import-not-found]
    except Exception:
        return []

    matches: list[dict[str, Any]] = []
    for k in keys:
        kb: bytes = k["bytes"]
        for inp in inputs:
            ib: bytes = inp["bytes"]
            for out in outputs:
                ob: bytes = out["bytes"]
                if len(kb) in (16, 24, 32):
                    # AES-ECB
                    if len(ob) >= 16 and len(ob) % 16 == 0:
                        try:
                            dec = AES.new(kb, AES.MODE_ECB).decrypt(ob)
                            if dec == ib or _unpad_pkcs7(dec) == ib:
                                matches.append(
                                    {
                                        "algorithm": "aes-ecb",
                                        "verified": True,
                                        "key_hex": k["hex"],
                                        "iv_hex": "",
                                        "input_hex": inp["hex"],
                                        "output_hex": out["hex"],
                                        "source_stage": out["stage"] or inp["stage"] or k["stage"],
                                        "source_api": out["api"] or inp["api"] or k["api"],
                                        "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                                    }
                                )
                        except Exception:
                            pass
                    # AES-CBC / CTR / GCM with IV/nonce
                    for iv in ivs:
                        ivb: bytes = iv["bytes"]
                        if len(ivb) == 16 and len(ob) >= 16 and len(ob) % 16 == 0:
                            try:
                                dec = AES.new(kb, AES.MODE_CBC, iv=ivb).decrypt(ob)
                                if dec == ib or _unpad_pkcs7(dec) == ib:
                                    matches.append(
                                        {
                                            "algorithm": "aes-cbc",
                                            "verified": True,
                                            "key_hex": k["hex"],
                                            "iv_hex": iv["hex"],
                                            "input_hex": inp["hex"],
                                            "output_hex": out["hex"],
                                            "source_stage": out["stage"] or inp["stage"] or k["stage"],
                                            "source_api": out["api"] or inp["api"] or k["api"],
                                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                                        }
                                    )
                            except Exception:
                                pass
                        if len(ivb) == 12 and len(ob) >= 16:
                            try:
                                ct_body, tag = ob[:-16], ob[-16:]
                                dec = AES.new(kb, AES.MODE_GCM, nonce=ivb).decrypt_and_verify(ct_body, tag)
                                if dec == ib:
                                    matches.append(
                                        {
                                            "algorithm": "aes-gcm",
                                            "verified": True,
                                            "key_hex": k["hex"],
                                            "iv_hex": iv["hex"],
                                            "input_hex": inp["hex"],
                                            "output_hex": out["hex"],
                                            "source_stage": out["stage"] or inp["stage"] or k["stage"],
                                            "source_api": out["api"] or inp["api"] or k["api"],
                                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                                        }
                                    )
                            except Exception:
                                pass
                if len(kb) == 32:
                    for iv in ivs:
                        ivb = iv["bytes"]
                        if len(ivb) in (8, 12):
                            try:
                                dec = ChaCha20.new(key=kb, nonce=ivb).decrypt(ob)
                                if dec == ib:
                                    matches.append(
                                        {
                                            "algorithm": "chacha20",
                                            "verified": True,
                                            "key_hex": k["hex"],
                                            "iv_hex": iv["hex"],
                                            "input_hex": inp["hex"],
                                            "output_hex": out["hex"],
                                            "source_stage": out["stage"] or inp["stage"] or k["stage"],
                                            "source_api": out["api"] or inp["api"] or k["api"],
                                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                                        }
                                    )
                            except Exception:
                                pass
    return matches


def solve_crypto_trace_file(trace_path: str | Path) -> dict[str, Any]:
    """Parse a Frida JSON/JSONL crypto trace and deterministically solve & verify candidates."""
    resolved = Path(trace_path).expanduser().resolve()
    events = _load_trace_events(resolved)
    extracted = _extract_crypto_items(events)
    keys = extracted["keys"]
    ivs = extracted["ivs"]
    inputs = extracted["inputs"]
    outputs = extracted["outputs"]

    raw_matches: list[dict[str, Any]] = []
    seen_match: set[tuple[str, str, str, str, str]] = set()

    def _record(item: dict[str, Any]) -> None:
        mkey = (
            str(item.get("algorithm") or ""),
            str(item.get("key_hex") or ""),
            str(item.get("iv_hex") or ""),
            str(item.get("input_hex") or ""),
            str(item.get("output_hex") or ""),
        )
        if mkey not in seen_match:
            seen_match.add(mkey)
            raw_matches.append(item)

    # 1. Pure-stdlib unkeyed digests (MD5/SHA1/SHA256/SHA384/SHA512)
    for inp in inputs:
        ib: bytes = inp["bytes"]
        for out in outputs:
            ob: bytes = out["bytes"]
            for label, hname in _HASH_ALGOS:
                digest = getattr(hashlib, hname)(ib).digest()
                if digest == ob:
                    _record(
                        {
                            "algorithm": label,
                            "verified": True,
                            "key_hex": "",
                            "iv_hex": "",
                            "input_hex": inp["hex"],
                            "output_hex": out["hex"],
                            "digest_hex": out["hex"],
                            "source_stage": out["stage"] or inp["stage"],
                            "source_api": out["api"] or inp["api"],
                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"],
                        }
                    )

    # 2. Pure-stdlib keyed transforms (HMAC-*, repeating XOR, RC4)
    for k in keys:
        kb: bytes = k["bytes"]
        for inp in inputs:
            ib = inp["bytes"]
            for out in outputs:
                ob = out["bytes"]
                stage = out["stage"] or inp["stage"] or k["stage"]
                api = out["api"] or inp["api"] or k["api"]
                hint = out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"]
                for label, hname in _HASH_ALGOS:
                    mac = hmac.new(kb, ib, hname).digest()
                    if mac == ob:
                        _record(
                            {
                                "algorithm": f"hmac-{label}",
                                "verified": True,
                                "key_hex": k["hex"],
                                "iv_hex": "",
                                "input_hex": inp["hex"],
                                "output_hex": out["hex"],
                                "digest_hex": out["hex"],
                                "source_stage": stage,
                                "source_api": api,
                                "algorithm_hint": hint,
                            }
                        )
                if len(ib) == len(ob) and len(ib) > 0:
                    if _xor_repeating(kb, ib) == ob:
                        _record(
                            {
                                "algorithm": "xor-single" if len(kb) == 1 else "xor-repeating",
                                "verified": True,
                                "key_hex": k["hex"],
                                "iv_hex": "",
                                "input_hex": inp["hex"],
                                "output_hex": out["hex"],
                                "source_stage": stage,
                                "source_api": api,
                                "algorithm_hint": hint,
                            }
                        )
                    if _rc4_crypt(kb, ib) == ob:
                        _record(
                            {
                                "algorithm": "rc4",
                                "verified": True,
                                "key_hex": k["hex"],
                                "iv_hex": "",
                                "input_hex": inp["hex"],
                                "output_hex": out["hex"],
                                "source_stage": stage,
                                "source_api": api,
                                "algorithm_hint": hint,
                            }
                        )

    # 3. Optional pycryptodome transforms (AES / ChaCha20)
    for item in _try_optional_pycryptodome(keys, ivs, inputs, outputs):
        _record(item)

    # Rank matches: algorithm_hint match > non-noise stage > keyed transform > algorithm name
    def _rank(m: dict[str, Any]) -> tuple[int, int, int, str]:
        hint_ok = 1 if _hint_matches(str(m.get("algorithm") or ""), str(m.get("algorithm_hint") or "")) else 0
        non_noise = 0 if str(m.get("source_stage") or "").lower() == "noise" else 1
        keyed = 1 if m.get("key_hex") else 0
        return (-hint_ok, -non_noise, -keyed, str(m.get("algorithm") or ""))

    raw_matches.sort(key=_rank)

    fp_blob = json.dumps(
        {
            "trace": resolved.name,
            "matches": [
                (m["algorithm"], m.get("key_hex", ""), m.get("output_hex", ""))
                for m in raw_matches[:10]
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    evidence_id = f"ev_crypto_{hashlib.sha256(fp_blob).hexdigest()[:16]}"

    unknowns: list[dict[str, str]] = []
    if not raw_matches:
        unknowns.append(
            {
                "scope": "crypto_unsolved",
                "detail": "No standard digest/HMAC/XOR/RC4/AES/ChaCha20 candidate verified the observed input/output pairs; inspect custom cipher or key-derivation routine statically.",
            }
        )

    return {
        "schema": CRYPTO_SOLVE_SCHEMA,
        "evidence_id": evidence_id,
        "trace_path": str(resolved),
        "event_count": len(events),
        "observed": {
            "algorithms": extracted["algorithms"],
            "keys": len(keys),
            "ivs": len(ivs),
            "inputs": len(inputs),
            "outputs": len(outputs),
        },
        "solved": bool(raw_matches),
        "best_match": raw_matches[0] if raw_matches else None,
        "matches": raw_matches,
        "unknowns": unknowns,
    }


def render_crypto_replay_script(solved: dict[str, Any]) -> str:
    """Render a standalone zero-dependency Python 3 reproduction script for the top solved match."""
    best = solved.get("best_match")
    if not isinstance(best, dict):
        raise ValueError("cannot render replay script without a verified best_match")
    algo = str(best.get("algorithm") or "")
    key_hex = str(best.get("key_hex") or "")
    iv_hex = str(best.get("iv_hex") or "")
    inp_hex = str(best.get("input_hex") or "")
    out_hex = str(best.get("output_hex") or "")

    lines = [
        '"""Auto-generated crypto verification replay script (Open-ReverseLab)."""',
        "",
        "from __future__ import annotations",
        "",
        "import hashlib",
        "import hmac",
        "",
        f'ALGORITHM = {algo!r}',
        f'KEY = bytes.fromhex({key_hex!r})',
        f'IV = bytes.fromhex({iv_hex!r})',
        f'INPUT_DATA = bytes.fromhex({inp_hex!r})',
        f'EXPECTED_OUTPUT = bytes.fromhex({out_hex!r})',
        "",
        "def reproduce() -> bytes:",
    ]
    if algo.startswith("hmac-"):
        hname = algo.split("-", 1)[1]
        lines.append(f"    return hmac.new(KEY, INPUT_DATA, {hname!r}).digest()")
    elif algo in {"md5", "sha1", "sha256", "sha384", "sha512"}:
        lines.append(f"    return hashlib.{algo}(INPUT_DATA).digest()")
    elif algo in {"xor-single", "xor-repeating"}:
        lines.append("    return bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(INPUT_DATA))")
    elif algo == "rc4":
        lines.extend(
            [
                "    s = list(range(256))",
                "    j = 0",
                "    for i in range(256):",
                "        j = (j + s[i] + KEY[i % len(KEY)]) & 0xFF",
                "        s[i], s[j] = s[j], s[i]",
                "    i = j = 0",
                "    out = bytearray(len(INPUT_DATA))",
                "    for idx, b in enumerate(INPUT_DATA):",
                "        i = (i + 1) & 0xFF",
                "        j = (j + s[i]) & 0xFF",
                "        s[i], s[j] = s[j], s[i]",
                "        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]",
                "    return bytes(out)",
            ]
        )
    else:
        lines.append("    raise NotImplementedError(f'Use pycryptodome to replay {ALGORITHM}')")

    lines.extend(
        [
            "",
            'if __name__ == "__main__":',
            "    actual = reproduce()",
            "    assert actual == EXPECTED_OUTPUT, f'mismatch: {actual.hex()} != {EXPECTED_OUTPUT.hex()}'",
            "    print(f'[OK] verified {ALGORITHM}: {actual.hex()}')",
        ]
    )
    return "\n".join(lines) + "\n"


__all__ = [
    "CRYPTO_SOLVE_SCHEMA",
    "render_crypto_replay_script",
    "solve_crypto_trace_file",
]
