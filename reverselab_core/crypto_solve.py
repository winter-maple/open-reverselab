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
FRIDA_ACCEPTED_SCHEMAS: frozenset[str] = frozenset({"reverselab-frida-crypto-v1", "legacy"})
_MAX_TRACE_BYTES = 64 * 1024 * 1024
_MAX_SOLVE_ITEMS = 64
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_VALID_HASH_NAMES = frozenset({"md5", "sha1", "sha256", "sha384", "sha512"})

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
    if " " in val or ":" in val or "\t" in val:
        val = re.sub(r"[\s:]+", "", val)
    if val and len(val) % 2 == 0 and _HEX_RE.fullmatch(val):
        return val.lower()
    return ""


def _first_valid_hex(*candidates: Any) -> str:
    for cand in candidates:
        h = _norm_hex(cand)
        if h:
            return h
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


def _extract_messages_from_doc(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    if "export_schema" in parsed:
        raw_schema = parsed["export_schema"]
        if not isinstance(raw_schema, str) or not raw_schema.strip():
            raise ValueError(
                f"invalid Frida trace export_schema {raw_schema!r}; expected one of {sorted(FRIDA_ACCEPTED_SCHEMAS)}"
            )
        schema = raw_schema.strip()
        if schema not in FRIDA_ACCEPTED_SCHEMAS:
            raise ValueError(
                f"unknown Frida trace export_schema {schema!r}; expected one of {sorted(FRIDA_ACCEPTED_SCHEMAS)}"
            )
    if isinstance(parsed.get("messages"), list):
        return [m for m in parsed["messages"] if isinstance(m, dict)]
    if isinstance(parsed.get("events"), list):
        return [m for m in parsed["events"] if isinstance(m, dict)]
    result = parsed.get("result")
    if isinstance(result, dict) and isinstance(result.get("messages"), list):
        return [m for m in result["messages"] if isinstance(m, dict)]
    for container in (parsed, parsed.get("summary")):
        if isinstance(container, dict):
            fr = container.get("frida_run")
            if isinstance(fr, dict):
                nested = fr.get("result")
                if isinstance(nested, dict) and isinstance(nested.get("messages"), list):
                    return [m for m in nested["messages"] if isinstance(m, dict)]
    return [parsed]


def _load_trace_events(trace_path: Path) -> list[dict[str, Any]]:
    if not trace_path.is_file():
        raise FileNotFoundError(f"crypto trace file does not exist: {trace_path}")
    size = trace_path.stat().st_size
    if size == 0 or size > _MAX_TRACE_BYTES:
        raise ValueError(f"crypto trace size must be 1..{_MAX_TRACE_BYTES} bytes (got {size})")
    raw_text = trace_path.read_text(encoding="utf-8-sig", errors="replace").strip()
    if not raw_text:
        raise ValueError(f"crypto trace file is empty: {trace_path}")

    # 1. Try single JSON document first
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        return _extract_messages_from_doc(parsed)
    if isinstance(parsed, list):
        return [m for m in parsed if isinstance(m, dict)]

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


def _dedupe_and_cap(items: list[dict[str, Any]], cap: int = _MAX_SOLVE_ITEMS) -> list[dict[str, Any]]:
    """Prioritize non-noise items, deduplicate by `(hex, stage)`, and bound bucket size."""
    ordered = sorted(items, key=lambda it: (1 if it["stage"] == "noise" else 0, it["index"]))
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in ordered:
        key = (item["hex"], item["stage"])
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= cap:
            break
    return out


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
        stage = str(payload.get("stage") or msg.get("stage") or "").strip().lower()
        meta = {
            "index": idx,
            "event": str(payload.get("event") or ""),
            "api": str(payload.get("api") or ""),
            "algorithm_hint": algo_hint,
            "stage": stage,
        }
        role = str(payload.get("buffer_role") or "").strip().lower()
        # Full buffers strictly take precedence over truncated *_preview fields
        data_hex = _first_valid_hex(
            msg.get("data_hex"),
            payload.get("data_hex"),
            msg.get("data_hex_preview"),
            payload.get("data_hex_preview"),
        )
        if data_hex:
            if role in {"crypto_key", "crypto_key_blob"}:
                _push(keys, data_hex, meta, role)
            elif role in {"crypto_iv", "crypto_nonce"}:
                _push(ivs, data_hex, meta, role)
            elif role in {"crypto_input", "mac_input", "digest_input"}:
                _push(inputs, data_hex, meta, role)
            elif role in {"crypto_output", "mac_output", "digest_output"}:
                _push(outputs, data_hex, meta, role)

        _push(keys, _first_valid_hex(payload.get("key_hex"), payload.get("key_hex_preview")), meta, "crypto_key")
        _push(
            ivs,
            _first_valid_hex(payload.get("iv_hex"), payload.get("nonce_hex"), payload.get("iv_hex_preview")),
            meta,
            "crypto_iv",
        )
        _push(
            inputs,
            _first_valid_hex(payload.get("input_hex"), payload.get("plaintext_hex"), payload.get("input_hex_preview")),
            meta,
            "crypto_input",
        )
        _push(
            outputs,
            _first_valid_hex(
                payload.get("output_hex"),
                payload.get("ciphertext_hex"),
                payload.get("digest_hex"),
                payload.get("output_hex_preview"),
            ),
            meta,
            "crypto_output",
        )

    return {
        "keys": _dedupe_and_cap(keys),
        "ivs": _dedupe_and_cap(ivs),
        "inputs": _dedupe_and_cap(inputs),
        "outputs": _dedupe_and_cap(outputs),
        "algorithms": algorithms,
    }


def _combined_stage(*items: dict[str, Any]) -> str:
    """Propagate 'noise' if ANY contributing event came from noise; else first non-empty stage."""
    stages = [str(it.get("stage") or "").strip().lower() for it in items]
    if any(s == "noise" for s in stages):
        return "noise"
    for s in stages:
        if s:
            return s
    return ""


def _hint_matches(algo_name: str, hint: str) -> bool:
    h = re.sub(r"[^a-z0-9]", "", hint.lower())
    a = re.sub(r"[^a-z0-9]", "", algo_name.lower())
    if len(h) < 3 or not a:
        return False
    if a == h:
        return True
    # Prevent cross-matching unkeyed digest with HMAC (e.g. sha256 vs hmacsha256)
    a_hmac = a.startswith("hmac")
    h_hmac = "hmac" in h
    if a_hmac != h_hmac:
        return False
    if a.startswith("xor"):
        return "xor" in h
    if a == "rc4":
        return "rc4" in h or "arc4" in h or "arcfour" in h
    if a.startswith("aes"):
        mode = a[3:]
        return "aes" in h and (mode in h or h == "aes")
    if a == "chacha20":
        return "chacha" in h
    if a_hmac:
        sub = a[4:]
        return sub in h
    return a in h


def _try_optional_pycryptodome(
    keys: list[dict[str, Any]],
    ivs: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Optional progressive enhancement for bidirectional AES-ECB/CBC/CTR/GCM & ChaCha20."""
    try:
        from Crypto.Cipher import AES, ChaCha20  # type: ignore[import-not-found]
        from Crypto.Util import Counter  # type: ignore[import-not-found]
    except Exception:
        return []

    inp_index: dict[bytes, list[dict[str, Any]]] = {}
    for inp in inputs:
        inp_index.setdefault(inp["bytes"], []).append(inp)
    out_index: dict[bytes, list[dict[str, Any]]] = {}
    for out in outputs:
        out_index.setdefault(out["bytes"], []).append(out)

    matches: list[dict[str, Any]] = []

    def _emit(
        algo: str,
        direction: str,
        padding: str,
        k: dict[str, Any],
        iv: dict[str, Any] | None,
        inp: dict[str, Any],
        out: dict[str, Any],
    ) -> None:
        parts = (out, inp, k, iv) if iv is not None else (out, inp, k)
        matches.append(
            {
                "algorithm": algo,
                "direction": direction,
                "padding": padding,
                "verified": True,
                "key_hex": k["hex"],
                "iv_hex": iv["hex"] if iv is not None else "",
                "input_hex": inp["hex"],
                "output_hex": out["hex"],
                "source_stage": _combined_stage(*parts),
                "source_api": out["api"] or inp["api"] or k["api"],
                "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
            }
        )

    def _check_block_dec(
        algo: str,
        dec: bytes,
        *,
        direction: str,
        k: dict[str, Any],
        iv: dict[str, Any] | None,
        ct_item: dict[str, Any],
        pt_index: dict[bytes, list[dict[str, Any]]],
    ) -> None:
        for pt_item in pt_index.get(dec, ()):
            inp_i, out_i = (pt_item, ct_item) if direction == "encrypt" else (ct_item, pt_item)
            _emit(algo, direction, "none", k, iv, inp_i, out_i)
        unpadded = _unpad_pkcs7(dec)
        if unpadded is not None:
            for pt_item in pt_index.get(unpadded, ()):
                inp_i, out_i = (pt_item, ct_item) if direction == "encrypt" else (ct_item, pt_item)
                _emit(algo, direction, "pkcs7", k, iv, inp_i, out_i)

    def _aes_ctr_decrypt(kb: bytes, ivb: bytes, ct: bytes) -> bytes | None:
        try:
            if len(ivb) == 16:
                ctr = Counter.new(128, initial_value=int.from_bytes(ivb, "big"))
                return AES.new(kb, AES.MODE_CTR, counter=ctr).decrypt(ct)
            if len(ivb) in (8, 12):
                return AES.new(kb, AES.MODE_CTR, nonce=ivb).decrypt(ct)
        except Exception:
            return None
        return None

    def _chacha_candidates(kb: bytes, ivb: bytes, ct: bytes) -> list[bytes]:
        outs: list[bytes] = []
        if len(ivb) in (8, 12):
            try:
                outs.append(ChaCha20.new(key=kb, nonce=ivb).decrypt(ct))
            except Exception:
                pass
            if len(ivb) == 12:
                try:
                    c1 = ChaCha20.new(key=kb, nonce=ivb)
                    c1.seek(64)  # RFC 8439 initial counter = 1
                    outs.append(c1.decrypt(ct))
                except Exception:
                    pass
        elif len(ivb) == 16:
            # OpenSSL EVP_chacha20 IV format: 4-byte LE counter || 12-byte nonce
            try:
                ctr = int.from_bytes(ivb[:4], "little")
                nonce = ivb[4:]
                c_ossl = ChaCha20.new(key=kb, nonce=nonce)
                if ctr > 0:
                    c_ossl.seek(ctr * 64)
                outs.append(c_ossl.decrypt(ct))
            except Exception:
                pass
        return outs

    # Pair both directions: encrypt (output=ct -> lookup input=pt) & decrypt (input=ct -> lookup output=pt)
    directions: tuple[tuple[str, list[dict[str, Any]], dict[bytes, list[dict[str, Any]]]], ...] = (
        ("encrypt", outputs, inp_index),
        ("decrypt", inputs, out_index),
    )

    for k in keys:
        kb: bytes = k["bytes"]
        if len(kb) in (16, 24, 32):
            for direction, ct_list, pt_index in directions:
                for ct_item in ct_list:
                    ctb: bytes = ct_item["bytes"]
                    # AES-ECB
                    if len(ctb) >= 16 and len(ctb) % 16 == 0:
                        try:
                            dec = AES.new(kb, AES.MODE_ECB).decrypt(ctb)
                            _check_block_dec("aes-ecb", dec, direction=direction, k=k, iv=None, ct_item=ct_item, pt_index=pt_index)
                        except Exception:
                            pass
                    for iv in ivs:
                        ivb: bytes = iv["bytes"]
                        # AES-CBC
                        if len(ivb) == 16 and len(ctb) >= 16 and len(ctb) % 16 == 0:
                            try:
                                dec = AES.new(kb, AES.MODE_CBC, iv=ivb).decrypt(ctb)
                                _check_block_dec("aes-cbc", dec, direction=direction, k=k, iv=iv, ct_item=ct_item, pt_index=pt_index)
                            except Exception:
                                pass
                        # AES-CTR (8/12-byte nonce or 16-byte counter block)
                        if len(ivb) in (8, 12, 16) and len(ctb) > 0:
                            dec_ctr = _aes_ctr_decrypt(kb, ivb, ctb)
                            if dec_ctr is not None:
                                for pt_item in pt_index.get(dec_ctr, ()):
                                    inp_i, out_i = (pt_item, ct_item) if direction == "encrypt" else (ct_item, pt_item)
                                    _emit("aes-ctr", direction, "none", k, iv, inp_i, out_i)
                        # AES-GCM (12-byte nonce, ct || 16-byte tag)
                        if len(ivb) == 12 and len(ctb) >= 16:
                            try:
                                ct_body, tag = ctb[:-16], ctb[-16:]
                                dec_gcm = AES.new(kb, AES.MODE_GCM, nonce=ivb).decrypt_and_verify(ct_body, tag)
                                for pt_item in pt_index.get(dec_gcm, ()):
                                    inp_i, out_i = (pt_item, ct_item) if direction == "encrypt" else (ct_item, pt_item)
                                    _emit("aes-gcm", direction, "none", k, iv, inp_i, out_i)
                            except Exception:
                                pass
        if len(kb) == 32:
            for direction, ct_list, pt_index in directions:
                for ct_item in ct_list:
                    ctb = ct_item["bytes"]
                    if not ctb:
                        continue
                    for iv in ivs:
                        ivb = iv["bytes"]
                        for dec_cc in _chacha_candidates(kb, ivb, ctb):
                            for pt_item in pt_index.get(dec_cc, ()):
                                inp_i, out_i = (pt_item, ct_item) if direction == "encrypt" else (ct_item, pt_item)
                                _emit("chacha20", direction, "none", k, iv, inp_i, out_i)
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

    out_index: dict[bytes, list[dict[str, Any]]] = {}
    for out in outputs:
        out_index.setdefault(out["bytes"], []).append(out)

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

    # 1. Pure-stdlib unkeyed digests (hoisted outside output loop via O(1) index)
    for inp in inputs:
        ib: bytes = inp["bytes"]
        for label, hname in _HASH_ALGOS:
            digest = getattr(hashlib, hname)(ib).digest()
            for out in out_index.get(digest, ()):
                _record(
                    {
                        "algorithm": label,
                        "verified": True,
                        "key_hex": "",
                        "iv_hex": "",
                        "input_hex": inp["hex"],
                        "output_hex": out["hex"],
                        "digest_hex": out["hex"],
                        "source_stage": _combined_stage(out, inp),
                        "source_api": out["api"] or inp["api"],
                        "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"],
                    }
                )

    # 2. Pure-stdlib keyed transforms (hoisted outside output loop via O(1) index)
    for k in keys:
        kb: bytes = k["bytes"]
        all_zero_key = all(b == 0 for b in kb)
        for inp in inputs:
            ib = inp["bytes"]
            for label, hname in _HASH_ALGOS:
                mac = hmac.new(kb, ib, hname).digest()
                for out in out_index.get(mac, ()):
                    _record(
                        {
                            "algorithm": f"hmac-{label}",
                            "verified": True,
                            "key_hex": k["hex"],
                            "iv_hex": "",
                            "input_hex": inp["hex"],
                            "output_hex": out["hex"],
                            "digest_hex": out["hex"],
                            "source_stage": _combined_stage(out, inp, k),
                            "source_api": out["api"] or inp["api"] or k["api"],
                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                        }
                    )
            if len(ib) > 0:
                if not all_zero_key:
                    xor_out = _xor_repeating(kb, ib)
                    for out in out_index.get(xor_out, ()):
                        _record(
                            {
                                "algorithm": "xor-single" if len(kb) == 1 else "xor-repeating",
                                "verified": True,
                                "key_hex": k["hex"],
                                "iv_hex": "",
                                "input_hex": inp["hex"],
                                "output_hex": out["hex"],
                                "source_stage": _combined_stage(out, inp, k),
                                "source_api": out["api"] or inp["api"] or k["api"],
                                "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                            }
                        )
                rc4_out = _rc4_crypt(kb, ib)
                for out in out_index.get(rc4_out, ()):
                    _record(
                        {
                            "algorithm": "rc4",
                            "verified": True,
                            "key_hex": k["hex"],
                            "iv_hex": "",
                            "input_hex": inp["hex"],
                            "output_hex": out["hex"],
                            "source_stage": _combined_stage(out, inp, k),
                            "source_api": out["api"] or inp["api"] or k["api"],
                            "algorithm_hint": out["algorithm_hint"] or inp["algorithm_hint"] or k["algorithm_hint"],
                        }
                    )

    # 3. Optional pycryptodome transforms (AES-ECB/CBC/CTR/GCM & ChaCha20)
    for item in _try_optional_pycryptodome(keys, ivs, inputs, outputs):
        _record(item)

    # Rank matches: non-noise stage > algorithm_hint match > keyed transform > algorithm name
    def _rank(m: dict[str, Any]) -> tuple[int, int, int, str]:
        non_noise = 0 if str(m.get("source_stage") or "").lower() == "noise" else 1
        hint_ok = 1 if _hint_matches(str(m.get("algorithm") or ""), str(m.get("algorithm_hint") or "")) else 0
        keyed = 1 if m.get("key_hex") else 0
        return (-non_noise, -hint_ok, -keyed, str(m.get("algorithm") or ""))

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
    """Render a standalone Python 3 reproduction script for the top solved match."""
    best = solved.get("best_match")
    if not isinstance(best, dict):
        raise ValueError("cannot render replay script without a verified best_match")
    algo = str(best.get("algorithm") or "").strip().lower()
    key_hex = _norm_hex(best.get("key_hex") or "") if best.get("key_hex") else ""
    iv_hex = _norm_hex(best.get("iv_hex") or "") if best.get("iv_hex") else ""
    inp_hex = _norm_hex(best.get("input_hex") or "") if best.get("input_hex") else ""
    out_hex = _norm_hex(best.get("output_hex") or "") if best.get("output_hex") else ""
    direction = str(best.get("direction") or "encrypt").strip().lower()
    padding = str(best.get("padding") or "none").strip().lower()

    if best.get("key_hex") and not key_hex:
        raise ValueError("invalid non-hex key_hex in best_match")
    if best.get("iv_hex") and not iv_hex:
        raise ValueError("invalid non-hex iv_hex in best_match")
    if best.get("input_hex") and not inp_hex:
        raise ValueError("invalid non-hex input_hex in best_match")
    if best.get("output_hex") and not out_hex:
        raise ValueError("invalid non-hex output_hex in best_match")
    if algo in {"xor-single", "xor-repeating", "rc4", "aes-ecb", "aes-cbc", "aes-ctr", "aes-gcm", "chacha20"} and not key_hex:
        raise ValueError(f"non-empty key_hex is required to replay {algo!r}")

    lines = [
        '"""Auto-generated crypto verification replay script (Open-ReverseLab)."""',
        "",
        "from __future__ import annotations",
        "",
        "import hashlib",
        "import hmac",
        "",
        f"ALGORITHM = {algo!r}",
        f"DIRECTION = {direction!r}",
        f"PADDING = {padding!r}",
        f"KEY = bytes.fromhex({key_hex!r})",
        f"IV = bytes.fromhex({iv_hex!r})",
        f"INPUT_DATA = bytes.fromhex({inp_hex!r})",
        f"EXPECTED_OUTPUT = bytes.fromhex({out_hex!r})",
        "",
        "def _pad_pkcs7(data: bytes, bs: int = 16) -> bytes:",
        "    pad = bs - (len(data) % bs)",
        "    return data + bytes([pad]) * pad",
        "",
        "def _unpad_pkcs7(data: bytes, bs: int = 16) -> bytes:",
        "    pad = data[-1]",
        "    if not data or pad < 1 or pad > bs or data[-pad:] != bytes([pad]) * pad:",
        "        raise ValueError('invalid PKCS7 padding')",
        "    return data[:-pad]",
        "",
        "def reproduce() -> bytes:",
    ]
    if algo.startswith("hmac-"):
        hname = algo.split("-", 1)[1]
        if hname not in _VALID_HASH_NAMES:
            raise ValueError(f"unsupported HMAC digest algorithm {hname!r}")
        lines.append(f"    return hmac.new(KEY, INPUT_DATA, {hname!r}).digest()")
    elif algo in _VALID_HASH_NAMES:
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
    elif algo == "aes-ecb":
        lines.extend(
            [
                "    from Crypto.Cipher import AES",
                "    cipher = AES.new(KEY, AES.MODE_ECB)",
                "    if DIRECTION == 'decrypt':",
                "        dec = cipher.decrypt(INPUT_DATA)",
                "        return _unpad_pkcs7(dec) if PADDING == 'pkcs7' else dec",
                "    data = _pad_pkcs7(INPUT_DATA) if PADDING == 'pkcs7' else INPUT_DATA",
                "    return cipher.encrypt(data)",
            ]
        )
    elif algo == "aes-cbc":
        lines.extend(
            [
                "    from Crypto.Cipher import AES",
                "    cipher = AES.new(KEY, AES.MODE_CBC, iv=IV)",
                "    if DIRECTION == 'decrypt':",
                "        dec = cipher.decrypt(INPUT_DATA)",
                "        return _unpad_pkcs7(dec) if PADDING == 'pkcs7' else dec",
                "    data = _pad_pkcs7(INPUT_DATA) if PADDING == 'pkcs7' else INPUT_DATA",
                "    return cipher.encrypt(data)",
            ]
        )
    elif algo == "aes-ctr":
        lines.extend(
            [
                "    from Crypto.Cipher import AES",
                "    from Crypto.Util import Counter",
                "    if len(IV) == 16:",
                "        ctr = Counter.new(128, initial_value=int.from_bytes(IV, 'big'))",
                "        cipher = AES.new(KEY, AES.MODE_CTR, counter=ctr)",
                "    else:",
                "        cipher = AES.new(KEY, AES.MODE_CTR, nonce=IV)",
                "    return cipher.decrypt(INPUT_DATA) if DIRECTION == 'decrypt' else cipher.encrypt(INPUT_DATA)",
            ]
        )
    elif algo == "aes-gcm":
        lines.extend(
            [
                "    from Crypto.Cipher import AES",
                "    cipher = AES.new(KEY, AES.MODE_GCM, nonce=IV)",
                "    if DIRECTION == 'decrypt':",
                "        return cipher.decrypt_and_verify(INPUT_DATA[:-16], INPUT_DATA[-16:])",
                "    ct, tag = cipher.encrypt_and_digest(INPUT_DATA)",
                "    return ct + tag",
            ]
        )
    elif algo == "chacha20":
        lines.extend(
            [
                "    from Crypto.Cipher import ChaCha20",
                "    if len(IV) == 16:",
                "        ctr = int.from_bytes(IV[:4], 'little')",
                "        cipher = ChaCha20.new(key=KEY, nonce=IV[4:])",
                "        if ctr > 0:",
                "            cipher.seek(ctr * 64)",
                "    else:",
                "        cipher = ChaCha20.new(key=KEY, nonce=IV)",
                "    return cipher.decrypt(INPUT_DATA) if DIRECTION == 'decrypt' else cipher.encrypt(INPUT_DATA)",
            ]
        )
    else:
        raise ValueError(f"unsupported algorithm for replay script: {algo!r}")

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
