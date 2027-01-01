"""Automated cipher/hash solver and Frida crypto postprocessing orchestrator."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from reverselab_core.crypto_solve import _rc4_crypt

from ...paths import ensure_child_path
from ...registry import _tool
from ...profiles import SHARED_BINARY_ANALYSIS
from ...utils import slug
from .. import triage
from ._buffers import extract_frida_buffers
from ._carve import carve_payloads_from_dump
from ._common import (
    _dedupe,
    _entropy,
    _load_json,
    _messages_from_result,
    _stamp,
    _unpack_exports_dir,
)
from ._parser import _crypto_evidence_from_messages, parse_android_crypto_unpack_result
from ._replay import make_crypto_replay_scaffold


def _bytes_items(items: list[dict[str, Any]]) -> list[tuple[dict[str, Any], bytes]]:
    out: list[tuple[dict[str, Any], bytes]] = []
    for item in items:
        value = str(item.get("hex", "")).strip()
        if not value:
            continue
        try:
            out.append((item, bytes.fromhex(value)))
        except ValueError:
            continue
    return out


def _unpad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 0 < pad <= block_size and data.endswith(bytes([pad]) * pad):
        return data[:-pad]
    return data


_MAX_SOLVE_ITEMS = 64
_MAX_SOLVE_CANDIDATES = 500
_MAX_SOLVE_INPUT_BYTES = 1024 * 1024  # 1 MiB per buffer


def _xor_repeat(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[idx % klen] for idx, b in enumerate(data))


def _cipher_family_order(algorithm_hint: str) -> list[str]:
    hint = algorithm_hint.lower()
    default_order = ["aes", "chacha20", "arc4", "des", "xor"]
    prioritized: list[str] = []
    if "xor" in hint:
        prioritized.append("xor")
    if "chacha" in hint:
        prioritized.append("chacha20")
    if "rc4" in hint or "arc4" in hint:
        prioritized.append("arc4")
    if any(token in hint for token in ("3des", "desede", "tripledes", "des")):
        prioritized.append("des")
    if "aes" in hint or "rijndael" in hint:
        prioritized.append("aes")
    for family in default_order:
        if family not in prioritized:
            prioritized.append(family)
    return prioritized


def _crypto_transform_candidates(
    keys: list[bytes],
    ivs: list[bytes],
    inputs: list[bytes],
    algorithm_hint: str = "",
) -> tuple[list[dict[str, Any]], list[str]]:
    candidates: list[dict[str, Any]] = []
    errors: list[str] = []
    seen_keys: set[tuple[str, str, str]] = set()
    hint_lower = algorithm_hint.lower()
    family_order = _cipher_family_order(algorithm_hint)
    prefer_ctr = "ctr" in hint_lower
    prefer_gcm = "gcm" in hint_lower

    def add(label: str, direction: str, data: bytes, key: bytes = b"", iv: bytes = b"") -> bool:
        hex_val = data.hex()
        dedupe_key = (label, direction, hex_val)
        if dedupe_key in seen_keys:
            return len(candidates) >= _MAX_SOLVE_CANDIDATES
        seen_keys.add(dedupe_key)
        candidates.append(
            {
                "label": label,
                "direction": direction,
                "key_len": len(key),
                "iv_len": len(iv),
                "size": len(data),
                "hex": hex_val,
            }
        )
        return len(candidates) >= _MAX_SOLVE_CANDIDATES

    ChaCha20: Any = None
    try:
        from Crypto.Cipher import AES, ARC4, DES, DES3

        try:
            from Crypto.Cipher import ChaCha20 as _ChaCha20

            ChaCha20 = _ChaCha20
        except Exception:
            ChaCha20 = None
    except Exception as exc:
        errors.append(f"pycryptodome unavailable for block/stream cipher solving: {exc}")
        AES = ARC4 = DES = DES3 = None  # type: ignore[assignment]

    bounded_keys = list(dict.fromkeys(keys))[:_MAX_SOLVE_ITEMS]
    bounded_ivs = list(dict.fromkeys(ivs))[:_MAX_SOLVE_ITEMS]
    bounded_inputs = list(
        dict.fromkeys(blob for blob in inputs if 0 < len(blob) <= _MAX_SOLVE_INPUT_BYTES)
    )[:_MAX_SOLVE_ITEMS]

    capped = False
    for key in bounded_keys:
        if capped:
            break
        des3_key: bytes | None = None
        if DES3 and len(key) in (16, 24):
            try:
                if hasattr(DES3, "adjust_key_parity"):
                    des3_key = DES3.adjust_key_parity(key)
                else:
                    DES3.new(key, DES3.MODE_ECB)
                    des3_key = key
            except ValueError as exc:
                if len(key) == 24 or "des" in hint_lower:
                    errors.append(f"3DES skipped degenerate key: {exc}")
        for data in bounded_inputs:
            if capped:
                break
            for family in family_order:
                if capped:
                    break
                if family == "aes" and AES and len(key) in (16, 24, 32) and data:
                    ctr_specs: list[tuple[str, Any, int, bytes]] = []
                    gcm_specs: list[tuple[str, Any, int, bytes]] = []
                    other_specs: list[tuple[str, Any, int, bytes]] = [
                        ("AES-ECB", lambda key=key: AES.new(key, AES.MODE_ECB), 16, b"")
                    ]
                    for iv in bounded_ivs:
                        if len(iv) == 12:
                            gcm_specs.append(
                                (
                                    "AES-GCM",
                                    lambda key=key, iv=iv: AES.new(key, AES.MODE_GCM, nonce=iv),
                                    16,
                                    iv,
                                )
                            )
                        elif len(iv) == 16:
                            ctr_specs.append(
                                (
                                    "AES-CTR",
                                    lambda key=key, iv=iv: AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv),
                                    16,
                                    iv,
                                )
                            )
                            other_specs.extend(
                                [
                                    ("AES-CBC", lambda key=key, iv=iv: AES.new(key, AES.MODE_CBC, iv), 16, iv),
                                    ("AES-CFB", lambda key=key, iv=iv: AES.new(key, AES.MODE_CFB, iv), 16, iv),
                                    ("AES-OFB", lambda key=key, iv=iv: AES.new(key, AES.MODE_OFB, iv), 16, iv),
                                ]
                            )
                    if prefer_gcm:
                        cipher_specs = gcm_specs + ctr_specs + other_specs
                    elif prefer_ctr:
                        cipher_specs = ctr_specs + gcm_specs + other_specs
                    else:
                        cipher_specs = other_specs + ctr_specs + gcm_specs
                    for label, maker, block_size, used_iv in cipher_specs:
                        if capped:
                            break
                        if label == "AES-GCM" and len(data) > 16:
                            try:
                                verified = maker().decrypt_and_verify(data[:-16], data[-16:])
                                if add("AES-GCM-tag", "decrypt", verified, key, used_iv):
                                    capped = True
                                    break
                            except ValueError:
                                pass
                            except Exception as exc:
                                errors.append(f"AES-GCM-tag decrypt failed: {exc}")
                        for direction in ["decrypt", "encrypt"]:
                            try:
                                if ("ECB" in label or "CBC" in label) and len(data) % block_size != 0:
                                    continue
                                out = getattr(maker(), direction)(data)
                                if add(label, direction, out, key, used_iv):
                                    capped = True
                                    break
                                if label != "AES-GCM":
                                    unpadded = _unpad_pkcs7(out, block_size)
                                    if unpadded != out and add(f"{label}-pkcs7", f"{direction}-unpad", unpadded, key, used_iv):
                                        capped = True
                                        break
                            except Exception as exc:
                                errors.append(f"{label} {direction} failed: {exc}")
                elif family == "chacha20" and ChaCha20 and len(key) == 32 and data:
                    for iv in bounded_ivs:
                        if capped:
                            break
                        if len(iv) not in (8, 12):
                            continue
                        try:
                            out = ChaCha20.new(key=key, nonce=iv).decrypt(data)
                            if add("ChaCha20", "apply", out, key, iv):
                                capped = True
                        except Exception as exc:
                            errors.append(f"ChaCha20 failed: {exc}")
                elif family == "arc4" and 1 <= len(key) <= 256 and data:
                    try:
                        arc4_out = ARC4.new(key).decrypt(data) if ARC4 else _rc4_crypt(key, data)
                        if add("ARC4", "apply", arc4_out, key, b""):
                            capped = True
                    except Exception as exc:
                        errors.append(f"ARC4 failed: {exc}")
                elif family == "des" and DES and data and len(data) % 8 == 0 and (len(key) == 8 or des3_key is not None):
                    if len(key) == 8:
                        klass = DES
                        used_key = key
                        prefix = "DES"
                    else:
                        assert DES3 is not None
                        assert des3_key is not None
                        klass = DES3
                        used_key = des3_key
                        prefix = "3DES"
                    cipher_specs = [
                        (
                            f"{prefix}-ECB",
                            lambda klass=klass, used_key=used_key: klass.new(used_key, klass.MODE_ECB),
                            8,
                            b"",
                        )
                    ]
                    for iv in bounded_ivs:
                        if len(iv) == 8:
                            cipher_specs.append(
                                (
                                    f"{prefix}-CBC",
                                    lambda klass=klass, used_key=used_key, iv=iv: klass.new(used_key, klass.MODE_CBC, iv),
                                    8,
                                    iv,
                                )
                            )
                    for label, maker, block_size, used_iv in cipher_specs:
                        if capped:
                            break
                        for direction in ["decrypt", "encrypt"]:
                            try:
                                out = getattr(maker(), direction)(data)
                                if add(label, direction, out, used_key, used_iv):
                                    capped = True
                                    break
                                unpadded = _unpad_pkcs7(out, block_size)
                                if unpadded != out and add(f"{label}-pkcs7", f"{direction}-unpad", unpadded, used_key, used_iv):
                                    capped = True
                                    break
                            except Exception as exc:
                                errors.append(f"{label} {direction} failed: {exc}")
                elif family == "xor" and 1 <= len(key) <= 256 and data:
                    if add("XOR", "apply", _xor_repeat(data, key), key, b""):
                        capped = True
    return _dedupe(candidates, ["label", "direction", "hex"])[:_MAX_SOLVE_CANDIDATES], errors[:100]


def _hash_candidates(keys: list[bytes], inputs: list[bytes]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    bounded_keys = list(dict.fromkeys(keys))[:_MAX_SOLVE_ITEMS]
    bounded_inputs = list(
        dict.fromkeys(blob for blob in inputs if len(blob) <= _MAX_SOLVE_INPUT_BYTES)
    )[:_MAX_SOLVE_ITEMS]
    for data in bounded_inputs:
        for name, maker in [
            ("md5", hashlib.md5),
            ("sha1", hashlib.sha1),
            ("sha256", hashlib.sha256),
            ("sha384", hashlib.sha384),
            ("sha512", hashlib.sha512),
        ]:
            digest = maker(data).digest()
            candidates.append(
                {
                    "label": name,
                    "direction": "digest",
                    "key_len": 0,
                    "iv_len": 0,
                    "size": len(digest),
                    "hex": digest.hex(),
                }
            )
            if len(candidates) >= _MAX_SOLVE_CANDIDATES:
                return _dedupe(candidates, ["label", "direction", "hex"])[:_MAX_SOLVE_CANDIDATES]
    for key in bounded_keys:
        for data in bounded_inputs:
            for name, digestmod in [
                ("hmac-md5", hashlib.md5),
                ("hmac-sha1", hashlib.sha1),
                ("hmac-sha256", hashlib.sha256),
                ("hmac-sha384", hashlib.sha384),
                ("hmac-sha512", hashlib.sha512),
            ]:
                digest = hmac.new(key, data, digestmod).digest()
                candidates.append(
                    {
                        "label": name,
                        "direction": "digest",
                        "key_len": len(key),
                        "iv_len": 0,
                        "size": len(digest),
                        "hex": digest.hex(),
                    }
                )
                if len(candidates) >= _MAX_SOLVE_CANDIDATES:
                    return _dedupe(candidates, ["label", "direction", "hex"])[:_MAX_SOLVE_CANDIDATES]
    return _dedupe(candidates, ["label", "direction", "hex"])[:_MAX_SOLVE_CANDIDATES]


def _candidate_output_path(source: Path, index: int, label: str, direction: str, output_subdir: str = "") -> Path:
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)
    out_dir = ensure_child_path(_unpack_exports_dir(), "crypto-solve", safe_subdir, label="crypto solve dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / f"{slug(source.stem)}-{index:03d}-{slug(label)}-{slug(direction)}-{_stamp()}.bin"


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'idempotent': False},
    profiles=SHARED_BINARY_ANALYSIS,
)
def solve_crypto_from_evidence(
    result_json_path: str,
    output_subdir: str = "",
    algorithm_hint: str = "",
    carve_matches: bool = True,
) -> dict[str, Any]:
    """从 Frida key/IV/input/output evidence 自动尝试常见解密/hash/HMAC，落盘命中结果并可继续 carve PE/DEX。"""
    source, data = _load_json(result_json_path)
    messages = _messages_from_result(data)
    evidence = _crypto_evidence_from_messages(messages, source=source, data=data)
    key_items = _bytes_items(evidence.get("keys", []))
    iv_items = _bytes_items(evidence.get("ivs", []))
    input_items = _bytes_items(evidence.get("inputs", []))
    output_items = _bytes_items(evidence.get("outputs", []))

    keys = [blob for _item, blob in key_items]
    ivs = [blob for _item, blob in iv_items]
    inputs = [blob for _item, blob in input_items]
    expected_outputs = [blob for _item, blob in output_items]

    effective_hint = algorithm_hint.strip() or " ".join(str(a) for a in evidence.get("algorithms", []))
    cipher_candidates, cipher_errors = _crypto_transform_candidates(
        keys, ivs, inputs, algorithm_hint=effective_hint
    )
    hash_candidates = _hash_candidates(keys, inputs)
    all_candidates = cipher_candidates + hash_candidates

    matches: list[dict[str, Any]] = []
    expected_hex = {blob.hex(): index for index, blob in enumerate(expected_outputs)}
    norm_hint = "".join(ch for ch in effective_hint.lower() if ch.isalnum())

    def _hint_matches_label(label: str) -> bool:
        if not norm_hint:
            return False
        norm_label = "".join(ch for ch in label.lower() if ch.isalnum())
        if not norm_label:
            return False
        if ("hmac" in norm_label) != ("hmac" in norm_hint):
            return False
        if norm_label in norm_hint:
            return True
        if norm_label.startswith("aes") and "aes" in norm_hint and norm_label[3:] in norm_hint:
            return True
        return False

    for candidate in all_candidates:
        value = str(candidate.get("hex", ""))
        if value in expected_hex:
            out_idx = expected_hex[value]
            raw_item = output_items[out_idx][0] if out_idx < len(output_items) else {}
            match_entry: dict[str, Any] = {**candidate, "expected_output_index": out_idx}
            if isinstance(raw_item, dict):
                raw_stage = str(
                    raw_item.get("stage")
                    or ((raw_item.get("payload") or {}).get("stage") if isinstance(raw_item.get("payload"), dict) else "")
                    or ""
                ).strip()
                if raw_stage:
                    match_entry["source_stage"] = raw_stage
                if raw_item.get("api"):
                    match_entry["source_api"] = str(raw_item["api"])
            matches.append(match_entry)

    if len(matches) > 1:
        matches = [
            m
            for _rank, m in sorted(
                enumerate(matches),
                key=lambda pair: (
                    1 if str(pair[1].get("source_stage", "")).lower() == "noise" else 0,
                    0 if _hint_matches_label(str(pair[1].get("label", ""))) else 1,
                    pair[0],
                ),
            )
        ]

    materialized: list[dict[str, Any]] = []
    targets_to_materialize = (
        matches[:100]
        if matches
        else [
            {"label": "captured-output", "direction": "captured", "hex": blob.hex(), "size": len(blob)}
            for blob in expected_outputs[:100]
        ]
    )
    for index, item in enumerate(targets_to_materialize):
        value = str(item.get("hex", ""))
        if not value:
            continue
        try:
            blob = bytes.fromhex(value)
        except ValueError:
            continue
        path = _candidate_output_path(
            source,
            index,
            str(item.get("label", "candidate")),
            str(item.get("direction", "output")),
            output_subdir,
        )
        path.write_bytes(blob)
        entry: dict[str, Any] = {
            "path": str(path),
            "size": len(blob),
            "sha256": triage.hashes(path)["sha256"],
            "entropy": _entropy(blob),
            "candidate": item,
        }
        if carve_matches and len(blob) >= 128 and str(item.get("direction", "")) != "digest":
            entry["carve"] = carve_payloads_from_dump(
                str(path),
                output_subdir=slug(output_subdir) if output_subdir.strip() else slug(source.stem),
                import_to_samples=True,
                max_candidates=10,
                min_size=128,
                run_triage=True,
            )
        materialized.append(entry)

    manifest: dict[str, Any] = {
        "source_path": str(source),
        "algorithm_hint": algorithm_hint,
        "evidence_counts": {
            "keys": len(keys),
            "ivs": len(ivs),
            "inputs": len(inputs),
            "outputs": len(expected_outputs),
        },
        "candidate_count": len(all_candidates),
        "match_count": len(matches),
        "matches": matches[:100],
        "materialized_outputs": materialized,
        "solver_errors": cipher_errors,
        "evidence_preview": {
            "algorithms": evidence.get("algorithms", []),
            "events": evidence.get("events_preview", [])[:20],
        },
        "next_actions": [
            "If match_count > 0, inspect materialized outputs and carve results; run sample_full_workup on carved payloads.",
            "If match_count == 0 but outputs exist, inspect captured-output materialized buffers; many decrypt APIs already return plaintext directly.",
            "If no useful output appears, collect a longer Frida run or add algorithm-specific mode/padding from the captured API events.",
        ],
    }
    manifest_path = _unpack_exports_dir() / f"{slug(source.stem)}-crypto-solve-{_stamp()}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


@_tool(
    audit=True,
    effects={'writes_filesystem': True, 'launches_process': True, 'idempotent': False},
    profiles=SHARED_BINARY_ANALYSIS,
)
def postprocess_frida_crypto_result(
    result_json_path: str,
    output_subdir: str = "",
    algorithm_hint: str = "",
    include_replay: bool = True,
    extract_buffers: bool = True,
    carve: bool = True,
) -> dict[str, Any]:
    """对 Frida crypto/unpack JSON 一键执行 parse、solve、replay scaffold、buffer extract/carve，并输出总 manifest。"""
    source, data = _load_json(result_json_path)
    messages = _messages_from_result(data)
    evidence = _crypto_evidence_from_messages(messages, source=source, data=data)
    safe_subdir = slug(output_subdir) if output_subdir.strip() else slug(source.stem)

    steps: list[dict[str, Any]] = []

    def run_step(name: str, func: Any, *args: Any) -> dict[str, Any]:
        try:
            result = func(*args)
            step = {"name": name, "status": "ok", "result": result}
        except Exception as exc:
            step = {"name": name, "status": "error", "error": str(exc)}
        steps.append(step)
        return step

    parse_step = run_step("parse_android_crypto_unpack_result", parse_android_crypto_unpack_result, str(source), "")
    solve_step = run_step(
        "solve_crypto_from_evidence", solve_crypto_from_evidence, str(source), safe_subdir, algorithm_hint, carve
    )
    replay_step: dict[str, Any] | None = None
    if include_replay:
        replay_step = run_step(
            "make_crypto_replay_scaffold", make_crypto_replay_scaffold, str(source), "", algorithm_hint
        )
    extract_step: dict[str, Any] | None = None
    if extract_buffers:
        extract_step = run_step("extract_frida_buffers", extract_frida_buffers, str(source), safe_subdir, carve, True, 50)

    solved = solve_step.get("result") if isinstance(solve_step.get("result"), dict) else {}
    parsed = parse_step.get("result") if isinstance(parse_step.get("result"), dict) else {}
    extracted = extract_step.get("result") if extract_step and isinstance(extract_step.get("result"), dict) else {}
    replay = replay_step.get("result") if replay_step and isinstance(replay_step.get("result"), dict) else {}

    carved_payloads: list[dict[str, Any]] = []
    for source_item in list(solved.get("materialized_outputs", [])) + list(extracted.get("buffers", [])):
        if not isinstance(source_item, dict):
            continue
        carve_result = source_item.get("carve")
        if not isinstance(carve_result, dict):
            continue
        for candidate in carve_result.get("candidates", []) if isinstance(carve_result.get("candidates"), list) else []:
            if isinstance(candidate, dict):
                carved_payloads.append(candidate)

    manifest: dict[str, Any] = {
        "source_path": str(source),
        "message_count": len(messages),
        "output_subdir": safe_subdir,
        "evidence_counts": {
            "algorithms": len(evidence.get("algorithms", [])),
            "keys": len(evidence.get("keys", [])),
            "ivs": len(evidence.get("ivs", [])),
            "inputs": len(evidence.get("inputs", [])),
            "outputs": len(evidence.get("outputs", [])),
        },
        "android_parse_output": parsed.get("output_path", ""),
        "crypto_solve_manifest": solved.get("manifest_path", ""),
        "crypto_solve_match_count": solved.get("match_count", 0),
        "crypto_replay_script": replay.get("script_path", ""),
        "frida_buffer_manifest": extracted.get("manifest_path", ""),
        "carved_payload_count": len(carved_payloads),
        "carved_payloads": carved_payloads[:50],
        "steps": steps,
        "next_actions": [
            "Run sample_full_workup on carved_payloads[].sample_path when present.",
            "If crypto_solve_match_count is zero, inspect crypto_replay_script and captured-output materialized buffers.",
            "For Android, use android_parse_output dex/native paths to pull additional artifacts from the device.",
        ],
    }
    manifest_path = _unpack_exports_dir() / f"{slug(source.stem)}-frida-crypto-postprocess-{_stamp()}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest
