"""Android crypto/unpack Frida evidence parser."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ...errors import ToolError
from ...paths import anchor_path, ensure_under, is_root_itself
from ...registry import _tool
from ...effects import WRITES_ARTIFACT
from ...profiles import ANDROID_CORE
from ...utils import slug
from ._buffers import _buffer_bytes
from ._common import (
    _dedupe,
    _load_json,
    _messages_from_result,
    _stamp,
    _unpack_exports_dir,
)


def _payloads(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for message in messages:
        payload = message.get("payload")
        if isinstance(payload, dict):
            items.append(payload)
    return items


def _event_matches(payload: dict[str, Any], terms: list[str]) -> bool:
    event = str(payload.get("event", "")).lower()
    return any(term in event for term in terms)


def _normalize_hex(raw: Any) -> str:
    value = str(raw or "").strip()
    if value and re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) % 2 == 0:
        return value.lower()
    return ""


def _hex_from_payload(payload: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = _normalize_hex(payload.get(key, ""))
        if value:
            return value
    return ""


def _crypto_evidence_from_messages(
    messages: list[dict[str, Any]],
    source: Path | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    keys: list[dict[str, Any]] = []
    ivs: list[dict[str, Any]] = []
    inputs: list[dict[str, Any]] = []
    outputs: list[dict[str, Any]] = []
    algorithms: list[str] = []
    events: list[dict[str, Any]] = []

    for index, message in enumerate(messages):
        payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
        if not payload:
            continue
        events.append(payload)
        for field in ["cipher_algorithm", "algorithm", "algorithm_hint"]:
            value = str(payload.get(field, "")).strip()
            if value and value not in algorithms:
                algorithms.append(value)
        role = str(payload.get("buffer_role", "")).lower()
        data_hex = ""
        if source is not None:
            blob = _buffer_bytes(message, source, data)
            if blob is not None:
                data_hex = blob.hex()
        if not data_hex:
            data_hex = _normalize_hex(
                message.get("data_hex")
                or payload.get("data_hex")
                or message.get("data_hex_preview")
                or payload.get("data_hex_preview")
            )
        stage = str(payload.get("stage") or "").strip().lower()
        item = {
            "message_index": index,
            "event": payload.get("event", ""),
            "api": payload.get("api", ""),
            "stage": stage,
            "algorithm": (
                payload.get("cipher_algorithm")
                or payload.get("algorithm")
                or payload.get("algorithm_hint")
                or ""
            ),
            "role": role,
            "size": payload.get("size") or payload.get("output_length") or payload.get("output_len") or message.get("data_size") or 0,
            "hex": data_hex,
            "payload": payload,
        }
        if data_hex:
            if role in {"crypto_key", "crypto_key_blob"}:
                keys.append(item)
            elif role in {"crypto_iv", "crypto_nonce"}:
                ivs.append(item)
            elif role in {"crypto_input", "mac_input", "digest_input"}:
                inputs.append(item)
            elif role in {"crypto_output", "mac_output", "digest_output"}:
                outputs.append(item)

        flat_key_hex = _hex_from_payload(payload, "key_hex")
        if flat_key_hex:
            keys.append({**item, "role": "crypto_key", "hex": flat_key_hex})
        flat_iv_hex = _hex_from_payload(payload, "iv_hex", "nonce_hex")
        if flat_iv_hex:
            ivs.append({**item, "role": "crypto_iv", "hex": flat_iv_hex})
        flat_input_hex = _hex_from_payload(payload, "input_hex", "plaintext_hex")
        if flat_input_hex:
            inputs.append({**item, "role": "crypto_input", "hex": flat_input_hex})
        flat_output_hex = _hex_from_payload(payload, "output_hex", "ciphertext_hex", "digest_hex")
        if flat_output_hex:
            outputs.append({**item, "role": "crypto_output", "hex": flat_output_hex})

        key_hex = _hex_from_payload(payload, "key_hex_preview")
        if key_hex:
            keys.append({**item, "role": "crypto_key_preview", "hex": key_hex})
        iv_hex = _hex_from_payload(payload, "iv_hex_preview", "nonce_hex_preview")
        if iv_hex:
            ivs.append({**item, "role": "crypto_iv_preview", "hex": iv_hex})

    def _prioritize_non_noise(items: list[dict[str, Any]], dedupe_keys: list[str]) -> list[dict[str, Any]]:
        ordered = sorted(
            items,
            key=lambda entry: (1 if str(entry.get("stage") or "").lower() == "noise" else 0),
        )
        return _dedupe(ordered, dedupe_keys)[:64]

    return {
        "algorithms": algorithms,
        "keys": _prioritize_non_noise(keys, ["role", "hex", "algorithm"]),
        "ivs": _prioritize_non_noise(ivs, ["role", "hex"]),
        "inputs": _prioritize_non_noise(inputs, ["role", "hex", "event"]),
        "outputs": _prioritize_non_noise(outputs, ["role", "hex", "event"]),
        "events_preview": events[:50],
    }


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=ANDROID_CORE)
def parse_android_crypto_unpack_result(result_json_path: str, output_path: str = "") -> dict[str, Any]:
    """解析 android_crypto_unpack_recipe/Frida JSON，提取 key/iv、crypto op、动态 dex、native loader、mmap/mprotect、RegisterNatives 证据。"""
    source, data = _load_json(result_json_path)
    payloads = _payloads(_messages_from_result(data))
    key_iv: list[dict[str, Any]] = []
    crypto_ops: list[dict[str, Any]] = []
    dex_loaders: list[dict[str, Any]] = []
    native_loaders: list[dict[str, Any]] = []
    memory_maps: list[dict[str, Any]] = []
    jni_registers: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for payload in payloads:
        if "error" in payload:
            errors.append(payload)
        if _event_matches(payload, ["secretkeyspec", "ivparameterspec", "gcmparameterspec"]):
            key_iv.append(payload)
        if _event_matches(payload, ["cipher", "messagedigest", "mac."]):
            crypto_ops.append(payload)
        if _event_matches(payload, ["dexclassloader", "pathclassloader", "inmemorydexclassloader"]):
            dex_loaders.append(payload)
        if _event_matches(payload, ["dlopen", "system.load", "runtime.load"]):
            native_loaders.append(payload)
        if _event_matches(payload, ["mmap", "mprotect", "munmap"]):
            memory_maps.append(payload)
        if _event_matches(payload, ["registernatives"]):
            jni_registers.append(payload)

    dex_paths: list[str] = []
    native_paths: list[str] = []
    for payload in dex_loaders:
        for value in payload.values():
            if isinstance(value, list):
                for entry in value:
                    text = str(entry)
                    if re.search(r"\.(dex|apk|jar|zip)(?:$|[^\w])", text, re.I):
                        dex_paths.append(text)
            else:
                text = str(value)
                if re.search(r"\.(dex|apk|jar|zip)(?:$|[^\w])", text, re.I):
                    dex_paths.append(text)
    for payload in native_loaders:
        text = " ".join(str(value) for value in payload.values())
        for match in re.findall(r"[/A-Za-z0-9_.:-]+\.so", text):
            native_paths.append(match)

    parsed: dict[str, Any] = {
        "source_path": str(source),
        "message_payload_count": len(payloads),
        "key_iv": _dedupe(key_iv, ["event", "algorithm", "key_hex_preview", "iv_hex_preview", "nonce_hex_preview"])[:200],
        "crypto_ops": crypto_ops[:300],
        "dex_loaders": dex_loaders[:200],
        "native_loaders": native_loaders[:200],
        "memory_maps": memory_maps[:300],
        "jni_registers": jni_registers[:200],
        "dex_paths": sorted(set(dex_paths)),
        "native_paths": sorted(set(native_paths)),
        "errors": errors[:50],
        "next_actions": [
            "Use key_hex_preview/iv_hex_preview plus Cipher.doFinal sizes to reconstruct decrypt routines.",
            "Pull dex_paths/native_paths from the device when present and run Android/static workup on them.",
            "For RegisterNatives entries, attach a focused native_export_log hook or inspect the corresponding lib in Ghidra.",
            "For mmap/mprotect executable transitions, dump the mapped region from Frida or debugger and run carve_payloads_from_dump.",
        ],
    }
    unpack_dir = _unpack_exports_dir()
    raw_destination = (
        anchor_path(output_path)
        if output_path.strip()
        else unpack_dir / f"{slug(source.stem)}-android-crypto-unpack-parse-{_stamp()}.json"
    )
    destination = ensure_under(raw_destination, [unpack_dir], "android crypto/unpack parse output")
    if is_root_itself(destination, [unpack_dir]):
        raise ToolError(f"refusing to write android crypto/unpack parse output to directory root itself: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
    parsed["output_path"] = str(destination)
    return parsed
