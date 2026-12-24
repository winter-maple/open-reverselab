"""Crypto replay scaffold script generation from Frida evidence."""

from __future__ import annotations

import json
from typing import Any

from ...errors import ToolError
from ...paths import anchor_path, ensure_under, is_root_itself
from ...registry import _tool
from ...effects import WRITES_ARTIFACT
from ...profiles import SHARED_BINARY_ANALYSIS
from ...utils import slug
from ._common import (
    _clean_comment,
    _load_json,
    _messages_from_result,
    _scripts_dir,
    _stamp,
    _unpack_exports_dir,
)
from ._parser import _crypto_evidence_from_messages


def _python_literal_bytes(items: list[dict[str, Any]], name: str) -> str:
    lines = [f"{name} = ["]
    for item in items:
        value = str(item.get("hex", "")).strip()
        if not value:
            continue
        try:
            bytes.fromhex(value)
        except ValueError:
            continue
        comment = (
            f"{_clean_comment(item.get('event'))} "
            f"{_clean_comment(item.get('algorithm'))} "
            f"{_clean_comment(item.get('role'))}"
        ).strip()
        lines.append(f"    bytes.fromhex({value!r}),  # {comment}")
    lines.append("]")
    return "\n".join(lines)


def _replay_script_text(evidence: dict[str, Any], source_path: str, algorithm_hint: str) -> str:
    algorithms = evidence.get("algorithms", [])
    hint = algorithm_hint.strip() or (str(algorithms[0]) if algorithms else "")
    safe_doc_source = _clean_comment(source_path).replace("\\", "\\\\").replace('"""', r'\"\"\"')
    safe_doc_hint = _clean_comment(hint).replace("\\", "\\\\").replace('"""', r'\"\"\"')
    return f'''#!/usr/bin/env python3
"""
ReverseLab crypto replay scaffold.

Source evidence: {safe_doc_source}
Algorithm hint: {safe_doc_hint}

This script is intentionally a scaffold: it tries common modes when enough
key/iv/input/output evidence exists, and prints candidates for the AI/operator
to compare against captured output.
"""

from __future__ import annotations

import base64
import hashlib
import hmac


ALGORITHM_HINT = {hint!r}
{_python_literal_bytes(evidence.get("keys", []), "KEYS")}
{_python_literal_bytes(evidence.get("ivs", []), "IVS")}
{_python_literal_bytes(evidence.get("inputs", []), "INPUTS")}
{_python_literal_bytes(evidence.get("outputs", []), "EXPECTED_OUTPUTS")}


def unpad_pkcs7(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 0 < pad <= block_size and data.endswith(bytes([pad]) * pad):
        return data[:-pad]
    return data


def show(label: str, data: bytes) -> None:
    preview = data[:96]
    marker = " MATCH" if any(data == expected for expected in EXPECTED_OUTPUTS) else ""
    print(f"{{label}}{{marker}} len={{len(data)}} hex={{preview.hex()}} ascii={{preview!r}}")


def try_xor() -> None:
    for key in KEYS:
        if not (1 <= len(key) <= 256):
            continue
        klen = len(key)
        for data in INPUTS:
            if not data:
                continue
            out = bytes(b ^ key[idx % klen] for idx, b in enumerate(data))
            show("XOR", out)


def try_block_ciphers() -> None:
    try:
        from Crypto.Cipher import AES, DES, DES3, ARC4
    except Exception as exc:
        print("pycryptodome is not installed; install it or port constants into your preferred crypto library:", exc)
        return
    try:
        from Crypto.Cipher import ChaCha20
    except Exception:
        ChaCha20 = None

    for key in KEYS:
        for data in INPUTS:
            if len(key) in (16, 24, 32):
                ciphers = []
                if len(data) % 16 == 0:
                    ciphers.append(("AES-ECB", lambda key=key: AES.new(key, AES.MODE_ECB)))
                for iv in IVS:
                    if len(iv) == 12:
                        if len(data) > 16:
                            try:
                                out = AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(data[:-16], data[-16:])
                                show("AES-GCM-tag", out)
                            except ValueError:
                                pass
                            except Exception as exc:
                                print("AES-GCM-tag failed", exc)
                        try:
                            out = AES.new(key, AES.MODE_GCM, nonce=iv).decrypt(data)
                            show("AES-GCM", out)
                        except Exception as exc:
                            print("AES-GCM failed", exc)
                    elif len(iv) == 16:
                        if len(data) % 16 == 0:
                            ciphers.append(("AES-CBC", lambda key=key, iv=iv: AES.new(key, AES.MODE_CBC, iv)))
                        ciphers.extend([
                            ("AES-CFB", lambda key=key, iv=iv: AES.new(key, AES.MODE_CFB, iv)),
                            ("AES-OFB", lambda key=key, iv=iv: AES.new(key, AES.MODE_OFB, iv)),
                            ("AES-CTR", lambda key=key, iv=iv: AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv)),
                        ])
                for name, maker in ciphers:
                    try:
                        out = maker().decrypt(data)
                        show(name, out)
                        show(name + "-unpad", unpad_pkcs7(out, 16))
                    except Exception as exc:
                        print(name, "failed", exc)
            if ChaCha20 and len(key) == 32:
                for iv in IVS:
                    if len(iv) in (8, 12):
                        try:
                            out = ChaCha20.new(key=key, nonce=iv).decrypt(data)
                            show("ChaCha20", out)
                        except Exception as exc:
                            print("ChaCha20 failed", exc)
            if 1 <= len(key) <= 256:
                try:
                    out = ARC4.new(key).decrypt(data)
                    show("ARC4", out)
                except Exception as exc:
                    print("ARC4 failed", exc)
            if len(key) in (8, 16, 24) and len(data) % 8 == 0:
                if len(key) == 8:
                    klass = DES
                    des_key = key
                    prefix = "DES"
                else:
                    klass = DES3
                    prefix = "3DES"
                    try:
                        des_key = DES3.adjust_key_parity(key)
                    except ValueError:
                        des_key = None
                if des_key is not None:
                    des_ciphers = [(f"{{prefix}}-ECB", lambda klass=klass, des_key=des_key: klass.new(des_key, klass.MODE_ECB))]
                    for iv in IVS:
                        if len(iv) == 8:
                            des_ciphers.append(
                                (f"{{prefix}}-CBC", lambda klass=klass, des_key=des_key, iv=iv: klass.new(des_key, klass.MODE_CBC, iv))
                            )
                    for name, maker in des_ciphers:
                        try:
                            out = maker().decrypt(data)
                            show(name, out)
                            show(name + "-unpad", unpad_pkcs7(out, 8))
                        except Exception as exc:
                            print(name, "failed", exc)


def try_hashes() -> None:
    for data in INPUTS:
        show("md5", hashlib.md5(data).digest())
        show("sha1", hashlib.sha1(data).digest())
        show("sha256", hashlib.sha256(data).digest())
        show("sha384", hashlib.sha384(data).digest())
        show("sha512", hashlib.sha512(data).digest())
    for key in KEYS:
        for data in INPUTS:
            show("hmac-md5", hmac.new(key, data, hashlib.md5).digest())
            show("hmac-sha1", hmac.new(key, data, hashlib.sha1).digest())
            show("hmac-sha256", hmac.new(key, data, hashlib.sha256).digest())
            show("hmac-sha384", hmac.new(key, data, hashlib.sha384).digest())
            show("hmac-sha512", hmac.new(key, data, hashlib.sha512).digest())


def compare_expected() -> None:
    if not EXPECTED_OUTPUTS:
        return
    print("Expected captured outputs:")
    for out in EXPECTED_OUTPUTS:
        show("expected", out)


def main() -> None:
    print("algorithm hint:", ALGORITHM_HINT)
    print("keys:", [len(x) for x in KEYS], "ivs:", [len(x) for x in IVS], "inputs:", [len(x) for x in INPUTS], "outputs:", [len(x) for x in EXPECTED_OUTPUTS])
    compare_expected()
    try_xor()
    try_block_ciphers()
    try_hashes()


if __name__ == "__main__":
    main()
'''


@_tool(audit=True, effects=WRITES_ARTIFACT, profiles=SHARED_BINARY_ANALYSIS)
def make_crypto_replay_scaffold(
    result_json_path: str,
    output_path: str = "",
    algorithm_hint: str = "",
) -> dict[str, Any]:
    """从 Frida crypto 证据生成可运行的 Python 解密/Hash/HMAC 复现脚本骨架。"""
    source, data = _load_json(result_json_path)
    messages = _messages_from_result(data)
    evidence = _crypto_evidence_from_messages(messages, source=source, data=data)
    out_dir = _scripts_dir() / "crypto_replay"
    out_dir.mkdir(parents=True, exist_ok=True)
    if output_path.strip():
        destination = ensure_under(anchor_path(output_path), [out_dir], "crypto replay output")
        if is_root_itself(destination, [out_dir]):
            raise ToolError(f"refusing to write crypto replay script to output root itself: {destination}")
    else:
        destination = out_dir / f"{slug(source.stem)}-crypto-replay-{_stamp()}.py"
    destination.parent.mkdir(parents=True, exist_ok=True)
    script = _replay_script_text(evidence, str(source), algorithm_hint)
    destination.write_text(script, encoding="utf-8")
    manifest: dict[str, Any] = {
        "source_path": str(source),
        "script_path": str(destination),
        "algorithm_hint": algorithm_hint,
        "evidence": evidence,
        "next_actions": [
            "Run the replay script and compare candidate plaintext with captured crypto_output.",
            "If no mode matches, inspect Cipher.getAlgorithm/API events and add the exact mode/padding.",
            "Feed recovered plaintext/payload into carve_payloads_from_dump.",
        ],
    }
    manifest_path = _unpack_exports_dir() / f"{slug(source.stem)}-crypto-replay-{_stamp()}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest
