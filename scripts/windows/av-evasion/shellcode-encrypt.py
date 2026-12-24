#!/usr/bin/env python3
"""
Shellcode 多层加密 — XOR / RC4 / 自定义 S-Box
输出 C 数组，可直接 #include 进 Loader。
"""
import argparse
import hashlib
import os
import sys
from pathlib import Path


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("encryption key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def rc4_encrypt(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("encryption key must not be empty")
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    result = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        result.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(result)


def custom_sbox_encrypt(data: bytes, sbox: bytes) -> bytes:
    if len(sbox) < 256:
        raise ValueError("sbox must contain at least 256 bytes")
    result = bytearray()
    for i, b in enumerate(data):
        result.append(sbox[b] ^ sbox[i % len(sbox)])
    return bytes(result)


def generate_sbox(seed: bytes) -> bytes:
    sbox = list(range(256))
    import random as _random
    _random.Random(hashlib.sha256(seed).digest()).shuffle(sbox)
    return bytes(sbox)


def to_c_array(data: bytes, name: str = "shellcode") -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        lines.append('    ' + ', '.join(f'0x{b:02x}' for b in chunk) + ',')
    body = '\n'.join(lines)
    return (
        f'// {len(data)} bytes\n'
        f'unsigned char {name}[] = {{\n{body}\n}};\n'
        f'unsigned int {name}_len = {len(data)};\n'
    )


def _base_stem(in_file: str) -> str:
    p = Path(in_file)
    return str(p.with_suffix("")) if p.suffix.lower() == ".bin" else in_file


def _parse_key(key_str: str) -> bytes:
    if key_str and len(key_str) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in key_str):
        return bytes.fromhex(key_str)
    return key_str.encode("utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Encrypt shellcode with XOR / RC4 / custom S-Box layers and emit C arrays."
    )
    parser.add_argument("in_file", help="Input raw shellcode .bin file")
    parser.add_argument("key", nargs="?", default=None, help="Optional hex or UTF-8 key (random 16B hex if omitted)")
    parser.add_argument("--layers", default="xor,rc4", help="Comma-separated layers from xor,rc4,sbox")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    in_file = args.in_file
    key_str = args.key if args.key is not None else os.urandom(16).hex()
    key = _parse_key(key_str)
    if not key:
        raise ValueError("encryption key must not be empty")
    layers = [layer.strip().lower() for layer in args.layers.split(",") if layer.strip()]
    if not layers:
        raise ValueError("at least one encryption layer is required")
    valid_layers = {"xor", "rc4", "sbox"}
    for layer in layers:
        if layer not in valid_layers:
            raise ValueError(f"Unknown encryption layer: {layer!r}")

    with open(in_file, "rb") as f:
        data = f.read()

    base = _base_stem(in_file)
    print(f"[*] Input:  {len(data)} bytes")
    print(f"[*] Key:    {key.hex()}")
    print(f"[*] Layers: {', '.join(layers)}")

    for layer in layers:
        if layer == "xor":
            data = xor_encrypt(data, key)
            print(f"    XOR   -> {len(data)} bytes")
        elif layer == "rc4":
            data = rc4_encrypt(data, key)
            print(f"    RC4   -> {len(data)} bytes")
        elif layer == "sbox":
            sbox = generate_sbox(key)
            data = custom_sbox_encrypt(data, sbox)
            sbox_file = f"{base}_sbox.bin"
            with open(sbox_file, "wb") as f:
                f.write(sbox)
            print(f"    S-Box -> {len(data)} bytes (sbox -> {sbox_file})")

    with open(f"{base}_encrypted.c", "w", encoding="utf-8", newline="\n") as f:
        f.write(to_c_array(data, "encrypted_shellcode"))
    with open(f"{base}_key.c", "w", encoding="utf-8", newline="\n") as f:
        f.write(to_c_array(key, "decrypt_key"))
    print(f"[+] {base}_encrypted.c + {base}_key.c")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
