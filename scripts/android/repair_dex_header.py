from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import uuid
import zlib
from pathlib import Path

DEX_HEADER_SIZE = 0x70  # 112 bytes
_DEX_MAGIC_RE = re.compile(rb"dex\n\d{3}\x00")


def repair_dex_header(path: Path) -> dict[str, str | int]:
    data = bytearray(path.read_bytes())
    if len(data) < DEX_HEADER_SIZE or not _DEX_MAGIC_RE.fullmatch(bytes(data[:8])):
        raise ValueError(
            f"Not a valid DEX file (expected >= {DEX_HEADER_SIZE} bytes with dex\\nNNN\\x00 magic): {path}"
        )

    # Keep header file_size (offset 32..36) synchronized with actual payload size before hashing.
    data[32:36] = len(data).to_bytes(4, "little")

    signature = hashlib.sha1(data[32:]).digest()
    data[12:32] = signature

    checksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
    data[8:12] = checksum.to_bytes(4, "little")

    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return {
        "path": str(path),
        "file_size": len(data),
        "sha1": signature.hex(),
        "adler32_le": f"{checksum:08x}",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Repair dex file_size, SHA-1 signature, and Adler32 checksum in-place.")
    parser.add_argument("paths", nargs="+", help="DEX file paths to repair")
    args = parser.parse_args()

    for raw_path in args.paths:
        result = repair_dex_header(Path(raw_path).resolve())
        print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
