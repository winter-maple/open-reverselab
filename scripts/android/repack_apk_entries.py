from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import uuid
from pathlib import Path
import zipfile

_APK_V1_SIG_RE = re.compile(
    r"^META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))$",
    re.IGNORECASE,
)


def _is_v1_signature_entry(zip_name: str) -> bool:
    return bool(_APK_V1_SIG_RE.match(zip_name))


def _validate_zip_entry_name(zip_name: str) -> str:
    cleaned = zip_name.strip()
    if not cleaned or cleaned.startswith("/") or "\\" in cleaned:
        raise ValueError(f"Invalid zip entry name: {zip_name!r}")
    parts = cleaned.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"Invalid zip entry name (traversal or empty segment): {zip_name!r}")
    return cleaned


def copy_with_replacements(
    src_apk: Path,
    dst_apk: Path,
    replacements: dict[str, Path],
    *,
    strip_signature: bool = True,
) -> None:
    validated = {_validate_zip_entry_name(name): payload for name, payload in replacements.items()}
    dst_apk.parent.mkdir(parents=True, exist_ok=True)
    tmp_apk = dst_apk.parent / f".{dst_apk.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        with zipfile.ZipFile(src_apk, "r") as src, zipfile.ZipFile(
            tmp_apk, "w"
        ) as dst:
            written: set[str] = set()

            for info in src.infolist():
                name = info.filename
                if name in written:
                    continue
                payload = validated.get(name)
                if payload is None and strip_signature and _is_v1_signature_entry(name):
                    continue
                if payload is None:
                    data = src.read(info)
                else:
                    data = payload.read_bytes()
                written.add(name)

                new_info = zipfile.ZipInfo(name)
                new_info.date_time = info.date_time
                new_info.compress_type = info.compress_type
                new_info.comment = info.comment
                new_info.extra = info.extra
                # Only preserve UTF-8 filename flag (0x800); avoid carrying
                # data-descriptor (0x08) or encryption bits into writestr().
                new_info.flag_bits = info.flag_bits & 0x800
                new_info.create_system = info.create_system
                new_info.external_attr = info.external_attr
                dst.writestr(new_info, data)

            for name, payload in validated.items():
                if name in written:
                    continue
                new_info = zipfile.ZipInfo(name)
                new_info.compress_type = zipfile.ZIP_DEFLATED
                dst.writestr(new_info, payload.read_bytes())

        os.replace(tmp_apk, dst_apk)
    except BaseException:
        tmp_apk.unlink(missing_ok=True)
        raise


def parse_mapping(values: list[str]) -> dict[str, Path]:
    mapping: dict[str, Path] = {}
    for value in values:
        if "=" not in value:
            raise ValueError(f"Invalid mapping: {value!r}, expected zip_name=path")
        zip_name, raw_path = value.split("=", 1)
        safe_zip_name = _validate_zip_entry_name(zip_name)
        path = Path(raw_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(path)
        mapping[safe_zip_name] = path
    return mapping


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Repack an APK while replacing or adding selected entries."
    )
    parser.add_argument("src_apk", help="Source APK path")
    parser.add_argument("dst_apk", help="Destination APK path")
    parser.add_argument(
        "--entry",
        action="append",
        default=[],
        help="Replacement/addition mapping in the form zip_name=local_path",
    )
    parser.add_argument(
        "--backup",
        action="store_true",
        help="Copy the source APK next to the destination as *.bak before writing",
    )
    parser.add_argument(
        "--keep-signature",
        action="store_true",
        help="Preserve existing META-INF v1 signature files instead of stripping them",
    )
    args = parser.parse_args()

    src_apk = Path(args.src_apk).resolve()
    dst_apk = Path(args.dst_apk).resolve()
    replacements = parse_mapping(args.entry)

    if args.backup:
        backup_source = dst_apk if dst_apk.exists() else src_apk
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_source, dst_apk.with_suffix(dst_apk.suffix + ".bak"))

    copy_with_replacements(
        src_apk,
        dst_apk,
        replacements,
        strip_signature=not args.keep_signature,
    )
    print(
        json.dumps(
            {
                "src_apk": str(src_apk),
                "dst_apk": str(dst_apk),
                "entries": sorted(replacements),
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
