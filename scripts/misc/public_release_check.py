#!/usr/bin/env python3
"""Fail closed on common privacy leaks and broken public-release entrypoints."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
# 快速通道：明确已知的文本后缀。除此之外一律走 sniff_text() 内容嗅探，
# 避免"新后缀 = 自动漏扫"的盲区（实测曾漏掉 .html/.bat/.sh/.vue 以及 68 个无后缀文件）。
TEXT_EXTS = {
    ".md", ".py", ".ps1", ".json", ".toml", ".yaml", ".yml", ".js", ".txt", ".env",
    ".html", ".htm", ".css", ".sh", ".bash", ".bat", ".cmd", ".mjs", ".cjs",
    ".mts", ".ts", ".tsx", ".jsx", ".vue", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".cs", ".java", ".php", ".rb", ".go", ".rs", ".xml", ".svg", ".ini", ".cfg",
    ".conf", ".jsonc", ".jsonl", ".jsonld", ".yar", ".yara", ".patch", ".diff", ".sql",
}
# 扫描时只看开头这么多字节做二进制判定，避免为判类型读整个大文件。
SNIFF_BYTES = 8192
# 源码后缀：这些文件里 `x = y` 是常态，凭据赋值判定必须更严格（只认带引号的字面量）。
CODE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".vue",
    ".cs", ".java", ".c", ".h", ".cc", ".cpp", ".hpp", ".php", ".rb", ".go", ".rs",
    ".sh", ".bash", ".ps1", ".bat", ".cmd",
}
# 除 \t(09) \n(0a) \r(0d) 之外的控制字符；二进制文件里这些占比很高。
_CONTROL_BYTES = bytes([*range(0x09), *range(0x0E, 0x20)])
_CONTROL_TOLERANCE = 0.05
SECRET_PATTERNS = {
    "private key": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    ),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "GitHub fine-grained token": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "HuggingFace token": re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    "Windows user path": re.compile(r"\b[A-Za-z]:\\Users\\[^\\\s\"']+", re.I),
    "escaped Windows user path": re.compile(r"\b[A-Za-z]:\\\\Users\\\\[^\\\s\"']+", re.I),
    "forward-slash Windows user path": re.compile(r"\b[A-Za-z]:/" + r"Users/[^/\s\"']+", re.I),
    "Unix user path": re.compile(r"/(?:home|" + r"Users)/[^/\s\"']+"),
}
CRITICAL_FILES = [
    "scripts/misc/ai_context.py", "scripts/misc/ai_tool.py",
    "scripts/ctf-website/ctf_ai_next.py", "scripts/ctf-website/cve_chain_planner.py",
    "scripts/ctf-website/fingerprint_cve_pipeline.py",
]
STUB_MARKERS = ("not yet implemented", "backend not yet configured", "TODO: Plan CVE")
# 无论本机清单是否存在都必须拦截的历史私有 case 摘要（SHA-256，小写 token）。
# 使用单向哈希存储而非明文，避免在公开源码中反向暴露历史案例名。
FORBIDDEN_CASE_TOKEN_HASHES: frozenset[str] = frozenset({
    "0bad631c7f9bbf83dd2161792f6520b910457e5b1847574b04d8ca024addbf31",
    "a669a92cdcf4c153d473abd7fbd8ac615dfcd3e62b883b5df717144258faa406",
    "f741e68ed96c1e34325fdfa7c7d8368c18c484de4a91d84fb942fca6c616fa87",
    "24e7ab748cc1dc60db682a008aca5bef47575699a5408705459c6cc5284cfdf0",
    "167786611bc40cd4e3c6999343ff4cb9f3ad58d7767c7976ca11d9ba92e1000c",
})
_CASE_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+")
KB_DERIVED_FILES = {"site/public/llms-full.txt", "site/public/llms.txt"}
LOCAL_EVIDENCE_ROOTS = {
    "cases", "exports", "logs", "notes", "reports", "samples", "patches", "projects",
    "work", ".work", "lab", "src_ctf", "_archive", "private_release",
    ".reverselab-local", ".open-reverselab",
}
LOCAL_EVIDENCE_ALLOWED_NAMES = {"README.md", "AI-USAGE.md", ".gitkeep"}
PUBLIC_SKELETON_DIRS = {
    "_shared", "_quarantine", "_archive", "_templates", "unpacked",
    "android", "ctf-website", "general", "misc", "windows",
}
PUBLIC_GITKEEP_SUBDIRS = PUBLIC_SKELETON_DIRS | {
    "unpack", "carved", "crypto-solve", "frida-buffers", "audit",
    "ghidra", "iocs", "procmon", "sigma", "triage", "yara",
}


def is_allowed_public_skeleton(rel: Path) -> bool:
    parts = rel.parts
    if not parts or parts[0] not in LOCAL_EVIDENCE_ROOTS:
        return True
    if rel.name not in LOCAL_EVIDENCE_ALLOWED_NAMES:
        return False
    # 顶层目录骨架（如 cases/README.md、cases/AI-USAGE.md、logs/.gitkeep）
    if len(parts) == 2:
        return True
    # 板块级骨架（如 notes/windows/README.md、samples/_quarantine/README.md）：
    # 只允许已知公共子目录，拦截 reports/<target>/README.md 或 cases/<case>/README.md。
    if len(parts) == 3 and parts[1] in PUBLIC_SKELETON_DIRS:
        return True
    # 多层空占位符（如 exports/_shared/unpack/carved/.gitkeep）：仅限已知骨架路径的 .gitkeep
    if rel.name == ".gitkeep" and all(seg in PUBLIC_GITKEEP_SUBDIRS for seg in parts[1:-1]):
        return True
    return False


def junction_manifest_failures(path: Path, parsed: object) -> list[str]:
    """被跟踪的 scripts/*.json 不得携带 junction 清单的 data 条目。

    data 条目（`{"link": "cases/...", "base": "data", ...}`）索引全部私有
    case/export 目录名；仓库只允许跟踪工具骨架 junctions_manifest.tools.json。
    完整清单由 setup_junctions.py --write-manifest 在本机生成、被 .gitignore 排除。
    """
    rel = path.relative_to(ROOT)
    if rel.parts[0] != "scripts" or not isinstance(parsed, list):
        return []
    data_entries = [
        item
        for item in parsed
        if isinstance(item, dict) and item.get("base") == "data" and {"link", "target_rel"} <= item.keys()
    ]
    if not data_entries:
        return []
    return [
        f"junction manifest data entries must stay local ({len(data_entries)} in {rel.as_posix()}): "
        f"track only scripts/misc/junctions_manifest.tools.json and regenerate the full manifest "
        f"with setup_junctions.py --write-manifest"
    ]


# 日期前缀：`YYYY-MM-` 或 `YYYY-MM-DD-`。剥离后的裸形式只有在仍含 `-`（多词、
# 足够特异）时才参与匹配 —— 剥完只剩单个通用词（如 attach）的 case 会在正常
# 文本里误报，而剥成 `xxxx-nnnnn` 这类多词形式依然特异。
_CASE_DATE_PREFIX = re.compile(r"^\d{4}-\d{2}(?:-\d{2})?-")
# 本机清单自身按定义包含全部 case 名，不参与扫描。
_CASE_MANIFEST = "scripts/misc/junctions_manifest.json"


def _matched_forbidden_case_digests(
    text: str,
    forbidden_hashes: frozenset[str] | set[str],
) -> list[str]:
    """Return sorted short SHA-256 prefixes for any forbidden case token found in text."""
    if not forbidden_hashes or not text:
        return []
    matched: set[str] = set()
    candidates: set[str] = set()
    for raw in set(_CASE_TOKEN_RE.findall(text)):
        low = raw.lower()
        candidates.add(low)
        stripped = _CASE_DATE_PREFIX.sub("", low)
        if stripped != low:
            candidates.add(stripped)
        for sep in ("-", "_"):
            if sep in low:
                parts = low.split(sep)
                if 2 <= len(parts) <= 12:
                    max_span = min(len(parts), 8)
                    for span in range(2, max_span + 1):
                        for idx in range(len(parts) - span + 1):
                            candidates.add(sep.join(parts[idx : idx + span]))
    for cand in candidates:
        digest = hashlib.sha256(cand.encode("utf-8")).hexdigest()
        if digest in forbidden_hashes:
            matched.add(digest[:12])
    return sorted(matched)


def private_case_name_failures(
    files: list[Path],
    text_by_rel: dict[str, str] | None = None,
) -> list[str]:
    """被跟踪文件不得携带本机 cases/ 目录的私有 case 名。

    读取本机 scripts/misc/junctions_manifest.json（不存在则静默跳过，门禁保持
    可移植），收集 cases/ 条目的子目录名，同时匹配完整形式与去掉日期前缀的裸
    形式 —— .gitignore 曾存裸形式（清单里带日期前缀），只匹配完整形式会漏掉。
    已知历史私有 case 通过 FORBIDDEN_CASE_TOKEN_HASHES（单向 SHA-256 摘要）
    拦截，无论清单是否存在都生效，且不在公开源码中暴露原名。

    修复方式：ignore 规则下沉到 .git/info/exclude，本地目录约定下沉到
    .reverselab-local/junction-conventions.json，代码默认值改为通用占位符。
    """
    tokens: set[str] = set()
    forbidden_hashes = FORBIDDEN_CASE_TOKEN_HASHES
    try:
        manifest = json.loads((ROOT / _CASE_MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = None
    if isinstance(manifest, list):
        for item in manifest:
            link = item.get("link") if isinstance(item, dict) else None
            if not isinstance(link, str) or not link.startswith("cases/"):
                continue
            child = link.rstrip("/").rsplit("/", 1)[-1]
            # Structural skeleton directories (_incoming, _archive, _templates) are public conventions, not case names.
            if child.startswith("_"):
                continue
            tokens.add(child)
            stripped = _CASE_DATE_PREFIX.sub("", child)
            if stripped != child and "-" in stripped:
                tokens.add(stripped)
    failures: list[str] = []
    for path in files:
        rel = path.relative_to(ROOT)
        rel_posix = rel.as_posix()
        if rel_posix == _CASE_MANIFEST:
            continue
        matched_in_path = False
        for token in sorted(tokens):
            if token in rel_posix:
                failures.append(
                    f"private case name in path: {rel_posix} contains '{token}': "
                    f"move ignore rules to .git/info/exclude and generalize directory/file names"
                )
                matched_in_path = True
        for digest in _matched_forbidden_case_digests(rel_posix, forbidden_hashes):
            failures.append(
                f"private case name in path: {rel_posix} matched forbidden digest {digest}: "
                f"move ignore rules to .git/info/exclude and generalize directory/file names"
            )
            matched_in_path = True
        if matched_in_path:
            continue
        if text_by_rel is not None:
            if rel_posix not in text_by_rel:
                continue
            text = text_by_rel[rel_posix]
        else:
            if path.suffix.lower() not in TEXT_EXTS and path.name not in {"LICENSE", ".env.example"}:
                if not sniff_text(path):
                    continue
            text = decode_text_bytes(path.read_bytes())
        for token in sorted(tokens):
            if token in text:
                failures.append(
                    f"private case name: {rel_posix} contains '{token}': "
                    f"move ignore rules to .git/info/exclude and generalize code defaults"
                )
        for digest in _matched_forbidden_case_digests(text, forbidden_hashes):
            failures.append(
                f"private case name: {rel_posix} matched forbidden digest {digest}: "
                f"move ignore rules to .git/info/exclude and generalize code defaults"
            )
    return failures


def _looks_utf16(head: bytes) -> str | None:
    """Detect UTF-16 BOM or alternating ASCII/NUL UTF-16LE / UTF-16BE text."""
    if head.startswith(b"\xff\xfe"):
        return "utf-16"
    if head.startswith(b"\xfe\xff"):
        return "utf-16"
    if len(head) >= 8:
        even = head[0::2]
        odd = head[1::2]
        if odd.count(0) >= len(odd) * 0.7 and even.count(0) <= len(even) * 0.05:
            printable = sum(1 for b in even if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
            if printable >= len(even) * 0.7:
                return "utf-16-le"
        if even.count(0) >= len(even) * 0.7 and odd.count(0) <= len(odd) * 0.05:
            printable = sum(1 for b in odd if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
            if printable >= len(odd) * 0.7:
                return "utf-16-be"
    return None


def sniff_text_bytes(head: bytes) -> bool:
    """按字节内容判断是否文本（含 UTF-16 检测）。"""
    if not head:
        return True  # 空文件没有可泄露内容，按文本处理
    if _looks_utf16(head) is not None:
        return True
    if b"\x00" in head:
        return False
    control = sum(1 for byte in head if byte in _CONTROL_BYTES)
    return control / len(head) < _CONTROL_TOLERANCE


def decode_text_bytes(raw: bytes) -> str:
    """Decode UTF-8 or UTF-16 text bytes losslessly for scanning."""
    utf16_enc = _looks_utf16(raw[:SNIFF_BYTES])
    if utf16_enc is not None:
        try:
            return raw.decode(utf16_enc, errors="replace")
        except UnicodeError:
            pass
    return raw.decode("utf-8", errors="replace")


def sniff_text(path: Path) -> bool:
    """按内容判断是否文本。

    后缀白名单必然滞后（新语言、无后缀文件、.env 变体……），凡是没命中的
    一律嗅探开头字节：含 NUL（非 UTF-16）或控制字符占比过高即视为二进制，跳过。
    """
    try:
        with path.open("rb") as fh:
            head = fh.read(SNIFF_BYTES)
    except OSError:
        return False
    return sniff_text_bytes(head)


def _read_candidate_bytes(path: Path, rel_posix: str, staged: bool) -> bytes | None:
    """Read staged index blob when `staged=True` to avoid working-tree TOCTOU bypass."""
    if staged:
        try:
            return subprocess.check_output(
                ["git", "-C", str(ROOT), "show", f":{rel_posix}"],
                stderr=subprocess.DEVNULL,
            )
        except (subprocess.CalledProcessError, OSError):
            return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def _unpushed_commits() -> list[tuple[str, str]]:
    """本分支上尚未进入任何远端引用的提交 (short_sha, email)。

    用 `--not --remotes` 而不是 `@{upstream}..HEAD`：前者在没有配置 upstream 的
    分支（新建的修复分支、fork 分支）上同样有效，且不会把已经躺在 upstream/main
    上的他人提交卷进来 —— 那些地址不是本仓库能改的，报出来只会变成噪音。
    """
    try:
        output = subprocess.check_output(
            ["git", "-C", str(ROOT), "log", "--format=%h\t%ae\t%ce", "HEAD", "--not", "--remotes"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError:
        return []
    commits = []
    for line in output.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        short = parts[0].strip()
        author_email = parts[1].strip() if len(parts) > 1 else ""
        committer_email = parts[2].strip() if len(parts) > 2 else ""
        # GitHub web-flow / squash merges keep the external PR author's email
        # while using noreply@github.com as committer (#22). Restrict strictly
        # to noreply@github.com so personal noreply committers cannot mask
        # a leaked personal author email.
        if committer_email.lower() == "noreply@github.com":
            continue
        if author_email:
            commits.append((short, author_email))
        if (
            committer_email
            and committer_email.lower() != author_email.lower()
            and "noreply" not in committer_email.lower()
        ):
            commits.append((short, committer_email))
    return commits


def _published_personal_emails() -> list[str]:
    """已经进入远端历史的非 noreply 地址（去重）。

    这类问题 pre-push 门禁拦不住 —— 提交已经公开，只能靠重写历史修。
    单独报出来是为了让它可见，而不是让每个后续提交都被它卡住。
    """
    try:
        output = subprocess.check_output(
            ["git", "-C", str(ROOT), "log", "--remotes", "--format=%ae"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError:
        return []
    seen: list[str] = []
    for email in output.splitlines():
        email = email.strip()
        if email and "noreply" not in email.lower() and email not in seen:
            seen.append(email)
    return seen


def staged_deleted_files() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-c",
            "core.quotePath=false",
            "-C",
            str(ROOT),
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=D",
        ],
        text=True,
        encoding="utf-8",
    )
    return [line for line in out.splitlines() if line]


def tracked_files(staged: bool = False) -> list[Path]:
    command = (
        ["git", "-c", "core.quotePath=false", "-C", str(ROOT), "diff", "--cached", "--name-only", "--diff-filter=ACMR"]
        if staged
        else ["git", "-c", "core.quotePath=false", "-C", str(ROOT), "ls-files", "--cached", "--others", "--exclude-standard"]
    )
    out = subprocess.check_output(
        command,
        text=True,
        encoding="utf-8",
    )
    if staged:
        return [ROOT / line for line in out.splitlines() if line]
    return [ROOT / line for line in out.splitlines() if line and (ROOT / line).is_file()]


def _split_private_roots(raw_env: str) -> list[str]:
    """Split REVERSELAB_PRIVATE_ROOTS on ';' and POSIX ':' without breaking Windows drive prefixes."""
    entries: list[str] = []
    for semi_part in raw_env.split(";"):
        if os.pathsep != ":":
            item = semi_part.strip()
            if item:
                entries.append(item)
            continue
        buf: list[str] = []
        n = len(semi_part)
        for idx, ch in enumerate(semi_part):
            if ch == ":":
                cur = "".join(buf).lstrip()
                next_ch = semi_part[idx + 1] if idx + 1 < n else ""
                if len(cur) == 1 and cur.isalpha() and next_ch in ("/", "\\"):
                    buf.append(ch)
                    continue
                item = "".join(buf).strip()
                if item:
                    entries.append(item)
                buf = []
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            entries.append(tail)
    return entries


def main() -> int:
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="override repository root (useful for isolated tests)",
    )
    parser.add_argument(
        "--paths-from",
        type=Path,
        help="scan newline-delimited release-candidate paths",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="scan only files staged for the release candidate",
    )
    args = parser.parse_args()
    if args.root is not None:
        ROOT = args.root.expanduser().resolve()
    failures: list[str] = []
    advisories: list[str] = []
    staged_deletions: list[str] = []
    if args.paths_from:
        files = []
        try:
            paths_lines = args.paths_from.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            failures.append(f"failed to read --paths-from {args.paths_from}: {exc}")
            paths_lines = []
        for raw_line in paths_lines:
            entry = raw_line.strip()
            if not entry:
                continue
            raw_candidate = Path(entry)
            candidate = raw_candidate if raw_candidate.is_absolute() else (ROOT / raw_candidate)
            try:
                resolved_candidate = candidate.resolve()
                resolved_candidate.relative_to(ROOT)
            except (OSError, ValueError):
                failures.append(f"path outside repository root: {entry}")
                continue
            if resolved_candidate.is_file():
                files.append(resolved_candidate)
    else:
        files = tracked_files(staged=args.staged)
        if args.staged and not files:
            staged_deletions = staged_deleted_files()
    scoped = args.staged or args.paths_from is not None
    if scoped and not files and not staged_deletions and not failures:
        failures.append("release candidate is empty")
    private_roots = _split_private_roots(os.environ.get("REVERSELAB_PRIVATE_ROOTS", ""))
    scanned_texts: dict[str, str] = {}
    scanned_raw: dict[str, bytes] = {}
    for path in files:
        try:
            rel = path.relative_to(ROOT)
        except ValueError:
            failures.append(f"path outside repository root: {path}")
            continue
        rel_posix = rel.as_posix()
        if not is_allowed_public_skeleton(rel):
            failures.append(f"local evidence or workspace artifact must not be public: {rel}")
            continue
        raw = _read_candidate_bytes(path, rel_posix, staged=args.staged)
        if raw is None:
            failures.append(f"failed to read release candidate: {rel_posix}")
            continue
        scanned_raw[rel_posix] = raw
        # 后缀已知 → 直接扫；否则嗅探内容，是文本才扫。
        # 旧实现只认后缀白名单，导致 .html/.bat/无后缀源码等"看得见却跳过"。
        if path.suffix.lower() not in TEXT_EXTS and path.name not in {"LICENSE", ".env.example"}:
            if not sniff_text_bytes(raw[:SNIFF_BYTES]):
                continue
        text = decode_text_bytes(raw)
        scanned_texts[rel_posix] = text
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                failures.append(f"{label}: {path.relative_to(ROOT)}")
        for private_root in private_roots:
            variants = {private_root, private_root.replace("\\", "\\\\"), private_root.replace("\\", "/")}
            if any(value and value.lower() in text.lower() for value in variants):
                failures.append(f"private workspace reference: {path.relative_to(ROOT)}")
        # KB pages intentionally contain synthetic attack snippets. Keep strong
        # token/key patterns enabled everywhere, but apply assignment heuristics
        # only to executable/config content to avoid treating examples as leaks.
        rel_parts = rel.parts
        if (not rel_parts or rel_parts[0] != "kb") and rel_posix not in KB_DERIVED_FILES:
            if rel.suffix.lower() in CODE_EXTS:
                # 源码里 `x = y` / `this.apiKey = key` 是常态，裸赋值必然误报
                # （desktop 的 llmService.ts 就是这样被误判的）。源码只认带引号的
                # 字符串字面量赋值，真正的硬编码密钥仍会被抓到。
                credential = re.search(
                    r"""(?im)^(?![ \t]*#)[^\n]*(?:password|passwd|api[_-]?key|token|secret)[ \t]*[:=][ \t]*['"]([^'"\n]{8,})['"]""",
                    text,
                )
            elif rel.suffix.lower() in {".json", ".jsonc", ".yaml", ".yml"}:
                credential = re.search(
                    r"""(?im)^(?![ \t]*#)[^\n]*['"]?(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|token|secret)['"]?[ \t]*[:=][ \t]*['"](?![$<\{\s]|(?:string|object|boolean|number|integer|redacted|example|replace|your[_-]))([^'"\n]{12,})['"]""",
                    text,
                )
            else:
                # 配置文件（.env/.toml/.ini…）的值通常不带引号，保持原判定
                credential = re.search(
                    r"(?im)^(?![ \t]*#)[^\n]*(?:password|passwd|api[_-]?key|token|secret)[ \t]*=[ \t]*[^\s#]+",
                    text,
                )
            if credential:
                failures.append(f"non-empty credential assignment: {path.relative_to(ROOT)}")
            if path.name.lower() == "keys.json":
                failures.append(f"plaintext API key store must not be public: {path.relative_to(ROOT)}")

    if not scoped:
        for rel in CRITICAL_FILES:
            path = ROOT / rel
            if not path.exists():
                failures.append(f"missing critical file: {rel}")
                continue
            low = path.read_text(encoding="utf-8", errors="replace").lower()
            for marker in STUB_MARKERS:
                if marker.lower() in low:
                    failures.append(f"stub marker in {rel}: {marker}")

    for path in files:
        try:
            rel = path.relative_to(ROOT)
        except ValueError:
            continue
        rel_posix = rel.as_posix()
        if path.suffix == ".py":
            try:
                src = scanned_raw.get(rel_posix)
                if src is not None:
                    compile(src, rel_posix, "exec")
            except Exception as exc:
                failures.append(f"python syntax: {rel}: {exc}")
        if path.suffix == ".json":
            try:
                raw_json = scanned_texts.get(rel_posix)
                if raw_json is None:
                    if rel_posix not in scanned_raw:
                        continue
                    raw_json = decode_text_bytes(scanned_raw[rel_posix])
                parsed = json.loads(raw_json)
            except Exception as exc:
                failures.append(f"json parse: {rel}: {exc}")
                continue
            failures.extend(junction_manifest_failures(path, parsed))

    if not scoped:
        mcp_path = ROOT / ".mcp.json"
        if not mcp_path.is_file():
            failures.append("missing .mcp.json")
        else:
            try:
                mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                failures.append(f"invalid .mcp.json: {exc}")
            else:
                if not isinstance(mcp, dict):
                    failures.append("invalid .mcp.json: root must be a JSON object")
                else:
                    mcp_servers = mcp.get("mcpServers")
                    if mcp_servers is not None and not isinstance(mcp_servers, dict):
                        failures.append("invalid .mcp.json: mcpServers must be a JSON object")
                    else:
                        for name, entry in (mcp_servers or {}).items():
                            if not isinstance(entry, dict):
                                continue
                            raw_args = entry.get("args", [])
                            if raw_args is not None and not isinstance(raw_args, list):
                                failures.append(f"invalid .mcp.json: MCP {name} args must be a JSON array")
                                continue
                            for arg in raw_args or []:
                                if isinstance(arg, str) and arg.endswith((".py", ".js")) and not (ROOT / arg).is_file():
                                    failures.append(f"MCP {name} missing local entry: {arg}")

    failures.extend(private_case_name_failures(files, text_by_rel=scanned_texts))

    # This public repository intentionally avoids publishing personal commit
    # addresses. Contributors can override this locally only when they have
    # explicitly chosen to publish their address.
    #
    # 只查最新一条不够：本仓库曾有三个 gmail 提交先后进入 origin/main，每次都是
    # "当时最新"被后续提交顶掉后就不再被检查。改成检查所有尚未推送的提交
    # （没有上游时退回最近 50 条），把窗口从"最后一次提交"扩大到"整个待推范围"。
    if not scoped and os.environ.get("ALLOW_PUBLIC_COMMIT_EMAIL") != "1":
        # 未推送的提交：阻断，避免再往公开历史里加。
        offenders = [
            f"{short} <{email}>"
            for short, email in _unpushed_commits()
            if email and "noreply" not in email.lower()
        ]
        if offenders:
            shown = ", ".join(offenders[:5])
            more = f" (+{len(offenders) - 5} more)" if len(offenders) > 5 else ""
            failures.append(
                f"unpushed commit author email is not a noreply address: {shown}{more}; "
                f"set user.email to a noreply address, or ALLOW_PUBLIC_COMMIT_EMAIL=1 to override"
            )
        # 已发布的地址：不阻断（改不了别人的提交，也拦不住自己的历史），
        # 但必须让人看见 —— 静默才是这个缺陷最初溜进去的原因。
        published = _published_personal_emails()
        if published:
            advisories.append(
                "published non-noreply commit emails in remote history (rewrite history to remove): "
                + ", ".join(published)
            )

    report: dict[str, object] = {
        "overall": "PASS" if not failures else "FAIL",
        "failures": failures,
    }
    if advisories:
        # advisory 不影响退出码：已发布的历史地址改不了，不应让 CI 永远红。
        report["advisories"] = advisories
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
