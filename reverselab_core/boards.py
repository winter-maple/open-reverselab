"""Single source of truth for ReverseLab board names, aliases, and metadata."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

KB_BOARDS: tuple[str, ...] = (
    "ctf-website",
    "apk-reverse",
    "pe-reverse",
    "general",
    "windows",
)
DEFAULT_KB_BOARD: str = "ctf-website"

WORKSPACE_BOARDS: frozenset[str] = frozenset(
    {"ctf-website", "android", "windows", "general", "misc"}
)

WORKSPACE_TO_KB_BOARDS: dict[str, tuple[str, ...]] = {
    "ctf-website": ("ctf-website",),
    "android": ("apk-reverse",),
    "windows": ("pe-reverse", "windows"),
    "general": ("general",),
    "misc": (),
}

KB_TO_WORKSPACE_BOARD: dict[str, str] = {
    "ctf-website": "ctf-website",
    "apk-reverse": "android",
    "pe-reverse": "windows",
    "general": "general",
    "windows": "windows",
}

BOARD_ALIASES: dict[str, str] = {
    "android": "apk-reverse",
    "apk": "apk-reverse",
    "apk_reverse": "apk-reverse",
    "pe": "pe-reverse",
    "pe_reverse": "pe-reverse",
    "web": "ctf-website",
    "ctf": "ctf-website",
    "ctf_website": "ctf-website",
}

KB_BOARD_META: dict[str, dict[str, str]] = {
    "ctf-website": {
        "name": "CTF Website",
        "zh": "Web 攻击全表面",
        "llms_name": "CTF Website — Web 攻击全表面",
        "hue": "278",
        "blurb": "JWT / SQLi / SSRF / XSS / CORS / OAuth / CVE / 支付攻击，信号到闭环的攻击网。",
    },
    "apk-reverse": {
        "name": "APK Reverse",
        "zh": "Android 逆向",
        "llms_name": "APK Reverse — Android 逆向工程",
        "hue": "190",
        "blurb": "DEX / Native / IL2CPP / Frida Hook / 脱壳 / 加密破解，从 APK 到内存。",
    },
    "pe-reverse": {
        "name": "PE Reverse",
        "zh": "Windows 二进制分析",
        "llms_name": "PE Reverse — Windows 二进制分析",
        "hue": "65",
        "blurb": "Ghidra / x64dbg / Triage / IOC / YARA / Patch / 免杀，二进制全流程。",
    },
    "general": {
        "name": "General",
        "zh": "跨领域",
        "llms_name": "General — 跨领域逆向工程",
        "hue": "150",
        "blurb": "密码学 / 协议逆向 / 内核利用 / 游戏作弊 / 固件 / SDR / AI 安全。",
    },
    "windows": {
        "name": "Windows",
        "zh": "Windows 专项",
        "llms_name": "Windows — 系统安全专项",
        # 310°（紫灰偏梅）与 ctf-website 的 278°（靛）拉开 ≥30° 色相差，见 DESIGN.md 板块徽章。
        "hue": "310",
        "blurb": "配置注入 / 持久化 / 组件劫持 / Native Messaging 等 Windows 平台专项。",
    },
}


def kb_board_dirs(root: Path) -> dict[str, Path]:
    """Return mapping of canonical KB board name to its `techniques/` directory."""
    return {board: root / "kb" / board / "techniques" for board in KB_BOARDS}


def bundled_kb_board_dirs() -> dict[str, Path]:
    """Return mapping of canonical KB board name to bundled `kb-index.json` directories."""
    base = Path(__file__).resolve().parent / "_bundled_kb"
    return {board: base / board / "techniques" for board in KB_BOARDS}


def resolve_kb_board_dirs(root: Path | None = None) -> dict[str, Path]:
    """Prefer `<root>/kb/*/techniques` (or cwd/repo `kb/` when `root is None`), falling back to `_bundled_kb`."""
    if root is not None and (root / "kb").is_dir():
        return kb_board_dirs(root)
    if root is None:
        for candidate in (Path.cwd(), Path(__file__).resolve().parents[1]):
            if (candidate / "kb").is_dir():
                return kb_board_dirs(candidate)
    bundled = Path(__file__).resolve().parent / "_bundled_kb"
    if bundled.is_dir():
        return bundled_kb_board_dirs()
    fallback_root = root if root is not None else Path(__file__).resolve().parents[1]
    return kb_board_dirs(fallback_root)


def kb_boards_for_workspace(workspace_board: str) -> tuple[str, ...]:
    """Return canonical KB board names mapped to a workspace board directory."""
    key = workspace_board.strip().lower()
    if key not in WORKSPACE_TO_KB_BOARDS:
        raise ValueError(
            f"unknown workspace board: {workspace_board!r}; expected one of "
            f"{', '.join(sorted(WORKSPACE_TO_KB_BOARDS))}"
        )
    return WORKSPACE_TO_KB_BOARDS[key]


def workspace_board_for_kb(kb_board: str) -> str:
    """Return the workspace board directory owning a canonical KB board (or alias)."""
    canonical = resolve_kb_board(kb_board)
    return KB_TO_WORKSPACE_BOARD[canonical]


def resolve_kb_board(board: str, known_boards: Iterable[str] = KB_BOARDS) -> str:
    """Resolve a user-supplied board name or alias against `known_boards`."""
    if not board:
        return ""
    known = tuple(known_boards)
    key = board.strip().lower()
    key = BOARD_ALIASES.get(key, key)
    if key not in known:
        raise ValueError(
            f"unknown board: {board!r}; expected one of "
            f"{', '.join(known)} (aliases accepted: {', '.join(sorted(BOARD_ALIASES))})"
        )
    return key
