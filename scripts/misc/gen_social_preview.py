#!/usr/bin/env python3
"""Generate the 1200x630 social preview image for the ReverseLab site and repository.

Uses the DESIGN.md palette (pure white bg, indigo primary, amber accent,
rounded board badges — no side-stripes). Outputs both:
  - site/public/assets/social-preview.png
  - assets/social-preview.png
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
SITE_OUT = ROOT / "site" / "public" / "assets" / "social-preview.png"
REPO_OUT = ROOT / "assets" / "social-preview.png"

W, H = 1200, 630
BG = (255, 255, 255)
INK = (32, 30, 58)          # oklch(0.16 0.02 280) near-black indigo
PRIMARY = (64, 58, 115)     # oklch(0.42 0.14 278) deep indigo
MUTED = (118, 116, 136)     # oklch(0.50 0.015 280)
ACCENT = (168, 110, 28)     # oklch(0.58 0.15 65) amber calibration
LINE = (226, 225, 233)      # oklch(0.90 0.004 280)

# Board badge pills: (fill_soft, border, ink) aligned with DESIGN.md OKLCH board hues
BOARD_BADGES = [
    ("CTF Website", (241, 240, 250), (213, 210, 235), (64, 58, 115)),   # Indigo 278
    ("APK Reverse", (236, 247, 250), (195, 224, 232), (32, 102, 120)),  # Cyan 190
    ("PE Reverse",  (252, 244, 232), (235, 212, 180), (148, 94, 22)),   # Amber 65
    ("General",     (236, 247, 241), (196, 227, 210), (36, 108, 72)),   # Green 150
    ("Windows",     (243, 242, 248), (216, 214, 228), (82, 78, 112)),   # Purple-gray 280
]

BOLD_FONTS = [
    Path("C:/Windows/Fonts/msyhbd.ttc"),
    Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"),
    Path("/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc"),
    Path("/System/Library/Fonts/PingFang.ttc"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
]

REGULAR_FONTS = [
    Path("C:/Windows/Fonts/msyh.ttc"),
    Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
    Path("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
    Path("/System/Library/Fonts/PingFang.ttc"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
]


def find_font(bold: bool) -> Path | None:
    order = (BOLD_FONTS + REGULAR_FONTS) if bold else (REGULAR_FONTS + BOLD_FONTS)
    for candidate in order:
        if candidate.is_file():
            return candidate
    return None


def font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont:
    found = find_font(bold)
    if found is None:
        raise SystemExit("no usable TTF/TTC font found on this system")
    return ImageFont.truetype(str(found), size)


def main() -> None:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    # Top hairline border + calibration dot (DESIGN.md pure typography + status dot)
    d.line([72, 72, W - 72, 72], fill=LINE, width=1)
    d.ellipse([72, 98, 86, 112], fill=ACCENT)
    kicker_f = font(22, bold=True)
    d.text((98, 92), "REVERSELAB  ·  GPL-3.0", font=kicker_f, fill=MUTED)

    # Display title
    title_f = font(92, bold=True)
    d.text((72, 152), "ReverseLab", font=title_f, fill=PRIMARY)

    # Tagline (checked by check_doc_counts.py)
    tag_f = font(34, bold=False)
    d.text(
        (74, 278),
        "开源逆向工程实验环境 · 210 篇文章 · 136 个 MCP 工具",
        font=tag_f,
        fill=INK,
    )

    # Sub note
    note_f = font(25, bold=False)
    d.text(
        (74, 338),
        "Agent 原生，目录即约定。从入口信号到证据闭环，每一步皆可执行。",
        font=note_f,
        fill=MUTED,
    )

    # Rounded board badges (no side-stripes)
    x = 74
    y = H - 150
    lab_f = font(22, bold=True)
    for name, fill_bg, border_c, text_c in BOARD_BADGES:
        tw = int(d.textlength(name, font=lab_f))
        pad_x = 18
        pill_w = tw + pad_x * 2
        pill_h = 44
        if x + pill_w > W - 72:
            break
        d.rounded_rectangle([x, y, x + pill_w, y + pill_h], radius=8, fill=fill_bg, outline=border_c, width=1)
        d.text((x + pad_x, y + 8), name, font=lab_f, fill=text_c)
        x += pill_w + 14

    # Footer line + url
    d.line([72, H - 70, W - 72, H - 70], fill=LINE, width=1)
    url_f = font(22, bold=False)
    d.text((74, H - 54), "winter-maple.github.io/open-reverselab", font=url_f, fill=PRIMARY)
    d.text((W - 445, H - 54), "github.com/winter-maple/open-reverselab", font=url_f, fill=MUTED)

    for out_path in (SITE_OUT, REPO_OUT):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        img.save(out_path, format="PNG", optimize=True)
        print(f"wrote {out_path} ({img.size[0]}x{img.size[1]}, {out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
