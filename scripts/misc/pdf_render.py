"""Render PDF pages to PNG for OCR-by-vision."""
import os
import sys
import fitz

path = sys.argv[1]
outdir = sys.argv[2]
os.makedirs(outdir, exist_ok=True)
doc = fitz.open(path)
for i, page in enumerate(doc):
    pix = page.get_pixmap(dpi=200)
    out = os.path.join(outdir, f"page-{i + 1:02d}.png")
    pix.save(out)
    print(f"{out}  {pix.width}x{pix.height}")
