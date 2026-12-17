"""Render one PDF page region at high DPI.

usage: pdf_crop.py <pdf> <page1based> <x0> <y0> <x1> <y1> <out.png> [dpi]
Fractions are 0..1 of the page box.
"""
import sys
import fitz

pdf, page_no, x0, y0, x1, y1, out = (
    sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]),
    float(sys.argv[5]), float(sys.argv[6]), sys.argv[7],
)
dpi = int(sys.argv[8]) if len(sys.argv) > 8 else 400

doc = fitz.open(pdf)
page = doc[page_no - 1]
r = page.rect
clip = fitz.Rect(
    r.x0 + (r.x1 - r.x0) * x0, r.y0 + (r.y1 - r.y0) * y0,
    r.x0 + (r.x1 - r.x0) * x1, r.y0 + (r.y1 - r.y0) * y1,
)
pix = page.get_pixmap(dpi=dpi, clip=clip)
pix.save(out)
print(f"{out}  {pix.width}x{pix.height}  (dpi={dpi})")
