"""Dump text + images from a PDF for study purposes."""
import sys
import fitz

path = sys.argv[1]
doc = fitz.open(path)
print(f"[pages] {doc.page_count}")
for i, page in enumerate(doc):
    print(f"\n===== PAGE {i + 1} =====")
    print(page.get_text())
    imgs = page.get_images(full=True)
    if imgs:
        print(f"[images on page {i + 1}] {len(imgs)}")
