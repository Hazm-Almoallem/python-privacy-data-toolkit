#!/usr/bin/env python3
"""
document_scrubber.py — إزالة الميتاداتا من المستندات (صور، OOXML، PDF).

- الصور: إزالة EXIF عبر إعادة إنشاء الصورة (Pillow).
- DOCX/XLSX/PPTX: إزالة docProps/core.xml و app.xml من حزمة ZIP.
- PDF: تفريغ قيم الحقول (/Author, /Title...) بمسافات بطول مطابق للحفاظ على
  إزاحات xref صالحة — حل أفضل-جهد؛ للملفات المضغوطة استخدم qpdf/exiftool.

أمثلة:
    python document_scrubber.py photo.jpg -o clean.jpg
    python document_scrubber.py report.docx -o clean.docx
    python document_scrubber.py doc.pdf -o clean.pdf
"""

import argparse
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict

from PIL import Image

PDF_META_RE = re.compile(
    rb"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate)\s*\(([^)]*)\)"
)
OOXML_PROPS = {"docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"}


def detect_kind(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".pdf":
        return "pdf"
    if ext in (".docx", ".xlsx", ".pptx"):
        return ext[1:]
    if ext in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".tiff", ".bmp"):
        return "image"
    try:
        head = path.read_bytes()[:8]
        if head.startswith(b"%PDF-"):
            return "pdf"
        if head.startswith(b"PK\x03\x04"):
            return "ooxml"
    except OSError:
        pass
    return "unknown"


def scrub_image(src: Path, dst: Path) -> None:
    """إعادة إنشاء الصورة دون بيانات EXIF (متوافق مع كل إصدارات Pillow)."""
    with Image.open(src) as img:
        fmt = img.format or "PNG"
        if img.mode == "P":
            img = img.convert("RGB")

        # استخراج البكسلات بطريقة لا تطلق DeprecationWarning
        if hasattr(img, "get_flattened_data"):
            pixels = list(img.get_flattened_data())
        else:
            pixels = list(img.getdata())

        clean = Image.new(img.mode, img.size)
        clean.putdata(pixels)

        if fmt == "JPEG":
            clean = clean.convert("RGB")
            clean.save(dst, "JPEG", quality=95)
        else:
            clean.save(dst, fmt)


def scrub_ooxml(src: Path, dst: Path) -> None:
    """إعادة تجميع حزمة OOXML بعد حذف ملفات الخصائص الوصفية."""
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(
        dst, "w", zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            if item.filename in OOXML_PROPS:
                continue
            zout.writestr(item, zin.read(item.filename))


def scrub_pdf(src: Path, dst: Path) -> int:
    """تفريغ قيم حقول الميتاداتا داخل PDF (حل أفضل-جهد بطول مطابق)."""
    data = src.read_bytes()
    removed = 0

    def repl(m):
        nonlocal removed
        removed += 1
        value = m.group(2)
        offset = m.start(2) - m.start(0)
        return m.group(0)[:offset] + b" " * len(value) + b")"

    out = PDF_META_RE.sub(repl, data)
    dst.write_bytes(out)
    return removed


def scrub_file(src: Path, dst: Path) -> Dict[str, Any]:
    if not src.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {src}")

    kind = detect_kind(src)
    if kind == "image":
        scrub_image(src, dst)
        return {"file": str(src), "output": str(dst), "kind": "image",
                "action": "exif_removed"}
    if kind in ("docx", "xlsx", "pptx", "ooxml"):
        scrub_ooxml(src, dst)
        return {"file": str(src), "output": str(dst), "kind": kind,
                "action": "ooxml_props_removed"}
    if kind == "pdf":
        n = scrub_pdf(src, dst)
        return {"file": str(src), "output": str(dst), "kind": "pdf",
                "action": f"pdf_metadata_blanks:{n}"}
    raise ValueError("نوع ملف غير مدعوم")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="document_scrubber.py",
        description="إزالة الميتاداتا من الصور و DOCX/XLSX/PPTX و PDF.",
    )
    parser.add_argument("file", type=Path, help="الملف الأصلي")
    parser.add_argument("-o", "--output", type=Path, required=True,
                        help="مسار الملف النظيف الناتج")
    args = parser.parse_args()

    try:
        result = scrub_file(args.file, args.output)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    print(f"[+] {result['kind']}: {result['action']} -> {result['output']}")


if __name__ == "__main__":
    main()
