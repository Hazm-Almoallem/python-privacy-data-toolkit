#!/usr/bin/env python3
"""
pii_scanner.py — كشف البيانات الشخصية (PII) في النصوص مع خيار التعتيم (Masking).

يكشف: عناوين البريد الإلكتروني، أرقام الهواتف، عناوين IPv4، بطاقات الائتمان
(عبر خوارزمية Luhn)، وإحداثيات GPS. يدعم --mask لإخفاء القيم قبل المشاركة.

أمثلة:
    python pii_scanner.py note.txt
    python pii_scanner.py note.txt --mask --json
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,18}\d(?!\w)")
GPS_RE = re.compile(r"(?<!\d)(-?\d{1,2}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})(?!\d)")


def luhn_valid(number: str) -> bool:
    """التحقق من صحة رقم بطاقة عبر خوارزمية Luhn."""
    digits = [int(c) for c in number if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def scan_text(text: str) -> Dict[str, List[str]]:
    """كشف جميع أنواع PII في نص وإرجاع قاموس بالقيم المكتشفة."""
    found: Dict[str, List[str]] = {
        "email": [], "phone": [], "ipv4": [], "credit_card": [], "gps": []
    }
    exclude: List[Tuple[int, int]] = []

    for m in CARD_RE.finditer(text):
        if luhn_valid(m.group()):
            found["credit_card"].append(m.group())
            exclude.append(m.span())

    for m in IP_RE.finditer(text):
        ip = m.group()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        found["ipv4"].append(ip)
        exclude.append(m.span())

    for m in GPS_RE.finditer(text):
        lat, lon = float(m.group(1)), float(m.group(2))
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            found["gps"].append(m.group())
            exclude.append(m.span())

    found["email"] = sorted(set(EMAIL_RE.findall(text)))

    phones: List[str] = []
    for m in PHONE_RE.finditer(text):
        if any(s < m.end() and m.start() < e for s, e in exclude):
            continue
        digits = sum(c.isdigit() for c in m.group())
        if 8 <= digits <= 15:
            phones.append(m.group().strip())
    found["phone"] = sorted(set(phones))

    found["credit_card"] = sorted(set(found["credit_card"]))
    found["ipv4"] = sorted(set(found["ipv4"]))
    found["gps"] = sorted(set(found["gps"]))
    return found


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    masked_local = local[0] + "*" * max(1, len(local) - 1) if local else "*"
    return f"{masked_local}@{domain}"


def mask_text(text: str) -> str:
    """تعتيم قيم PII المكتشفة داخل النص مع إبقاء السياق مقروءاً."""
    def _ip(m):
        try:
            ipaddress.ip_address(m.group())
        except ValueError:
            return m.group()
        parts = m.group().split(".")
        return f"{parts[0]}.{parts[1]}.*.*"

    def _card(m):
        if not luhn_valid(m.group()):
            return m.group()
        digits = "".join(c for c in m.group() if c.isdigit())
        return f"**** **** **** {digits[-4:]}"

    def _phone(m):
        digits = "".join(c for c in m.group() if c.isdigit())
        if not (8 <= len(digits) <= 15):
            return m.group()
        return "*" * (len(digits) - 3) + digits[-3:]

    text = CARD_RE.sub(_card, text)
    text = IP_RE.sub(_ip, text)
    text = GPS_RE.sub(lambda m: "***.**, ***.**", text)
    text = EMAIL_RE.sub(lambda m: mask_email(m.group()), text)
    text = PHONE_RE.sub(_phone, text)
    return text


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="pii_scanner.py",
        description="كشف البيانات الشخصية (PII) في نص مع خيار التعتيم.",
    )
    parser.add_argument("file", type=Path, help="الملف النصي المراد فحصه")
    parser.add_argument("--mask", action="store_true",
                        help="طباعة نسخة معتّمة من النص")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)

    text = args.file.read_text(encoding="utf-8", errors="ignore")
    found = scan_text(text)
    total = sum(len(v) for v in found.values())

    if args.json:
        out = {"file": str(args.file), "total": total, "findings": found}
        if args.mask:
            out["masked_text"] = mask_text(text)
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"[*] الملف: {args.file}")
        print(f"[*] إجمالي الاكتشافات: {total}")
        for key, vals in found.items():
            print(f"    {key}: {len(vals)}")
            for v in vals:
                print(f"      - {v}")
        if args.mask:
            print("\n[*] النص بعد التعتيم:")
            print(mask_text(text))


if __name__ == "__main__":
    main()