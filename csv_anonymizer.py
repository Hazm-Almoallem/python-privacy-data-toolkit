#!/usr/bin/env python3
"""
csv_anonymizer.py — إخفاء هوية ملفات CSV (Hashing + تعميم + حذف أعمدة).

- Hashing: HMAC-SHA256 بمفتاح/ملح (--salt) لإنتاج معرّفات ثابتة وقابلة للربط.
- Generalization: تعميم الأرقام إلى نطاقات (مثل age:10 -> 30-39)
  وتعميم التواريخ إلى سنة أو سنة-شهر (dob:year أو dob:month).
- Suppression: حذف أعمدة كاملة (--drop).

أمثلة:
    python csv_anonymizer.py people.csv --hash email --generalize age:10 --drop address -o anon.csv
    python csv_anonymizer.py people.csv --hash email --salt mysecret --json
"""

import argparse
import csv
import hashlib
import hmac
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

DATE_PREFIX_RE = re.compile(r"^(\d{4})-(\d{2})")


def hash_value(value: str, salt: str) -> str:
    """تجزئة HMAC-SHA256 (16 حرف hex) — ثابتة لنفس القيمة والملح."""
    digest = hmac.new(salt.encode("utf-8"), value.encode("utf-8"),
                      hashlib.sha256).hexdigest()
    return digest[:16]


def generalize_number(value: str, bucket: int) -> str:
    """تعميم رقم إلى نطاق: 34 مع bucket=10 -> '30-39'."""
    v = (value or "").strip()
    try:
        n = int(v)
    except ValueError:
        return value
    lo = (n // bucket) * bucket
    return f"{lo}-{lo + bucket - 1}"


def generalize_date(value: str, level: str = "year") -> str:
    """تعميم تاريخ ISO: year -> '1990' ، month -> '1990-05'."""
    m = DATE_PREFIX_RE.match((value or "").strip())
    if not m:
        return value
    year, month = m.groups()
    return year if level == "year" else f"{year}-{month}"


def anonymize_rows(rows: Sequence[Dict[str, str]],
                   fieldnames: Sequence[str],
                   hash_cols: Sequence[str] = (),
                   generalize: Optional[Dict[str, Any]] = None,
                   drop_cols: Sequence[str] = (),
                   salt: str = ""):
    """معالجة الصفوف وإرجاع (الأعمدة المحفوظة، الصفوف المجهّلة)."""
    generalize = generalize or {}
    drop = set(drop_cols)
    keep = [f for f in fieldnames if f not in drop]
    hash_set = set(hash_cols)

    out_rows: List[Dict[str, str]] = []
    for row in rows:
        new_row: Dict[str, str] = {}
        for f in keep:
            v = row.get(f, "")
            if f in hash_set:
                v = hash_value(v, salt)
            elif f in generalize:
                spec = generalize[f]
                if spec in ("year", "month"):
                    v = generalize_date(v, spec)
                else:
                    v = generalize_number(v, int(spec))
            new_row[f] = v
        out_rows.append(new_row)
    return keep, out_rows


def anonymize_file(src: Path, dst: Path,
                   hash_cols: Sequence[str] = (),
                   generalize: Optional[Dict[str, Any]] = None,
                   drop_cols: Sequence[str] = (),
                   salt: str = "") -> int:
    with src.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames or []
        rows = list(reader)

    keep, out_rows = anonymize_rows(rows, fieldnames, hash_cols,
                                    generalize, drop_cols, salt)

    with dst.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keep)
        writer.writeheader()
        writer.writerows(out_rows)
    return len(out_rows)


def _split_list(value: str) -> List[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _parse_generalize(value: str) -> Dict[str, str]:
    spec: Dict[str, str] = {}
    for item in _split_list(value):
        if ":" not in item:
            print(f"[!] صيغة تعميم غير صالحة: '{item}' (المطلوب col:spec)")
            sys.exit(1)
        col, rule = item.split(":", 1)
        spec[col.strip()] = rule.strip()
    return spec


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="csv_anonymizer.py",
        description="إخفاء هوية CSV: HMAC hashing + generalization + suppression.",
    )
    parser.add_argument("file", type=Path, help="ملف CSV الأصلي")
    parser.add_argument("-o", "--output", type=Path,
                        help="ملف CSV الناتج (افتراضي: <name>.anon.csv)")
    parser.add_argument("--hash", default="",
                        help="أعمدة للتجزئة مفصولة بفواصل (مثل: email,phone)")
    parser.add_argument("--generalize", default="",
                        help="قواعد التعميم (مثل: age:10,dob:year)")
    parser.add_argument("--drop", default="",
                        help="أعمدة للحذف مفصولة بفواصل")
    parser.add_argument("--salt", help="مفتاح/ملح التجزئة (إن غاب يُولّد ويُطبع)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)

    salt = args.salt
    generated = False
    if not salt:
        salt = secrets.token_hex(8)
        generated = True

    output = args.output or args.file.with_suffix(".anon.csv")
    hash_cols = _split_list(args.hash)
    drop_cols = _split_list(args.drop)
    generalize = _parse_generalize(args.generalize)

    count = anonymize_file(args.file, output, hash_cols, generalize,
                           drop_cols, salt)

    if args.json:
        print(json.dumps({
            "input": str(args.file),
            "output": str(output),
            "rows": count,
            "hashed": hash_cols,
            "generalized": generalize,
            "dropped": drop_cols,
            "salt_generated": generated,
            "salt": salt if generated else "(provided)",
        }, indent=2, ensure_ascii=False))
    else:
        print(f"[+] تمت المعالجة: {args.file} -> {output} ({count} صفوف)")
        if generated:
            print(f"[!] تم توليد salt عشوائي: {salt}")
            print("    احتفظ به لإعادة التجزئة المتسقة بين الملفات.")


if __name__ == "__main__":
    main()