#!/usr/bin/env python3
"""
consent_receipt.py — توليد والتحقق من إيصالات الموافقة الموقّعة (HMAC-SHA256).

الإيصال ملف JSON يحتوي: subject, purpose, scope, granted_at, expires_at (اختياري)،
وتوقيعاً HMAC-SHA256 على التمثيل القانوني (canonical JSON) — أي تعديل يكسر التوقيع.

أمثلة:
    python consent_receipt.py generate --subject user-1 --purpose data-sharing --scope email,phone -o receipt.json
    python consent_receipt.py verify receipt.json --key <hex>
"""

import argparse
import hashlib
import hmac
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"


def canonical_payload(receipt: Dict[str, Any]) -> bytes:
    """تمثيل قانوني ثابت للإيصال (بدون التوقيع) لأغراض التوقيع/التحقق."""
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_receipt(receipt: Dict[str, Any], key: str) -> str:
    return hmac.new(key.encode("utf-8"), canonical_payload(receipt),
                    hashlib.sha256).hexdigest()


def verify_receipt(receipt: Dict[str, Any], key: str) -> bool:
    """التحقق من التوقيع بمقارنة آمنة ضد هجمات التوقيت."""
    sig = str(receipt.get("signature", ""))
    if not sig:
        return False
    expected = sign_receipt(receipt, key)
    return hmac.compare_digest(sig, expected)


def make_receipt(subject: str, purpose: str, scope: List[str], key: str,
                 expires_at: Optional[str] = None,
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    receipt: Dict[str, Any] = {
        "version": 1,
        "receipt_id": secrets.token_hex(8),
        "subject": subject,
        "purpose": purpose,
        "scope": list(scope or []),
        "granted_at": (now or datetime.now(timezone.utc)).strftime(TIME_FMT),
    }
    if expires_at:
        receipt["expires_at"] = expires_at
    receipt["signature"] = sign_receipt(receipt, key)
    return receipt


def is_expired(receipt: Dict[str, Any],
               now: Optional[datetime] = None) -> bool:
    exp = receipt.get("expires_at")
    if not exp:
        return False
    try:
        when = datetime.strptime(exp, TIME_FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (now or datetime.now(timezone.utc)) >= when


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="consent_receipt.py",
        description="توليد/التحقق من إيصالات موافقة موقّعة HMAC-SHA256.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="توليد إيصال جديد")
    p_gen.add_argument("--subject", required=True, help="معرّف صاحب الموافقة")
    p_gen.add_argument("--purpose", required=True, help="الغرض من المعالجة")
    p_gen.add_argument("--scope", default="", help="نطاق البيانات (مفصول بفواصل)")
    p_gen.add_argument("--expires", dest="expires_at",
                       help="تاريخ الانتهاء ISO UTC (مثل 2027-01-01T00:00:00Z)")
    p_gen.add_argument("--key", help="مفتاح hex (إن غاب يُولّد ويُطبع)")
    p_gen.add_argument("-o", "--output", type=Path, help="حفظ الإيصال في ملف")

    p_ver = sub.add_parser("verify", help="التحقق من إيصال")
    p_ver.add_argument("file", type=Path, help="ملف الإيصال JSON")
    p_ver.add_argument("--key", required=True, help="مفتاح hex المستخدم للتوقيع")

    args = parser.parse_args()

    if args.command == "generate":
        key = args.key
        if not key:
            key = secrets.token_hex(32)
            print(f"[!] تم توليد مفتاح عشوائي: {key}")
            print("    احتفظ به للتحقق لاحقاً.")
        scope = [s.strip() for s in args.scope.split(",") if s.strip()]
        receipt = make_receipt(args.subject, args.purpose, scope, key,
                               args.expires_at)
        text = json.dumps(receipt, indent=2, ensure_ascii=False)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
            print(f"[+] تم حفظ الإيصال في: {args.output}")
        else:
            print(text)
        return

    # verify
    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)
    try:
        receipt = json.loads(args.file.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print("[!] ملف JSON غير صالح.")
        sys.exit(1)

    if verify_receipt(receipt, args.key):
        print("[+] التوقيع صالح ✅")
        if is_expired(receipt):
            print("[!] تنبيه: الإيصال منتهي الصلاحية.")
        sys.exit(0)

    print("[!] التوقيع غير صالح ❌ (الإيصال معدَّل أو المفتاح خاطئ).")
    sys.exit(2)


if __name__ == "__main__":
    main()