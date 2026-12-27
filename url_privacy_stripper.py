#!/usr/bin/env python3
"""
url_privacy_stripper.py — إزالة معلمات التتبع من الروابط قبل مشاركتها.

يزيل: utm_*، fbclid، gclid، dclid، msclkid، yclid، mc_eid، igshid، _hsenc،
mkt_tok، twclid، ttclid، li_fat_id... ويحافظ على بقية المعلمات والمسار
والـ fragment (مع خيار --drop-fragment).

أمثلة:
    python url_privacy_stripper.py "https://example.com/p?utm_source=x&id=5"
    python url_privacy_stripper.py "https://example.com/p?fbclid=1#top" --json
"""

import argparse
import json
import sys
from typing import List, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

TRACKING_PARAMS = {
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_eid", "mc_cid",
    "igshid", "_hsenc", "_hsmi", "mkt_tok", "vero_id", "wickedid",
    "oly_enc_id", "oly_anon_id", "twclid", "ttclid", "li_fat_id",
}


def strip_tracking(url: str, drop_fragment: bool = False) -> Tuple[str, List[str]]:
    """إرجاع (الرابط المنظف، قائمة المعلمات المحذوفة)."""
    parsed = urlsplit((url or "").strip())
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    removed: List[str] = []
    kept: List[Tuple[str, str]] = []
    for key, value in pairs:
        lk = key.lower()
        if lk.startswith("utm_") or lk in TRACKING_PARAMS:
            removed.append(key)
        else:
            kept.append((key, value))
    query = urlencode(kept, doseq=True)
    fragment = "" if drop_fragment else parsed.fragment
    cleaned = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                          query, fragment))
    return cleaned, removed


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="url_privacy_stripper.py",
        description="إزالة معلمات التتبع من الروابط.",
    )
    parser.add_argument("urls", nargs="+", help="رابط أو أكثر")
    parser.add_argument("--drop-fragment", action="store_true",
                        help="حذف الـ fragment (#...) أيضاً")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    results = []
    for url in args.urls:
        cleaned, removed = strip_tracking(url, args.drop_fragment)
        results.append({"original": url, "cleaned": cleaned,
                        "removed": removed})

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            print(f"[*] الأصلي : {r['original']}")
            print(f"    النظيف : {r['cleaned']}")
            print(f"    المحذوف: {', '.join(r['removed']) or '-'}")
            print()


if __name__ == "__main__":
    main()