#!/usr/bin/env python3
"""
ai_risk_register.py — سجل مخاطر إرشادي لأنظمة AI/Biometrics/Surveillance.

مستوحى من منطق NIST AI RMF (Govern/Map/Measure/Manage) بأسلوب مبسّط:
10 عوامل خطر موزونة (مجموعها 100) -> درجة 0-100 وتصنيف low/moderate/high/critical
مع توصيات تخفيف لكل عامل مُفعّل.

أمثلة:
    python ai_risk_register.py --yes biometrics,facial_recognition --format md
    python ai_risk_register.py --answers answers.json --format json
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

RISK_ITEMS: List[Dict[str, Any]] = [
    {"key": "biometrics", "question": "Does the system process biometric data?",
     "weight": 15, "mitigation": "Apply strict data minimization, encryption at rest, and biometric template protection."},
    {"key": "facial_recognition", "question": "Does it use facial recognition or identification?",
     "weight": 15, "mitigation": "Require legal basis, DPIA, independent oversight, and human-in-the-loop review."},
    {"key": "surveillance_context", "question": "Is it deployed in a surveillance or monitoring context?",
     "weight": 12, "mitigation": "Assess proportionality and necessity; add transparency notices."},
    {"key": "vulnerable_population", "question": "Does it affect vulnerable populations (refugees, children, patients)?",
     "weight": 12, "mitigation": "Apply heightened safeguards and community consultation."},
    {"key": "automated_decisions", "question": "Are decisions fully automated without human review?",
     "weight": 12, "mitigation": "Introduce meaningful human oversight and appeal mechanisms."},
    {"key": "cross_border", "question": "Is data transferred across borders or to third parties?",
     "weight": 8, "mitigation": "Use data transfer impact assessments and contractual safeguards."},
    {"key": "no_consent", "question": "Is consent missing or unverifiable?",
     "weight": 10, "mitigation": "Implement informed consent or another valid legal basis; keep receipts."},
    {"key": "sensitive_data", "question": "Does it process sensitive data (health, ethnicity, location)?",
     "weight": 10, "mitigation": "Encrypt, pseudonymize, and restrict access via least privilege."},
    {"key": "no_oversight", "question": "Is there no independent oversight or audit?",
     "weight": 6, "mitigation": "Establish audit logs, periodic reviews, and accountability owners."},
]

RISK_KEYS = {item["key"] for item in RISK_ITEMS}
MAX_SCORE = sum(item["weight"] for item in RISK_ITEMS)  # 100


def risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "moderate"
    return "low"


def score_answers(answers: Dict[str, bool]) -> Dict[str, Any]:
    """حساب الدرجة والتصنيف وقائمة التوصيات من إجابات نعم/لا."""
    triggered = [item for item in RISK_ITEMS if answers.get(item["key"], False)]
    score = sum(item["weight"] for item in triggered)
    return {
        "score": score,
        "max_score": MAX_SCORE,
        "level": risk_level(score),
        "triggered": triggered,
        "mitigations": [item["mitigation"] for item in triggered],
    }


def render_markdown(result: Dict[str, Any], context: str) -> str:
    lines = [
        f"## AI Risk Register — {context}",
        "",
        f"- **Score:** {result['score']}/{result['max_score']}",
        f"- **Risk level:** {result['level'].upper()}",
        "",
    ]
    if not result["triggered"]:
        lines.append("No risk factors were triggered. ✅")
        return "\n".join(lines)

    lines.append("### Triggered risk factors")
    lines.append("")
    lines.append("| Factor | Weight | Mitigation |")
    lines.append("|---|---|---|")
    for item in result["triggered"]:
        lines.append(f"| {item['key']} | {item['weight']} | {item['mitigation']} |")
    return "\n".join(lines)


def render_text(result: Dict[str, Any], context: str) -> str:
    lines = [
        f"[*] السياق: {context}",
        f"[*] الدرجة: {result['score']}/{result['max_score']}",
        f"[*] التصنيف: {result['level'].upper()}",
    ]
    if result["triggered"]:
        lines.append("[*] العوامل المُفعّلة والتوصيات:")
        for item in result["triggered"]:
            lines.append(f"    - {item['key']} ({item['weight']}): {item['mitigation']}")
    else:
        lines.append("[*] لا عوامل خطر مُفعّلة.")
    return "\n".join(lines)


def _answers_from_cli(yes_csv: str) -> Dict[str, bool]:
    keys = [k.strip() for k in (yes_csv or "").split(",") if k.strip()]
    unknown = [k for k in keys if k not in RISK_KEYS]
    if unknown:
        print(f"[!] مفاتيح غير معروفة: {', '.join(unknown)}")
        print(f"    المفاتيح المتاحة: {', '.join(sorted(RISK_KEYS))}")
        sys.exit(1)
    return {k: True for k in keys}


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ai_risk_register.py",
        description="سجل مخاطر إرشادي لأنظمة AI/Biometrics/Surveillance.",
    )
    parser.add_argument("--answers", type=Path,
                        help="ملف JSON يربط كل مفتاح بقيمة true/false")
    parser.add_argument("--yes", default="",
                        help="مفاتيح الإجابة بنعم مفصولة بفواصل")
    parser.add_argument("--context", default="AI / Biometrics / Surveillance System",
                        help="وصف مختصر للسياق")
    parser.add_argument("--format", choices=["text", "md", "json"], default="text",
                        help="صيغة الإخراج")
    args = parser.parse_args()

    answers: Dict[str, bool] = {}
    if args.answers:
        if not args.answers.is_file():
            print(f"[!] الملف غير موجود: {args.answers}")
            sys.exit(1)
        try:
            loaded = json.loads(args.answers.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            print("[!] ملف JSON غير صالح.")
            sys.exit(1)
        if not isinstance(loaded, dict):
            print("[!] المتوقع قاموس key->bool في ملف الإجابات.")
            sys.exit(1)
        answers.update({k: bool(v) for k, v in loaded.items()})

    if args.yes:
        answers.update(_answers_from_cli(args.yes))

    result = score_answers(answers)

    if args.format == "json":
        payload = {"context": args.context, **result}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif args.format == "md":
        print(render_markdown(result, args.context))
    else:
        print(render_text(result, args.context))


if __name__ == "__main__":
    main()