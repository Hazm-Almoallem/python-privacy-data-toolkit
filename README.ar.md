[![CI](https://github.com/Hazm-Almoallem/python-privacy-data-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-privacy-data-toolkit/actions/workflows/ci.yml)

**اللغات:** [English](README.md) | [العربية](README.ar.md)

# صندوق أدوات الخصوصية وحماية البيانات بلغة بايثون

مجموعة أدوات سطر أوامر بلغة بايثون لهندسة الخصوصية وحماية البيانات.
تعمل محلياً أولاً، موثّقة، ومختبَرة عبر CI.

> مشروع تعليمي لبناء معرض الأعمال. استخدمه بمسؤولية وبما يتوافق مع قوانين
> الخصوصية وأخلاقيات البحث.

## الأدوات

| الأداة | الملف | الغرض |
|---|---|---|
| كاشف PII | `pii_scanner.py` | كشف البريد/الهاتف/IP/بطاقات (Luhn)/GPS مع خيار التعتيم |
| منظف المستندات | `document_scrubber.py` | إزالة EXIF من الصور + ميتاداتا DOCX/XLSX/PPTX + تفريغ حقول PDF |
| مجهّل CSV | `csv_anonymizer.py` | HMAC-Hashing + تعميم (عمر/تاريخ) + حذف أعمدة |
| سجل مخاطر AI | `ai_risk_register.py` | تقييم إرشادي مستوحى من NIST AI RMF لأنظمة AI/البيومترية/المراقبة |
| إيصال موافقة | `consent_receipt.py` | توليد والتحقق من إيصالات موافقة موقّعة HMAC-SHA256 |
| منظف روابط التتبع | `url_privacy_stripper.py` | إزالة معلمات التتبع (utm_*, fbclid, gclid...) قبل مشاركة الروابط |

## تجربة سريعة (Quick Start)

```bash
git clone https://github.com/Hazm-Almoallem/python-privacy-data-toolkit.git
cd python-privacy-data-toolkit
pip install -r requirements.txt

# جرّب الأدوات:
python pii_scanner.py notes.txt --mask
python document_scrubber.py photo.jpg -o clean.jpg
python csv_anonymizer.py people.csv --hash email --generalize age:10 --drop address -o anon.csv
python ai_risk_register.py --yes biometrics,facial_recognition --format md
python consent_receipt.py generate --subject user-1 --purpose data-sharing --scope email,phone -o receipt.json
python url_privacy_stripper.py "https://example.com/p?utm_source=x&id=5"
```

## المتطلبات

- Python 3.9 أو أحدث
- مكتبة `Pillow` (فقط لمعالجة الصور في `document_scrubber.py`)

```bash
pip install -r requirements.txt
```

## طريقة الاستخدام

### 1. كاشف PII
```bash
python pii_scanner.py note.txt
python pii_scanner.py note.txt --mask --json
```

### 2. منظف المستندات
```bash
python document_scrubber.py photo.jpg -o clean.jpg
python document_scrubber.py report.docx -o clean.docx
python document_scrubber.py doc.pdf -o clean.pdf
```

### 3. مجهّل CSV
```bash
python csv_anonymizer.py people.csv --hash email --generalize age:10,dob:year --drop address -o anon.csv
python csv_anonymizer.py people.csv --hash email --salt my-secret --json
```

### 4. سجل مخاطر AI
```bash
python ai_risk_register.py --yes biometrics,facial_recognition --format md
python ai_risk_register.py --answers answers.json --format json
```

### 5. إيصال موافقة
```bash
python consent_receipt.py generate --subject user-1 --purpose data-sharing --scope email,phone -o receipt.json
python consent_receipt.py verify receipt.json --key <hex>
```

### 6. منظف روابط التتبع
```bash
python url_privacy_stripper.py "https://example.com/p?utm_source=x&id=5"
python url_privacy_stripper.py "https://example.com/p?fbclid=1#top" --json
```

## ملاحظات أمنية

- جميع الأدوات تعمل **محلياً** ولا ترفع الملفات ولا تتصل بخدمات خارجية.
- `pii_scanner.py` و`csv_anonymizer.py` يعتمدان على **إرشادات (Heuristics)**؛ راجع النتائج قبل المشاركة دائماً.
- تجزئة `csv_anonymizer.py` تستخدم HMAC-SHA256 مع salt/مفتاح. احتفظ بالـ salt سرياً؛ بدونه لا يمكن ربط القيم المجزأة بشكل متسق.
- وضع PDF في `document_scrubber.py` هو **أفضل-جهد** (تفريغ بطول مطابق للحفاظ على إزاحات xref). للملفات المضغوطة/المعقدة استخدم `qpdf` أو `exiftool`.
- `ai_risk_register.py` **تقييم إرشادي تعليمي** مستوحى من مفاهيم NIST AI RMF — وليس شهادة امتثال.
- توقيعات `consent_receipt.py` تثبت سلامة الإيصال بمفتاح مشترك؛ وليست بديلاً عن منظومة توقيع إلكتروني/PKI كاملة.
- `url_privacy_stripper.py` يزيل المعلمات المعروفة فقط؛ قد تبقى متتبعات غير معروفة.

## المهارات الموضحة في المشروع

Python · تصميم أدوات سطر الأوامر (`argparse`) · Regex والتحقق بـ Luhn · كشف PII وتعتيمه ·
معالجة ميتاداتا الصور/OOXML/PDF (`Pillow`, `zipfile`) · HMAC-SHA256 و`hmac.compare_digest` ·
إخفاء الهوية (تعميم/حذف) · تقييم المخاطر (مستوحى من NIST) · تحليل الروابط (`urllib.parse`) ·
اختبارات (`pytest`) · CI (GitHub Actions)

## الترخيص

MIT — راجع [LICENSE](LICENSE).