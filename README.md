[![CI](https://github.com/Hazm-Almoallem/python-privacy-data-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-privacy-data-toolkit/actions/workflows/ci.yml)

**Languages:** [English](README.md) | [العربية](README.ar.md)

# Python Privacy & Data Protection Toolkit

A beginner-friendly collection of Python CLI tools for privacy engineering and
data protection. Local-first, documented, and CI-tested.

> Built as a learning portfolio project. Use responsibly and in line with
> applicable privacy laws and research ethics.

## Tools

| Tool | File | Purpose |
|---|---|---|
| PII Scanner | `pii_scanner.py` | Detect emails, phones, IPs, credit cards (Luhn), GPS coordinates — with optional masking |
| Document Scrubber | `document_scrubber.py` | Strip EXIF from images, metadata from DOCX/XLSX/PPTX, and blank PDF metadata fields |
| CSV Anonymizer | `csv_anonymizer.py` | HMAC hashing, generalization (age/date), and column suppression for CSV files |
| AI Risk Register | `ai_risk_register.py` | NIST-inspired heuristic scoring for AI / biometrics / surveillance systems |
| Consent Receipt | `consent_receipt.py` | Generate and verify HMAC-SHA256 signed consent receipts |
| URL Privacy Stripper | `url_privacy_stripper.py` | Remove tracking parameters (utm_*, fbclid, gclid...) before sharing links |

## Quick Start

```bash
git clone https://github.com/Hazm-Almoallem/python-privacy-data-toolkit.git
cd python-privacy-data-toolkit
pip install -r requirements.txt

# Try the tools:
python pii_scanner.py notes.txt --mask
python document_scrubber.py photo.jpg -o clean.jpg
python csv_anonymizer.py people.csv --hash email --generalize age:10 --drop address -o anon.csv
python ai_risk_register.py --yes biometrics,facial_recognition --format md
python consent_receipt.py generate --subject user-1 --purpose data-sharing --scope email,phone -o receipt.json
python url_privacy_stripper.py "https://example.com/p?utm_source=x&id=5"
```

## Requirements

- Python 3.9+
- `Pillow` (only for `document_scrubber.py` image handling)

```bash
pip install -r requirements.txt
```

## Usage

### 1. PII Scanner
```bash
python pii_scanner.py note.txt
python pii_scanner.py note.txt --mask --json
```

### 2. Document Scrubber
```bash
python document_scrubber.py photo.jpg -o clean.jpg
python document_scrubber.py report.docx -o clean.docx
python document_scrubber.py doc.pdf -o clean.pdf
```

### 3. CSV Anonymizer
```bash
python csv_anonymizer.py people.csv --hash email --generalize age:10,dob:year --drop address -o anon.csv
python csv_anonymizer.py people.csv --hash email --salt my-secret --json
```

### 4. AI Risk Register
```bash
python ai_risk_register.py --yes biometrics,facial_recognition --format md
python ai_risk_register.py --answers answers.json --format json
```

### 5. Consent Receipt
```bash
python consent_receipt.py generate --subject user-1 --purpose data-sharing --scope email,phone -o receipt.json
python consent_receipt.py verify receipt.json --key <hex>
```

### 6. URL Privacy Stripper
```bash
python url_privacy_stripper.py "https://example.com/p?utm_source=x&id=5"
python url_privacy_stripper.py "https://example.com/p?fbclid=1#top" --json
```

## Security Notes

- All tools run **locally** and do not upload files or phone home.
- `pii_scanner.py` and `csv_anonymizer.py` use **heuristics**; always review outputs before sharing.
- `csv_anonymizer.py` hashing uses HMAC-SHA256 with a salt/key. Keep the salt private; without it, hashed values cannot be re-linked consistently.
- `document_scrubber.py` PDF mode is **best-effort** (equal-length blanking to keep xref offsets valid). For fully compressed/complex PDFs use `qpdf` or `exiftool`.
- `ai_risk_register.py` is an **educational heuristic** inspired by NIST AI RMF concepts — not a compliance certification.
- `consent_receipt.py` signatures prove integrity of the receipt with a shared key; they are not a substitute for a full e-signature/PKI scheme.
- `url_privacy_stripper.py` removes known tracking parameters only; unknown trackers may remain.

## Skills Demonstrated

Python · CLI design (`argparse`) · Regex & Luhn validation · PII detection & masking ·
Image/OOXML/PDF metadata handling (`Pillow`, `zipfile`) · HMAC-SHA256 hashing &
`hmac.compare_digest` · Data anonymization (generalization/suppression) ·
Risk scoring (NIST-inspired) · URL parsing (`urllib.parse`) · Unit testing (`pytest`) · CI (GitHub Actions)

## License

MIT — see [LICENSE](LICENSE).