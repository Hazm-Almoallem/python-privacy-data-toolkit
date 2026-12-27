"""Unit tests for the Python Privacy & Data Protection Toolkit."""

import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ai_risk_register as air  # noqa: E402
import consent_receipt as cr  # noqa: E402
import csv_anonymizer as csvanon  # noqa: E402
import document_scrubber as doc  # noqa: E402
import pii_scanner as pii  # noqa: E402
import url_privacy_stripper as ups  # noqa: E402


# ---------------------- pii_scanner ----------------------

class TestPIIScanner:
    def test_detect_email_and_phone(self):
        text = "Contact hazm@example.com or +963 991 234 567 for details."
        res = pii.scan_text(text)
        assert "hazm@example.com" in res["email"]
        assert any("963" in p for p in res["phone"])

    def test_detect_valid_credit_card_only(self):
        text = "Valid 4532 0151 1283 0366 invalid 4532 0151 1283 0367"
        res = pii.scan_text(text)
        assert "4532 0151 1283 0366" in res["credit_card"]
        assert not any("0367" in c for c in res["credit_card"])

    def test_detect_ip_and_gps(self):
        text = "Server 192.168.1.10 at 33.5138, 36.2765"
        res = pii.scan_text(text)
        assert "192.168.1.10" in res["ipv4"]
        assert "33.5138, 36.2765" in res["gps"]

    def test_mask_hides_values(self):
        text = "Email hazm@example.com IP 10.0.0.5"
        masked = pii.mask_text(text)
        assert "hazm@example.com" not in masked
        assert "10.0.0.5" not in masked
        assert "*" in masked

    def test_luhn(self):
        assert pii.luhn_valid("4532015112830366") is True
        assert pii.luhn_valid("4532015112830367") is False


# ---------------------- document_scrubber ----------------------

class TestDocumentScrubber:
    def test_scrub_image_removes_exif(self, tmp_path):
        src = tmp_path / "photo.jpg"
        img = Image.new("RGB", (16, 16), (10, 20, 30))
        exif = img.getexif()
        exif[0x010E] = "Secret description"
        img.save(src, "JPEG", exif=exif)

        with Image.open(src) as im:
            assert im.getexif()

        out = tmp_path / "clean.jpg"
        doc.scrub_image(src, out)

        with Image.open(out) as im:
            assert not im.getexif()

    def test_scrub_ooxml_drops_props(self, tmp_path):
        src = tmp_path / "sample.docx"
        with zipfile.ZipFile(src, "w") as z:
            z.writestr("word/document.xml", "<w:document/>")
            z.writestr(
                "docProps/core.xml",
                "<cp:coreProperties><dc:creator>Hazm</dc:creator></cp:coreProperties>",
            )

        out = tmp_path / "clean.docx"
        doc.scrub_ooxml(src, out)

        with zipfile.ZipFile(out) as z:
            names = set(z.namelist())
        assert "word/document.xml" in names
        assert "docProps/core.xml" not in names

    def test_scrub_pdf_blanks_metadata(self, tmp_path):
        src = tmp_path / "doc.pdf"
        src.write_bytes(
            b"%PDF-1.4\n/Author (Hazm Almoallem)\n/Title (Private)\n%%EOF"
        )
        out = tmp_path / "clean.pdf"
        removed = doc.scrub_pdf(src, out)
        assert removed == 2
        data = out.read_bytes()
        assert b"Hazm" not in data
        assert b"Private" not in data
        assert out.stat().st_size == src.stat().st_size


# ---------------------- csv_anonymizer ----------------------

class TestCSVAnonymizer:
    def test_hash_is_deterministic_and_salted(self):
        h1 = csvanon.hash_value("a@b.com", "salt1")
        h2 = csvanon.hash_value("a@b.com", "salt1")
        h3 = csvanon.hash_value("a@b.com", "salt2")
        assert h1 == h2
        assert h1 != h3
        assert len(h1) == 16

    def test_generalize_age(self):
        assert csvanon.generalize_number("34", 10) == "30-39"
        assert csvanon.generalize_number("29", 10) == "20-29"
        assert csvanon.generalize_number("abc", 10) == "abc"

    def test_generalize_date(self):
        assert csvanon.generalize_date("1990-05-14", "year") == "1990"
        assert csvanon.generalize_date("1990-05-14", "month") == "1990-05"

    def test_anonymize_csv_file(self, tmp_path):
        src = tmp_path / "people.csv"
        src.write_text(
            "name,email,age,address\n"
            "Ali,ali@example.com,34,Street 1\n"
            "Sara,sara@example.com,29,Street 2\n",
            encoding="utf-8",
        )
        out = tmp_path / "anon.csv"
        csvanon.anonymize_file(src, out, hash_cols=["email"],
                               generalize={"age": 10}, drop_cols=["address"],
                               salt="test-salt")
        text = out.read_text(encoding="utf-8")
        assert "ali@example.com" not in text
        assert "Street" not in text
        assert "30-39" in text
        assert "20-29" in text
        lines = text.strip().splitlines()
        assert lines[0] == "name,email,age"


# ---------------------- ai_risk_register ----------------------

class TestAIRiskRegister:
    def test_empty_answers_low(self):
        res = air.score_answers({})
        assert res["score"] == 0
        assert res["level"] == "low"
        assert res["mitigations"] == []

    def test_moderate_score(self):
        res = air.score_answers({"biometrics": True, "sensitive_data": True})
        assert res["score"] == 25
        assert res["level"] == "moderate"

    def test_high_score(self):
        answers = {
            "biometrics": True,
            "facial_recognition": True,
            "surveillance_context": True,
            "vulnerable_population": True,
        }
        res = air.score_answers(answers)
        assert res["score"] == 54
        assert res["level"] == "high"

    def test_all_yes_critical_and_markdown(self):
        answers = {item["key"]: True for item in air.RISK_ITEMS}
        res = air.score_answers(answers)
        assert res["score"] == 100
        assert res["level"] == "critical"
        md = air.render_markdown(res, "Test Context")
        assert "Test Context" in md
        assert "CRITICAL" in md
        assert "100/100" in md


# ---------------------- consent_receipt ----------------------

class TestConsentReceipt:
    KEY = "a" * 64

    def test_sign_and_verify_roundtrip(self):
        receipt = cr.make_receipt("user-123", "data-sharing",
                                  ["email"], self.KEY)
        assert cr.verify_receipt(receipt, self.KEY) is True

    def test_tampering_invalidates_signature(self):
        receipt = cr.make_receipt("user-123", "data-sharing",
                                  ["email"], self.KEY)
        tampered = dict(receipt)
        tampered["purpose"] = "marketing"
        assert cr.verify_receipt(tampered, self.KEY) is False

        tampered2 = dict(receipt)
        tampered2["subject"] = "user-999"
        assert cr.verify_receipt(tampered2, self.KEY) is False

    def test_wrong_key_fails(self):
        receipt = cr.make_receipt("user-123", "data-sharing",
                                  ["email"], self.KEY)
        assert cr.verify_receipt(receipt, "wrong-key") is False

    def test_expiry_detection(self):
        expired = cr.make_receipt("u", "p", [], self.KEY,
                                  expires_at="2020-01-01T00:00:00Z")
        assert cr.is_expired(expired, now=datetime(2026, 1, 1,
                                                   tzinfo=timezone.utc)) is True

        future = cr.make_receipt("u", "p", [], self.KEY,
                                 expires_at="2030-01-01T00:00:00Z")
        assert cr.is_expired(future, now=datetime(2026, 1, 1,
                                                  tzinfo=timezone.utc)) is False

        no_expiry = cr.make_receipt("u", "p", [], self.KEY)
        assert cr.is_expired(no_expiry) is False


# ---------------------- url_privacy_stripper ----------------------

class TestURLPrivacyStripper:
    def test_strips_utm_and_fbclid(self):
        cleaned, removed = ups.strip_tracking(
            "https://example.com/page?utm_source=x&id=5&fbclid=abc"
        )
        assert "utm_source" in removed
        assert "fbclid" in removed
        assert "id=5" in cleaned
        assert "utm_source" not in cleaned
        assert "fbclid" not in cleaned

    def test_no_tracking_unchanged(self):
        url = "https://example.com/docs?page=2"
        cleaned, removed = ups.strip_tracking(url)
        assert cleaned == url
        assert removed == []

    def test_fragment_preserved(self):
        cleaned, _ = ups.strip_tracking(
            "https://example.com/p?utm_source=x#sec"
        )
        assert cleaned == "https://example.com/p#sec"

    def test_drop_fragment_option(self):
        cleaned, _ = ups.strip_tracking(
            "https://example.com/p?utm_source=x#sec", drop_fragment=True
        )
        assert cleaned == "https://example.com/p"
