"""Unit tests for ScamShield QR decoding, upload safety validation, and OCR fallback (Step 8)."""

import io
from unittest.mock import patch

import cv2
import numpy as np
import qrcode
from PIL import Image, ImageDraw, ImageFilter

from src.extractor import extract_entities
from src.media_extractor import (
    DEMO_QR_DIR,
    DEMO_QR_SPECS,
    MAX_UPLOAD_BYTES,
    OCR_UNAVAILABLE_MESSAGE,
    decode_qr_from_bytes,
    extract_text_ocr_from_bytes,
    generate_demo_qr_codes,
    validate_and_load_image,
)


def test_decodes_all_three_generated_demo_qr_codes(tmp_path):
    qr_dir = tmp_path / "demo_qr"
    paths = generate_demo_qr_codes(qr_dir)
    assert len(paths) == 3

    for path in paths:
        raw_bytes = path.read_bytes()
        res = decode_qr_from_bytes(raw_bytes, filename=path.name)
        assert res["status"] == "ok", f"Failed to decode {path.name}: {res}"
        expected_payload = DEMO_QR_SPECS[path.name][0]
        assert res["payloads"] == [expected_payload]

    # Also verify real repo demo_qr/ files exist and decode, plus UPI payee/amount parsing
    upi_bytes = (DEMO_QR_DIR / "1_fake_upi_payment.png").read_bytes()
    upi_res = decode_qr_from_bytes(upi_bytes, filename="1_fake_upi_payment.png")
    assert upi_res["status"] == "ok"
    ents = extract_entities(upi_res["payloads"][0])
    assert len(ents.upi_ids) == 1
    assert ents.upi_ids[0]["upi_id"] == "bescom.billdesk@okicici"
    assert ents.upi_ids[0]["payee_name"] == "BESCOM Urgent Disconnection"
    assert ents.upi_ids[0]["amount"] == "1950.00"
    assert ents.upi_ids[0]["currency"] == "INR"


def test_upload_validation_rejects_bad_types_size_and_pixel_limits():
    # 1. Wrong file extension / non-image bytes
    _, err_ext = validate_and_load_image(b"plain text", filename="notes.txt")
    assert err_ext is not None and "Only PNG and JPG" in err_ext

    # 2. Fake PNG extension with invalid bytes
    _, err_fake = validate_and_load_image(b"not really a png", filename="fake.png")
    assert err_fake is not None

    # 3. Oversized bytes
    _, err_size = validate_and_load_image(b"x" * (MAX_UPLOAD_BYTES + 1), filename="big.png")
    assert err_size is not None and "size limit" in err_size

    # 4. Exceeds pixel limit (e.g. 2500 x 2500 = 6.25 MP > 4 MP)
    huge_img = Image.new("RGB", (2500, 2500), color="white")
    buf = io.BytesIO()
    huge_img.save(buf, format="PNG")
    _, err_px = validate_and_load_image(buf.getvalue(), filename="huge.png")
    assert err_px is not None and "megapixel" in err_px.lower()


def test_handles_no_qr_multiple_qrs_and_blurry_image():
    # 1. No QR found (sharp geometric drawing with no QR code)
    blank = Image.new("RGB", (400, 400), color="white")
    draw = ImageDraw.Draw(blank)
    draw.line((20, 20, 380, 380), fill="black", width=5)
    draw.rectangle((60, 220, 180, 340), outline="black", width=4)
    b1 = io.BytesIO()
    blank.save(b1, format="PNG")
    res_none = decode_qr_from_bytes(b1.getvalue(), filename="no_qr.png")
    assert res_none["status"] == "not_found"

    # 2. Multiple QR codes side-by-side
    qr1 = qrcode.make("https://sbi-kyc-update.xyz/verify").convert("RGB")
    qr2 = qrcode.make("upi://pay?pa=fraud@ybl&pn=Test&am=500").convert("RGB")
    canvas = Image.new("RGB", (qr1.width + qr2.width + 60, max(qr1.height, qr2.height) + 40), "white")
    canvas.paste(qr1, (20, 20))
    canvas.paste(qr2, (qr1.width + 40, 20))
    b2 = io.BytesIO()
    canvas.save(b2, format="PNG")
    res_multi = decode_qr_from_bytes(b2.getvalue(), filename="multi.png")
    assert res_multi["status"] == "multiple"
    assert len(res_multi["payloads"]) == 2

    # 3. Heavily blurred QR image
    blurry = qr1.filter(ImageFilter.GaussianBlur(radius=10))
    b3 = io.BytesIO()
    blurry.save(b3, format="PNG")
    res_blur = decode_qr_from_bytes(b3.getvalue(), filename="blurry.png")
    assert res_blur["status"] == "blurry"


def test_ocr_returns_clear_message_when_tesseract_missing():
    img = Image.new("RGB", (200, 100), color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    with patch("src.media_extractor.is_tesseract_available", return_value=False):
        res = extract_text_ocr_from_bytes(buf.getvalue(), filename="shot.png")
    assert res["status"] == "unavailable"
    assert res["message"] == OCR_UNAVAILABLE_MESSAGE


def test_qr_unusual_schemes_decode_as_untrusted_text_without_crash():
    from src.risk_engine import score_risk

    payloads = [
        "tel:+919876543210",
        "sms:+919876543210?body=UpdateKYC",
        "WIFI:S:FreeAirport;T:WPA;P:pass123;;",
        "intent://scan/#Intent;scheme=upi;end",
    ]
    for payload in payloads:
        qr_img = qrcode.make(payload).convert("RGB")
        buf = io.BytesIO()
        qr_img.save(buf, format="PNG")
        res = decode_qr_from_bytes(buf.getvalue(), filename="scheme.png")
        assert res["status"] == "ok"
        assert res["payloads"] == [payload]
        risk = score_risk(res["payloads"][0], live_domain_checks=False)
        assert risk["label"] in {"Safe", "Suspicious", "Likely Scam"}
