"""Unit tests for ScamShield entity extractor (Step 2)."""

from src.extractor import extract_entities


def test_extracts_standard_and_bare_urls_and_shorteners():
    text = (
        "Urgent: update KYC at https://hdfc-verify.co.in/login or "
        "sbi-kyc-update.xyz and bit.ly/3fakeLink immediately."
    )
    res = extract_entities(text)
    domains = [u["domain"] for u in res.urls]
    assert "hdfc-verify.co.in" in domains
    assert "sbi-kyc-update.xyz" in domains
    assert "bit.ly" in domains

    bitly_entry = next(u for u in res.urls if u["domain"] == "bit.ly")
    assert bitly_entry["is_shortened"] is True
    assert bitly_entry["confidence"] == "high"

    https_entry = next(u for u in res.urls if u["domain"] == "hdfc-verify.co.in")
    assert https_entry["confidence"] == "high"

    bare_entry = next(u for u in res.urls if u["domain"] == "sbi-kyc-update.xyz")
    assert bare_entry["url"] == "http://sbi-kyc-update.xyz"
    assert bare_entry["has_https"] is False
    assert bare_entry["confidence"] == "low"


def test_extracts_obfuscated_urls():
    text = "Click hxxps://paytm-refund[.]xyz/claim or hxxp://tinyurl(.)com/99x"
    res = extract_entities(text)
    assert res.has_obfuscated_url is True
    domains = [u["domain"] for u in res.urls]
    assert "paytm-refund.xyz" in domains
    assert "tinyurl.com" in domains
    paytm_entry = next(u for u in res.urls if u["domain"] == "paytm-refund.xyz")
    assert paytm_entry["has_https"] is True
    assert paytm_entry["was_obfuscated"] is True


def test_extracts_indian_phone_formats_and_rejects_order_numbers():
    text = (
        "Call officer on +91 98765 43210, 91-9876543210, 08765432109, or 76543-21098. "
        "Your Order ID is 1234567890 and Invoice #4091827365 and Aadhaar 987654321012."
    )
    res = extract_entities(text)
    assert res.phones == [
        "+919876543210",
        "+918765432109",
        "+917654321098",
    ]


def test_extracts_upi_ids_and_deep_links_without_misclassifying_emails():
    text = (
        "Send Rs 500 to kyc.officer@okicici or upi://pay?pa=refund99@ybl&pn=Verify "
        "or email helpdesk@sbi.co.in and user.name@gmail.com."
    )
    res = extract_entities(text)
    upi_values = [u["upi_id"] for u in res.upi_ids]
    assert "kyc.officer@okicici" in upi_values
    assert "refund99@ybl" in upi_values
    assert "helpdesk@sbi.co.in" not in upi_values
    assert "user.name@gmail.com" not in upi_values

    assert "helpdesk@sbi.co.in" in res.emails
    assert "user.name@gmail.com" in res.emails
    # Email domains must not leak into URLs
    assert res.urls == []


def test_unknown_upi_handle_produces_warning():
    text = "Pay urgently to support@custompayhandle"
    res = extract_entities(text)
    assert len(res.upi_ids) == 1
    assert res.upi_ids[0]["upi_id"] == "support@custompayhandle"
    assert res.upi_ids[0]["is_known_handle"] is False
    assert res.upi_ids[0]["warning"] is not None
    assert len(res.warnings) == 1


def test_ignores_decimal_amounts_and_sentence_periods():
    text = "Your bill is Rs. 1250.50. Please pay now.Thank you for your promptness."
    res = extract_entities(text)
    assert res.urls == []
    assert res.phones == []
    assert res.upi_ids == []


def test_full_realistic_scam_message():
    text = (
        "URGENT: Your SBI YONO account will be blocked today! "
        "Update PAN/KYC immediately at https://sbi-kyc-alert.xyz/verify or "
        "call officer Sharma on +91 98201-44556. Pay Rs. 10 verification fee to "
        "sbi.verify@okicici to avoid suspension."
    )
    res = extract_entities(text)
    assert len(res.urls) == 1
    assert res.urls[0]["domain"] == "sbi-kyc-alert.xyz"
    assert res.urls[0]["confidence"] == "high"
    assert res.phones == ["+919820144556"]
    assert [u["upi_id"] for u in res.upi_ids] == ["sbi.verify@okicici"]


def test_hindi_devanagari_mixed_with_url():
    text = "तुरंत अपना बिजली बिल अपडेट करें https://bescom-pay.top/bill वरना आज रात कनेक्शन कट जाएगा।"
    res = extract_entities(text)
    assert len(res.urls) == 1
    assert res.urls[0]["url"] == "https://bescom-pay.top/bill"
    assert res.urls[0]["domain"] == "bescom-pay.top"
    assert res.urls[0]["confidence"] == "high"


def test_multiple_and_duplicate_urls():
    text = (
        "Visit https://bit.ly/3abc123 or https://bit.ly/3abc123 "
        "and also check https://courier-fee.click/track"
    )
    res = extract_entities(text)
    assert len(res.urls) == 2
    assert [u["domain"] for u in res.urls] == ["bit.ly", "courier-fee.click"]


def test_trailing_punctuation_and_parentheses():
    text = "Pay at https://example.com/pay. More info (https://example.com)!"
    res = extract_entities(text)
    extracted = [u["url"] for u in res.urls]
    assert extracted == ["https://example.com/pay", "https://example.com"]


def test_cyrillic_lookalike_domain_does_not_crash():
    # 'а' in 'sbі-аlert.com' uses Cyrillic 'і' (\u0456) and 'а' (\u0430)
    text = "Login urgently at https://sb\u0456-\u0430lert.com/login"
    res = extract_entities(text)
    assert len(res.urls) == 1
    assert res.urls[0]["confidence"] == "high"
    assert res.urls[0]["tld"] == "com"


def test_upi_with_dot_prefix_does_not_leak_into_urls():
    text = "Pay Rs 999 to hr.jobs@ybl for registration."
    res = extract_entities(text)
    assert [u["upi_id"] for u in res.upi_ids] == ["hr.jobs@ybl"]
    assert res.urls == []


def test_userinfo_trick_url_extracts_real_host_and_not_email():
    text = "Dear SBI customer, login at https://sbi.co.in@evil.xyz/login"
    res = extract_entities(text)
    assert res.emails == []
    assert len(res.urls) == 1
    assert res.urls[0]["domain"] == "evil.xyz"
    assert res.urls[0]["username"] == "sbi.co.in"
    assert res.urls[0]["tld"] == "xyz"


def test_emails_are_still_extracted_as_emails_after_userinfo_fix():
    text = "Contact support@sbi.co.in or user@gmail.com for help."
    res = extract_entities(text)
    assert res.emails == ["support@sbi.co.in", "user@gmail.com"]
    assert res.urls == []
