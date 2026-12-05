"""Unit tests for ScamShield Indian brand impersonation detector (Step 4)."""

from src.brand_detector import detect_brand_impersonation, inspect_url_brand_impersonation
from src.extractor import extract_entities


def test_legitimate_official_domains_are_not_flagged():
    for url in [
        "https://sbi.co.in",
        "https://onlinesbi.sbi",
        "https://retail.onlinesbi.sbi/retail/login.htm",
        "https://hdfcbank.com",
        "https://netbanking.hdfcbank.com",
        "https://www.icicibank.com",
        "https://bescom.karnataka.gov.in",
        "https://incometax.gov.in",
        "https://indiapost.gov.in",
        "https://myaadhaar.uidai.gov.in",
        "https://paytm.com",
    ]:
        ents = extract_entities(url)
        res = inspect_url_brand_impersonation(ents.urls[0])
        assert res["is_official"] is True, f"Expected official: {url}"
        assert res["matches"] == [], f"Unexpected match for official domain: {url}"


def test_subdomain_spoofs_with_official_domain_prefix_are_flagged():
    for spoof in [
        "https://sbi.co.in.evil.xyz",
        "https://secure-sbi.co.in.verify-login.com",
    ]:
        ents = extract_entities(spoof)
        res = inspect_url_brand_impersonation(ents.urls[0])
        assert res["is_official"] is False, f"Subdomain spoof falsely marked official: {spoof}"
        assert any(m["brand_id"] == "sbi" for m in res["matches"]), f"Subdomain spoof not flagged: {spoof}"


def test_flags_typosquats_and_combo_squats():
    cases = [
        ("https://sbi-kyc-update.xyz", "sbi"),
        ("https://hdfcbank-verify.com", "hdfc"),
        ("https://hdfcbnk-alert.com", "hdfc"),
        ("https://bescom-bill-pay.top", "bescom"),
        ("https://delhvery-parcel.click", "delhivery"),
        ("https://indiapost-customs.info", "indiapost"),
        ("https://dtdc-track-fee.xyz", "dtdc"),
        ("https://incometax-refund-claim.online", "incometax"),
        ("https://uidai-aadhaar-update.top", "uidai"),
        ("https://fastag-nhai-kyc.xyz", "fastag"),
        ("https://paytmm-reward.xyz", "paytm"),
        ("https://ph0nepe-kyc.in", "phonepe"),
        ("https://gpay-cashback-claim.xyz", "gpay"),
        ("https://pnb-kyc-verify.site", "pnb"),
        ("https://axisbank-secure-login.top", "axis"),
    ]
    for url, expected_brand_id in cases:
        ents = extract_entities(url)
        res = inspect_url_brand_impersonation(ents.urls[0])
        assert res["is_official"] is False
        matched_ids = [m["brand_id"] for m in res["matches"]]
        assert expected_brand_id in matched_ids, f"Failed to detect {expected_brand_id} in {url}"


def test_flags_cyrillic_and_digit_swap_homoglyphs():
    cyrillic_sbi = "https://sb\u0456.co.in/login"
    cyrillic_paytm = "https://p\u0430ytm-kyc.com"
    digit_icici = "https://1c1c1bank-verify.xyz"
    digit_bescom = "https://besc0m-bill.xyz"

    for url, expected_id in [
        (cyrillic_sbi, "sbi"),
        (cyrillic_paytm, "paytm"),
        (digit_icici, "icici"),
        (digit_bescom, "bescom"),
    ]:
        ents = extract_entities(url)
        res = inspect_url_brand_impersonation(ents.urls[0])
        assert res["is_official"] is False
        assert any(m["brand_id"] == expected_id for m in res["matches"]), f"Failed on {url}"


def test_text_brand_mismatch_is_medium_signal_with_reason():
    msg = "Dear SBI customer, update KYC urgently at https://bit.ly/3kycFake"
    ents = extract_entities(msg)
    report = detect_brand_impersonation(ents.urls, text=msg)
    assert report["has_url_impersonation"] is False
    assert report["has_text_link_mismatch"] is True
    assert len(report["text_brand_mismatches"]) == 1
    mismatch = report["text_brand_mismatches"][0]
    assert mismatch["brand_id"] == "sbi"
    assert mismatch["strength"] == "medium"
    assert mismatch["is_standalone_verdict"] is False
    assert "non-official domain" in mismatch["reason"]


def test_unrelated_domain_not_falsely_flagged():
    ents = extract_entities("https://example.com/news/today")
    res = inspect_url_brand_impersonation(ents.urls[0])
    assert res["matches"] == []
