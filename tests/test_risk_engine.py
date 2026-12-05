"""Unit tests for ScamShield Risk Engine and ordered evidence trail (Step 6)."""

from unittest.mock import patch

from src.risk_engine import SCORE_THRESHOLDS, SIGNAL_WEIGHTS, score_risk


def test_official_bank_link_with_normal_alert_is_safe(tmp_path):
    mock_dom = {
        "url": "https://sbi.co.in",
        "domain": "sbi.co.in",
        "tld": "co.in",
        "is_suspicious_tld": False,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 8801, "registered_at": "2002-10-30T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "Entrust Limited", "days_until_expiry": 26, "reason": None},
        "redirects": {
            "status": "ok",
            "chain": [{"url": "https://sbi.co.in", "status_code": 301}, {"url": "https://sbi.bank.in", "status_code": 404}],
            "final_url": "https://sbi.bank.in",
            "redirect_count": 1,
            "reason": None,
        },
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = "SBI YONO: Always access internet banking only via https://sbi.co.in"
    with patch("src.risk_engine.investigate_url", return_value=mock_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["label"] == "Safe"
    assert res["score"] <= SCORE_THRESHOLDS["official_domain_cap"]
    assert any("Official domain verified" in e["title"] for e in res["evidence"])
    # Cert expiry proximity (26 days) and HTTP 404 status must NOT add score weight
    assert not any("expiry" in e["id"] or "status" in e["id"] for e in res["evidence"])


def test_official_domain_does_not_hide_otp_or_apk_demand(tmp_path):
    mock_dom = {
        "url": "https://sbi.co.in",
        "domain": "sbi.co.in",
        "tld": "co.in",
        "is_suspicious_tld": False,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 8801, "registered_at": "2002-10-30T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "Entrust", "days_until_expiry": 26, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://sbi.co.in", "redirect_count": 0, "reason": None},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = "Visit https://sbi.co.in and download kyc_update.apk then share your OTP to avoid block."
    with patch("src.risk_engine.investigate_url", return_value=mock_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["official_cap_applied"] is False
    assert res["score"] >= SCORE_THRESHOLDS["suspicious_min"]
    assert res["label"] in {"Suspicious", "Likely Scam"}


def test_fake_kyc_link_on_young_xyz_domain_is_likely_scam(tmp_path):
    mock_dom = {
        "url": "https://sbi-kyc-update.xyz/verify",
        "domain": "sbi-kyc-update.xyz",
        "tld": "xyz",
        "is_suspicious_tld": True,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 4, "registered_at": "2026-12-01T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "ZeroSSL", "days_until_expiry": 86, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://sbi-kyc-update.xyz/verify", "redirect_count": 0, "reason": None},
        "is_sample_data": True,
        "data_label": "SAMPLE DATA",
        "cached_at": "2026-12-05T05:30:00+00:00",
    }
    msg = "URGENT: Your SBI account will be blocked today! Update KYC at https://sbi-kyc-update.xyz/verify"
    with patch("src.risk_engine.investigate_url", return_value=mock_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["label"] == "Likely Scam"
    assert res["score"] >= SCORE_THRESHOLDS["likely_scam_min"]
    assert res["uses_sample_data"] is True
    assert any("1930" in s for s in res["next_steps"])
    assert any("cybercrime.gov.in" in s for s in res["next_steps"])
    # Evidence ordered by severity: critical/high before medium/low/info
    severities = [e["severity"] for e in res["evidence"]]
    rank_map = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "safe": 5}
    assert [rank_map[s] for s in severities] == sorted(rank_map[s] for s in severities)


def test_digital_arrest_text_without_link_is_at_least_suspicious(tmp_path):
    msg = (
        "CBI officer calling from Cyber Crime Police. An FIR is registered against you; "
        "stay on the line, do not disconnect, and do not tell anyone about this digital arrest."
    )
    res = score_risk(msg, investigate_network=False, cache_path=tmp_path / "cache.json")
    assert res["label"] in {"Suspicious", "Likely Scam"}
    assert res["score"] >= SCORE_THRESHOLDS["suspicious_min"]


def test_all_checks_failing_offline_do_not_produce_high_score(tmp_path):
    offline_dom = {
        "url": "https://unverified-portal.com",
        "domain": "unverified-portal.com",
        "tld": "com",
        "is_suspicious_tld": False,
        "network_status": "blocked",
        "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": "DNS resolution failed"},
        "ssl": {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": "DNS resolution failed"},
        "redirects": {"status": "blocked", "chain": [], "final_url": "https://unverified-portal.com", "redirect_count": 0, "reason": "DNS resolution failed"},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = "Check this portal https://unverified-portal.com"
    with (
        patch("src.risk_engine.investigate_url", return_value=offline_dom),
        patch("src.risk_engine.analyze_message", return_value={"rules": {"hits": [], "high_count": 0, "medium_count": 0, "rule_score": 0}, "ml": {"available": False, "scam_probability": None, "reason": "Model offline"}}),
    ):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["score"] == 0
    assert res["label"] == "Safe"
    unknown_items = [e for e in res["evidence"] if e["severity"] == "info"]
    assert len(unknown_items) >= 3
    assert all(e["weight"] == 0 for e in unknown_items)
    assert all(e["reason"].startswith("Could not check:") for e in unknown_items)


def test_ml_alone_is_capped_and_cannot_produce_likely_scam(tmp_path):
    with patch(
        "src.risk_engine.analyze_message",
        return_value={
            "rules": {"hits": [], "high_count": 0, "medium_count": 0, "rule_score": 0},
            "ml": {"available": True, "scam_probability": 0.99, "predicted_label": 1, "reason": None},
        },
    ):
        res = score_risk("Hello friend", investigate_network=False, cache_path=tmp_path / "cache.json")

    assert res["score"] <= SIGNAL_WEIGHTS["ml_max"]
    assert res["label"] != "Likely Scam"


def test_medium_signals_alone_cannot_reach_likely_scam(tmp_path):
    # Shortener + suspicious TLD + cross-domain redirect + text mismatch (all medium)
    shortener_dom = {
        "url": "https://bit.ly/demo123",
        "domain": "bit.ly",
        "tld": "ly",
        "is_suspicious_tld": True,
        "network_status": "checked",
        "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": "Skipped"},
        "ssl": {"status": "valid", "issuer": "DigiCert", "days_until_expiry": 90, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://other-portal.info/go", "redirect_count": 1, "reason": None},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = "SBI update: check https://bit.ly/demo123"
    with patch("src.risk_engine.investigate_url", return_value=shortener_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["label"] != "Likely Scam"
    assert res["score"] < SCORE_THRESHOLDS["likely_scam_min"]
    assert sum(e["weight"] for e in res["evidence"]) == res["score"]


def test_official_link_plus_phishing_link_is_not_capped(tmp_path):
    official_dom = {
        "url": "https://sbi.co.in",
        "domain": "sbi.co.in",
        "tld": "co.in",
        "is_suspicious_tld": False,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 8801, "registered_at": "2002-10-30T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "Entrust", "days_until_expiry": 26, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://sbi.co.in", "redirect_count": 0, "reason": None},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    phish_dom = {
        "url": "https://sbi-kyc-update.xyz/verify",
        "domain": "sbi-kyc-update.xyz",
        "tld": "xyz",
        "is_suspicious_tld": True,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 4, "registered_at": "2026-12-01T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "ZeroSSL", "days_until_expiry": 86, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://sbi-kyc-update.xyz/verify", "redirect_count": 0, "reason": None},
        "is_sample_data": True,
        "data_label": "SAMPLE DATA",
        "cached_at": "2026-12-05T05:30:00+00:00",
    }
    msg = "Info on https://sbi.co.in or login at https://sbi-kyc-update.xyz/verify"
    with patch("src.risk_engine.investigate_url", side_effect=[official_dom, phish_dom]):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["official_cap_applied"] is False
    assert res["label"] == "Likely Scam"
    assert sum(e["weight"] for e in res["evidence"]) == res["score"]


def test_genuine_bank_alert_with_shortened_link_is_at_most_suspicious(tmp_path):
    bitly_dom = {
        "url": "https://bit.ly/hdfc-stmt",
        "domain": "bit.ly",
        "tld": "ly",
        "is_suspicious_tld": False,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 5000, "registered_at": "2010-01-01T00:00:00+00:00", "reason": None},
        "ssl": {"status": "valid", "issuer": "DigiCert", "days_until_expiry": 120, "reason": None},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://hdfcbank.com/statements", "redirect_count": 1, "reason": None},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = "HDFC Bank: Your monthly credit card statement is ready. View at https://bit.ly/hdfc-stmt"
    with patch("src.risk_engine.investigate_url", return_value=bitly_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["label"] in {"Safe", "Suspicious"}
    assert res["label"] != "Likely Scam"
    assert sum(e["weight"] for e in res["evidence"]) == res["score"]


def test_evidence_weights_always_sum_to_final_score(tmp_path):
    # High-score clamping (>100 -> 100) case
    phish_dom = {
        "url": "https://sbi-kyc-update.xyz/verify",
        "domain": "sbi-kyc-update.xyz",
        "tld": "xyz",
        "is_suspicious_tld": True,
        "network_status": "checked",
        "domain_age": {"status": "ok", "age_days": 2, "registered_at": "2026-12-03T00:00:00+00:00", "reason": None},
        "ssl": {"status": "invalid", "issuer": None, "days_until_expiry": None, "reason": "Self-signed"},
        "redirects": {"status": "ok", "chain": [], "final_url": "https://evil-drop.top/pay", "redirect_count": 1, "reason": None},
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": "2026-12-05T06:00:00+00:00",
    }
    msg = (
        "URGENT CBI officer: Your SBI account will be blocked today! "
        "Download update.apk, share OTP, pay Rs 500 at https://sbi-kyc-update.xyz/verify"
    )
    with patch("src.risk_engine.investigate_url", return_value=phish_dom):
        res = score_risk(msg, cache_path=tmp_path / "cache.json")

    assert res["raw_score"] > 100
    assert res["score"] == 100
    assert sum(e["weight"] for e in res["evidence"]) == res["score"]


def test_upi_pay_uri_with_scam_note_and_benign_merchant_uri(tmp_path):
    scam_qr_text = (
        "upi://pay?pa=bescom.billdesk@okicici&pn=BESCOM%20Urgent%20Disconnection"
        "&am=1950.00&cu=INR&tn=Pay%20immediately%20or%20power%20cut%20tonight"
    )
    res_scam = score_risk(scam_qr_text, live_domain_checks=False, cache_path=tmp_path / "cache.json")
    assert res_scam["label"] == "Likely Scam"
    assert res_scam["score"] >= SCORE_THRESHOLDS["likely_scam_min"]
    assert any(e["reason_code"] == "upi_brand_mismatch" and e["severity"] == "medium" for e in res_scam["evidence"])

    benign_qr_text = "upi://pay?pa=ramesh.tea@okicici&pn=Ramesh%20Tea%20Stall&am=20.00&cu=INR"
    res_safe = score_risk(benign_qr_text, live_domain_checks=False, cache_path=tmp_path / "cache.json")
    assert res_safe["label"] == "Safe"
    assert res_safe["score"] == 0


def test_legitimate_merchant_upi_qrs_stay_safe_despite_third_party_psp_handles(tmp_path):
    # Plausible legitimate merchants collecting via third-party PSP/PG handles
    delhivery_qr = "upi://pay?pa=delhivery.cod@paytm&pn=Delhivery%20COD%20Collection&am=499.00&cu=INR"
    sbilife_qr = "upi://pay?pa=sbilife.premium@hdfcbank&pn=SBI%20Life%20Insurance&am=12500.00&cu=INR"

    for qr in (delhivery_qr, sbilife_qr):
        res = score_risk(qr, live_domain_checks=False, cache_path=tmp_path / "cache.json")
        assert res["label"] == "Safe"
        assert res["score"] < SCORE_THRESHOLDS["suspicious_min"]


def test_userinfo_trick_url_is_not_capped_as_official(tmp_path):
    msg = "Dear SBI customer, login at https://sbi.co.in@evil.xyz/login"
    res = score_risk(msg, live_domain_checks=False, cache_path=tmp_path / "cache.json")
    assert res["official_cap_applied"] is False
    assert res["label"] in {"Suspicious", "Likely Scam"}
    assert res["score"] >= SCORE_THRESHOLDS["suspicious_min"]
    assert any(e["reason_code"] == "brand_impersonation" for e in res["evidence"])
