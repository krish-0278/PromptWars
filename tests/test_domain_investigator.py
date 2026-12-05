"""Unit tests for ScamShield domain investigator (Step 3)."""

import json
import ssl
from unittest.mock import MagicMock, patch

from src import domain_investigator as di


def test_blocks_private_loopback_and_link_local_ips(tmp_path):
    cache_file = tmp_path / "cache.json"

    for bad_ip in ["127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254"]:
        with patch("src.domain_investigator.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [(2, 1, 6, "", (bad_ip, 443))]
            res = di.investigate_url(
                {"url": "https://internal.test/login", "domain": "internal.test", "tld": "test", "confidence": "high"},
                cache_path=cache_file,
            )
        assert res["network_status"] == "blocked"
        assert res["redirects"]["status"] == "blocked"
        assert bad_ip in res["redirects"]["reason"]


def test_refuses_non_http_schemes(tmp_path):
    cache_file = tmp_path / "cache.json"
    res = di.investigate_url(
        {"url": "upi://pay?pa=fraud@ybl", "domain": "", "tld": "", "confidence": "high"},
        cache_path=cache_file,
    )
    assert res["network_status"] == "blocked"
    assert "http/https" in res["redirects"]["reason"]


def test_skips_low_confidence_bare_domain_without_suspicious_tld(tmp_path):
    cache_file = tmp_path / "cache.json"
    with patch("src.domain_investigator.resolve_and_validate_host") as mock_dns:
        res = di.investigate_url(
            {"url": "http://example.com", "domain": "example.com", "tld": "com", "confidence": "low"},
            cache_path=cache_file,
        )
        mock_dns.assert_not_called()
    assert res["network_status"] == "skipped"
    assert res["domain_age"]["status"] == "unknown"
    assert res["ssl"]["status"] == "unknown"


def test_checks_low_confidence_bare_domain_when_tld_is_suspicious(tmp_path):
    cache_file = tmp_path / "cache.json"
    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.check_domain_age_rdap", return_value={"status": "ok", "age_days": 4, "registered_at": "2026-12-01T00:00:00+00:00", "reason": None}),
        patch("src.domain_investigator.check_ssl_certificate", return_value={"status": "valid", "issuer": "Let's Encrypt", "days_until_expiry": 85, "reason": None}),
        patch("src.domain_investigator.check_redirect_chain", return_value={"status": "ok", "chain": [{"url": "http://sbi-kyc.xyz", "status_code": 200}], "final_url": "http://sbi-kyc.xyz", "redirect_count": 0, "reason": None}),
    ):
        res = di.investigate_url(
            {"url": "http://sbi-kyc.xyz", "domain": "sbi-kyc.xyz", "tld": "xyz", "confidence": "low"},
            cache_path=cache_file,
        )
    assert res["network_status"] == "checked"
    assert res["is_suspicious_tld"] is True
    assert res["domain_age"]["age_days"] == 4
    assert cache_file.exists()


def test_redirect_chain_caps_at_five_and_blocks_private_redirect_target():
    # 1) Too many redirects -> truncated at 5
    mock_resp = MagicMock()
    mock_resp.status_code = 302
    mock_resp.headers = {"Location": "https://hop.example.com/next"}

    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.requests.head", return_value=mock_resp),
    ):
        res = di.check_redirect_chain("https://hop.example.com/start")
    assert res["status"] == "truncated"
    assert res["redirect_count"] == 5

    # 2) Redirect to localhost -> blocked before second request
    with (
        patch(
            "src.domain_investigator.resolve_and_validate_host",
            side_effect=[(True, ["93.184.216.34"], None), (False, ["127.0.0.1"], "Blocked private/loopback/link-local IP (127.0.0.1).")],
        ),
        patch("src.domain_investigator.requests.head", return_value=mock_resp),
    ):
        # First hop points to http://127.0.0.1/secret
        mock_resp.headers = {"Location": "http://127.0.0.1/secret"}
        res_blocked = di.check_redirect_chain("https://public.example.com/start")
    assert res_blocked["status"] == "blocked"
    assert "127.0.0.1" in res_blocked["reason"]


def test_rdap_and_ssl_failures_return_unknown_with_reason(tmp_path):
    cache_file = tmp_path / "cache.json"
    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.requests.get", side_effect=di.requests.Timeout("timed out")),
        patch("src.domain_investigator.socket.create_connection", side_effect=OSError("connection refused")),
        patch("src.domain_investigator.requests.head", side_effect=di.requests.Timeout("timed out")),
    ):
        res = di.investigate_url(
            {"url": "https://flaky-domain.example", "domain": "flaky-domain.example", "tld": "example", "confidence": "high"},
            cache_path=cache_file,
        )
    assert res["domain_age"]["status"] == "unknown"
    assert "timed out" in res["domain_age"]["reason"]
    assert res["ssl"]["status"] == "unknown"
    assert "connection refused" in res["ssl"]["reason"]


def test_cache_persists_timestamp_and_marks_sample_data(tmp_path):
    cache_file = tmp_path / "cache.json"
    sample_payload = {
        "https://sbi-kyc-alert.xyz/verify": {
            "url": "https://sbi-kyc-alert.xyz/verify",
            "domain": "sbi-kyc-alert.xyz",
            "tld": "xyz",
            "is_suspicious_tld": True,
            "network_status": "checked",
            "domain_age": {"status": "ok", "age_days": 3, "registered_at": "2026-12-02T00:00:00+00:00", "reason": None},
            "ssl": {"status": "valid", "issuer": "Let's Encrypt", "days_until_expiry": 88, "reason": None},
            "redirects": {"status": "ok", "chain": [{"url": "https://sbi-kyc-alert.xyz/verify", "status_code": 200}], "final_url": "https://sbi-kyc-alert.xyz/verify", "redirect_count": 0, "reason": None},
            "is_sample_data": True,
            "cached_at": "2026-12-05T05:00:00+00:00",
        }
    }
    cache_file.write_text(json.dumps(sample_payload), encoding="utf-8")

    res = di.investigate_url(
        {"url": "https://sbi-kyc-alert.xyz/verify", "domain": "sbi-kyc-alert.xyz", "tld": "xyz", "confidence": "high"},
        cache_path=cache_file,
        allow_network=False,
    )
    assert res["from_cache"] is True
    assert res["is_sample_data"] is True
    assert res["data_label"] == "SAMPLE DATA"
    assert res["cached_at"] == "2026-12-05T05:00:00+00:00"


def test_ssl_hostname_mismatch_reports_invalid():
    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    err = ssl.SSLCertVerificationError(1, "Hostname mismatch, certificate is not valid for 'sbi-fake.xyz'.")
    err.verify_message = "Hostname mismatch, certificate is not valid for 'sbi-fake.xyz'."

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.side_effect = err

    with (
        patch("src.domain_investigator.socket.create_connection", return_value=mock_sock),
        patch("src.domain_investigator.ssl.create_default_context", return_value=mock_ctx),
    ):
        res = di.check_ssl_certificate("sbi-fake.xyz", "93.184.216.34")

    mock_ctx.wrap_socket.assert_called_once()
    assert mock_ctx.wrap_socket.call_args.kwargs["server_hostname"] == "sbi-fake.xyz"
    assert res["status"] == "invalid"
    assert "Hostname mismatch" in res["reason"]


def test_rdap_blocks_non_https_redirect_and_caps_redirects():
    redirect_to_http = MagicMock()
    redirect_to_http.status_code = 302
    redirect_to_http.headers = {"Location": "http://insecure-rdap.example/domain/test"}

    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.requests.get", return_value=redirect_to_http),
    ):
        res = di.check_domain_age_rdap("example.com")
    assert res["status"] == "unknown"
    assert "non-HTTPS" in res["reason"]

    redirect_https = MagicMock()
    redirect_https.status_code = 302
    redirect_https.headers = {"Location": "https://rdap.example/loop"}

    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.requests.get", return_value=redirect_https),
    ):
        res_capped = di.check_domain_age_rdap("example.com")
    assert res_capped["status"] == "unknown"
    assert "maximum of 3 redirects" in res_capped["reason"]


def test_sample_cache_fallback_used_when_runtime_cache_missing(tmp_path):
    missing_runtime_cache = tmp_path / "missing_cache.json"
    with (
        patch("src.domain_investigator.DEFAULT_CACHE_PATH", missing_runtime_cache),
        patch("src.domain_investigator.SAMPLE_CACHE_FALLBACK_PATH", di.Path("data/sample_domain_cache.json")),
    ):
        res = di.investigate_url(
            {"url": "https://sbi-kyc-update.xyz/verify", "domain": "sbi-kyc-update.xyz", "tld": "xyz", "confidence": "high"},
            cache_path=missing_runtime_cache,
            allow_network=False,
        )
    assert res["from_cache"] is True
    assert res["is_sample_data"] is True
    assert res["data_label"] == "SAMPLE DATA"


def test_live_mode_takes_precedence_over_sample_cache_and_unknown_domain_never_uses_sample(tmp_path):
    cache_file = tmp_path / "cache.json"
    cache_file.write_text(
        json.dumps(
            {
                "https://sbi-kyc-update.xyz/verify": {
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
            }
        ),
        encoding="utf-8",
    )

    # 1. In live mode (allow_network=True), real lookup runs instead of returning SAMPLE DATA
    with (
        patch("src.domain_investigator.resolve_and_validate_host", return_value=(True, ["93.184.216.34"], None)),
        patch("src.domain_investigator.check_domain_age_rdap", return_value={"status": "ok", "age_days": 120, "registered_at": "2026-08-01T00:00:00+00:00", "reason": None}),
        patch("src.domain_investigator.check_ssl_certificate", return_value={"status": "valid", "issuer": "Live CA", "days_until_expiry": 60, "reason": None}),
        patch("src.domain_investigator.check_redirect_chain", return_value={"status": "ok", "chain": [], "final_url": "https://sbi-kyc-update.xyz/verify", "redirect_count": 0, "reason": None}),
    ):
        live_res = di.investigate_url(
            {"url": "https://sbi-kyc-update.xyz/verify", "domain": "sbi-kyc-update.xyz", "tld": "xyz", "confidence": "high"},
            cache_path=cache_file,
            allow_network=True,
        )
    assert live_res["is_sample_data"] is False
    assert live_res["data_label"] == "LIVE"
    assert live_res["domain_age"]["age_days"] == 120

    # 2. A real domain not in sample cache never returns a sample entry
    missing_cache = tmp_path / "missing_cache.json"
    with (
        patch("src.domain_investigator.DEFAULT_CACHE_PATH", missing_cache),
        patch("src.domain_investigator.SAMPLE_CACHE_FALLBACK_PATH", di.Path("data/sample_domain_cache.json")),
    ):
        other_res = di.investigate_url(
            {"url": "https://example.com/path", "domain": "example.com", "tld": "com", "confidence": "high"},
            cache_path=missing_cache,
            allow_network=False,
        )
    assert other_res["is_sample_data"] is False
    assert other_res["data_label"] != "SAMPLE DATA"


def test_default_cache_outside_repo_and_assets_resolve_from_any_cwd(tmp_path, monkeypatch):
    from src.message_analyzer import DEFAULT_MODEL_PATH
    from src.media_extractor import DEMO_QR_DIR
    from src.risk_engine import score_risk

    repo_root = di._REPO_ROOT.resolve()
    assert not di.DEFAULT_CACHE_PATH.resolve().is_relative_to(repo_root)
    assert di.SAMPLE_CACHE_FALLBACK_PATH.exists()
    assert DEFAULT_MODEL_PATH.exists()
    assert DEMO_QR_DIR.exists()

    # Running from an arbitrary working directory still resolves sample cache & ML model
    monkeypatch.chdir(tmp_path)
    res = score_risk(
        "URGENT: Update SBI KYC at https://sbi-kyc-update.xyz/verify",
        live_domain_checks=False,
    )
    assert res["uses_sample_data"] is True
    assert res["label"] == "Likely Scam"
