"""Unit tests for ScamShield multilingual translations and family share summary (Step 9)."""

import re

from src.multilingual import (
    build_family_share_summary,
    load_translations,
    translate_reason,
)
from src.risk_engine import score_risk

_PLACEHOLDER_RE = re.compile(r"\{(\w+)\}")


def test_all_translation_keys_and_placeholders_match_across_languages():
    data = load_translations()
    assert set(data.keys()) == {"en", "hi", "kn"}

    en = data["en"]
    for lang in ("en", "hi", "kn"):
        assert data[lang]["needs_native_review"] is True

    for lang in ("hi", "kn"):
        pack = data[lang]
        # Top-level keys
        assert set(pack.keys()) == set(en.keys()), f"Top-level key mismatch in {lang}"
        # Verdict labels
        assert set(pack["verdict_labels"].keys()) == set(en["verdict_labels"].keys())
        # Next steps
        assert set(pack["next_steps"].keys()) == set(en["next_steps"].keys())
        # Reasons
        assert set(pack["reasons"].keys()) == set(en["reasons"].keys()), f"Reason keys mismatch in {lang}"

        # Placeholders must match for verdict_summary_template and every reason template
        assert set(_PLACEHOLDER_RE.findall(pack["verdict_summary_template"])) == set(
            _PLACEHOLDER_RE.findall(en["verdict_summary_template"])
        )
        for code, en_tmpl in en["reasons"].items():
            lang_tmpl = pack["reasons"][code]
            assert set(_PLACEHOLDER_RE.findall(lang_tmpl)) == set(
                _PLACEHOLDER_RE.findall(en_tmpl)
            ), f"Placeholder mismatch for '{code}' in {lang}"


def test_unknown_reason_code_falls_back_to_english():
    msg = translate_reason("nonexistent_code", {}, lang="kn", fallback_english="English fallback reason.")
    assert msg == "English fallback reason."


def test_family_share_summary_defangs_urls_and_redacts_phones_and_otps():
    scam_msg = (
        "URGENT: SBI KYC blocked! Share OTP 482910 or call +91 98765 43210 "
        "and visit https://sbi-kyc-update.xyz/verify immediately."
    )
    result = score_risk(scam_msg, live_domain_checks=False)

    for lang in ("en", "hi", "kn"):
        share = build_family_share_summary(result, lang=lang)
        assert "1930" in share
        assert "cybercrime.gov.in" in share or "cybercrime[.]gov[.]in" in share
        # Raw URLs must be defanged
        assert "https://sbi-kyc-update.xyz" not in share
        assert "sbi-kyc-update.xyz" not in share
        # Sensitive numbers from messages must never appear
        assert "482910" not in share
        assert "9876543210" not in share
        assert "98765 43210" not in share


def test_family_share_defangs_bare_domains_and_shorteners_from_evidence():
    msg = "Update SBI KYC at sbi-kyc-update.xyz or bit.ly/3kycTrap urgently!"
    result = score_risk(msg, live_domain_checks=False)

    for lang in ("en", "hi", "kn"):
        share = build_family_share_summary(result, lang=lang)
        for url_info in result["entities"]["urls"]:
            dom = url_info["domain"]
            assert dom not in share, f"Undefanged domain '{dom}' leaked in {lang} share text: {share}"
            assert dom.replace(".", "[.]") in share
        # Confirm localized verdict label appears in the selected language
        if lang == "hi":
            assert "जोखिम स्कोर" in share
        elif lang == "kn":
            assert "ಅಪಾಯದ ಅಂಕ" in share
        else:
            assert "Risk Score" in share


def test_family_share_marks_sample_data_reasons():
    msg = "URGENT: Your SBI YONO account will be blocked today! Update KYC at https://sbi-kyc-update.xyz/verify"
    result = score_risk(msg, live_domain_checks=False)
    assert result["uses_sample_data"] is True
    share_en = build_family_share_summary(result, lang="en")
    assert "(demo sample data)" in share_en
