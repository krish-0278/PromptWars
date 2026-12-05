"""Unified risk scoring and evidence-trail engine for ScamShield.

Combines entity extraction, domain investigation, brand impersonation checks,
rule-based scam language detection, and the capped TF-IDF ML signal into an
auditable 0-100 risk score, label (Safe / Suspicious / Likely Scam), ordered
evidence trail (with stable reason codes), and India-specific next steps.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import tldextract

from src.brand_detector import detect_brand_impersonation
from src.domain_investigator import DEFAULT_CACHE_PATH, investigate_url
from src.extractor import extract_entities
from src.message_analyzer import DEFAULT_MODEL_PATH, analyze_message

_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False)

# Single constants block for verdict thresholds and signal weights.
SCORE_THRESHOLDS = {
    "suspicious_min": 25,
    "likely_scam_min": 60,
    "official_domain_cap": 15,
}

SIGNAL_WEIGHTS = {
    "brand_impersonation_url": 40,
    "domain_age_under_30_days": 30,
    "invalid_ssl_cert": 25,
    "rule_high": 25,
    "upi_brand_mismatch": 20,
    "suspicious_tld": 20,
    "shortened_url": 20,
    "cross_domain_redirect": 20,
    "text_link_brand_mismatch": 15,
    "obfuscated_url": 15,
    "ml_max": 15,
    "rule_medium": 12,
    "unknown_upi_handle": 12,
}

_STRONG_OVERRIDE_RULES = frozenset({"otp_pin_demand", "apk_remote_app"})

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "safe": 5,
}

INDIA_NEXT_STEPS_SCAM: tuple[str, ...] = (
    "Do NOT click the link, install any APK/remote-access app, scan any QR code, or send money.",
    "Never share your OTP, UPI PIN, ATM PIN, or CVV with anyone.",
    "If you already shared details or lost money, call 1930 (India Cybercrime Helpline) immediately.",
    "Report the suspicious message, link, or phone number at https://cybercrime.gov.in.",
    "To verify an account alert, call only the official customer care number printed on the back of your bank card or official bill.",
)

INDIA_NEXT_STEPS_SUSPICIOUS: tuple[str, ...] = (
    "Pause before clicking any link, replying, or paying—verify independently first.",
    "Contact the bank, courier, or utility using only the official number on your card, official app, or bill (not numbers inside this message).",
    "Do NOT install any app/APK or share an OTP, PIN, or CVV.",
    "If anything feels fraudulent, report it at https://cybercrime.gov.in or call 1930.",
)

INDIA_NEXT_STEPS_SAFE: tuple[str, ...] = (
    "No strong scam red flags were detected, though automated checks cannot guarantee 100% safety.",
    "Still never share your OTP, PIN, or CVV with anyone, and double-check payment requests inside your official app.",
    "If you ever suspect fraud in India, report at https://cybercrime.gov.in or call 1930.",
)


def _label_from_score(score: int) -> str:
    if score >= SCORE_THRESHOLDS["likely_scam_min"]:
        return "Likely Scam"
    if score >= SCORE_THRESHOLDS["suspicious_min"]:
        return "Suspicious"
    return "Safe"


def _add_evidence(
    evidence: list[dict[str, Any]],
    *,
    item_id: str,
    title: str,
    severity: str,
    weight: int,
    reason: str,
    reason_code: str,
    reason_params: dict[str, Any] | None = None,
    source_label: str | None = None,
) -> None:
    evidence.append(
        {
            "id": item_id,
            "title": title,
            "severity": severity,
            "weight": weight,
            "reason": reason,
            "reason_code": reason_code,
            "reason_params": reason_params or {},
            "source_label": source_label,
        }
    )


def score_risk(
    text: str,
    *,
    investigate_network: bool = True,
    live_domain_checks: bool = True,
    time_budget_seconds: float = 8.0,
    cache_path: Path = DEFAULT_CACHE_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    """Run full ScamShield pipeline and produce score, label, ordered evidence, and next steps."""
    start_time = time.monotonic()
    cleaned_text = (text or "").strip()
    entities = extract_entities(cleaned_text)

    # Include URL-decoded UPI payee names and transaction notes (from upi://pay QR payloads)
    upi_context_parts: list[str] = []
    for upi in entities.upi_ids:
        if upi.get("payee_name"):
            upi_context_parts.append(str(upi["payee_name"]))
        if upi.get("note"):
            upi_context_parts.append(str(upi["note"]))
    analysis_text = (
        f"{cleaned_text}\n" + " ".join(upi_context_parts)
        if upi_context_parts
        else cleaned_text
    )

    brand_report = detect_brand_impersonation(
        entities.urls,
        text=analysis_text,
        upi_ids=entities.upi_ids,
    )
    msg_analysis = analyze_message(analysis_text, model_path=model_path)

    domain_reports: list[dict[str, Any]] = []
    if investigate_network:
        for url_info in entities.urls:
            elapsed = time.monotonic() - start_time
            within_budget = elapsed < time_budget_seconds
            if live_domain_checks and not within_budget:
                report = investigate_url(url_info, cache_path=cache_path, allow_network=False)
                if report.get("network_status") == "skipped":
                    reason = f"Overall {time_budget_seconds:.0f}s check budget reached."
                    report["domain_age"]["reason"] = reason
                    report["ssl"]["reason"] = reason
                    report["redirects"]["reason"] = reason
                domain_reports.append(report)
            else:
                domain_reports.append(
                    investigate_url(url_info, cache_path=cache_path, allow_network=live_domain_checks)
                )

    evidence: list[dict[str, Any]] = []
    uses_sample_data = False
    scored_shortener_domains: set[str] = set()

    # 1. URL & Entity signals
    if entities.has_obfuscated_url:
        _add_evidence(
            evidence,
            item_id="obfuscated_url",
            title="Obfuscated link detected",
            severity="medium",
            weight=SIGNAL_WEIGHTS["obfuscated_url"],
            reason="Link uses disguised formatting (such as 'hxxp://' or '[.]') often used to evade filters.",
            reason_code="obfuscated_url",
        )

    for url_info in entities.urls:
        if url_info.get("is_shortened"):
            dom = url_info.get("domain", "")
            scored_shortener_domains.add(dom)
            _add_evidence(
                evidence,
                item_id=f"shortened_url:{dom}",
                title=f"Shortened URL ({dom})",
                severity="medium",
                weight=SIGNAL_WEIGHTS["shortened_url"],
                reason=f"Uses link shortener '{dom}', hiding the real destination website.",
                reason_code="shortened_url",
                reason_params={"domain": dom},
            )

    for upi in entities.upi_ids:
        if not upi.get("is_known_handle") and upi.get("warning"):
            _add_evidence(
                evidence,
                item_id=f"unknown_upi:{upi['upi_id']}",
                title=f"Unrecognized UPI handle ({upi['upi_id']})",
                severity="medium",
                weight=SIGNAL_WEIGHTS["unknown_upi_handle"],
                reason=upi["warning"],
                reason_code="unknown_upi_handle",
                reason_params={"upi_id": upi["upi_id"], "handle": upi["handle"]},
            )

    # 2. Brand impersonation (URL, UPI payee/note mismatch, and text-vs-link mismatch)
    all_urls_official = bool(brand_report["url_results"]) and all(
        r.get("is_official", False) for r in brand_report["url_results"]
    )
    official_brands = sorted(
        {r["official_brand"] for r in brand_report["url_results"] if r.get("is_official") and r.get("official_brand")}
    )

    for u_res in brand_report["url_results"]:
        url_host = urlparse(str(u_res["url"])).hostname or str(u_res["url"])
        if u_res.get("is_official"):
            brand_disp = u_res.get("official_brand", "known Indian brand")
            _add_evidence(
                evidence,
                item_id=f"official_domain:{u_res['url']}",
                title="Official domain verified",
                severity="safe",
                weight=0,
                reason=f"Official domain verified for {brand_disp} ({u_res['url']}).",
                reason_code="official_domain",
                reason_params={"brand": brand_disp, "url": u_res["url"]},
            )
        for match in u_res.get("matches", []):
            _add_evidence(
                evidence,
                item_id=f"brand_impersonation:{match['brand_id']}",
                title=f"Imitates {match['brand_name']}",
                severity="critical",
                weight=SIGNAL_WEIGHTS["brand_impersonation_url"],
                reason=match["reason"],
                reason_code="brand_impersonation",
                reason_params={"brand": match["brand_name"], "domain": url_host},
            )

    for upi_mm in brand_report.get("upi_brand_mismatches", []):
        _add_evidence(
            evidence,
            item_id=f"upi_brand_mismatch:{upi_mm['brand_id']}:{upi_mm['upi_id']}",
            title=f"UPI payee/note impersonates {upi_mm['brand_name']}",
            severity="medium",
            weight=SIGNAL_WEIGHTS["upi_brand_mismatch"],
            reason=upi_mm["reason"],
            reason_code="upi_brand_mismatch",
            reason_params={"brand": upi_mm["brand_name"], "upi_id": upi_mm["upi_id"]},
        )

    for mismatch in brand_report.get("text_brand_mismatches", []):
        _add_evidence(
            evidence,
            item_id=f"text_link_mismatch:{mismatch['brand_id']}",
            title=f"Brand vs. link mismatch ({mismatch['brand_name']})",
            severity="medium",
            weight=SIGNAL_WEIGHTS["text_link_brand_mismatch"],
            reason=mismatch["reason"],
            reason_code="text_link_mismatch",
            reason_params={"brand": mismatch["brand_name"], "url": mismatch["url"]},
        )

    # 3. Domain investigation signals (NEVER score on final HTTP status code or cert days-until-expiry)
    for dom_rep in domain_reports:
        src_label = dom_rep.get("data_label")
        sample_flag = src_label if dom_rep.get("is_sample_data") else None
        if dom_rep.get("is_sample_data"):
            uses_sample_data = True

        dom_name = dom_rep.get("domain") or dom_rep.get("url", "")
        tld_val = dom_rep.get("tld", "")
        if dom_rep.get("is_suspicious_tld"):
            _add_evidence(
                evidence,
                item_id=f"suspicious_tld:{dom_name}",
                title=f"Suspicious TLD (.{tld_val})",
                severity="medium",
                weight=SIGNAL_WEIGHTS["suspicious_tld"],
                reason=f"Domain '{dom_name}' uses '.{tld_val}', a top-level domain commonly abused in phishing.",
                reason_code="suspicious_tld",
                reason_params={"domain": dom_name, "tld": tld_val},
                source_label=sample_flag,
            )

        age_info = dom_rep.get("domain_age", {})
        if age_info.get("status") == "ok" and age_info.get("age_days") is not None:
            age_days = int(age_info["age_days"])
            if age_days < 30:
                _add_evidence(
                    evidence,
                    item_id=f"young_domain:{dom_name}",
                    title=f"Newly registered domain ({age_days} days old)",
                    severity="high",
                    weight=SIGNAL_WEIGHTS["domain_age_under_30_days"],
                    reason=f"Domain '{dom_name}' was registered only {age_days} days ago (under 30 days).",
                    reason_code="young_domain",
                    reason_params={"domain": dom_name, "age_days": age_days},
                    source_label=sample_flag,
                )
        elif age_info.get("status") == "unknown":
            age_reason = age_info.get("reason", "RDAP lookup unavailable.")
            _add_evidence(
                evidence,
                item_id=f"unknown_age:{dom_name}",
                title=f"Domain age unknown ({dom_name})",
                severity="info",
                weight=0,
                reason=f"Could not check: {age_reason}",
                reason_code="unknown_domain_age",
                reason_params={"reason": age_reason},
                source_label=sample_flag,
            )

        ssl_info = dom_rep.get("ssl", {})
        if ssl_info.get("status") == "invalid":
            ssl_reason = ssl_info.get("reason", "invalid or expired certificate")
            _add_evidence(
                evidence,
                item_id=f"invalid_ssl:{dom_name}",
                title=f"Invalid SSL certificate ({dom_name})",
                severity="high",
                weight=SIGNAL_WEIGHTS["invalid_ssl_cert"],
                reason=f"TLS certificate check failed: {ssl_reason}",
                reason_code="invalid_ssl",
                reason_params={"domain": dom_name, "reason": ssl_reason},
                source_label=sample_flag,
            )
        elif ssl_info.get("status") == "unknown":
            ssl_reason = ssl_info.get("reason", "TLS check unavailable.")
            _add_evidence(
                evidence,
                item_id=f"unknown_ssl:{dom_name}",
                title=f"SSL certificate unknown ({dom_name})",
                severity="info",
                weight=0,
                reason=f"Could not check: {ssl_reason}",
                reason_code="unknown_ssl",
                reason_params={"reason": ssl_reason},
                source_label=sample_flag,
            )

        redir_info = dom_rep.get("redirects", {})
        if redir_info.get("status") == "ok":
            final_url = str(redir_info.get("final_url", ""))
            init_reg = _TLD_EXTRACT(dom_rep.get("url", "")).top_domain_under_public_suffix.lower()
            final_reg = _TLD_EXTRACT(final_url).top_domain_under_public_suffix.lower()
            if init_reg and final_reg and init_reg != final_reg:
                _add_evidence(
                    evidence,
                    item_id=f"cross_domain_redirect:{dom_name}",
                    title=f"Cross-domain redirect ({init_reg} -> {final_reg})",
                    severity="medium",
                    weight=SIGNAL_WEIGHTS["cross_domain_redirect"],
                    reason=f"Link redirects away from '{init_reg}' to a different domain '{final_reg}'.",
                    reason_code="cross_domain_redirect",
                    reason_params={"init_domain": init_reg, "final_domain": final_reg},
                    source_label=sample_flag,
                )
        elif redir_info.get("status") in {"unknown", "blocked", "truncated"}:
            redir_reason = redir_info.get("reason", "Redirect probe failed.")
            _add_evidence(
                evidence,
                item_id=f"unknown_redirect:{dom_name}",
                title=f"Redirect check incomplete ({dom_name})",
                severity="info",
                weight=0,
                reason=f"Could not check: {redir_reason}",
                reason_code="unknown_redirect",
                reason_params={"reason": redir_reason},
                source_label=sample_flag,
            )

    # 4. Message rule-based signals
    rule_hits = msg_analysis["rules"]["hits"]
    strong_override_fired = False
    for hit in rule_hits:
        rule_id = hit["rule_id"]
        if rule_id == "shortened_link" and scored_shortener_domains:
            continue
        if rule_id in _STRONG_OVERRIDE_RULES:
            strong_override_fired = True

        sev = hit["severity"]
        weight = SIGNAL_WEIGHTS["rule_high"] if sev == "high" else SIGNAL_WEIGHTS["rule_medium"]
        _add_evidence(
            evidence,
            item_id=f"rule:{rule_id}",
            title=hit["label"],
            severity=sev,
            weight=weight,
            reason=hit["reason"],
            reason_code=f"rule_{rule_id}",
        )

    # 5. ML classifier as a capped weak supporting signal (max 15 points; never Likely Scam alone)
    ml_info = msg_analysis["ml"]
    if ml_info.get("available") and ml_info.get("scam_probability") is not None:
        prob = float(ml_info["scam_probability"])
        if prob >= 0.55:
            ml_weight = min(
                SIGNAL_WEIGHTS["ml_max"],
                round(((prob - 0.50) / 0.50) * SIGNAL_WEIGHTS["ml_max"]),
            )
            if ml_weight > 0:
                prob_pct = round(prob * 100)
                _add_evidence(
                    evidence,
                    item_id="ml_text_classifier",
                    title="Text pattern matches scam phrasing",
                    severity="low",
                    weight=ml_weight,
                    reason=f"Supporting TF-IDF text model flagged scam-like phrasing (probability {prob_pct}%; capped at +{SIGNAL_WEIGHTS['ml_max']} pts).",
                    reason_code="ml_text_classifier",
                    reason_params={"prob_pct": prob_pct, "max_pts": SIGNAL_WEIGHTS["ml_max"]},
                )
    elif cleaned_text:
        ml_reason = ml_info.get("reason", "Model not loaded.")
        _add_evidence(
            evidence,
            item_id="unknown_ml",
            title="ML text model unavailable",
            severity="info",
            weight=0,
            reason=f"Could not check: {ml_reason}",
            reason_code="unknown_ml",
            reason_params={"reason": ml_reason},
        )

    # 6. Compute final score, enforce caps/clamping with transparent adjustment items
    raw_score = sum(item["weight"] for item in evidence)
    score = raw_score
    official_cap_applied = False

    if (
        all_urls_official
        and not strong_override_fired
        and not brand_report["has_url_impersonation"]
        and not brand_report.get("has_upi_brand_mismatch")
    ):
        cap = SCORE_THRESHOLDS["official_domain_cap"]
        if score > cap:
            reduction = cap - score
            score = cap
            official_cap_applied = True
            brands_str = ", ".join(official_brands) or "official brand"
            _add_evidence(
                evidence,
                item_id="official_domain_cap",
                title="Score capped by verified official domain",
                severity="safe",
                weight=reduction,
                reason=f"All links belong to verified official domains ({brands_str}) and no OTP/APK demand was found.",
                reason_code="official_domain_cap",
                reason_params={"brands": brands_str},
            )

    has_high_or_critical = any(item["severity"] in {"critical", "high"} for item in evidence)
    max_without_high = SCORE_THRESHOLDS["likely_scam_min"] - 1
    if not has_high_or_critical and score > max_without_high:
        reduction = max_without_high - score
        score = max_without_high
        _add_evidence(
            evidence,
            item_id="no_high_severity_cap",
            title="Capped below Likely Scam (medium/low signals only)",
            severity="info",
            weight=reduction,
            reason="No high-severity or critical evidence was found, so the verdict is capped at Suspicious.",
            reason_code="no_high_severity_cap",
        )

    if score > 100:
        reduction = 100 - score
        score = 100
        _add_evidence(
            evidence,
            item_id="score_ceiling_clamp",
            title="Score clamped to 100 maximum",
            severity="info",
            weight=reduction,
            reason="Combined risk weights exceeded 100 and were clamped to the 0–100 scale.",
            reason_code="score_ceiling_clamp",
        )
    elif score < 0:
        score = 0

    label = _label_from_score(score)
    evidence.sort(key=lambda item: (_SEVERITY_RANK.get(item["severity"], 99), -item["weight"]))

    if label == "Likely Scam":
        next_steps = list(INDIA_NEXT_STEPS_SCAM)
    elif label == "Suspicious":
        next_steps = list(INDIA_NEXT_STEPS_SUSPICIOUS)
    else:
        next_steps = list(INDIA_NEXT_STEPS_SAFE)

    return {
        "score": score,
        "raw_score": raw_score,
        "label": label,
        "official_cap_applied": official_cap_applied,
        "uses_sample_data": uses_sample_data,
        "evidence": evidence,
        "next_steps": next_steps,
        "entities": {
            "urls": entities.urls,
            "phones": entities.phones,
            "upi_ids": entities.upi_ids,
            "emails": entities.emails,
        },
        "domain_reports": domain_reports,
        "ml": ml_info,
    }
