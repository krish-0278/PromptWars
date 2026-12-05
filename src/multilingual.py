"""Offline multilingual formatting and WhatsApp-ready family share summary for ScamShield."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_TRANSLATIONS_PATH = Path(__file__).with_name("translations.json")

_URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)
_DOMAIN_DOT_RE = re.compile(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?=/|\s|$|['\"\)\],;:!?\u0964])")
_PHONE_SENSITIVE_RE = re.compile(r"(?<!\d)(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9](?:[\s.-]?\d){9}(?!\d)")
_OTP_DIGITS_RE = re.compile(r"\b\d{4,8}\b")


def load_translations(path: Path = DEFAULT_TRANSLATIONS_PATH) -> dict[str, Any]:
    """Load translations JSON strictly with UTF-8 encoding."""
    return json.loads(path.read_text(encoding="utf-8"))


def get_language_pack(lang: str, translations: dict[str, Any] | None = None) -> dict[str, Any]:
    data = translations if translations is not None else load_translations()
    return data.get(lang, data["en"])


def translate_verdict_label(label: str, lang: str = "en", translations: dict[str, Any] | None = None) -> str:
    data = translations if translations is not None else load_translations()
    pack = data.get(lang, data["en"])
    return pack.get("verdict_labels", {}).get(label, data["en"]["verdict_labels"].get(label, label))


def translate_reason(
    reason_code: str | None,
    params: dict[str, Any] | None,
    lang: str = "en",
    fallback_english: str = "",
    translations: dict[str, Any] | None = None,
) -> str:
    """Format a reason template by code; unknown codes safely fall back to English."""
    data = translations if translations is not None else load_translations()
    en_reasons = data["en"].get("reasons", {})
    lang_reasons = data.get(lang, data["en"]).get("reasons", {})

    template = lang_reasons.get(reason_code or "") if reason_code else None
    if not template:
        template = en_reasons.get(reason_code or "") if reason_code else None
    if not template:
        return fallback_english

    try:
        return template.format(**(params or {}))
    except (KeyError, ValueError):
        # Fall back to English template or literal fallback if formatting fails.
        en_template = en_reasons.get(reason_code or "")
        if en_template:
            try:
                return en_template.format(**(params or {}))
            except (KeyError, ValueError):
                pass
        return fallback_english


def translate_next_steps(label: str, lang: str = "en", translations: dict[str, Any] | None = None) -> list[str]:
    data = translations if translations is not None else load_translations()
    pack = data.get(lang, data["en"])
    steps = pack.get("next_steps", {}).get(label)
    if steps:
        return list(steps)
    return list(data["en"]["next_steps"].get(label, []))


def translate_ui_text(key: str, lang: str = "en", translations: dict[str, Any] | None = None) -> str:
    data = translations if translations is not None else load_translations()
    pack = data.get(lang, data["en"])
    return str(pack.get(key, data["en"].get(key, "")))


def defang_urls_in_text(text: str) -> str:
    """Defang URLs (http->hxxp, dots->[.]) so pasted WhatsApp warnings are non-clickable."""
    if not text:
        return ""
    defanged = _URL_SCHEME_RE.sub(
        lambda m: "hxxps://" if m.group(0).lower().startswith("https") else "hxxp://",
        text,
    )

    def _replace_domain(match: re.Match[str]) -> str:
        token = match.group(1)
        # Keep decimal numbers like 1950.00 untouched
        if all(part.isdigit() for part in token.split(".")):
            return token
        return token.replace(".", "[.]")

    return _DOMAIN_DOT_RE.sub(_replace_domain, defanged)


def redact_sensitive_for_share(text: str) -> str:
    """Remove any full phone numbers or 4-8 digit OTP-like numbers from share text."""
    if not text:
        return ""
    cleaned = _PHONE_SENSITIVE_RE.sub("[PHONE REDACTED]", text)

    def _redact_digits(match: re.Match[str]) -> str:
        val = match.group(0)
        # Preserve official helpline 1930
        if val == "1930":
            return val
        return "[REDACTED]"

    return _OTP_DIGITS_RE.sub(_redact_digits, cleaned)


def build_family_share_summary(
    result: dict[str, Any],
    lang: str = "en",
    translations: dict[str, Any] | None = None,
) -> str:
    """Build a plain-text WhatsApp-friendly family warning with defanged URLs and redacted OTPs/phones."""
    data = translations if translations is not None else load_translations()
    pack = data.get(lang, data["en"])

    label = str(result.get("label", "Suspicious"))
    score = int(result.get("score", 0))
    localized_label = translate_verdict_label(label, lang=lang, translations=data)
    verdict_line = pack.get("verdict_summary_template", "{label} ({score}/100)").format(
        label=localized_label, score=score
    )

    # Pick top 3 non-info/non-safe reasons (or top 3 overall if none)
    evidence = result.get("evidence", [])
    priority_items = [e for e in evidence if e.get("weight", 0) > 0]
    if not priority_items:
        priority_items = [e for e in evidence if e.get("severity") != "info"]
    top_items = priority_items[:3]

    sample_tag = pack.get("family_share_sample_tag", data["en"].get("family_share_sample_tag", "(demo sample data)"))
    reason_lines: list[str] = []
    for idx, item in enumerate(top_items, start=1):
        localized_reason = translate_reason(
            item.get("reason_code"),
            item.get("reason_params"),
            lang=lang,
            fallback_english=str(item.get("reason", "")),
            translations=data,
        )
        safe_reason = redact_sensitive_for_share(defang_urls_in_text(localized_reason))
        if item.get("source_label") == "SAMPLE DATA":
            safe_reason = f"{safe_reason} {sample_tag}"
        reason_lines.append(f"{idx}. {safe_reason}")

    if not reason_lines:
        reason_lines.append(pack.get("family_share_no_reasons", data["en"]["family_share_no_reasons"]))

    lines = [
        pack.get("family_share_header", data["en"]["family_share_header"]),
        verdict_line,
        "",
        pack.get("family_share_top_reasons_label", data["en"]["family_share_top_reasons_label"]),
        *reason_lines,
        "",
        pack.get("family_share_do_not_act", data["en"]["family_share_do_not_act"]),
        pack.get("family_share_help", data["en"]["family_share_help"]),
    ]
    return "\n".join(lines)
