"""Entity extraction utilities for ScamShield.

Extracts and normalizes URLs (including bare domains, shortened links, and
defanged/obfuscated forms), Indian mobile numbers, UPI IDs, and email addresses
from raw text without making any network calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote_plus, urlparse

import tldextract

# Offline-only TLD extractor with disk cache disabled (safe for read-only hosted FS).
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False)

SHORTENED_DOMAINS = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "buff.ly",
        "cutt.ly",
        "goo.gl",
        "is.gd",
        "lnkd.in",
        "ow.ly",
        "rb.gy",
        "rebrand.ly",
        "shorturl.at",
        "surl.li",
        "t.co",
        "tiny.cc",
        "tinyurl.com",
        "v.gd",
    }
)

# Common NPCI / Indian PSP UPI handles (lowercase, without leading '@').
KNOWN_UPI_HANDLES = frozenset(
    {
        "airtel",
        "apl",
        "axl",
        "axisbank",
        "barodampay",
        "bob",
        "canara",
        "cbin",
        "citi",
        "cnrb",
        "cred",
        "dbs",
        "fam",
        "fbl",
        "federal",
        "fi",
        "freecharge",
        "hdfcbank",
        "hsbc",
        "ibl",
        "icici",
        "idbi",
        "ikwik",
        "indus",
        "jio",
        "jiopay",
        "jupiteraxis",
        "kbl",
        "kotak",
        "kvb",
        "mahb",
        "naviaxis",
        "okaxis",
        "okhdfcbank",
        "okicici",
        "oksbi",
        "paytm",
        "pingpay",
        "pnb",
        "ptaxis",
        "pthdfc",
        "ptsbi",
        "ptys",
        "rapl",
        "rbl",
        "sbi",
        "sc",
        "sib",
        "slice",
        "sliceaxis",
        "superyes",
        "timecosmos",
        "uboi",
        "unionbank",
        "upi",
        "waaxis",
        "wahdfcbank",
        "waicici",
        "wasbi",
        "ybl",
        "yesbank",
    }
)

_TRAILING_PUNCT = ".,;:!?\"')]>}"

# Matches defanged schemes and dot obfuscations common in scam/threat texts.
_HXXP_RE = re.compile(r"\bhxxps?://", re.IGNORECASE)
_DOT_OBFUSCATION_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}")
_COLON_OBFUSCATION_RE = re.compile(r"\[:\]")

# Matches emails and dotless @handles; we separate emails from UPI IDs afterward.
_AT_IDENTIFIER_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._+-]{2,64})@([A-Za-z0-9.-]{2,64})(?![A-Za-z0-9.-])"
)

# Matches explicit upi://pay?...pa=name@handle... links (e.g. from QR codes).
_UPI_URI_RE = re.compile(r"upi://pay\?[^\s<>\"']+", re.IGNORECASE)

# Matches URLs with scheme (including optional userinfo@ trick) or bare domain + optional path.
# Allows Cyrillic letters (\u0400-\u04FF) in domain labels so homoglyph domains are captured without crashing.
_URL_WITH_SCHEME_RE = re.compile(
    r"https?://(?:[A-Za-z0-9._+-]+(?::[^\s/@<>\"']+)?@)?(?:www\.)?"
    r"[A-Za-z0-9\u0400-\u04FF-]+(?:\.[A-Za-z0-9\u0400-\u04FF-]+)+(?::\d{2,5})?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_URL_CANDIDATE_RE = re.compile(
    r"(?:https?://(?:[A-Za-z0-9._+-]+(?::[^\s/@<>\"']+)?@)?)?(?:www\.)?"
    r"[A-Za-z0-9\u0400-\u04FF-]+(?:\.[A-Za-z0-9\u0400-\u04FF-]+)+(?::\d{2,5})?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

# Matches Indian 10-digit mobile numbers starting with 6-9, with optional +91/91/0
# and spaces/dashes/dots between digits. Avoids matching inside longer digit runs.
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+91[\s.-]?|91[\s.-]?|0)?([6-9](?:[\s.-]?\d){9})(?!\d)"
)


@dataclass
class ExtractedEntities:
    """Structured entities extracted from an input message or decoded QR payload."""

    urls: list[dict[str, Any]] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    upi_ids: list[dict[str, Any]] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    has_obfuscated_url: bool = False
    warnings: list[str] = field(default_factory=list)


def _deobfuscate_urls(text: str) -> tuple[str, bool]:
    """Convert defanged URL notation (hxxp://, [.]) back to inspectable form."""
    obfuscated = bool(
        _HXXP_RE.search(text)
        or _DOT_OBFUSCATION_RE.search(text)
        or _COLON_OBFUSCATION_RE.search(text)
    )
    cleaned = _HXXP_RE.sub(
        lambda m: "https://" if m.group(0).lower().startswith("hxxps") else "http://",
        text,
    )
    cleaned = _DOT_OBFUSCATION_RE.sub(".", cleaned)
    cleaned = _COLON_OBFUSCATION_RE.sub(":", cleaned)
    return cleaned, obfuscated


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def extract_phones(text: str) -> list[str]:
    """Extract Indian mobile numbers (6-9 start, 10 digits) normalized to +91XXXXXXXXXX."""
    if not text:
        return []

    found: list[str] = []
    for match in _PHONE_RE.finditer(text):
        digits_only = re.sub(r"\D", "", match.group(1))
        if len(digits_only) == 10 and digits_only[0] in "6789":
            found.append(f"+91{digits_only}")
    return _dedupe_preserve_order(found)


def _extract_upi_and_emails(
    text: str,
) -> tuple[list[dict[str, Any]], list[str], list[tuple[int, int]], list[str]]:
    """Extract UPI IDs and email addresses separately, returning all @-identifier spans."""
    upi_ids: list[dict[str, Any]] = []
    emails: list[str] = []
    at_spans: list[tuple[int, int]] = []
    warnings: list[str] = []
    seen_upi: set[str] = set()
    seen_emails: set[str] = set()

    # 1. Extract UPI deep links (common in payment QR codes)
    for uri_match in _UPI_URI_RE.finditer(text):
        at_spans.append(uri_match.span())
        parsed = urlparse(uri_match.group(0))
        params = parse_qs(parsed.query)
        payee_name = unquote_plus(params["pn"][0]).strip() if params.get("pn") else None
        amount = unquote_plus(params["am"][0]).strip() if params.get("am") else None
        currency = unquote_plus(params["cu"][0]).strip() if params.get("cu") else ("INR" if amount else None)
        note = unquote_plus(params["tn"][0]).strip() if params.get("tn") else None
        for pa in params.get("pa", []):
            pa_clean = pa.strip().lower()
            if "@" in pa_clean and pa_clean not in seen_upi:
                seen_upi.add(pa_clean)
                handle = pa_clean.split("@", 1)[1]
                is_known = handle in KNOWN_UPI_HANDLES
                warning = None if is_known else f"Unrecognized UPI handle '@{handle}'."
                if warning:
                    warnings.append(warning)
                upi_ids.append(
                    {
                        "upi_id": pa_clean,
                        "handle": handle,
                        "is_known_handle": is_known,
                        "from_upi_uri": True,
                        "payee_name": payee_name,
                        "amount": amount,
                        "currency": currency,
                        "note": note,
                        "warning": warning,
                    }
                )

    # 2. Extract inline name@handle or name@domain.tld identifiers, skipping explicit http(s):// URLs
    explicit_url_spans = [m.span() for m in _URL_WITH_SCHEME_RE.finditer(text)]
    for match in _AT_IDENTIFIER_RE.finditer(text):
        m_start, m_end = match.span()
        if any(us <= m_start and m_end <= ue for us, ue in explicit_url_spans):
            continue
        at_spans.append((m_start, m_end))
        local_part = match.group(1).strip()
        domain_part = match.group(2).strip().rstrip(".")
        full_value = f"{local_part}@{domain_part}".lower()

        if "." in domain_part:
            ext = _TLD_EXTRACT(domain_part)
            if ext.suffix:
                if full_value not in seen_emails:
                    seen_emails.add(full_value)
                    emails.append(full_value)
                continue

        # No valid public TLD after '@': treat as a UPI ID candidate.
        if full_value not in seen_upi:
            seen_upi.add(full_value)
            is_known = domain_part.lower() in KNOWN_UPI_HANDLES
            warning = (
                None
                if is_known
                else f"Unrecognized UPI handle '@{domain_part.lower()}' (verify it is not a mistyped email or username)."
            )
            if warning:
                warnings.append(warning)
            upi_ids.append(
                {
                    "upi_id": full_value,
                    "handle": domain_part.lower(),
                    "is_known_handle": is_known,
                    "from_upi_uri": False,
                    "warning": warning,
                }
            )

    return upi_ids, emails, at_spans, warnings


def extract_urls(
    text: str, email_spans: list[tuple[int, int]] | None = None
) -> tuple[list[dict[str, Any]], bool]:
    """Extract URLs and bare domains, handling obfuscated schemes and dots."""
    if not text:
        return [], False

    cleaned_text, was_obfuscated = _deobfuscate_urls(text)
    # Recompute email spans on cleaned_text if de-obfuscation shifted indices.
    if was_obfuscated or email_spans is None:
        _, _, email_spans, _ = _extract_upi_and_emails(cleaned_text)

    urls: list[dict[str, Any]] = []
    seen_normalized: set[str] = set()

    for match in _URL_CANDIDATE_RE.finditer(cleaned_text):
        start, end = match.span()
        # Skip domain portions that belong to an extracted email address.
        if any(es <= start < ee or es < end <= ee for es, ee in email_spans):
            continue
        # Skip if immediately preceded by '@' (e.g., partial email edge case).
        if start > 0 and cleaned_text[start - 1] == "@":
            continue

        raw_candidate = match.group(0).rstrip(_TRAILING_PUNCT)
        if not raw_candidate:
            continue

        has_scheme = raw_candidate.lower().startswith(("http://", "https://"))
        normalized = raw_candidate if has_scheme else f"http://{raw_candidate}"

        parsed = urlparse(normalized)
        host = (parsed.hostname or "").rstrip(".")
        if not host:
            continue

        ext = _TLD_EXTRACT(host)
        # Require a valid public TLD suffix and a non-empty domain label.
        if not ext.suffix or not ext.domain:
            continue
        # Reject pure numeric IP-less false matches like "1.2" (suffix check already helps).
        if ext.domain.isdigit() and not has_scheme:
            continue

        registered_domain = ext.top_domain_under_public_suffix.lower()
        is_shortened = registered_domain in SHORTENED_DOMAINS
        confidence = "high" if (has_scheme or is_shortened) else "low"
        key = normalized.lower()
        if key in seen_normalized:
            continue
        seen_normalized.add(key)

        urls.append(
            {
                "url": normalized,
                "raw": raw_candidate,
                "domain": registered_domain,
                "subdomain": ext.subdomain.lower(),
                "tld": ext.suffix.lower(),
                "username": parsed.username or "",
                "has_https": normalized.lower().startswith("https://"),
                "is_shortened": is_shortened,
                "was_obfuscated": was_obfuscated,
                "confidence": confidence,
            }
        )

    return urls, was_obfuscated


def extract_entities(text: str) -> ExtractedEntities:
    """Run all entity extractors on a message or decoded QR text."""
    if not text or not text.strip():
        return ExtractedEntities()

    cleaned_for_at, _ = _deobfuscate_urls(text)
    upi_ids, emails, email_spans, warnings = _extract_upi_and_emails(cleaned_for_at)
    urls, has_obfuscated_url = extract_urls(text, email_spans=email_spans)
    phones = extract_phones(text)

    return ExtractedEntities(
        urls=urls,
        phones=phones,
        upi_ids=upi_ids,
        emails=emails,
        has_obfuscated_url=has_obfuscated_url,
        warnings=warnings,
    )
