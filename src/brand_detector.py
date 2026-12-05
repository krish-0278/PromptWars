"""Indian brand impersonation, lookalike, and homoglyph detector for ScamShield."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import tldextract

# Offline-only TLD extractor with disk cache disabled (safe for read-only hosted FS).
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False)


@dataclass(frozen=True)
class BrandProfile:
    brand_id: str
    display_name: str
    category: str
    keywords: tuple[str, ...]
    official_domains: tuple[str, ...]
    text_aliases: tuple[str, ...] = ()
    official_upi_handles: tuple[str, ...] = ()


# Every official domain below includes an inline comment explaining how it was
# verified during Step 4. Unverified or failed-DNS/TLS candidates were excluded
# and listed for manual review rather than assumed trustworthy.
INDIAN_BRANDS: tuple[BrandProfile, ...] = (
    # Banks
    BrandProfile(
        brand_id="sbi",
        display_name="State Bank of India (SBI)",
        category="bank",
        keywords=("sbi", "onlinesbi", "yonosbi", "statebank"),
        official_domains=(
            "sbi.co.in",      # Verified via live DV TLS (*.sbi.co.in) + 301 redirect to sbi.bank.in (O="STATE BANK OF INDIA")
            "onlinesbi.sbi",  # Verified via live TLS cert O="STATE BANK OF INDIA"
            "bank.sbi",       # Verified via live TLS cert O="STATE BANK OF INDIA"
            "sbi.bank.in",    # Verified via live TLS cert O="STATE BANK OF INDIA"
        ),
        text_aliases=("sbi", "state bank", "yono", "onlinesbi"),
        official_upi_handles=("sbi", "oksbi", "ptsbi", "wasbi"),
    ),
    BrandProfile(
        brand_id="hdfc",
        display_name="HDFC Bank",
        category="bank",
        keywords=("hdfc", "hdfcbank"),
        official_domains=(
            "hdfcbank.com",   # Verified via live TLS cert O="Hdfc Bank Limited"
            "hdfc.bank.in",   # Verified via live TLS cert O="Hdfc Bank Limited"
            "hdfcbank.net",   # Verified DNS + DV TLS cert (CN="hdfcbank.net"; org not in DV cert)
        ),
        text_aliases=("hdfc", "hdfc bank"),
        official_upi_handles=("hdfcbank", "okhdfcbank", "pthdfc", "wahdfcbank"),
    ),
    BrandProfile(
        brand_id="icici",
        display_name="ICICI Bank",
        category="bank",
        keywords=("icici", "icicibank"),
        official_domains=(
            "icicibank.com",    # Verified via live TLS cert O="ICICI Bank Limited"
            "icicilombard.com", # Verified via live TLS cert O="ICICI Lombard General Insurance Company Limited"
            "iciciprulife.com", # Verified via live TLS cert O="ICICI Prudential Life Insurance Company Limited"
            "icicidirect.com",  # Verified via live TLS cert O="ICICI Securities Limited"
        ),
        text_aliases=("icici", "icici bank"),
        official_upi_handles=("icici", "okicici", "waicici"),
    ),
    BrandProfile(
        brand_id="axis",
        display_name="Axis Bank",
        category="bank",
        keywords=("axisbank", "axis"),
        official_domains=(
            "axisbank.com",   # Verified via live TLS cert O="Axis Bank Ltd"
        ),
        text_aliases=("axis bank", "axisbank"),
        official_upi_handles=("axisbank", "okaxis", "axl", "ptaxis", "waaxis"),
    ),
    BrandProfile(
        brand_id="pnb",
        display_name="Punjab National Bank (PNB)",
        category="bank",
        keywords=("pnb", "pnbindia", "netpnb"),
        official_domains=(
            "pnbindia.in",    # Verified via live TLS cert O="Punjab National Bank"
            "pnb.bank.in",    # Verified via live TLS cert O="Punjab National Bank"
        ),
        text_aliases=("pnb", "punjab national bank"),
        official_upi_handles=("pnb",),
    ),
    # Utilities
    BrandProfile(
        brand_id="bescom",
        display_name="BESCOM",
        category="utility",
        keywords=("bescom",),
        official_domains=(
            "bescom.karnataka.gov.in",  # Verified via .gov.in + TLS cert O="Centre for e-Governance, Government Of Karnataka"
            "bescom.co.in",             # Verified DNS + DV TLS cert (CN="www.bescom.co.in"; org not in DV cert)
        ),
        text_aliases=("bescom", "electricity bill", "power disconnection"),
    ),
    # Couriers
    BrandProfile(
        brand_id="indiapost",
        display_name="India Post",
        category="courier",
        keywords=("indiapost", "daksevak"),
        official_domains=(
            "indiapost.gov.in",  # Verified via .gov.in + live TLS cert O="DEPARTMENT OF POSTS"
        ),
        text_aliases=("india post", "indiapost", "speed post"),
    ),
    BrandProfile(
        brand_id="delhivery",
        display_name="Delhivery",
        category="courier",
        keywords=("delhivery",),
        official_domains=(
            "delhivery.com",  # Verified DNS + DV TLS cert (CN="delhivery.com"; org not in DV cert)
        ),
        text_aliases=("delhivery",),
    ),
    BrandProfile(
        brand_id="dtdc",
        display_name="DTDC",
        category="courier",
        keywords=("dtdc",),
        official_domains=(
            "dtdc.in",   # Verified DNS + DV TLS cert (CN="dtdc.in"; org not in DV cert)
            "dtdc.com",  # Verified DNS + DV TLS cert (CN="dtdc.com"; org not in DV cert)
        ),
        text_aliases=("dtdc",),
    ),
    # Government
    BrandProfile(
        brand_id="incometax",
        display_name="Income Tax Department",
        category="government",
        keywords=("incometax", "incometaxindia"),
        official_domains=(
            "incometax.gov.in",       # Verified via .gov.in + www.incometax.gov.in TLS cert O="Income Tax Department" (apex has no A record)
            "incometaxindia.gov.in",  # Verified via .gov.in + live DV TLS cert (*.incometaxindia.gov.in)
        ),
        text_aliases=("income tax", "incometax", "tax refund", "pan card"),
    ),
    BrandProfile(
        brand_id="uidai",
        display_name="UIDAI / Aadhaar",
        category="government",
        keywords=("uidai", "aadhaar", "aadhar", "myaadhaar"),
        official_domains=(
            "uidai.gov.in",  # Verified via .gov.in + live TLS cert O="UNIQUE IDENTIFICATION AUTHORITY OF INDIA"
        ),
        text_aliases=("uidai", "aadhaar", "aadhar"),
    ),
    BrandProfile(
        brand_id="fastag",
        display_name="FASTag / NHAI",
        category="government",
        keywords=("fastag", "nhai", "ihmcl"),
        official_domains=(
            "nhai.gov.in",  # Verified via .gov.in + live DV TLS cert (CN="nhai.gov.in")
            "ihmcl.co.in",  # Verified DNS + DV TLS cert (CN="ihmcl.co.in"; org not in DV cert)
        ),
        text_aliases=("fastag", "nhai", "toll"),
    ),
    # Payment apps
    BrandProfile(
        brand_id="paytm",
        display_name="Paytm",
        category="payment",
        keywords=("paytm", "paytmbank"),
        official_domains=(
            "paytm.com",      # Verified via live TLS cert O="One 97 Communications Ltd"
            "paytmmoney.com", # Verified via live TLS cert O="PAYTM MONEY LIMITED"
        ),
        text_aliases=("paytm",),
    ),
    BrandProfile(
        brand_id="phonepe",
        display_name="PhonePe",
        category="payment",
        keywords=("phonepe",),
        official_domains=(
            "phonepe.com",  # Verified DNS + DV TLS cert (CN="phonepe.com"; org not in DV cert)
        ),
        text_aliases=("phonepe",),
    ),
    BrandProfile(
        brand_id="gpay",
        display_name="Google Pay",
        category="payment",
        keywords=("googlepay", "gpay"),
        official_domains=(
            "pay.google.com",  # Verified via live TLS cert CN="*.google.com"
            "google.com",      # Verified via live TLS cert CN="*.google.com"
        ),
        text_aliases=("google pay", "gpay"),
    ),
)

# Common Cyrillic and Unicode confusables mapped to ASCII equivalents.
_CYRILLIC_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "к": "k",
        "м": "m",
        "н": "h",
        "т": "t",
        "в": "b",
        "п": "n",
        "г": "r",
    }
)

_DIGIT_MAP_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_DIGIT_MAP_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_variants(label: str) -> tuple[list[str], bool, bool]:
    """Return normalized ASCII variants plus flags for non-ASCII homoglyphs and digit swaps."""
    lowered = label.lower()
    has_non_ascii = not lowered.isascii()
    de_cyrillic = lowered.translate(_CYRILLIC_CONFUSABLES)
    has_digit_swap = any(ch in lowered for ch in ("0", "1", "3", "5"))

    v_i = de_cyrillic.translate(_DIGIT_MAP_I)
    v_l = de_cyrillic.translate(_DIGIT_MAP_L)
    variants = [lowered, de_cyrillic, v_i, v_l]
    unique: list[str] = []
    for v in variants:
        if v not in unique:
            unique.append(v)
    return unique, has_non_ascii, has_digit_swap


def _decode_punycode_host(hostname: str) -> tuple[str, bool]:
    """Decode xn-- punycode labels to Unicode for homoglyph inspection."""
    if not hostname:
        return "", False
    has_xn = any(lbl.startswith("xn--") for lbl in hostname.split("."))
    if not has_xn:
        return hostname, False
    try:
        decoded = hostname.encode("ascii").decode("idna").lower()
        return decoded, True
    except UnicodeError:
        return hostname, True


def _is_official_domain(hostname: str, brand: BrandProfile) -> bool:
    """Compare against registered domain via tldextract (never substring matching)."""
    if not hostname or not hostname.isascii():
        return False
    if any(lbl.startswith("xn--") for lbl in hostname.lower().split(".")):
        return False
    host = hostname.lower().rstrip(".")
    host_reg = _TLD_EXTRACT(host).top_domain_under_public_suffix.lower()
    if not host_reg:
        return False

    for official in brand.official_domains:
        official_norm = official.lower().rstrip(".")
        official_reg = _TLD_EXTRACT(official_norm).top_domain_under_public_suffix.lower()
        if host_reg == official_reg and (host == official_norm or host.endswith("." + official_norm)):
            return True
    return False


def inspect_url_brand_impersonation(url_info: dict[str, Any]) -> dict[str, Any]:
    """Check one extracted URL for Indian brand impersonation, typosquats, or homoglyphs."""
    raw_url = str(url_info.get("url", ""))
    parsed = urlparse(raw_url)
    raw_hostname = (parsed.hostname or "").lower().rstrip(".")
    username = (parsed.username or "").lower()
    decoded_hostname, _ = _decode_punycode_host(raw_hostname)
    hostname = decoded_hostname
    tld = _TLD_EXTRACT(raw_hostname).suffix.lower() or str(url_info.get("tld", "")).lower()

    if not hostname:
        return {"url": raw_url, "is_official": False, "matches": []}

    # 1. Legitimate domain check (pure ASCII, non-punycode, non-userinfo, registered domain matches official)
    if not username:
        for brand in INDIAN_BRANDS:
            if _is_official_domain(raw_hostname, brand):
                return {
                    "url": raw_url,
                    "is_official": True,
                    "official_brand": brand.display_name,
                    "matches": [],
                }

    # Strip the public suffix from decoded hostname for label inspection (keep subdomain + SLD)
    host_without_tld = hostname[: -(len(tld) + 1)] if tld and hostname.endswith("." + tld) else hostname
    raw_tokens = [tok for tok in re.split(r"[-._]+", host_without_tld) if tok]
    joined_host = re.sub(r"[-._]+", "", host_without_tld)
    userinfo_tokens = [tok for tok in re.split(r"[-._:@]+", username) if tok] if username else []

    matches: list[dict[str, Any]] = []
    seen_brands: set[str] = set()

    for brand in INDIAN_BRANDS:
        # 1b. Check misleading userinfo@ trick (e.g. https://sbi.co.in@evil.xyz/login)
        if username:
            for keyword in brand.keywords:
                if keyword in userinfo_tokens or (len(keyword) >= 5 and keyword in username):
                    seen_brands.add(brand.brand_id)
                    matches.append(
                        {
                            "brand_id": brand.brand_id,
                            "brand_name": brand.display_name,
                            "category": brand.category,
                            "match_type": "userinfo_trick",
                            "strength": "high",
                            "reason": (
                                f"Uses misleading '@{raw_hostname}' userinfo ('{username}@') "
                                f"to disguise real destination and imitate '{brand.display_name}'."
                            ),
                        }
                    )
                    break
        if brand.brand_id in seen_brands:
            continue

        for keyword in brand.keywords:
            matched_reason: str | None = None
            match_type: str | None = None

            for token in raw_tokens:
                variants, has_non_ascii, _ = _normalize_variants(token)
                for idx, variant in enumerate(variants):
                    if variant == keyword:
                        if has_non_ascii:
                            match_type = "homoglyph"
                            matched_reason = f"Uses lookalike/non-ASCII characters to imitate '{brand.display_name}' ({token})."
                        elif idx > 0 and variant != token.lower():
                            match_type = "homoglyph_digit_swap"
                            matched_reason = f"Uses digit/character swap '{token}' to imitate '{brand.display_name}'."
                        else:
                            match_type = "brand_keyword"
                            matched_reason = f"Uses '{keyword}' in non-official domain '{hostname}' to imitate '{brand.display_name}'."
                        break

                    if len(keyword) >= 5 and len(variant) >= 4:
                        max_dist = 1 if len(keyword) < 7 else 2
                        dist = _levenshtein(variant, keyword)
                        if 0 < dist <= max_dist:
                            match_type = "typosquat"
                            matched_reason = f"Domain token '{token}' closely resembles '{keyword}' ({brand.display_name})."
                            break
                if matched_reason:
                    break

            if not matched_reason and len(keyword) >= 5:
                joined_variants, has_non_ascii, _ = _normalize_variants(joined_host)
                for idx, jv in enumerate(joined_variants):
                    if keyword in jv:
                        if has_non_ascii:
                            match_type = "homoglyph"
                            matched_reason = f"Uses lookalike non-ASCII characters resembling '{brand.display_name}'."
                        elif idx > 0 and jv != joined_host.lower():
                            match_type = "homoglyph_digit_swap"
                            matched_reason = f"Uses digit/character substitution resembling '{brand.display_name}'."
                        else:
                            match_type = "combo_squatting"
                            matched_reason = f"Contains '{keyword}' inside non-official domain '{hostname}'."
                        break

            if matched_reason and brand.brand_id not in seen_brands:
                seen_brands.add(brand.brand_id)
                matches.append(
                    {
                        "brand_id": brand.brand_id,
                        "brand_name": brand.display_name,
                        "category": brand.category,
                        "match_type": match_type,
                        "strength": "high",
                        "reason": matched_reason,
                    }
                )
                break

    return {
        "url": raw_url,
        "is_official": False,
        "matches": matches,
    }


def detect_upi_brand_mismatch(upi_ids: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flag UPI requests where payee name or note names a known brand, but handle isn't in known handles.

    Limitation: Many legitimate Indian merchants and insurance/courier partners collect via
    third-party payment-gateway handles (@paytm, @hdfcbank, @icici, etc.), so our handle list
    is inherently incomplete. Therefore this is emitted as a medium-strength signal rather than
    a high-severity verdict driver.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for upi in upi_ids:
        handle = str(upi.get("handle", "")).lower()
        upi_id = str(upi.get("upi_id", "")).lower()
        combined_meta = " ".join(
            str(x) for x in (upi.get("payee_name"), upi.get("note")) if x
        ).lower()
        if not combined_meta or not handle:
            continue

        for brand in INDIAN_BRANDS:
            for alias in brand.text_aliases:
                if re.search(rf"\b{re.escape(alias)}\b", combined_meta):
                    if handle not in brand.official_upi_handles:
                        key = (upi_id, brand.brand_id)
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                {
                                    "brand_id": brand.brand_id,
                                    "brand_name": brand.display_name,
                                    "upi_id": upi_id,
                                    "handle": handle,
                                    "strength": "medium",
                                    "reason": (
                                        f"UPI payee/note references '{brand.display_name}' while using "
                                        f"non-brand UPI handle '@{handle}' ({upi_id})."
                                    ),
                                }
                            )
                    break

    return findings


def detect_brand_impersonation(
    urls: list[dict[str, Any]],
    text: str = "",
    upi_ids: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Detect URL brand impersonation (high), UPI brand mismatches (high), and text-vs-link mismatches (medium)."""
    url_results = [inspect_url_brand_impersonation(u) for u in urls]
    upi_brand_mismatches = detect_upi_brand_mismatch(upi_ids or [])

    mentioned_brands: list[BrandProfile] = []
    lowered_text = text.lower() if text else ""
    if lowered_text:
        for brand in INDIAN_BRANDS:
            for alias in brand.text_aliases:
                if re.search(rf"\b{re.escape(alias)}\b", lowered_text):
                    mentioned_brands.append(brand)
                    break

    # Medium-strength signal only (not a standalone verdict): text names a brand
    # while linking to a non-official URL that did not already trigger a direct URL match.
    text_brand_mismatches: list[dict[str, Any]] = []
    if mentioned_brands and url_results:
        for brand in mentioned_brands:
            for u_res in url_results:
                if not u_res.get("is_official"):
                    already_matched = any(m["brand_id"] == brand.brand_id for m in u_res.get("matches", []))
                    if not already_matched:
                        text_brand_mismatches.append(
                            {
                                "brand_id": brand.brand_id,
                                "brand_name": brand.display_name,
                                "url": u_res["url"],
                                "strength": "medium",
                                "is_standalone_verdict": False,
                                "reason": (
                                    f"Message references '{brand.display_name}' while linking to a non-official domain "
                                    f"({u_res['url']}); treat as a medium-strength mismatch signal."
                                ),
                            }
                        )

    return {
        "url_results": url_results,
        "mentioned_brands": [b.display_name for b in mentioned_brands],
        "text_brand_mismatches": text_brand_mismatches,
        "upi_brand_mismatches": upi_brand_mismatches,
        "has_url_impersonation": any(bool(r["matches"]) for r in url_results),
        "has_upi_brand_mismatch": bool(upi_brand_mismatches),
        "has_text_link_mismatch": bool(text_brand_mismatches),
    }
