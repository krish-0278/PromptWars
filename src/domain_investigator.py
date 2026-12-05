"""Safe domain and URL investigator for ScamShield.

Checks domain age (via RDAP), TLS/SSL certificate details, redirect chains,
and suspicious TLDs while enforcing strict SSRF protections, short timeouts,
redirect caps, zero cookie/JS/download behavior, and local JSON caching.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import certifi
import requests

_REPO_ROOT = Path(__file__).resolve().parent.parent
_TMP_DIR = Path("/tmp") if Path("/tmp").is_dir() else Path(tempfile.gettempdir())

DEFAULT_TIMEOUT_SECONDS = 2.5
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 16 * 1024  # Cap inspected headers/bytes; body is never downloaded.
DEFAULT_CACHE_PATH = _TMP_DIR / "scamshield_domain_cache.json"
SAMPLE_CACHE_FALLBACK_PATH = _REPO_ROOT / "data" / "sample_domain_cache.json"
RDAP_BASE_URL = "https://rdap.org/domain/"

SUSPICIOUS_TLDS = frozenset(
    {
        "buzz",
        "cam",
        "cf",
        "cfd",
        "click",
        "club",
        "cyou",
        "ga",
        "gq",
        "icu",
        "info",
        "link",
        "live",
        "loan",
        "ml",
        "online",
        "rest",
        "sbs",
        "shop",
        "site",
        "tk",
        "top",
        "vip",
        "win",
        "work",
        "xyz",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _is_forbidden_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_and_validate_host(hostname: str, port: int = 443) -> tuple[bool, list[str], str | None]:
    """Resolve DNS first and refuse private, loopback, or link-local targets."""
    if not hostname:
        return False, [], "Missing hostname."

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return False, [], "Invalid internationalized domain name."

    # Direct IP literal check
    try:
        ipaddress.ip_address(ascii_host)
        if _is_forbidden_ip(ascii_host):
            return False, [], f"Blocked non-public IP address ({ascii_host})."
        return True, [ascii_host], None
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, [], f"DNS resolution failed: {exc}"

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        if _is_forbidden_ip(ip_str):
            return False, resolved_ips, f"Blocked private/loopback/link-local IP ({ip_str})."

    if not resolved_ips:
        return False, [], "No IP addresses returned by DNS."
    return True, resolved_ips, None


def _parse_iso_datetime(value: str) -> datetime | None:
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def check_domain_age_rdap(registered_domain: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Fetch domain registration date via HTTPS-only RDAP with capped redirects.

    Returns 'unknown' on any failure rather than assuming safe or dangerous.
    """
    if not registered_domain:
        return {"status": "unknown", "age_days": None, "registered_at": None, "reason": "No domain provided."}

    try:
        ascii_domain = registered_domain.encode("idna").decode("ascii")
    except UnicodeError:
        return {"status": "unknown", "age_days": None, "registered_at": None, "reason": "Invalid domain encoding."}

    max_rdap_redirects = 3
    current_url = f"{RDAP_BASE_URL}{ascii_domain}"
    resp = None

    for hop in range(max_rdap_redirects + 1):
        parsed = urlparse(current_url)
        if parsed.scheme.lower() != "https":
            return {
                "status": "unknown",
                "age_days": None,
                "registered_at": None,
                "reason": f"Blocked non-HTTPS RDAP URL scheme '{parsed.scheme}'.",
            }
        hostname = parsed.hostname or ""
        ok, _, dns_reason = resolve_and_validate_host(hostname, port=parsed.port or 443)
        if not ok:
            return {"status": "unknown", "age_days": None, "registered_at": None, "reason": f"RDAP host blocked: {dns_reason}"}

        try:
            resp = requests.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                cookies={},
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": "ScamShield/1.0"},
            )
        except requests.RequestException as exc:
            return {"status": "unknown", "age_days": None, "registered_at": None, "reason": f"RDAP lookup failed: {exc}"}

        if resp.status_code in {301, 302, 303, 307, 308} and resp.headers.get("Location"):
            next_url = urljoin(current_url, resp.headers["Location"])
            resp.close()
            if hop >= max_rdap_redirects:
                return {
                    "status": "unknown",
                    "age_days": None,
                    "registered_at": None,
                    "reason": f"RDAP exceeded maximum of {max_rdap_redirects} redirects.",
                }
            current_url = next_url
            continue
        break

    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp is not None else "none"
        return {
            "status": "unknown",
            "age_days": None,
            "registered_at": None,
            "reason": f"RDAP returned HTTP {code}.",
        }

    try:
        payload = resp.json()
    except ValueError:
        return {"status": "unknown", "age_days": None, "registered_at": None, "reason": "RDAP response was not valid JSON."}

    reg_date: datetime | None = None
    for event in payload.get("events", []):
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            reg_date = _parse_iso_datetime(str(event.get("eventDate", "")))
            if reg_date is not None:
                break

    if reg_date is None:
        return {
            "status": "unknown",
            "age_days": None,
            "registered_at": None,
            "reason": "RDAP record did not include a registration date.",
        }

    age_days = max(0, (_utc_now() - reg_date).days)
    return {
        "status": "ok",
        "age_days": age_days,
        "registered_at": reg_date.isoformat(),
        "reason": None,
    }


def check_ssl_certificate(hostname: str, resolved_ip: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Inspect TLS certificate using already-validated public IP (avoids DNS rebinding)."""
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": "Invalid hostname."}

    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        with socket.create_connection((resolved_ip, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=ascii_host) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {"status": "invalid", "issuer": None, "days_until_expiry": None, "reason": f"Certificate verification failed: {exc.verify_message}"}
    except OSError as exc:
        return {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": f"TLS connection failed: {exc}"}

    issuer_parts = {}
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            issuer_parts[k] = v
    issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown Issuer"

    not_after_raw = cert.get("notAfter")
    days_until_expiry: int | None = None
    if not_after_raw:
        try:
            expiry_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_until_expiry = (expiry_dt - _utc_now()).days
        except ValueError:
            pass

    return {
        "status": "valid",
        "issuer": issuer,
        "days_until_expiry": days_until_expiry,
        "reason": None,
    }


def check_redirect_chain(start_url: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Follow up to MAX_REDIRECTS safely: HTTP/HTTPS only, public IPs only, no cookies or downloads."""
    chain: list[dict[str, Any]] = []
    current_url = start_url

    for hop in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return {
                "status": "blocked",
                "chain": chain,
                "final_url": current_url,
                "redirect_count": max(0, len(chain) - 1),
                "reason": f"Blocked unsupported scheme '{scheme}'.",
            }

        hostname = parsed.hostname
        if not hostname:
            return {
                "status": "unknown",
                "chain": chain,
                "final_url": current_url,
                "redirect_count": max(0, len(chain) - 1),
                "reason": "URL has no hostname.",
            }

        port = parsed.port or (443 if scheme == "https" else 80)
        ok, _, dns_reason = resolve_and_validate_host(hostname, port=port)
        if not ok:
            return {
                "status": "blocked",
                "chain": chain,
                "final_url": current_url,
                "redirect_count": max(0, len(chain) - 1),
                "reason": dns_reason,
            }

        try:
            # Use HEAD with stream=True and zero cookies; fall back to header-only GET if 405.
            resp = requests.head(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                cookies={},
                headers={"User-Agent": "ScamShield-SafetyCheck/1.0"},
            )
            if resp.status_code == 405:
                resp.close()
                resp = requests.get(
                    current_url,
                    timeout=timeout,
                    allow_redirects=False,
                    stream=True,
                    cookies={},
                    headers={"User-Agent": "ScamShield-SafetyCheck/1.0", "Range": f"bytes=0-{MAX_RESPONSE_BYTES - 1}"},
                )
            status_code = resp.status_code
            location = resp.headers.get("Location")
            resp.close()
        except requests.RequestException as exc:
            return {
                "status": "unknown",
                "chain": chain,
                "final_url": current_url,
                "redirect_count": max(0, len(chain) - 1),
                "reason": f"HTTP probe failed: {exc}",
            }

        chain.append({"url": current_url, "status_code": status_code})

        if status_code in {301, 302, 303, 307, 308} and location:
            if hop >= MAX_REDIRECTS:
                return {
                    "status": "truncated",
                    "chain": chain,
                    "final_url": current_url,
                    "redirect_count": len(chain) - 1,
                    "reason": f"Exceeded maximum of {MAX_REDIRECTS} redirects.",
                }
            current_url = urljoin(current_url, location)
            continue

        return {
            "status": "ok",
            "chain": chain,
            "final_url": current_url,
            "redirect_count": max(0, len(chain) - 1),
            "reason": None,
        }

    return {
        "status": "truncated",
        "chain": chain,
        "final_url": current_url,
        "redirect_count": max(0, len(chain) - 1),
        "reason": f"Exceeded maximum of {MAX_REDIRECTS} redirects.",
    }


def _load_cache(cache_path: Path) -> dict[str, Any]:
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(cache_path: Path, cache_data: dict[str, Any]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(cache_data, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        # Never crash on read-only or ephemeral hosted filesystems.
        pass


def investigate_url(
    url_info: dict[str, Any],
    cache_path: Path = DEFAULT_CACHE_PATH,
    use_cache: bool = True,
    allow_network: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Safely investigate a single extracted URL dictionary."""
    raw_url = str(url_info.get("url", "")).strip()
    parsed = urlparse(raw_url)
    scheme = parsed.scheme.lower()
    tld = str(url_info.get("tld", "")).lower()
    domain = str(url_info.get("domain", "")).lower()
    confidence = str(url_info.get("confidence", "high")).lower()
    is_suspicious_tld = tld in SUSPICIOUS_TLDS

    # 1. Never touch non-HTTP(S) schemes like upi://, file://, javascript:
    if scheme not in {"http", "https"}:
        return {
            "url": raw_url,
            "domain": domain,
            "tld": tld,
            "is_suspicious_tld": is_suspicious_tld,
            "network_status": "blocked",
            "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": f"Unsupported scheme '{scheme}'."},
            "ssl": {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": f"Unsupported scheme '{scheme}'."},
            "redirects": {"status": "blocked", "chain": [], "final_url": raw_url, "redirect_count": 0, "reason": f"Only http/https schemes are inspected (got '{scheme}')."},
            "from_cache": False,
            "is_sample_data": False,
            "data_label": "LIVE",
            "cached_at": None,
        }

    # 2. Check local JSON cache (exact URL key match only).
    #    In live mode (allow_network=True), real lookups take precedence over SAMPLE DATA entries.
    cache_key = raw_url.lower()
    cache_data = _load_cache(cache_path) if use_cache else {}
    cached_entry = cache_data.get(cache_key) if use_cache else None
    if cached_entry is not None and allow_network and bool(cached_entry.get("is_sample_data", False)):
        cached_entry = None

    if cached_entry is None and use_cache and not allow_network and cache_path == DEFAULT_CACHE_PATH and SAMPLE_CACHE_FALLBACK_PATH.exists():
        sample_data = _load_cache(SAMPLE_CACHE_FALLBACK_PATH)
        cached_entry = sample_data.get(cache_key)

    if cached_entry is not None:
        entry_copy = dict(cached_entry)
        is_sample = bool(entry_copy.get("is_sample_data", False))
        entry_copy["from_cache"] = True
        entry_copy["is_sample_data"] = is_sample
        entry_copy["data_label"] = "SAMPLE DATA" if is_sample else "CACHED"
        return entry_copy

    # 3. If live network checks are turned off (default demo/offline mode), stop here cleanly
    if not allow_network:
        return {
            "url": raw_url,
            "domain": domain,
            "tld": tld,
            "is_suspicious_tld": is_suspicious_tld,
            "network_status": "skipped",
            "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": "Live domain checks are turned off (cached/offline mode)."},
            "ssl": {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": "Live domain checks are turned off (cached/offline mode)."},
            "redirects": {"status": "skipped", "chain": [], "final_url": raw_url, "redirect_count": 0, "reason": "Live domain checks are turned off (cached/offline mode)."},
            "from_cache": False,
            "is_sample_data": False,
            "data_label": "OFFLINE",
            "cached_at": None,
        }

    # 4. Skip RDAP/SSL/redirect checks for low-confidence bare domains unless TLD is suspicious
    if confidence == "low" and not is_suspicious_tld:
        return {
            "url": raw_url,
            "domain": domain,
            "tld": tld,
            "is_suspicious_tld": False,
            "network_status": "skipped",
            "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": "Skipped RDAP for low-confidence bare domain without suspicious TLD."},
            "ssl": {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": "Skipped SSL for low-confidence bare domain without suspicious TLD."},
            "redirects": {"status": "skipped", "chain": [], "final_url": raw_url, "redirect_count": 0, "reason": "Skipped HTTP probe for low-confidence bare domain."},
            "from_cache": False,
            "is_sample_data": False,
            "data_label": "LIVE",
            "cached_at": None,
        }

    # 4. Resolve DNS first and block private / loopback / link-local IPs
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    dns_ok, resolved_ips, dns_reason = resolve_and_validate_host(hostname, port=port)
    if not dns_ok:
        result = {
            "url": raw_url,
            "domain": domain,
            "tld": tld,
            "is_suspicious_tld": is_suspicious_tld,
            "network_status": "blocked",
            "domain_age": {"status": "unknown", "age_days": None, "registered_at": None, "reason": dns_reason},
            "ssl": {"status": "unknown", "issuer": None, "days_until_expiry": None, "reason": dns_reason},
            "redirects": {"status": "blocked", "chain": [], "final_url": raw_url, "redirect_count": 0, "reason": dns_reason},
            "from_cache": False,
            "is_sample_data": False,
            "data_label": "LIVE",
            "cached_at": _utc_now().isoformat(),
        }
        return result

    # 5. Run safe RDAP, SSL, and redirect checks
    domain_age = check_domain_age_rdap(domain, timeout=timeout)
    ssl_info = check_ssl_certificate(hostname, resolved_ips[0], timeout=timeout)
    redirects = check_redirect_chain(raw_url, timeout=timeout)

    now_iso = _utc_now().isoformat()
    result = {
        "url": raw_url,
        "domain": domain,
        "tld": tld,
        "is_suspicious_tld": is_suspicious_tld,
        "network_status": "checked",
        "domain_age": domain_age,
        "ssl": ssl_info,
        "redirects": redirects,
        "from_cache": False,
        "is_sample_data": False,
        "data_label": "LIVE",
        "cached_at": now_iso,
    }

    if use_cache:
        cache_data[cache_key] = result
        _save_cache(cache_path, cache_data)

    return result
