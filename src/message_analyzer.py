"""Rule-based scam language analyzer + optional TF-IDF ML classifier for ScamShield.

The rule-based detector runs standalone without any ML model or network access,
returning human-readable reasons for urgency, fake authority, OTP/PIN/CVV demands,
APK/remote-access installs, isolation ("stay on the line"), arrest/disconnection
threats, payment demands, and shortened links.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import joblib

_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = _REPO_ROOT / "models" / "message_classifier.joblib"

# Protective phrasing used by genuine banks/services ("do not share OTP with anyone").
_OTP_PROTECTIVE_RE = re.compile(
    r"\b(?:do\s+not|don't|never|mat|na)\s+(?:share|disclose|forward|tell|bataye|batao)\b[^.!?\n]{0,35}\b(?:otp|pin|cvv|password)\b"
    r"|\b(?:otp|pin|cvv)\b[^.!?\n]{0,35}\b(?:do\s+not|don't|never|kisi\s+ko\s+(?:mat|na)\s+bataye|share\s+na\s+kare)\b",
    re.IGNORECASE,
)

_RULE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "urgency",
        "label": "Urgency & time pressure",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:urgent(?:ly)?|immediate(?:ly)?|within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?)|"
            r"today\s+night|tonight|before\s+midnight|last\s+warning|final\s+notice|act\s+now|"
            r"expires?\s+today|turant|abhi|jaldi|aaj\s+raat|तुरंत|आज\s+रात|अभी)\b",
            re.IGNORECASE,
        ),
        "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying.",
    },
    {
        "rule_id": "fake_authority",
        "label": "Fake authority or official impersonation",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:cbi|enforcement\s+directorate|ed\s+officer|cyber\s*crime\s+(?:cell|police|dept)|"
            r"trai\s+(?:officer|notice)|rbi\s+(?:officer|guidelines|notice)|income\s+tax\s+officer|"
            r"customs\s+(?:officer|department|clearance)|narcotics|court\s+summons|kyc\s+officer|"
            r"bank\s+manager|police\s+station|अधिकारी|पुलिस|सीबीआई)\b",
            re.IGNORECASE,
        ),
        "reason": "Claims to be police, CBI, TRAI, customs, or a bank official to intimidate or gain trust.",
    },
    {
        "rule_id": "apk_remote_app",
        "label": "APK or remote-access app demand",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|remote\s+access|"
            r"install\s+(?:this|the)?\s*app|download\s+(?:the\s+)?apk)\b|\.apk\b",
            re.IGNORECASE,
        ),
        "reason": "Asks you to install an APK file or remote screen-sharing app (a common way scammers steal OTPs and bank access).",
    },
    {
        "rule_id": "stay_on_line",
        "label": "Isolation / 'stay on the line' pressure",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:stay\s+on\s+(?:the\s+)?line|do\s+not\s+disconnect|don't\s+disconnect|"
            r"call\s+mat\s+kat(?:na|o)|do\s+not\s+tell\s+anyone|don't\s+inform\s+anyone|"
            r"kisi\s+ko\s+mat\s+batana|digital\s+arrest|under\s+surveillance|"
            r"join\s+skype\s+(?:call|video)|stay\s+on\s+video\s+call)\b",
            re.IGNORECASE,
        ),
        "reason": "Pressures you to stay on the call or keep it secret from family—a hallmark of 'digital arrest' scams.",
    },
    {
        "rule_id": "threat_arrest_disconnection",
        "label": "Threat of arrest, block, or disconnection",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:account\s+(?:will\s+be|shall\s+be|is)\s+(?:blocked|suspended|frozen|closed)|"
            r"sim\s+(?:will\s+be\s+)?(?:blocked|deactivated)|mobile\s+number\s+will\s+be\s+disconnected|"
            r"electricity\s+(?:connection\s+|supply\s+|meter\s+)?(?:will\s+be\s+)?disconnected|"
            r"power\s+(?:supply\s+|connection\s+)?(?:will\s+be\s+)?cut|"
            r"bijli\s+kat|khata\s+band|arrest\s+warrant|will\s+be\s+arrested|"
            r"fir\s+(?:registered|filed)|legal\s+action|fastag\s+(?:blacklisted|blocked)|"
            r"कनेक्शन\s+कट|खाता\s+बंद)\b",
            re.IGNORECASE,
        ),
        "reason": "Threatens sudden account suspension, SIM/electricity disconnection, or arrest.",
    },
    {
        "rule_id": "payment_demand",
        "label": "Suspicious payment, fee, or prize demand",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:pay\s+(?:rs\.?|inr|₹)?\s*\d+|processing\s+fee|customs\s+fee|clearance\s+fee|"
            r"verification\s+(?:fee|charge)|registration\s+fee|security\s+deposit|"
            r"scan\s+(?:this\s+)?qr\s+to\s+receive|claim\s+(?:your\s+)?(?:prize|lottery|reward|cashback)|"
            r"earn\s+(?:rs\.?|₹)?\s*\d+\s*(?:daily|per\s+day)|part[\s-]time\s+job|"
            r"fee\s+bheje|paise\s+bhejo)\b",
            re.IGNORECASE,
        ),
        "reason": "Requests an upfront fee, QR scan to 'receive' money, or promises unrealistic daily earnings.",
    },
    {
        "rule_id": "shortened_link",
        "label": "Shortened URL hides real destination",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|goo\.gl|is\.gd|ow\.ly|shorturl\.at|tiny\.cc|t\.co)/\S+",
            re.IGNORECASE,
        ),
        "reason": "Uses a link shortener that hides the true website domain before you click.",
    },
)

_OTP_DEMAND_RE = re.compile(
    r"\b(?:share|send|forward|tell|provide|verify|submit|enter|bheje|bataye|batao)\b[^.!?\n]{0,30}\b(?:otp|pin|cvv|mpin|atm\s+pin)\b"
    r"|\b(?:otp|pin|cvv|mpin)\b[^.!?\n]{0,25}\b(?:share|send|bheje|bataye|batao|required\s+to\s+verify)\b",
    re.IGNORECASE,
)

# Genuine doorstep parcel delivery OTP wording (never applies to PIN/CVV/bank/KYC).
_DOORSTEP_DELIVERY_OTP_RE = re.compile(
    r"\bdelivery\s+otp\b[^.!?\n]{0,60}\b(?:doorstep|delivery\s+(?:executive|agent|partner|boy)|receive\s+the\s+parcel|receiving\s+parcel)\b",
    re.IGNORECASE,
)
_DELIVERY_EXEMPTION_DISQUALIFIERS_RE = re.compile(
    r"https?://|\bwww\.|\b(?:reschedule|release|avoid|customs|held|blocked|suspended|fee|charge|pay)\b"
    r"|\b[a-z0-9-]+\.(?:xyz|top|click|info|online|site|shop|club|tk|ml|ga|cf|gq|com|in|co\.in|net|org)\b",
    re.IGNORECASE,
)

_JOB_CONTEXT_RE = re.compile(
    r"\b(?:work\s+from\s+home|part[\s-]time\s+job|data\s+entry\s+job|resume\s+(?:is\s+)?shortlisted|"
    r"joining\s+letter|earn\s+(?:rs\.?|₹)?\s*\d+\s*(?:daily|per\s+day|monthly))\b",
    re.IGNORECASE,
)
_UPFRONT_FEE_RE = re.compile(
    r"\b(?:registration\s+fee|security\s+deposit|processing\s+fee|joining\s+fee|pay\s+(?:rs\.?|inr|₹)?\s*\d+)\b",
    re.IGNORECASE,
)


def analyze_message_rules(text: str) -> dict[str, Any]:
    """Run standalone rule-based scam checks on English/Hinglish/Hindi text."""
    if not text or not text.strip():
        return {"hits": [], "high_count": 0, "medium_count": 0, "rule_score": 0}

    hits: list[dict[str, str]] = []

    for spec in _RULE_SPECS:
        match = spec["pattern"].search(text)
        if match:
            hits.append(
                {
                    "rule_id": spec["rule_id"],
                    "label": spec["label"],
                    "severity": spec["severity"],
                    "matched_text": match.group(0),
                    "reason": spec["reason"],
                }
            )

    # Job / work-from-home offer combined with an upfront registration/joining fee
    job_match = _JOB_CONTEXT_RE.search(text)
    fee_match = _UPFRONT_FEE_RE.search(text)
    if job_match and fee_match:
        hits.append(
            {
                "rule_id": "job_advance_fee",
                "label": "Job offer requesting upfront fee",
                "severity": "high",
                "matched_text": f"{job_match.group(0)} + {fee_match.group(0)}",
                "reason": "Promises a job or easy income while asking for an upfront registration/security fee (legitimate employers never charge to hire).",
            }
        )

    # Special handling for OTP/PIN/CVV: evaluate clause-by-clause so a genuine
    # "do not share OTP" warning or clean doorstep parcel delivery OTP is never flagged,
    # while fake-reassurance scams or delivery messages with links/fees/reschedule/release still fire.
    has_delivery_disqualifier = bool(_DELIVERY_EXEMPTION_DISQUALIFIERS_RE.search(text))
    for clause in re.split(r"[.!?\n;]+", text):
        clause_clean = clause.strip()
        if not clause_clean:
            continue
        if _OTP_PROTECTIVE_RE.search(clause_clean):
            continue
        if (
            not has_delivery_disqualifier
            and _DOORSTEP_DELIVERY_OTP_RE.search(clause_clean)
            and not re.search(r"\b(?:pin|cvv|mpin|bank|kyc)\b", clause_clean, re.IGNORECASE)
        ):
            continue
        otp_match = _OTP_DEMAND_RE.search(clause_clean)
        if otp_match:
            hits.append(
                {
                    "rule_id": "otp_pin_demand",
                    "label": "Requests OTP, PIN, or CVV",
                    "severity": "high",
                    "matched_text": otp_match.group(0),
                    "reason": "Asks you to share or enter an OTP, PIN, or CVV (genuine banks and police never ask for these).",
                }
            )
            break

    high_count = sum(1 for h in hits if h["severity"] == "high")
    medium_count = sum(1 for h in hits if h["severity"] == "medium")
    rule_score = min(100, high_count * 25 + medium_count * 12)

    return {
        "hits": hits,
        "high_count": high_count,
        "medium_count": medium_count,
        "rule_score": rule_score,
    }


def predict_message_ml(text: str, model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Score text using the saved TF-IDF + Logistic Regression pipeline if present."""
    if not text or not text.strip():
        return {"available": False, "scam_probability": None, "reason": "Empty input text."}

    if not model_path.exists():
        return {
            "available": False,
            "scam_probability": None,
            "reason": f"ML model not found at {model_path}; using rule-based checks only.",
        }

    try:
        pipeline = joblib.load(model_path)
        probs = pipeline.predict_proba([text])[0]
        scam_prob = float(probs[1])
        return {
            "available": True,
            "scam_probability": round(scam_prob, 4),
            "predicted_label": int(scam_prob >= 0.5),
            "reason": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "scam_probability": None,
            "reason": f"ML inference failed ({exc}); falling back to rules.",
        }


def analyze_message(text: str, model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Run both rule-based checks and the optional ML classifier on message text."""
    rules = analyze_message_rules(text)
    ml = predict_message_ml(text, model_path=model_path)
    return {"rules": rules, "ml": ml}
