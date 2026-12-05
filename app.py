"""ScamShield Streamlit UI (Hardened Demo — Steps 7–11)."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

import streamlit as st

from src.media_extractor import (
    DEMO_QR_DIR,
    DEMO_QR_SPECS,
    MAX_UPLOAD_BYTES,
    decode_qr_from_bytes,
    extract_text_ocr_from_bytes,
    is_tesseract_available,
)
from src.multilingual import (
    build_family_share_summary,
    get_language_pack,
    load_translations,
    translate_next_steps,
    translate_reason,
    translate_ui_text,
    translate_verdict_label,
)
from src.risk_engine import score_risk

st.set_page_config(
    page_title="ScamShield — Pre-Engagement Scam Detector",
    page_icon="🛡️",
    layout="centered",
)

LANGUAGE_OPTIONS: dict[str, str] = {
    "English": "en",
    "हिन्दी (Hindi)": "hi",
    "ಕನ್ನಡ (Kannada)": "kn",
}

DEMO_EXAMPLES: dict[str, str] = {
    "— Select a demo example —": "",
    "1. Fake BESCOM Electricity Bill Link": (
        "FINAL NOTICE: Your BESCOM electricity connection will be disconnected tonight at 9:30 PM "
        "because previous bill was not updated. Pay immediately at "
        "https://bescom-bill-pay.xyz/disconnect or call +91 98765 43210."
    ),
    "2. Fake SBI KYC Link (Young .xyz Domain)": (
        "URGENT: Your SBI YONO account will be blocked today! Update your PAN/KYC within 2 hours at "
        "https://sbi-kyc-update.xyz/verify or account will be suspended."
    ),
    "3. Fake India Post Courier Customs Fee": (
        "India Post: Your parcel is held at customs due to incomplete address. "
        "Pay Rs 25 redelivery fee at https://indiapost-customs-fee.click/pay immediately."
    ),
    "4. 'Digital Arrest' Threat (No Link)": (
        "CBI officer calling from Cyber Crime Police regarding an illegal parcel linked to your Aadhaar. "
        "FIR registered. Stay on the line, do not disconnect, and do not tell anyone about this digital arrest."
    ),
    "5. Genuine Bank Credit Alert (Safe)": (
        "Your Axis Bank A/c XX8812 is credited with INR 15,000.00 on 04-Dec-26 via NEFT. "
        "Available bal: INR 42,310.50."
    ),
    "6. Genuine OTP Sharing Warning (Safe)": (
        "482910 is your OTP for SBI netbanking login. Valid for 10 mins. "
        "Do NOT share OTP with anyone, including bank officials."
    ),
}

_SEVERITY_STYLES: dict[str, tuple[str, str, str]] = {
    "critical": ("#dc2626", "#fef2f2", "#991b1b"),
    "high": ("#ea580c", "#fff7ed", "#9a3412"),
    "medium": ("#d97706", "#fffbeb", "#92400e"),
    "low": ("#2563eb", "#eff6ff", "#1e40af"),
    "info": ("#6b7280", "#f3f4f6", "#374151"),
    "safe": ("#16a34a", "#f0fdf4", "#166534"),
}


def _render_verdict_banner(
    score: int,
    raw_score: int,
    label: str,
    uses_sample_data: bool,
    lang: str,
    translations: dict[str, Any],
) -> None:
    if label == "Likely Scam":
        bg, border, text_col, icon = "#fef2f2", "#dc2626", "#991b1b", "🚨"
    elif label == "Suspicious":
        bg, border, text_col, icon = "#fffbeb", "#d97706", "#92400e", "⚠️"
    else:
        bg, border, text_col, icon = "#f0fdf4", "#16a34a", "#166534", "✅"

    localized_label = translate_verdict_label(label, lang=lang, translations=translations)
    pack = get_language_pack(lang, translations=translations)
    summary_text = pack["verdict_summary_template"].format(label=localized_label, score=score)

    cap_note = ""
    if raw_score != score:
        cap_note = (
            f' <span style="font-size:0.9rem;font-weight:500;">'
            f"(Total {raw_score}, capped at {score})</span>"
        )

    sample_pill = (
        ' <span style="background:#e5e7eb;color:#1f2937;padding:2px 8px;border-radius:999px;'
        'font-size:0.75rem;font-weight:700;margin-left:8px;">SAMPLE DATA USED</span>'
        if uses_sample_data
        else ""
    )

    st.markdown(
        f"""
        <div style="border-left:6px solid {border};background:{bg};padding:16px 18px;border-radius:8px;margin-bottom:12px;">
            <div style="font-size:1.35rem;font-weight:700;color:{text_col};">
                {icon} {html.escape(summary_text)}{cap_note} {sample_pill}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.progress(min(100, max(0, score)) / 100.0)


def _render_evidence_card(item: dict[str, Any], lang: str, translations: dict[str, Any]) -> None:
    severity = str(item.get("severity", "info"))
    localized_reason = translate_reason(
        item.get("reason_code"),
        item.get("reason_params"),
        lang=lang,
        fallback_english=str(item.get("reason", "")),
        translations=translations,
    )
    if str(item.get("reason", "")).startswith("Could not check:"):
        severity = "info"

    border, bg, badge_col = _SEVERITY_STYLES.get(severity, _SEVERITY_STYLES["info"])
    weight = int(item.get("weight", 0))
    pts_text = f"+{weight} pts" if weight > 0 else (f"{weight} pts" if weight < 0 else "0 pts")

    sample_badge = ""
    if item.get("source_label") == "SAMPLE DATA":
        sample_badge = (
            '<span style="background:#fde68a;color:#78350f;padding:2px 7px;border-radius:4px;'
            'font-size:0.72rem;font-weight:700;margin-left:8px;">SAMPLE DATA</span>'
        )

    title_safe = html.escape(str(item.get("title", "")))
    reason_safe = html.escape(localized_reason)
    sev_label = html.escape(severity.upper())

    st.markdown(
        f"""
        <div style="border-left:5px solid {border};background:{bg};padding:11px 14px;border-radius:6px;margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <div>
                    <span style="font-weight:700;color:{badge_col};font-size:0.78rem;">[{sev_label}]</span>
                    <strong style="color:#111827;margin-left:4px;">{title_safe}</strong>
                    {sample_badge}
                </div>
                <span style="font-weight:700;color:{badge_col};font-size:0.88rem;">{pts_text}</span>
            </div>
            <div style="color:#1f2937;font-size:0.93rem;margin-top:4px;">{reason_safe}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_analysis_results(
    text_to_analyze: str,
    live_checks: bool,
    lang: str,
    translations: dict[str, Any],
) -> None:
    try:
        with st.spinner("Analyzing message, entities, brands, and domain evidence (8s max)..."):
            result = score_risk(
                text_to_analyze,
                live_domain_checks=live_checks,
                time_budget_seconds=8.0,
            )
    except Exception as exc:
        st.error(
            f"Couldn't analyze this. Treat it with caution. ({exc})"
        )
        return

    _render_verdict_banner(
        result["score"],
        result["raw_score"],
        result["label"],
        result["uses_sample_data"],
        lang=lang,
        translations=translations,
    )

    ents = result["entities"]
    with st.expander("Extracted Entities", expanded=True):
        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("**Links**")
            if ents["urls"]:
                for u in ents["urls"]:
                    st.code(u["url"], language=None)
            else:
                st.caption("None found")
        with col2:
            st.markdown("**Phone Numbers**")
            if ents["phones"]:
                for p in ents["phones"]:
                    st.code(p, language=None)
            else:
                st.caption("None found")
        with col3:
            st.markdown("**UPI IDs**")
            if ents["upi_ids"]:
                for upi in ents["upi_ids"]:
                    suffix = " ⚠️" if upi.get("warning") else ""
                    st.code(f"{upi['upi_id']}{suffix}", language=None)
                    if upi.get("payee_name") or upi.get("amount"):
                        amt = f"{upi.get('currency', 'INR')} {upi['amount']}" if upi.get("amount") else "Not specified"
                        st.caption(f"Payee: {upi.get('payee_name') or 'Unknown'} | Amount: {amt}")
            else:
                st.caption("None found")

    st.subheader("Evidence Trail (Ordered by Severity)")
    if not result["evidence"]:
        st.markdown(
            '<div style="border-left:5px solid #6b7280;background:#f3f4f6;padding:11px 14px;border-radius:6px;">'
            "No suspicious signals or links were detected in this text.</div>",
            unsafe_allow_html=True,
        )
    else:
        for item in result["evidence"]:
            _render_evidence_card(item, lang=lang, translations=translations)

    st.subheader("Recommended Next Steps (India)")
    for step in translate_next_steps(result["label"], lang=lang, translations=translations):
        st.markdown(f"- {step}")

    st.subheader("Share with Family (WhatsApp-Ready)")
    st.caption("Links are defanged (hxxp / [.]) and OTPs/phone numbers are removed before sharing.")
    share_summary = build_family_share_summary(result, lang=lang, translations=translations)
    st.code(share_summary, language=None)


def main() -> None:
    try:
        translations = load_translations()
    except Exception as exc:
        st.error(f"Could not load translations file (`src/translations.json`): {exc}")
        return

    st.title("🛡️ ScamShield")
    st.caption("Detect suspicious messages, links, and QR codes before you click, scan, or pay.")
    st.info(
        "🔒 **Privacy:** Your message is analyzed on this machine and not stored. "
        "If live checks are ON, only the domain names are looked up (RDAP and a request to the link's server)."
    )

    with st.sidebar:
        st.header("Language / भाषा / ಭಾಷೆ")
        selected_lang_label = st.selectbox(
            "Verdict & Next Steps Language",
            list(LANGUAGE_OPTIONS.keys()),
            key="lang_selector",
        )
        lang = LANGUAGE_OPTIONS[selected_lang_label]
        lang_pack = get_language_pack(lang, translations=translations)
        if lang != "en" and lang_pack.get("needs_native_review"):
            st.caption("Hindi/Kannada translations are pending native review (`src/translations.json`).")

        st.divider()
        st.header("Investigation Settings")
        live_checks = st.toggle(
            "Run live domain checks",
            value=False,
            help=(
                "Off by default for fast, offline-safe demos. Warning: enabling live checks contacts "
                "the link's server, which can alert a suspicious site's owner."
            ),
        )
        if not live_checks:
            st.caption("Mode: **Offline + Cached Demo Fixtures (`SAMPLE DATA`)**")
        else:
            st.caption("Mode: **Live RDAP, TLS, and capped redirects (8s max)**")

    if lang in {"hi", "kn"} and lang_pack.get("needs_native_review"):
        st.warning(
            "📝 **Translation notice:** Hindi and Kannada translations are currently marked **pending native review** in `src/translations.json`."
        )

    tab_text, tab_media = st.tabs(["📝 Paste Text / Link", "📷 QR Code & Screenshot"])

    with tab_text:
        if "message_input" not in st.session_state:
            st.session_state["message_input"] = ""

        def _on_demo_change() -> None:
            choice = st.session_state.get("demo_selector", "")
            if DEMO_EXAMPLES.get(choice):
                st.session_state["message_input"] = DEMO_EXAMPLES[choice]

        def _clear_input() -> None:
            st.session_state["message_input"] = ""
            st.session_state["demo_selector"] = "— Select a demo example —"

        st.selectbox(
            "Load demo example",
            list(DEMO_EXAMPLES.keys()),
            key="demo_selector",
            on_change=_on_demo_change,
        )

        user_input = st.text_area(
            "Paste a suspicious SMS, WhatsApp message, email snippet, or URL:",
            key="message_input",
            height=140,
            placeholder="Example: URGENT! Your SBI KYC is pending. Update at https://sbi-kyc-update.xyz/verify",
        )

        btn_col1, btn_col2 = st.columns([4, 1])
        with btn_col1:
            analyze_clicked = st.button("Analyze Message / Link", type="primary", use_container_width=True)
        with btn_col2:
            st.button("Clear", on_click=_clear_input, use_container_width=True)

        if analyze_clicked:
            if not user_input.strip():
                st.warning("Please paste a message or link (or load a demo example) first.")
            else:
                _render_analysis_results(user_input, live_checks, lang=lang, translations=translations)

    with tab_media:
        st.caption(
            "Uploads are validated in memory (PNG/JPG only, 5 MB max, 4 MP max) and never saved to disk. "
            "Decoded QR content is treated as untrusted text and never opened automatically."
        )
        mode = st.radio(
            "What are you uploading?",
            ["QR Code Image", "Screenshot (OCR Text Reading)"],
            horizontal=True,
        )

        if mode == "Screenshot (OCR Text Reading)" and not is_tesseract_available():
            st.warning(
                translate_reason("ocr_unavailable", {}, lang=lang, translations=translations)
            )

        demo_qr_labels = {"— Upload your own image below —": None}
        for fname, (_, desc) in DEMO_QR_SPECS.items():
            fpath = Path(DEMO_QR_DIR) / fname
            if fpath.exists():
                demo_qr_labels[f"{fname} — {desc}"] = fpath

        selected_qr_label = (
            st.selectbox("Or try a built-in demo QR image", list(demo_qr_labels.keys()))
            if mode == "QR Code Image"
            else "— Upload your own image below —"
        )
        demo_qr_path = demo_qr_labels.get(selected_qr_label)

        uploaded = st.file_uploader(
            "Upload PNG or JPG image",
            type=["png", "jpg", "jpeg"],
            accept_multiple_files=False,
        )

        image_bytes: bytes | None = None
        image_name = ""
        if uploaded is not None:
            if uploaded.size > MAX_UPLOAD_BYTES:
                mb_limit = MAX_UPLOAD_BYTES // (1024 * 1024)
                st.error(f"File exceeds the {mb_limit} MB size limit.")
            else:
                image_bytes = uploaded.getvalue()
                image_name = uploaded.name
        elif demo_qr_path is not None:
            image_bytes = demo_qr_path.read_bytes()
            image_name = demo_qr_path.name

        if image_bytes is not None:
            if mode == "QR Code Image":
                with st.spinner("Decoding QR code safely in memory..."):
                    qr_res = decode_qr_from_bytes(image_bytes, filename=image_name)
                if qr_res["status"] in {"ok", "multiple"}:
                    st.image(image_bytes, caption=f"Scanned QR: {image_name}", width=200)
                    if qr_res["status"] == "ok":
                        st.success(translate_reason("qr_decoded_single", {}, lang=lang, translations=translations))
                    else:
                        st.warning(
                            translate_reason(
                                "qr_decoded_multiple",
                                {"count": len(qr_res["payloads"])},
                                lang=lang,
                                translations=translations,
                            )
                        )
                    st.markdown("**Decoded QR Content (Untrusted — Not Auto-Opened):**")
                    combined_payload = "\n".join(qr_res["payloads"])
                    st.code(combined_payload, language=None)
                    _render_analysis_results(combined_payload, live_checks, lang=lang, translations=translations)
                elif qr_res["status"] == "blurry":
                    st.warning(translate_reason("qr_blurry", {}, lang=lang, translations=translations))
                elif qr_res["status"] == "not_found":
                    st.warning(translate_reason("qr_not_found", {}, lang=lang, translations=translations))
                else:
                    st.warning(qr_res["message"])
            else:
                with st.spinner("Reading screenshot text safely in memory..."):
                    ocr_res = extract_text_ocr_from_bytes(image_bytes, filename=image_name)
                if ocr_res["status"] == "ok":
                    st.success(ocr_res["message"])
                    edited_ocr = st.text_area(
                        "Extracted screenshot text (verify before analyzing):",
                        value=ocr_res["text"],
                        height=120,
                    )
                    if st.button("Analyze Extracted Screenshot Text", type="primary"):
                        _render_analysis_results(edited_ocr, live_checks, lang=lang, translations=translations)
                elif ocr_res["status"] == "unavailable":
                    st.warning(translate_reason("ocr_unavailable", {}, lang=lang, translations=translations))
                else:
                    st.warning(ocr_res["message"])

    st.divider()
    st.caption(f"⚠️ {translate_ui_text('disclaimer', lang=lang, translations=translations)}")


if __name__ == "__main__":
    main()
