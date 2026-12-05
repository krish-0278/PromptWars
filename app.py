"""ScamShield Streamlit UI — Windows 10 Fluent / Security Center inspired interface."""

from __future__ import annotations

import html
import os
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
    page_title="ScamShield — Pre-Engagement Security Check",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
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

# Windows 10 Fluent / Defender semantic palette (sharp borders, muted fills)
_SEVERITY_STYLES: dict[str, tuple[str, str, str]] = {
    # (accent_border, panel_bg, label_color)
    "critical": ("#A4262C", "#FDE7E9", "#A4262C"),
    "high": ("#D13438", "#FFF1F0", "#A4262C"),
    "medium": ("#9D5D00", "#FFF4CE", "#7A4700"),
    "low": ("#0078D4", "#EFF6FC", "#005A9E"),
    "info": ("#8A8886", "#EDEBE9", "#605E5C"),   # Neutral Windows grey for "Could not check" / caps
    "safe": ("#107C10", "#DFF6DD", "#107C10"),   # Windows Defender green for verified official domains
}

_WIN10_CSS = """
<style>
    html, body, [class*="css"] {
        font-family: "Segoe UI", "Segoe UI Variable", -apple-system, BlinkMacSystemFont, sans-serif;
    }
    .stApp {
        background-color: #F3F3F3;
        color: #1B1A19;
    }
    [data-testid="stSidebar"] {
        background-color: #E8E8E8;
        border-right: 1px solid #D2D0CE;
    }
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2rem;
        max-width: 1080px;
    }
    /* Crisp Windows 10 rectangular buttons and inputs */
    .stButton > button {
        border-radius: 2px !important;
        font-weight: 600 !important;
        border: 1px solid #8A8886 !important;
        transition: background-color 0.12s ease;
    }
    .stButton > button[kind="primary"] {
        background-color: #0078D4 !important;
        border-color: #0078D4 !important;
        color: #FFFFFF !important;
    }
    .stButton > button[kind="primary"]:hover {
        background-color: #106EBE !important;
        border-color: #106EBE !important;
    }
    .stTextArea textarea, .stSelectbox > div > div {
        border-radius: 2px !important;
        border-color: #8A8886 !important;
        background-color: #FFFFFF !important;
    }
    /* Windows 10 Window Header Bar */
    .win10-titlebar {
        background: #FFFFFF;
        border: 1px solid #D2D0CE;
        border-top: 3px solid #0078D4;
        border-radius: 2px;
        padding: 14px 18px;
        margin-bottom: 14px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 10px;
    }
    .win10-title {
        font-size: 1.35rem;
        font-weight: 700;
        color: #1B1A19;
        margin: 0;
    }
    .win10-subtitle {
        font-size: 0.88rem;
        color: #605E5C;
        margin-top: 2px;
    }
    .win10-status-pill {
        background: #EDEBE9;
        border: 1px solid #C8C6C4;
        color: #323130;
        font-size: 0.78rem;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 2px;
    }
    .win10-panel {
        background: #FFFFFF;
        border: 1px solid #D2D0CE;
        border-radius: 2px;
        padding: 14px 16px;
        margin-bottom: 12px;
    }
    .win10-metric-card {
        background: #FFFFFF;
        border: 1px solid #D2D0CE;
        border-radius: 2px;
        padding: 10px 14px;
    }
    .win10-metric-label {
        font-size: 0.76rem;
        color: #605E5C;
        text-transform: uppercase;
        letter-spacing: 0.03em;
    }
    .win10-metric-val {
        font-size: 1.25rem;
        font-weight: 700;
        color: #1B1A19;
        margin-top: 2px;
    }
</style>
"""


def _render_verdict_banner(
    score: int,
    raw_score: int,
    label: str,
    uses_sample_data: bool,
    lang: str,
    translations: dict[str, Any],
) -> None:
    if label == "Likely Scam":
        bg, border, text_col, tag = "#FDE7E9", "#A4262C", "#A4262C", "HIGH RISK"
    elif label == "Suspicious":
        bg, border, text_col, tag = "#FFF4CE", "#9D5D00", "#7A4700", "CAUTION"
    else:
        bg, border, text_col, tag = "#DFF6DD", "#107C10", "#107C10", "LOW RISK"

    localized_label = translate_verdict_label(label, lang=lang, translations=translations)
    pack = get_language_pack(lang, translations=translations)
    summary_text = pack["verdict_summary_template"].format(label=localized_label, score=score)

    cap_note = ""
    if raw_score != score:
        cap_note = (
            f' <span style="font-size:0.86rem;font-weight:500;color:#323130;">'
            f"(Total {raw_score}, capped at {score})</span>"
        )

    sample_pill = (
        '<span style="background:#FFF4CE;border:1px solid #9D5D00;color:#7A4700;'
        'padding:2px 8px;border-radius:2px;font-size:0.72rem;font-weight:700;">SAMPLE DATA</span>'
        if uses_sample_data
        else ""
    )

    st.markdown(
        f"""
        <div style="border:1px solid {border};border-left:6px solid {border};background:{bg};
                    padding:14px 16px;border-radius:2px;margin:10px 0;">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                <div>
                    <div style="font-size:0.74rem;font-weight:700;color:{text_col};letter-spacing:0.05em;">{tag}</div>
                    <div style="font-size:1.3rem;font-weight:700;color:{text_col};">
                        {html.escape(summary_text)}{cap_note}
                    </div>
                </div>
                <div>{sample_pill}</div>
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
            '<span style="background:#FFF4CE;border:1px solid #9D5D00;color:#7A4700;'
            'padding:1px 6px;border-radius:2px;font-size:0.7rem;font-weight:700;margin-left:8px;">SAMPLE DATA</span>'
        )

    title_safe = html.escape(str(item.get("title", "")))
    reason_safe = html.escape(localized_reason)
    sev_label = html.escape(severity.upper())

    st.markdown(
        f"""
        <div style="border:1px solid #D2D0CE;border-left:4px solid {border};background:{bg};
                    padding:10px 14px;border-radius:2px;margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <div>
                    <span style="font-weight:700;color:{badge_col};font-size:0.75rem;">[{sev_label}]</span>
                    <strong style="color:#1B1A19;margin-left:4px;">{title_safe}</strong>
                    {sample_badge}
                </div>
                <span style="font-weight:700;color:{badge_col};font-size:0.86rem;">{pts_text}</span>
            </div>
            <div style="color:#323130;font-size:0.9rem;margin-top:4px;">{reason_safe}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _is_live_checks_allowed() -> bool:
    """Return True only when ALLOW_LIVE_CHECKS is explicitly enabled via env var."""
    return os.environ.get("ALLOW_LIVE_CHECKS", "false").strip().lower() in {"1", "true", "yes", "on"}


def _run_and_store_analysis(
    text_to_analyze: str,
    live_checks: bool,
    source_key: str,
) -> dict[str, Any] | None:
    try:
        with st.spinner("Inspecting entities, brand lookalikes, and domain signals (8s cap)..."):
            result = score_risk(
                text_to_analyze,
                live_domain_checks=live_checks,
                time_budget_seconds=8.0,
            )
        st.session_state["last_result"] = result
        st.session_state["last_source_key"] = source_key
        return result
    except Exception as exc:
        st.session_state.pop("last_result", None)
        # Never echo user message text or image payloads in error messages.
        st.error(f"Couldn't analyze this. Treat it with caution. ({type(exc).__name__})")
        return None


def _render_analysis_dashboard(
    result: dict[str, Any],
    lang: str,
    translations: dict[str, Any],
    key_prefix: str,
) -> None:
    _render_verdict_banner(
        result["score"],
        result["raw_score"],
        result["label"],
        result["uses_sample_data"],
        lang=lang,
        translations=translations,
    )

    ents = result["entities"]
    evidence = result["evidence"]
    entity_total = len(ents["urls"]) + len(ents["phones"]) + len(ents["upi_ids"])
    risk_hits = sum(1 for e in evidence if e.get("weight", 0) > 0)

    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(
            f'<div class="win10-metric-card"><div class="win10-metric-label">Risk Score</div>'
            f'<div class="win10-metric-val">{result["score"]} / 100</div></div>',
            unsafe_allow_html=True,
        )
    with m2:
        st.markdown(
            f'<div class="win10-metric-card"><div class="win10-metric-label">Risk Signals</div>'
            f'<div class="win10-metric-val">{risk_hits} found</div></div>',
            unsafe_allow_html=True,
        )
    with m3:
        st.markdown(
            f'<div class="win10-metric-card"><div class="win10-metric-label">Extracted Entities</div>'
            f'<div class="win10-metric-val">{entity_total}</div></div>',
            unsafe_allow_html=True,
        )

    sub_ev, sub_ent, sub_act, sub_share = st.tabs(
        ["Evidence Trail", "Extracted Entities & Domain Info", "Action Checklist", "Share with Family"]
    )

    with sub_ev:
        filter_mode = st.radio(
            "Filter findings",
            ["All findings", "Scored risks only", "Unchecked / Info"],
            horizontal=True,
            key=f"{key_prefix}_ev_filter",
        )
        filtered = evidence
        if filter_mode == "Scored risks only":
            filtered = [e for e in evidence if e.get("weight", 0) != 0]
        elif filter_mode == "Unchecked / Info":
            filtered = [
                e for e in evidence
                if e.get("severity") in {"info", "safe"} or str(e.get("reason", "")).startswith("Could not check:")
            ]

        if not filtered:
            st.markdown(
                '<div class="win10-panel" style="border-left:4px solid #8A8886;background:#EDEBE9;">'
                "No findings match this filter.</div>",
                unsafe_allow_html=True,
            )
        else:
            for item in filtered:
                _render_evidence_card(item, lang=lang, translations=translations)

    with sub_ent:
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
                    suffix = " (Unrecognized handle)" if upi.get("warning") else ""
                    st.code(f"{upi['upi_id']}{suffix}", language=None)
                    if upi.get("payee_name") or upi.get("amount"):
                        amt = f"{upi.get('currency', 'INR')} {upi['amount']}" if upi.get("amount") else "Not specified"
                        st.caption(f"Payee: {upi.get('payee_name') or 'Unknown'} | Amount: {amt}")
            else:
                st.caption("None found")

        if result.get("domain_reports"):
            st.markdown("**Domain Inspection Summary**")
            for rep in result["domain_reports"]:
                age = rep.get("domain_age", {})
                ssl_info = rep.get("ssl", {})
                redir = rep.get("redirects", {})
                age_str = f"{age['age_days']} days" if age.get("status") == "ok" else f"Unknown ({age.get('reason', '-')})"
                ssl_str = (
                    f"{ssl_info.get('status', 'unknown')} ({ssl_info.get('issuer') or ssl_info.get('reason', '-')})"
                )
                redir_str = f"{redir.get('redirect_count', 0)} hop(s) -> {redir.get('final_url', '-')}"
                st.markdown(
                    f"""
                    <div class="win10-panel">
                        <strong>{html.escape(str(rep.get('domain') or rep.get('url')))}</strong>
                        <span style="float:right;font-size:0.75rem;font-weight:700;color:#605E5C;">
                            Source: {html.escape(str(rep.get('data_label', 'OFFLINE')))}
                        </span>
                        <div style="font-size:0.86rem;color:#323130;margin-top:6px;">
                            <div><b>Domain Age:</b> {html.escape(age_str)}</div>
                            <div><b>TLS / SSL:</b> {html.escape(ssl_str)}</div>
                            <div><b>Redirects:</b> {html.escape(redir_str)}</div>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with sub_act:
        st.caption("Interactive safety checklist (India): tick off each step as you verify.")
        for idx, step in enumerate(translate_next_steps(result["label"], lang=lang, translations=translations)):
            st.checkbox(step, key=f"{key_prefix}_step_{idx}")

    with sub_share:
        st.caption("Links are defanged (hxxp / [.]) and OTPs/phone numbers are removed before sharing.")
        share_summary = build_family_share_summary(result, lang=lang, translations=translations)
        st.code(share_summary, language=None)
        st.download_button(
            "Download Warning (.txt)",
            data=share_summary.encode("utf-8"),
            file_name="scamshield_warning.txt",
            mime="text/plain",
            key=f"{key_prefix}_dl_share",
        )


def main() -> None:
    st.markdown(_WIN10_CSS, unsafe_allow_html=True)

    try:
        translations = load_translations()
    except Exception as exc:
        st.error(f"Could not load translations file (`src/translations.json`): {exc}")
        return

    with st.sidebar:
        st.subheader("Language / भाषा / ಭಾಷೆ")
        selected_lang_label = st.selectbox(
            "Display Language",
            list(LANGUAGE_OPTIONS.keys()),
            key="lang_selector",
        )
        lang = LANGUAGE_OPTIONS[selected_lang_label]
        lang_pack = get_language_pack(lang, translations=translations)
        if lang != "en" and lang_pack.get("needs_native_review"):
            st.caption("Pending native review in `src/translations.json`.")

        st.divider()
        st.subheader("Network & Domain Checks")
        allow_live = _is_live_checks_allowed()
        if allow_live:
            live_checks = st.toggle(
                "Run live domain checks",
                value=False,
                help=(
                    "Off by default for fast, offline-safe demos. Warning: enabling live checks contacts "
                    "the link's server, which can alert a suspicious site's owner."
                ),
            )
            if not live_checks:
                st.caption("Mode: Offline + Cached Demo Fixtures (`SAMPLE DATA`)")
            else:
                st.caption("Mode: Live RDAP, TLS, and capped redirects (8s max)")
        else:
            live_checks = False
            st.caption("Live checks disabled in this public demo (`ALLOW_LIVE_CHECKS=false`).")
            st.caption("Mode: Offline + Cached Demo Fixtures (`SAMPLE DATA`)")

        st.divider()
        st.subheader("Helpline (India)")
        st.markdown("**Cybercrime Helpline:** `1930`")
        st.markdown("**Portal:** `cybercrime.gov.in`")

    if not allow_live:
        mode_badge = "Public Demo (Live Checks Disabled)"
    elif live_checks:
        mode_badge = "Live Probes ON (8s cap)"
    else:
        mode_badge = "Offline + Sample Cache"

    st.markdown(
        f"""
        <div class="win10-titlebar">
            <div>
                <div class="win10-title">ScamShield Security Check</div>
                <div class="win10-subtitle">Pre-engagement inspection for SMS, WhatsApp, email links, and payment QR codes</div>
            </div>
            <div class="win10-status-pill">{html.escape(mode_badge)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not allow_live:
        privacy_text = (
            "Your message is sent to this server, analyzed in memory and not stored. "
            "Live checks are disabled in this public demo."
        )
    else:
        privacy_text = (
            "Your message is sent to this server, analyzed in memory and not stored. "
            "If live checks are ON, only the domain names are looked up (RDAP and a request to the link's server)."
        )
    st.info(privacy_text)

    if lang in {"hi", "kn"} and lang_pack.get("needs_native_review"):
        st.warning(
            "Translation notice: Hindi and Kannada translations are currently marked pending native review in `src/translations.json`."
        )

    tab_text, tab_media = st.tabs(["Text & Link Inspector", "QR Code & Screenshot Scanner"])

    with tab_text:
        if "message_input" not in st.session_state:
            st.session_state["message_input"] = ""

        def _on_demo_change() -> None:
            choice = st.session_state.get("demo_selector", "")
            if DEMO_EXAMPLES.get(choice):
                st.session_state["message_input"] = DEMO_EXAMPLES[choice]

        def _on_pill_change() -> None:
            picked = st.session_state.get("quick_pills")
            if picked and DEMO_EXAMPLES.get(picked):
                st.session_state["message_input"] = DEMO_EXAMPLES[picked]
                st.session_state["auto_run_text"] = True

        def _clear_input() -> None:
            st.session_state["message_input"] = ""
            st.session_state["demo_selector"] = "— Select a demo example —"
            st.session_state.pop("quick_pills", None)
            st.session_state.pop("last_result", None)

        st.selectbox(
            "Load a sample scenario",
            list(DEMO_EXAMPLES.keys()),
            key="demo_selector",
            on_change=_on_demo_change,
        )

        user_input = st.text_area(
            "Paste suspicious message, link, or UPI text",
            key="message_input",
            height=135,
            placeholder="Paste SMS, WhatsApp text, URL, or upi://pay link here...",
        )

        # Keep "Analyze Message / Link" as the first st.button on the page for predictable interaction
        col_run, col_clr = st.columns([4, 1])
        with col_run:
            analyze_clicked = st.button("Analyze Message / Link", type="primary", use_container_width=True)
        with col_clr:
            st.button("Clear", on_click=_clear_input, use_container_width=True)

        # Interactive quick-pick chips using st.pills (on_change mutates state safely before rerun)
        quick_labels = [k for k in DEMO_EXAMPLES.keys() if DEMO_EXAMPLES[k]]
        if hasattr(st, "pills"):
            st.pills(
                "Quick-load & run scenario",
                quick_labels,
                selection_mode="single",
                key="quick_pills",
                on_change=_on_pill_change,
            )

        if analyze_clicked or st.session_state.pop("auto_run_text", False):
            if not user_input.strip():
                st.warning("Please paste a message or link (or load a sample scenario) first.")
            else:
                _run_and_store_analysis(user_input, live_checks, source_key="text")

        if st.session_state.get("last_result") and st.session_state.get("last_source_key") == "text":
            _render_analysis_dashboard(
                st.session_state["last_result"],
                lang=lang,
                translations=translations,
                key_prefix="txt",
            )

    with tab_media:
        st.caption(
            "Uploads are validated in memory (PNG/JPG only, 5 MB max, 4 MP max) and never saved to disk. "
            "Decoded QR content is treated as untrusted text and never opened automatically."
        )
        mode = st.radio(
            "Input type",
            ["QR Code Image", "Screenshot (OCR Text Reading)"],
            horizontal=True,
        )

        if mode == "Screenshot (OCR Text Reading)" and not is_tesseract_available():
            st.warning(translate_reason("ocr_unavailable", {}, lang=lang, translations=translations))

        demo_qr_labels: dict[str, Path | None] = {"— Upload your own image below —": None}
        for fname, (_, desc) in DEMO_QR_SPECS.items():
            fpath = Path(DEMO_QR_DIR) / fname
            if fpath.exists():
                demo_qr_labels[f"{fname} — {desc}"] = fpath

        selected_qr_label = (
            st.selectbox("Built-in demo QR images", list(demo_qr_labels.keys()))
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
                    col_img, col_pay = st.columns([1, 2])
                    with col_img:
                        st.image(image_bytes, caption=image_name, width=180)
                    with col_pay:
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
                    qr_risk = _run_and_store_analysis(combined_payload, live_checks, source_key="qr")
                    if qr_risk is not None:
                        _render_analysis_dashboard(qr_risk, lang=lang, translations=translations, key_prefix="qr")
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
                        ocr_risk = _run_and_store_analysis(edited_ocr, live_checks, source_key="ocr")
                        if ocr_risk is not None:
                            _render_analysis_dashboard(ocr_risk, lang=lang, translations=translations, key_prefix="ocr")
                elif ocr_res["status"] == "unavailable":
                    st.warning(translate_reason("ocr_unavailable", {}, lang=lang, translations=translations))
                else:
                    st.warning(ocr_res["message"])

    st.divider()
    st.caption(translate_ui_text("disclaimer", lang=lang, translations=translations))
    if not allow_live:
        st.caption(
            "Why live checks are off: Outbound RDAP, TLS, and HTTP probes are disabled in this public demo "
            "so the hosted server cannot be used to scan third-party URLs or alert untrusted site owners; "
            "offline checks and fictional SAMPLE DATA demo fixtures remain active."
        )


if __name__ == "__main__":
    main()
