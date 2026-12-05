# ScamShield

Pre-engagement scam detection and evidence-trail investigator for suspicious messages, links, and QR codes (built with an India-first focus).

> **Privacy First:** All pasted messages, URLs, and uploaded images are processed locally. No user inputs are stored or sent to third-party analytics.

---

## Key Features (Planned MVP)
1. **Evidence-Trail Investigator:** Extracts URLs, Indian phone numbers, and UPI IDs; checks domain age (RDAP), SSL certificate info, redirect chains, suspicious TLDs, and Indian brand lookalikes.
2. **QR & Screenshot Input:** Decodes QR codes locally (with optional OCR fallback if Tesseract is installed).
3. **Family-Friendly Verdict:** Outputs a `0–100` risk score (`Safe` / `Suspicious` / `Likely Scam`), plain-language explanations in **English, Hindi, and Kannada**, actionable next steps (`1930`, `cybercrime.gov.in`), and a shareable family summary.

---

## Project Structure
```text
PromptWars/
├── src/            # Modular extraction, investigation, ML, scoring, and UI code
├── data/           # Curated training/test data & clearly labeled SAMPLE DATA
├── cache/          # Local cached domain checks for offline/demo reliability
├── models/         # Saved scikit-learn pipeline artifacts
├── tests/          # Unit and edge-case tests
├── requirements.txt
└── README.md
```

---

## Setup (Local)
```powershell
uv venv .venv --python 3.12
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
```

## Dataset & Model Notes (Synthetic Curated Corpus)
- **Dataset (`data/messages_dataset.csv`):** `69` curated rows (`source="synthetic"`), split by `template_group` (`52` train / `17` held-out test) before any training.
- **By language:** `en`: `51`, `hinglish`: `18`.
- **By category:** `safe_chat` (`9`), `kyc_scam` (`8`), `safe_otp_warning` (`7`), `safe_bank_alert` (`6`), `safe_courier_alert` (`5`), `electricity_scam` (`4`), `courier_scam` (`4`), `digital_arrest` (`4`), `upi_qr_scam` (`3`), `fastag_scam` (`2`), `apk_scam` (`2`), `job_scam` (`2`), `safe_payment_alert` (`2`), `safe_gov_alert` (`2`), `lottery_scam` (`1`), `tax_scam` (`1`), `aadhaar_scam` (`1`), `safe_bank_advisory` (`1`), `safe_utility_bill` (`1`), `safe_fastag_alert` (`1`), `safe_travel` (`1`), `safe_telecom` (`1`), `safe_utility_notice` (`1`).
- **Generalization limitation:** A small curated synthetic dataset (`69` rows) limits generalization to unseen real-world scam phrasing; ScamShield intentionally treats the TF-IDF classifier as a weak supporting signal alongside deterministic domain, brand, and rule checks.

## Limitations and Future Work
Measured on the frozen offline Step 10 evaluation (`reports/step10_eval.md`, commit `39901c99f9fdd5d524414fb5948e036251504ad4`):
- **Offline recall ceiling (`8/25` = `0.3200` on headline):** Running strictly offline (`investigate_network=False`, `live_domain_checks=False`) excludes domain age, TLS verification, and redirect signals, so scam scores are a conservative lower bound.
- **Missed scam categories (offline):**
  - `out_of_registry_brand_scam`: `10/12` missed (`6/6` on non-suspicious TLDs like `.com`, `.in`, `.co.in`, `pages.dev`, `netlify.app`, `bit.ly`) because `Airtel`, `Jio`, `IRCTC`, `EPFO`, `LIC`, and `Amazon` are not in `INDIAN_BRANDS`.
  - `subtle_no_keyword_scam`: `3/3` missed (conversational relative emergency, refund reversal, and WhatsApp stock-tip lures with no scam keywords or URLs).
  - `hi_script_scam`: `2/4` missed (Devanagari electricity disconnection and lottery/UPI phrasing gaps).
  - `hinglish_scam`: `2/4` missed (Hinglish loan-fee and `bijli meter` phrasing gaps).
- **ML cap trade-off:** The standalone TF-IDF + Logistic Regression model achieved `0.7200` recall (`18/25`) on the headline set, but produced `6/27` (`0.2222`) soft false positives. Capping ML at `+15` points in `src/risk_engine.py` kept headline hard FPs at `0/27` and soft FPs at `2/27` (both `safe_bank_shortener` rows inside `acceptable_labels`), at the cost of lower offline recall.
- **No independent human-written set:** `data/challenge_set_human.csv` had `n = 0` during the frozen run, so headline results reflect synthetic rows authored by the same system that wrote the rules.
- **Future work:** Expand `INDIAN_BRANDS` and Hindi/Hinglish rule coverage, evaluate with a real independent human-written message set, and enable live RDAP/TLS checks in production.

## Known Security & Investigation Limitations
- **HTTP redirect DNS pre-check:** `src/domain_investigator.py` resolves DNS and blocks private/loopback/link-local IPs before every HTTP redirect hop, while `requests` performs its own DNS lookup when opening the socket (a small DNS-rebinding TOCTOU window remains). By contrast, `check_ssl_certificate` connects directly to the already-validated public IP with SNI hostname verification enabled.
- **Incomplete merchant UPI handle lists:** Legitimate businesses (e.g., couriers or insurance portals) often collect payments through third-party payment-gateway handles (`@paytm`, `@hdfcbank`, `@icici`, etc.). Because `official_upi_handles` in `src/brand_detector.py` cannot list every corporate merchant handle, `upi_brand_mismatch` is scored as a `medium` (`+20`) warning rather than a standalone `Suspicious`/`Likely Scam` trigger.

*(Run instructions, evaluation metrics, architecture diagram, and demo script will be added as we complete the build.)*
