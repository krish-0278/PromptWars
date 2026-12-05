# ScamShield

Pre-engagement scam detector and evidence-trail investigator for suspicious SMS, WhatsApp messages, emails, links, and QR codes (India-first focus: fake KYC, BESCOM/electricity disconnection, courier customs, FASTag, digital arrest, and UPI QR traps).

> **Privacy:** Your message is analyzed on this machine and not stored. If live checks are ON, only the domain names are looked up (RDAP and a request to the link's server).

---

## Architecture

```mermaid
flowchart LR
    IN["Input: Pasted Text / Link / QR Image / Optional OCR"] --> EXT["Entity Extractor (src/extractor.py): URLs, +91 Phones, UPI IDs, Emails"]
    EXT --> DOM["Domain Investigator (src/domain_investigator.py): RDAP Age, TLS Cert, Redirects, Cache"]
    EXT --> BRD["Brand Detector (src/brand_detector.py): Typosquats, Homoglyphs, Userinfo, UPI Mismatch"]
    IN --> MSG["Message Analyzer (src/message_analyzer.py): Standalone Rules + Capped TF-IDF ML"]
    DOM --> RISK["Risk Engine (src/risk_engine.py): 0-100 Score, Label, Ordered Evidence Trail"]
    BRD --> RISK
    MSG --> RISK
    RISK --> UI["Streamlit UI (app.py): Verdict Meter, Evidence Cards, India Next Steps"]
    RISK --> SHARE["Multilingual Family Share (src/multilingual.py): EN / HI / KN, Defanged & Redacted"]
```

---

## Quick Start (Fresh Clone)

```powershell
git clone <repo-url> scamshield
cd scamshield
uv venv .venv --python 3.12
uv pip install --python .\.venv\Scripts\python.exe -r requirements.txt
Copy-Item data\sample_domain_cache.json cache\domain_cache.json   # optional: runtime also falls back to data\sample_domain_cache.json
.\.venv\Scripts\python.exe -m streamlit run app.py
```

*(Run tests anytime with `.\.venv\Scripts\python.exe -m pytest -v`.)*

---

## Demo vs. Live Mode
- **Demo Mode (`Run live domain checks` OFF — default):** Uses offline checks plus exact-key matches in `cache/domain_cache.json` (or `data/sample_domain_cache.json`). Those cached demo domains (`bescom-bill-pay.xyz`, `sbi-kyc-update.xyz`, `indiapost-customs-fee.click`, `fastag-kyc-nhai.online`) are **fictional `SAMPLE DATA` fixtures** and are clearly badged **`SAMPLE DATA`** in the UI and `(demo sample data)` in WhatsApp share text.
- **Live Mode (`Run live domain checks` ON):** Performs real DNS, HTTPS-only RDAP, pinned-IP TLS, and capped (`<= 5`) redirect checks with a 2.5s per-call timeout and an 8s overall budget. Real live lookups take precedence over `SAMPLE DATA` entries.

---

## Measured Evaluation Results (No Hype, Offline Lower Bound)

### 1. Frozen Baseline (`reports/step10_eval.md`, commit `39901c9`, clean working tree)
Evaluated strictly offline (`investigate_network=False`, `live_domain_checks=False`, zero cache lookups) on `data/challenge_set.csv` (`source="synthetic"`, excluding `regression` and `in_distribution_brand`):
- **Headline set (`n = 52`: `27` safe, `25` scam):**
  - **Full pipeline:** Recall `8/25` = `0.3200` (95% Wilson CI: `(0.1720, 0.5159)`), Precision `0.8000` (`(0.4902, 0.9433)`), Hard FPs (`Likely Scam` on safe) = `0/27` (`0.0000`, 95% Wilson upper bound: `0.1246`), Soft FPs (`Suspicious` on safe) = `2/27` (`0.0741`, 95% Wilson CI: `(0.0206, 0.2337)` — both were the `safe_bank_shortener` rows pre-declared acceptable as `Safe|Suspicious`), Confusion Matrix `[[25, 2], [17, 8]]`.
  - **Rules-only:** Recall `7/25` = `0.2800` (`(0.1428, 0.4758)`), Precision `1.0000` (`(0.6457, 1.0)`), Soft FP `0/27`, Hard FP `0/27`, `[[27, 0], [18, 7]]`.
  - **ML-only (TF-IDF + Logistic Regression):** Recall `18/25` = `0.7200` (`(0.5242, 0.8572)`), Precision `0.7500` (`(0.5510, 0.8800)`), Soft FP `6/27` (`0.2222`), Hard FP `0/27`, `[[21, 6], [7, 18]]`.
- **Hindi Devanagari (`hi_script`, `n = 8`: `4` safe, `4` scam):** Recall `2/4` = `0.5000` (`(0.15, 0.85)`), `0/4` FPs.
- **Out-of-registry brands on non-suspicious TLDs (`n = 6` scam):** Recall `0/6` = `0.0000` (`(0.0, 0.3903)`).
- **In-distribution brand scams (`n = 5` scam):** Recall `5/5` = `1.0000` (`(0.5655, 1.0)`), Strongly Caught (`Likely Scam`) `1/5`.
- **Human-written set (`data/challenge_set_human.csv`):** `n = 0` — no independent human-written challenge set was available.

### 2. Domain Benchmark (`data/domain_challenge.csv`, `n = 56`: `38` legit, `18` spoofs)
- **Frozen clean (`reports/step10_eval.md`, commit `39901c9`):** Precision `0.7895` (`(0.5667, 0.9149)`), Recall `0.8333` (`(0.6078, 0.9416)`), FP Rate `0.1053` (`4/38`: `icicilombard.com`, `iciciprulife.com`, `icicidirect.com`, `paytmmoney.com`), `[[34, 4], [3, 15]]`.
- **Post-hoc (`reports/step10_eval_posthoc.md`, commit `d6fe16d`, tag `posthoc-1`, domain set no longer clean for fixed rows):** Precision `1.0000` (`(0.8157, 1.0)`), Recall `0.9444` (`(0.7424, 0.9901)`), FP Rate `0.0000` (`0/38`, 95% Wilson upper bound: `0.0918`), `[[38, 0], [1, 17]]` (remaining failure: `https://evil.xyz/sbi/login`, `brand_in_path`). Headline message results remained unchanged.

---

## Limitations and Future Work
- **Offline recall ceiling (`8/25` = `0.3200` on headline):** Running offline disables RDAP domain age, TLS verification, and redirect signals; scores are a conservative lower bound.
- **Combo-squatting on out-of-registry sister domains:** In the frozen run, combo-squatting flagged `4` of `38` verified legitimate domains not in `INDIAN_BRANDS` (`icicilombard.com`, `iciciprulife.com`, `icicidirect.com`, `paytmmoney.com`); allowlist additions for those 4 were applied post-hoc (`posthoc-1`).
- **Brand-in-path spoofs:** Spoofs placing a brand only in the URL path (e.g., `https://evil.xyz/sbi/login`) are not detected by `src/brand_detector.py`.
- **`userinfo`-trick boundary:** The post-hoc fix for `https://sbi.co.in@evil.xyz/login` scores `60/100` — **exactly at the `Likely Scam` threshold** (`60`, borderline).
- **Missed message categories (offline):** `out_of_registry_brand_scam` (`10/12` missed, `6/6` on non-suspicious TLDs), `subtle_no_keyword_scam` (`3/3` missed), `hi_script_scam` (`2/4` missed), `hinglish_scam` (`2/4` missed), plus `regression` `WFH` advance-fee row.
- **ML cap trade-off:** ML-only scored `0.72` recall (`18/25`) with `6/27` soft false positives (`0.2222`); capping ML at `+15` points keeps hard FPs at `0/27` (`0.0000`) at the cost of lower offline text-only recall.
- **No independent human-written set & incomplete merchant UPI list:** `challenge_set_human.csv` had `n = 0`, and `official_upi_handles` cannot enumerate every third-party merchant gateway handle (`upi_brand_mismatch` is kept `medium` `+20`).
- **Native language review:** Hindi and Kannada strings in `src/translations.json` carry `"needs_native_review": true`.
- **HTTP redirect DNS pre-check:** `check_redirect_chain` pre-checks DNS before `requests` opens a socket (small DNS-rebinding TOCTOU window), whereas `check_ssl_certificate` connects directly to the pinned IP with SNI verification.
- **Future work:** Collect an independent human-written benchmark, expand `INDIAN_BRANDS` and regional language rules, inspect URL paths for brand abuse, and pin redirect sockets directly to validated IPs.

---

## Pre-Demo Checklist
- [ ] **`Run live domain checks` toggle:** Set to **OFF** (default) before going on stage unless explicitly testing a live safe URL.
- [ ] **Wi-Fi check:** Confirm venue internet works only if you plan to toggle Live Mode ON; otherwise keep OFF for 100% offline reliability.
- [ ] **Sample cache present:** Confirm `cache/domain_cache.json` or `data/sample_domain_cache.json` exists (`4` `SAMPLE DATA` entries).
- [ ] **Language set:** Start in **English**, then switch to **ಕನ್ನಡ (Kannada)** or **हिन्दी (Hindi)** to showcase family accessibility.
- [ ] **Browser zoom:** Set browser zoom to `100%–110%` so evidence badges and Kannada/Hindi scripts read clearly on a projector.
- [ ] **Examples to avoid in live demos (borderline or known offline gaps):**
  - `demo_qr/1_fake_upi_payment.png` (scores `61`, borderline `+1` above `Likely Scam` `60`)
  - `https://sbi.co.in@evil.xyz/login` (scores `60`, right on the `Likely Scam` boundary)
  - No-link Hinglish / Devanagari scams (offline recall `2/4` each)
  - Out-of-registry brands (`Airtel`, `Jio`, `IRCTC`, `EPFO`, `LIC`, `Amazon`)

---

## 60-Second Demo Script
- **0:00–0:10 (Hook & Privacy):** *"Scams happen before a single click—on WhatsApp, SMS, or QR codes. ScamShield analyzes your message on this machine and does not store it; if live checks are enabled, only the domain names are looked up."*
- **0:10–0:25 (Evidence Trail + Sample Data):** Select **Demo #2 (Fake SBI KYC Link)** and click **Analyze**. Show **`Likely Scam — 100/100`** and walk down the ordered evidence cards: *"It flags SBI impersonation, the 4-day-old `.xyz` domain (clearly labeled `SAMPLE DATA`), and cross-domain redirect."*
- **0:25–0:40 (QR + Multilingual Family Share):** Open **QR Code & Screenshot**, select **`2_fake_kyc_link.png`**, switch the sidebar language to **Kannada** or **Hindi**, and point to the copyable **Share with Family** box: *"Links are defanged to `hxxps` and `[.]`, OTPs and phone numbers are stripped, and `1930` plus `cybercrime.gov.in` are included."*
- **0:40–0:55 (Low False Positives):** Switch back to **Paste Text / Link**, run **Demo #6 (Genuine OTP Warning)** → **`Safe — 0/100`**.
- **0:55–1:00 (Close):** *"Pre-engagement detection, transparent evidence, and family-ready safety in one local tool."*

## 2-Minute Pitch Outline
1. **Problem (20s):** Indians lose crores daily to pre-engagement social engineering—fake KYC, BESCOM disconnection, courier fees, digital arrest, and QR traps targeting parents and elders.
2. **Solution & Architecture (25s):** ScamShield runs locally (`extractor -> domain/brand/message analyzers -> auditable risk engine`) to explain *why* something is risky before the victim clicks or pays, with **English, Hindi, and Kannada** verdicts and defanged WhatsApp family warnings.
3. **Privacy Commitment (15s):** *"Your message is analyzed on this machine and not stored. When live checks are ON, only domain names are looked up (RDAP and a server header probe)."*
4. **Engineering Rigor & Userinfo-Bypass Story (30s):** Share how our frozen evaluation exposed a real bug—`https://sbi.co.in@evil.xyz/login` previously parsed `sbi.co.in@evil.xyz` as an email and scored `0/100 Safe`! Fixing host parsing + punycode decoding + 4 verified sister domains in `posthoc-1` raised frozen-domain benchmark recall from `0.8333` to `0.9444` (`0/38` FPs, post-hoc).
5. **Honest Limitations & Roadmap (20s):** Present a clear Limitations slide—`8/25` (`0.3200`) offline headline recall (because live domain checks were off and out-of-registry brands/subtle social engineering aren't covered yet), `0/27` hard FPs (Wilson upper bound `12.46%`), and next steps: independent human benchmark, broader Indian brand/language coverage, and URL-path inspection.
6. **Live Demo / Backup Transition (10s):** Run the 60-second demo (or play the backup screen capture).

---

## Backup Plan (Pre-Recorded Screen Capture)
Always keep an offline screen recording ready in case the projector, Python environment, or venue Wi-Fi stalls:
1. Start ScamShield locally: `.\.venv\Scripts\python.exe -m streamlit run app.py` and confirm `Run live domain checks` is **OFF**.
2. Open **Windows Game Bar (`Win + G`)** or **OBS Studio**, select the browser window at `100%–110%` zoom, and start recording.
3. Record one continuous 60-second take covering: Demo #2 (`Fake SBI KYC`), Demo #4 (`Digital Arrest`), Demo #6 (`Genuine OTP Warning`), QR tab (`2_fake_kyc_link.png`), and switching to **Kannada** + scrolling to the copyable **Share with Family** box.
4. Save the MP4 locally on Desktop as `scamshield_backup_demo.mp4` and verify playback before pitching.
