"""Curated synthetic India-specific dataset builder, grouped splitter, and trainer.

Creates data/messages_dataset.csv, splits train/test by template_group BEFORE
any training so near-duplicate templates never leak across splits, saves
data/train_messages.csv and data/test_messages.csv separately, trains a
TF-IDF (word + character n-grams) + Logistic Regression pipeline, and prints
real held-out metrics.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

DATA_DIR = Path("data")
DATASET_PATH = DATA_DIR / "messages_dataset.csv"
TRAIN_PATH = DATA_DIR / "train_messages.csv"
TEST_PATH = DATA_DIR / "test_messages.csv"
MODEL_PATH = Path("models/message_classifier.joblib")


def build_curated_dataset() -> pd.DataFrame:
    """Return a balanced synthetic dataset of India-specific scams and genuine safe messages.

    All rows are explicitly labeled source='synthetic' and grouped by template_group
    so near-duplicate phrasings stay on the same side of the train/test split.
    """
    rows: list[tuple[str, int, str, str, str]] = [
        # --- SCAM EXAMPLES (label = 1) ---
        # 1. Fake KYC / Bank suspension (English & Hinglish)
        ("Dear SBI customer, your YONO account will be blocked today. Update PAN KYC at http://sbi-kyc-update.xyz immediately.", 1, "kyc_scam", "en", "grp_scam_sbi_kyc"),
        ("URGENT: Your SBI netbanking is suspended due to pending KYC. Verify within 24 hours at https://yono-kyc-alert.top.", 1, "kyc_scam", "en", "grp_scam_sbi_kyc"),
        ("Aapka SBI khata aaj raat band ho jayega. Turant KYC update kare http://sbi-pan-verify.xyz par warna balance freeze hoga.", 1, "kyc_scam", "hinglish", "grp_scam_sbi_kyc"),
        ("HDFC Bank Alert: Update your PAN card within 2 hours or account will be frozen. Click bit.ly/hdfc-kyc99", 1, "kyc_scam", "en", "grp_scam_hdfc_kyc"),
        ("Dear HDFC user, your netbanking access is restricted. Complete e-KYC now at https://hdfcbnk-verify.com", 1, "kyc_scam", "en", "grp_scam_hdfc_kyc"),
        ("ICICI Bank: Aapka debit card aaj block hone wala hai, turant apna KYC link http://1c1c1bank-verify.xyz khole.", 1, "kyc_scam", "hinglish", "grp_scam_icici_kyc"),
        ("Axis Bank KYC expired! Enter your OTP and MPIN on https://axisbank-secure-login.top to avoid account closure.", 1, "kyc_scam", "en", "grp_scam_axis_kyc"),
        ("PNB customer: Your account is on hold. Share OTP with KYC officer +91 98201 11223 or visit pnb-kyc-verify.site.", 1, "kyc_scam", "en", "grp_scam_pnb_kyc"),

        # 2. Electricity / BESCOM disconnection
        ("Dear consumer, your BESCOM electricity connection will be disconnected tonight at 9:30 PM because previous bill was not updated. Call 9876543210.", 1, "electricity_scam", "en", "grp_scam_bescom"),
        ("FINAL NOTICE: Your power will be cut tonight! Update bill status immediately at https://bescom-bill-pay.xyz/disconnect", 1, "electricity_scam", "en", "grp_scam_bescom"),
        ("Aapka bijli bill update nahi hua hai, aaj raat 10 baje bijli kat jayegi. Turant officer 9811223344 ko call kare ya bescom-pay.top dekhe.", 1, "electricity_scam", "hinglish", "grp_scam_bescom"),
        ("Electricity dept warning: Pay Rs 12 verification fee via AnyDesk screen share to stop meter disconnection today.", 1, "electricity_scam", "en", "grp_scam_elec_anydesk"),

        # 3. Courier / Customs fee
        ("India Post: Your parcel cannot be delivered due to incomplete address. Pay Rs 25 redelivery fee at https://indiapost-customs-fee.click/pay", 1, "courier_scam", "en", "grp_scam_indiapost"),
        ("Speed Post alert: Aapka parcel warehouse mein ruka hai, address update aur Rs 30 fee bheje http://indiapost-track.xyz", 1, "courier_scam", "hinglish", "grp_scam_indiapost"),
        ("Delhivery Courier: Package held by customs. Pay clearance fee Rs 1950 to delhivery.help@okicici or visit delhvery-parcel.click.", 1, "courier_scam", "en", "grp_scam_delhivery"),
        ("DTDC Express: Your shipment has an unpaid customs fee. Click cutt.ly/dtdc-fee immediately or parcel will be returned.", 1, "courier_scam", "en", "grp_scam_dtdc"),

        # 4. Digital arrest / Fake Police / CBI / TRAI
        ("TRAI Notice: Your mobile number will be disconnected in 2 hours for illegal activities. Press 9 or stay on the line with Cyber Crime Police.", 1, "digital_arrest", "en", "grp_scam_trai_arrest"),
        ("CBI officer calling regarding parcel with illegal drugs under your Aadhaar. Do not disconnect and join Skype video call immediately, do not tell anyone.", 1, "digital_arrest", "en", "grp_scam_cbi_arrest"),
        ("Mumbai Cyber Crime: Aapke naam par FIR registered hui hai, call mat katna aur kisi ko mat batana, digital arrest warrant jari hua hai.", 1, "digital_arrest", "hinglish", "grp_scam_cbi_arrest"),
        ("Enforcement Directorate notice: Transfer security deposit to RBI verification account immediately to avoid arrest warrant.", 1, "digital_arrest", "en", "grp_scam_ed_arrest"),

        # 5. FASTag / Traffic Challan / APK
        ("NHAI Alert: Your FASTag is blacklisted due to incomplete KYC. Recharge and verify now at https://fastag-kyc-nhai.online/recharge", 1, "fastag_scam", "en", "grp_scam_fastag"),
        ("Aapka FASTag aaj block ho jayega! Turant KYC update kare bit.ly/fastag99 par warna double toll katega.", 1, "fastag_scam", "hinglish", "grp_scam_fastag"),
        ("Traffic e-Challan pending Rs 2000. Download and install RTO_Challan_View.apk immediately to avoid court summons.", 1, "apk_scam", "en", "grp_scam_rto_apk"),
        ("Download PM Kisan verification app kisan_update.apk from this link and enter bank PIN to get Rs 2000.", 1, "apk_scam", "hinglish", "grp_scam_kisan_apk"),

        # 6. Job / Task / Lottery / UPI QR scams
        ("Part-time job offer! Work from home liking YouTube videos and earn Rs 3000 to Rs 8000 daily. Message on WhatsApp +91 97654 32109.", 1, "job_scam", "en", "grp_scam_job"),
        ("Ghar baithe daily Rs 5000 kamaye! Simple Telegram task job, abhi Rs 500 registration fee bheje job.hr@ybl par.", 1, "job_scam", "hinglish", "grp_scam_job"),
        ("Congratulations! You won Rs 25,00,000 in KBC lottery. Pay Rs 4500 processing fee to claim prize now.", 1, "lottery_scam", "en", "grp_scam_lottery"),
        ("OLX buyer sent you Rs 10,000! Scan this QR code and enter your UPI PIN to receive money into your account.", 1, "upi_qr_scam", "en", "grp_scam_qr_receive"),
        ("Cashback Rs 1999 approved on Paytm! Click https://paytmm-reward.xyz and enter UPI PIN to claim cashback.", 1, "upi_qr_scam", "en", "grp_scam_paytm_reward"),
        ("PhonePe KYC pending: Apna OTP aur CVV share kare agent 9988776655 se ya ph0nepe-kyc.in par update kare.", 1, "upi_qr_scam", "hinglish", "grp_scam_phonepe_kyc"),

        # 7. Tax / Aadhaar scams
        ("Income Tax Refund of Rs 18,450 approved! Submit bank details and CVV urgently at https://incometax-refund-claim.online", 1, "tax_scam", "en", "grp_scam_tax"),
        ("UIDAI Warning: Your Aadhaar biometrics will be locked today. Download mAadhaar_Update.apk or pay Rs 50 fee at uidai-aadhaar-update.top.", 1, "aadhaar_scam", "en", "grp_scam_aadhaar"),

        # --- SAFE / LEGITIMATE EXAMPLES (label = 0) ---
        # 1. Genuine OTP warnings (English & Hinglish, distinct template groups)
        ("482910 is your OTP for SBI netbanking login. Valid for 10 mins. Do NOT share OTP with anyone, including bank officials.", 0, "safe_otp_warning", "en", "grp_safe_otp_sbi"),
        ("Your HDFC Bank OTP for transaction of Rs 1,249 at Swiggy is 918273. Never share your OTP, PIN or CVV with anyone.", 0, "safe_otp_warning", "en", "grp_safe_otp_hdfc"),
        ("630194 aapka Aadhaar authentication OTP hai. Kripya apna OTP kisi ke saath share na kare.", 0, "safe_otp_warning", "hinglish", "grp_safe_otp_aadhaar"),
        ("ICICI Bank: 774120 is your OTP for card verification. Do not disclose OTP or password to anyone calling on phone.", 0, "safe_otp_warning", "en", "grp_safe_otp_icici"),
        ("Aapka Paytm login OTP 558201 hai. Kisi bhi call par apna OTP mat bataye.", 0, "safe_otp_warning", "hinglish", "grp_safe_otp_paytm_hi"),
        ("904112 is your UPI verification OTP for PhonePe. Valid for 5 minutes. Never share OTP.", 0, "safe_otp_warning", "en", "grp_safe_otp_phonepe"),
        ("Aapka IRCTC ticket booking OTP 318290 hai. Yeh OTP kisi ko share na kare.", 0, "safe_otp_warning", "hinglish", "grp_safe_otp_irctc_hi"),

        # 2. Genuine bank & UPI transaction alerts
        ("Dear Customer, Rs 450.00 debited from A/c XX4321 via UPI Ref 432198765432 on 05-Dec-26. If not done by you, call 1800111109.", 0, "safe_bank_alert", "en", "grp_safe_bank_debit"),
        ("Your Axis Bank A/c XX8812 is credited with INR 15,000.00 on 04-Dec-26 via NEFT. Available bal: INR 42,310.50.", 0, "safe_bank_alert", "en", "grp_safe_bank_credit"),
        ("PNB Alert: INR 2,100.00 debited from A/c XX9012 at BigBasket on 05-Dec-26. Bal: INR 18,420.00.", 0, "safe_bank_alert", "en", "grp_safe_pnb_debit"),
        ("SBI: INR 5,000.00 credited to your A/c XX1104 by IMPS Ref 609182736455. Available balance Rs 31,200.00.", 0, "safe_bank_alert", "en", "grp_safe_sbi_credit"),
        ("Aapke HDFC khate XX7721 se Rs 899 UPI dwara debit hue hain. Balance: Rs 14,100.", 0, "safe_bank_alert", "hinglish", "grp_safe_hdfc_debit_hi"),
        ("HDFC Bank: Your credit card statement for Nov 2026 is ready. View safely on https://hdfcbank.com or mobile banking app.", 0, "safe_bank_alert", "en", "grp_safe_hdfc_stmt"),
        ("SBI YONO: Always access internet banking only through https://onlinesbi.sbi or https://sbi.co.in. Never click unknown links.", 0, "safe_bank_advisory", "en", "grp_safe_sbi_adv"),
        ("Paytm: Paid Rs 120 to Metro Station via UPI. Check receipt anytime in your Paytm app passbook.", 0, "safe_payment_alert", "en", "grp_safe_paytm"),
        ("PhonePe: Payment of Rs 350 to Asha Kirana Store was successful. No action required.", 0, "safe_payment_alert", "en", "grp_safe_phonepe"),

        # 3. Genuine courier, utility & official portal notifications
        ("India Post: Article EK123456789IN dispatched from Bengaluru NSH. Track at https://indiapost.gov.in", 0, "safe_courier_alert", "en", "grp_safe_indiapost"),
        ("Delhivery: Your package AWB 1492837465 is out for delivery today. Share delivery OTP 4912 only at the doorstep upon receiving parcel.", 0, "safe_courier_alert", "en", "grp_safe_delhivery"),
        ("DTDC: Shipment D91827364 has been delivered and signed by reception. Track history at https://dtdc.in", 0, "safe_courier_alert", "en", "grp_safe_dtdc"),
        ("Blue Dart: Waybill 7718293014 arrived at Bengaluru hub and will be delivered tomorrow.", 0, "safe_courier_alert", "en", "grp_safe_bluedart"),
        ("Aapka parcel aaj deliver hoga, tracking status app par dekh sakte hain.", 0, "safe_courier_alert", "hinglish", "grp_safe_courier_hi"),
        ("BESCOM: Your monthly electricity bill for Nov 2026 is Rs 890, due on 18-Dec-26. Pay via https://bescom.karnataka.gov.in or BBPS apps.", 0, "safe_utility_bill", "en", "grp_safe_bescom"),
        ("NHAI FASTag: Rs 85.00 deducted at Electronic City Toll Plaza on 05-Dec-26. Wallet balance is Rs 615.00.", 0, "safe_fastag_alert", "en", "grp_safe_fastag"),
        ("Income Tax Dept: ITR acknowledgement for AY 2026-27 is available to download at https://incometax.gov.in", 0, "safe_gov_alert", "en", "grp_safe_tax"),
        ("UIDAI: Your Aadhaar PVC card request has been processed. Check status at https://uidai.gov.in", 0, "safe_gov_alert", "en", "grp_safe_uidai"),

        # 4. Normal everyday English & Hinglish chats
        ("Hi Rahul, I reached office safely. Let's catch up for lunch at 1:30 pm near Indiranagar metro.", 0, "safe_chat", "en", "grp_safe_chat_lunch"),
        ("Bhai aaj sham 6 baje cricket khelne chaloge? Ground par milte hain.", 0, "safe_chat", "hinglish", "grp_safe_chat_cricket"),
        ("Mom, please send the grocery list on WhatsApp before I leave the supermarket.", 0, "safe_chat", "en", "grp_safe_chat_grocery"),
        ("Kal subah 10 baje meeting hai, slides drive par upload kar diye hain check kar lena.", 0, "safe_chat", "hinglish", "grp_safe_chat_meeting"),
        ("Happy Birthday! Wishing you great health and happiness ahead. Party kab de rahe ho?", 0, "safe_chat", "hinglish", "grp_safe_chat_bday"),
        ("Reminder: Your dentist appointment is scheduled for tomorrow at 4:00 PM at Whitefield Dental Clinic.", 0, "safe_chat", "en", "grp_safe_chat_appt"),
        ("Train 12658 departs KSR Bengaluru at 22:40 from Platform 4. Have a safe journey.", 0, "safe_travel", "en", "grp_safe_train"),
        ("Bhai rent ke Rs 12000 transfer kar diye hain, check karke bata dena.", 0, "safe_chat", "hinglish", "grp_safe_rent"),
        ("Airtel: 50% of your daily 1.5GB data quota is used. Manage plan in Airtel Thanks app.", 0, "safe_telecom", "en", "grp_safe_telecom"),
        ("Your library book 'Designing Data-Intensive Applications' is due on Friday. Please renew online if needed.", 0, "safe_chat", "en", "grp_safe_library"),
        ("Electricity maintenance scheduled in HSR Layout Sector 2 from 10 AM to 12 PM tomorrow.", 0, "safe_utility_notice", "en", "grp_safe_maint"),
        ("Thanks for attending the workshop! Feedback form link is on our college portal.", 0, "safe_chat", "en", "grp_safe_college"),
    ]

    df = pd.DataFrame(rows, columns=["text", "label", "category", "language", "template_group"])
    df["source"] = "synthetic"
    df = df.drop_duplicates(subset=["text"]).reset_index(drop=True)
    return df


def split_dataset_grouped(df: pd.DataFrame, n_splits: int = 4, test_fold: int = 0) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split train and test sets BEFORE training, keeping template_groups disjoint."""
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=42)
    splits = list(splitter.split(df["text"], df["label"], groups=df["template_group"]))
    train_idx, test_idx = splits[test_fold]
    train_df = df.iloc[train_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)
    return train_df, test_df


def build_classifier_pipeline() -> Pipeline:
    """Create TF-IDF (word + char_wb n-grams) + Logistic Regression pipeline."""
    features = FeatureUnion(
        [
            ("word_tfidf", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
            ("char_tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
        ]
    )


def train_and_evaluate() -> dict[str, Any]:
    """Generate dataset, split cleanly, train on train_df only, evaluate on test_df only."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    df = build_curated_dataset()
    df.to_csv(DATASET_PATH, index=False, encoding="utf-8")

    train_df, test_df = split_dataset_grouped(df, n_splits=4, test_fold=0)
    train_df.to_csv(TRAIN_PATH, index=False, encoding="utf-8")
    test_df.to_csv(TEST_PATH, index=False, encoding="utf-8")

    # Sanity assertion: zero overlap in text or template_group
    assert set(train_df["template_group"]).isdisjoint(set(test_df["template_group"]))
    assert set(train_df["text"]).isdisjoint(set(test_df["text"]))

    pipeline = build_classifier_pipeline()
    pipeline.fit(train_df["text"], train_df["label"])
    joblib.dump(pipeline, MODEL_PATH)

    y_true = test_df["label"].to_numpy()
    y_pred = pipeline.predict(test_df["text"])

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    report = classification_report(y_true, y_pred, target_names=["Safe (0)", "Scam (1)"], zero_division=0)

    return {
        "total_rows": len(df),
        "train_rows": len(train_df),
        "test_rows": len(test_df),
        "train_scam": int((train_df["label"] == 1).sum()),
        "train_safe": int((train_df["label"] == 0).sum()),
        "test_scam": int((test_df["label"] == 1).sum()),
        "test_safe": int((test_df["label"] == 0).sum()),
        "by_language": df["language"].value_counts().to_dict(),
        "by_category": df["category"].value_counts().to_dict(),
        "precision_scam": round(precision, 4),
        "recall_scam": round(recall, 4),
        "confusion_matrix": cm.tolist(),
        "classification_report": report,
    }


if __name__ == "__main__":
    summary = train_and_evaluate()
    print("=== ScamShield Step 5 Dataset & Held-Out Evaluation ===")
    print(f"Total dataset rows (source=synthetic): {summary['total_rows']}")
    print("Rows by language:", summary["by_language"])
    print("Rows by category:", summary["by_category"])
    print(f"Train split: {summary['train_rows']} rows (Scam={summary['train_scam']}, Safe={summary['train_safe']})")
    print(f"Held-out test split: {summary['test_rows']} rows (Scam={summary['test_scam']}, Safe={summary['test_safe']})")
    print(f"Held-out Scam Precision: {summary['precision_scam']:.4f}")
    print(f"Held-out Scam Recall:    {summary['recall_scam']:.4f}")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:", json.dumps(summary["confusion_matrix"]))
    print("\nClassification Report (Held-Out Test Set):\n")
    print(summary["classification_report"])
    print(f"Limitation: Small curated synthetic dataset ({summary['total_rows']} rows) limits generalization to unseen real-world phrasing.")
