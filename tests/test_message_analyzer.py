"""Unit tests for ScamShield message analyzer, rules, and dataset split (Step 5)."""

import pandas as pd

from src.message_analyzer import analyze_message, analyze_message_rules
from src.train_message_model import TEST_PATH, TRAIN_PATH


def test_rule_detector_catches_major_scam_tactics():
    scam_samples = [
        ("URGENT: Act now within 2 hours or account will be blocked!", "urgency"),
        ("CBI officer calling from Cyber Crime Police regarding your parcel.", "fake_authority"),
        ("Download AnyDesk app and install RTO_Update.apk immediately.", "apk_remote_app"),
        ("Stay on the line and do not disconnect or tell anyone; you are under digital arrest.", "stay_on_line"),
        ("Your electricity connection will be disconnected tonight at 9 PM.", "threat_arrest_disconnection"),
        ("Pay Rs 250 customs fee or scan this QR to receive your Rs 5000 lottery prize.", "payment_demand"),
        ("Verify KYC urgently at https://bit.ly/3fakeLink", "shortened_link"),
        ("Please share your OTP and CVV immediately to verify your card.", "otp_pin_demand"),
    ]
    for text, expected_rule in scam_samples:
        res = analyze_message_rules(text)
        hit_ids = [h["rule_id"] for h in res["hits"]]
        assert expected_rule in hit_ids, f"Expected rule '{expected_rule}' for: {text}"
        assert all(bool(h["reason"]) for h in res["hits"])


def test_otp_sharing_warnings_are_not_flagged_as_scams():
    safe_otps = [
        "482910 is your OTP for SBI netbanking login. Do NOT share OTP with anyone, including bank officials.",
        "Your HDFC Bank OTP is 918273. Never share your OTP, PIN or CVV with anyone.",
        "630194 aapka Aadhaar OTP hai. Kripya apna OTP kisi ko mat bataye.",
    ]
    for text in safe_otps:
        res = analyze_message_rules(text)
        hit_ids = [h["rule_id"] for h in res["hits"]]
        assert "otp_pin_demand" not in hit_ids, f"False OTP flag on: {text}"
        assert res["rule_score"] == 0, f"Safe OTP warning got non-zero rule_score: {res}"


def test_otp_guard_catches_direct_demand_and_fake_reassurance_scams():
    # Direct demand must flag
    direct = analyze_message_rules("Please share your OTP to avoid block on your SBI account.")
    assert "otp_pin_demand" in [h["rule_id"] for h in direct["hits"]]

    # Fake reassurance ("do not share") combined with OTP entry demand MUST flag
    fake_reassurance_otp = analyze_message_rules(
        "Never share your OTP with strangers. Only enter your OTP and CVV on this link to verify KYC."
    )
    assert "otp_pin_demand" in [h["rule_id"] for h in fake_reassurance_otp["hits"]]

    # Fake reassurance combined with APK install demand MUST flag
    fake_reassurance_apk = analyze_message_rules(
        "Do not share your OTP with anyone. Download verify_kyc.apk to complete verification."
    )
    assert "apk_remote_app" in [h["rule_id"] for h in fake_reassurance_apk["hits"]]


def test_safe_bank_and_courier_alerts_not_flagged_by_rules():
    safe_msgs = [
        "Dear Customer, Rs 450.00 debited from A/c XX4321 via UPI Ref 432198765432 on 05-Dec-26.",
        "India Post: Article EK123456789IN dispatched from Bengaluru. Track at https://indiapost.gov.in",
        "BESCOM: Your monthly electricity bill is Rs 890, due on 18-Dec-26. Pay via https://bescom.karnataka.gov.in",
    ]
    for text in safe_msgs:
        res = analyze_message_rules(text)
        assert res["hits"] == [], f"Unexpected rule hit on safe alert: {text} -> {res['hits']}"


def test_rule_detector_works_even_without_ml_model(tmp_path):
    missing_model = tmp_path / "does_not_exist.joblib"
    res = analyze_message(
        "URGENT: CBI officer notice, stay on the line and pay Rs 5000 fee.",
        model_path=missing_model,
    )
    assert res["ml"]["available"] is False
    assert res["rules"]["high_count"] >= 1
    assert res["rules"]["rule_score"] > 0


def test_train_and_held_out_test_splits_are_disjoint():
    assert TRAIN_PATH.exists() and TEST_PATH.exists()
    train_df = pd.read_csv(TRAIN_PATH)
    test_df = pd.read_csv(TEST_PATH)

    assert (train_df["source"] == "synthetic").all()
    assert (test_df["source"] == "synthetic").all()
    assert set(train_df["template_group"]).isdisjoint(set(test_df["template_group"]))
    assert set(train_df["text"]).isdisjoint(set(test_df["text"]))


def test_job_advance_fee_and_courier_delivery_otp_rules():
    job_scam = (
        "Congratulations! Your resume is shortlisted for Amazon Work From Home data entry job. "
        "Pay Rs 999 refundable registration fee to hr.jobs@ybl."
    )
    job_res = analyze_message_rules(job_scam)
    assert "job_advance_fee" in [h["rule_id"] for h in job_res["hits"]]

    doorstep_otp = (
        "Blue Dart: Your shipment AWB 8819203941 is out for delivery. "
        "Please share delivery OTP 7391 with our delivery executive only when you receive the parcel."
    )
    otp_res = analyze_message_rules(doorstep_otp)
    assert "otp_pin_demand" not in [h["rule_id"] for h in otp_res["hits"]]
    assert otp_res["rule_score"] == 0


def test_delivery_otp_exemption_still_flags_release_reschedule_link_or_fee():
    scam_delivery_cases = [
        "Share OTP to release your parcel.",
        "Send the OTP to this number to reschedule delivery.",
        "Delivery OTP 4912: share delivery OTP with our delivery executive at https://track-parcel.xyz",
        "Your parcel is out for delivery. Share delivery OTP 4912 with delivery executive and pay Rs 25 fee.",
    ]
    for msg in scam_delivery_cases:
        res = analyze_message_rules(msg)
        assert "otp_pin_demand" in [h["rule_id"] for h in res["hits"]], f"Missed OTP demand in: {msg}"
