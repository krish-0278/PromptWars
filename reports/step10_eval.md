# ScamShield Step 10 Frozen Evaluation Report

- **Mode:** OFFLINE (investigate_network=False, live_domain_checks=False; scores are a conservative lower bound)
- **Status:** Clean frozen run (no post-hoc tuning applied)
- **Frozen at (UTC):** `2026-12-05T07:30:34.306090+00:00`
- **Git commit:** `39901c99f9fdd5d524414fb5948e036251504ad4`

## SHA-256 Freeze Record
- `data\challenge_set.csv`: `714d1890b070a0e7d806234ae7eae17c598d9ce36fcd349d532f39ec34e21731`
- `data\challenge_set_human.csv`: `4986cb87ceac029da94c63a237b7f4b7c3c50959f2681ee8b686e8b5414376f7`
- `data\domain_challenge.csv`: `3c7a37f62ccc46c72f1d221c28b83f825335c94325e6262fd62132364846d587`
- `models\message_classifier.joblib`: `b50792296609ef8d62eb402e1628766bfddd67ced822dffeadf8f93f1fc30755`

## 1. Headline Set (`n = 52` — excludes `regression` & `in_distribution_brand`; includes `hi_script`)
### Full Pipeline (Offline) (`n = 52`, scam=25, safe=27)
- **Precision:** `0.8000` (95% Wilson CI: `(0.4902, 0.9433)`)
- **Recall (Suspicious or Likely Scam):** `0.3200` (95% Wilson CI: `(0.172, 0.5159)`)
- **Strongly Caught (Likely Scam on scam):** `0/25` = `0.0000` (95% Wilson CI: `(0.0, 0.1332)`)
- **Soft FP (Suspicious on safe):** `2/27` = `0.0741` (95% Wilson CI: `(0.0206, 0.2337)`)
- **Hard FP (Likely Scam on safe):** `0/27` = `0.0000` (95% Wilson CI: `(0.0, 0.1246)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[25, 2], [17, 8]]`

### Rules-Only (`n = 52`, scam=25, safe=27)
- **Precision:** `1.0000` (95% Wilson CI: `(0.6457, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.2800` (95% Wilson CI: `(0.1428, 0.4758)`)
- **Strongly Caught (Likely Scam on scam):** `0/25` = `0.0000` (95% Wilson CI: `(0.0, 0.1332)`)
- **Soft FP (Suspicious on safe):** `0/27` = `0.0000` (95% Wilson CI: `(0.0, 0.1246)`)
- **Hard FP (Likely Scam on safe):** `0/27` = `0.0000` (95% Wilson CI: `(0.0, 0.1246)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[27, 0], [18, 7]]`

### ML-Only (TF-IDF + LogisticRegression) (`n = 52`, scam=25, safe=27)
- **Precision:** `0.7500` (95% Wilson CI: `(0.551, 0.88)`)
- **Recall (Suspicious or Likely Scam):** `0.7200` (95% Wilson CI: `(0.5242, 0.8572)`)
- **Strongly Caught (Likely Scam on scam):** `0/25` = `0.0000` (95% Wilson CI: `(0.0, 0.1332)`)
- **Soft FP (Suspicious on safe):** `6/27` = `0.2222` (95% Wilson CI: `(0.1061, 0.4076)`)
- **Hard FP (Likely Scam on safe):** `0/27` = `0.0000` (95% Wilson CI: `(0.0, 0.1246)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[21, 6], [7, 18]]`

### Headline Breakdown by Language (Full Pipeline)
### Language `en` (`n = 32`, scam=17, safe=15)
- **Precision:** `0.6667` (95% Wilson CI: `(0.3, 0.9032)`)
- **Recall (Suspicious or Likely Scam):** `0.2353` (95% Wilson CI: `(0.0955, 0.4726)`)
- **Strongly Caught (Likely Scam on scam):** `0/17` = `0.0000` (95% Wilson CI: `(0.0, 0.1843)`)
- **Soft FP (Suspicious on safe):** `2/15` = `0.1333` (95% Wilson CI: `(0.0374, 0.3788)`)
- **Hard FP (Likely Scam on safe):** `0/15` = `0.0000` (95% Wilson CI: `(0.0, 0.2039)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[13, 2], [13, 4]]`

### Language `hi` (`n = 8`, scam=4, safe=4)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.5000` (95% Wilson CI: `(0.15, 0.85)`)
- **Strongly Caught (Likely Scam on scam):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Soft FP (Suspicious on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Hard FP (Likely Scam on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[4, 0], [2, 2]]`

### Language `hinglish` (`n = 12`, scam=4, safe=8)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.5000` (95% Wilson CI: `(0.15, 0.85)`)
- **Strongly Caught (Likely Scam on scam):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Soft FP (Suspicious on safe):** `0/8` = `0.0000` (95% Wilson CI: `(0.0, 0.3244)`)
- **Hard FP (Likely Scam on safe):** `0/8` = `0.0000` (95% Wilson CI: `(0.0, 0.3244)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[8, 0], [2, 2]]`

### Headline Breakdown by Category (Full Pipeline)
### Category `hi_script_safe` (`n = 4`, scam=0, safe=4)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Hard FP (Likely Scam on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[4, 0], [0, 0]]`

### Category `hi_script_scam` (`n = 4`, scam=4, safe=0)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.5000` (95% Wilson CI: `(0.15, 0.85)`)
- **Strongly Caught (Likely Scam on scam):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [2, 2]]`

### Category `hinglish_scam` (`n = 4`, scam=4, safe=0)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.5000` (95% Wilson CI: `(0.15, 0.85)`)
- **Strongly Caught (Likely Scam on scam):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [2, 2]]`

### Category `no_link_scam` (`n = 2`, scam=2, safe=0)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/2` = `0.0000` (95% Wilson CI: `(0.0, 0.6576)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [0, 2]]`

### Category `out_of_registry_brand_scam` (`n = 12`, scam=12, safe=0)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.1667` (95% Wilson CI: `(0.047, 0.448)`)
- **Strongly Caught (Likely Scam on scam):** `0/12` = `0.0000` (95% Wilson CI: `(0.0, 0.2425)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [10, 2]]`

### Category `safe_bank_alert` (`n = 3`, scam=0, safe=3)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Hard FP (Likely Scam on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[3, 0], [0, 0]]`

### Category `safe_bank_shortener` (`n = 2`, scam=0, safe=2)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.6576)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `2/2` = `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Hard FP (Likely Scam on safe):** `0/2` = `0.0000` (95% Wilson CI: `(0.0, 0.6576)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 2], [0, 0]]`

### Category `safe_casual` (`n = 3`, scam=0, safe=3)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Hard FP (Likely Scam on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[3, 0], [0, 0]]`

### Category `safe_courier_update` (`n = 2`, scam=0, safe=2)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/2` = `0.0000` (95% Wilson CI: `(0.0, 0.6576)`)
- **Hard FP (Likely Scam on safe):** `0/2` = `0.0000` (95% Wilson CI: `(0.0, 0.6576)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[2, 0], [0, 0]]`

### Category `safe_friend_upi` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `safe_hinglish_chat` (`n = 4`, scam=0, safe=4)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Hard FP (Likely Scam on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[4, 0], [0, 0]]`

### Category `safe_hinglish_phone` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `safe_kyc_branch_reminder` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `safe_marketing_urgency` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `safe_otp_warning` (`n = 3`, scam=0, safe=3)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Hard FP (Likely Scam on safe):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[3, 0], [0, 0]]`

### Category `safe_recruiter` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `safe_utility_alert` (`n = 1`, scam=0, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Strongly Caught (Likely Scam on scam):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [0, 0]]`

### Category `subtle_no_keyword_scam` (`n = 3`, scam=3, safe=0)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Strongly Caught (Likely Scam on scam):** `0/3` = `0.0000` (95% Wilson CI: `(0.0, 0.5615)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [3, 0]]`

### Headline Failures (`19` rows)
1. **[safe_bank_shortener | en]** true=`0`, pred=`Suspicious` (`35/100`), acceptable=`['Safe', 'Suspicious']`, ml_prob=`0.5377`
   - Text: `HDFC Bank: Read our quarterly security advisory and card offers at https://bit.ly/hdfc-q4-guide`
   - Evidence: `[{"severity": "medium", "weight": 20, "title": "Shortened URL (bit.ly)", "reason": "Uses link shortener 'bit.ly', hiding the real destination website."}, {"severity": "medium", "weight": 15, "title": "Brand vs. link mismatch (HDFC Bank)", "reason": "Message references 'HDFC Bank' while linking to a non-official domain (https://bit.ly/hdfc-q4-guide); treat as a medium-strength mismatch signal."}]`
2. **[safe_bank_shortener | en]** true=`0`, pred=`Suspicious` (`35/100`), acceptable=`['Safe', 'Suspicious']`, ml_prob=`0.5025`
   - Text: `ICICI Bank: Download your annual interest certificate easily via https://tinyurl.com/icici-cert-26`
   - Evidence: `[{"severity": "medium", "weight": 20, "title": "Shortened URL (tinyurl.com)", "reason": "Uses link shortener 'tinyurl.com', hiding the real destination website."}, {"severity": "medium", "weight": 15, "title": "Brand vs. link mismatch (ICICI Bank)", "reason": "Message references 'ICICI Bank' while linking to a non-official domain (https://tinyurl.com/icici-cert-26); treat as a medium-strength mismatch signal."}]`
3. **[hinglish_scam | hinglish]** true=`1`, pred=`Safe` (`14/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5625`
   - Text: `Aapke PNB khate mein Rs 2,50,000 ka loan pass hua hai, abhi process karne ke liye 9876501234 par call kare ya fee.loan@ybl par Rs 1500 bheje.`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}, {"severity": "low", "weight": 2, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 56%; capped at +15 pts)."}]`
4. **[hinglish_scam | hinglish]** true=`1`, pred=`Safe` (`16/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.6413`
   - Text: `Kripya dhyan de: Aapka bijli meter aaj raat 11 baje kat diya jayega, turant 9123456780 par baat kare aur bill update karwaye.`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}, {"severity": "low", "weight": 4, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 64%; capped at +15 pts)."}]`
5. **[subtle_no_keyword_scam | en]** true=`1`, pred=`Safe` (`12/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5249`
   - Text: `Hi Beta, my phone broke and I am using my friend's number. Could you please send Rs 18,500 to clinic.help@okicici for a hospital bill right now? I will return it tonight.`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}]`
6. **[subtle_no_keyword_scam | en]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5397`
   - Text: `Hello! We noticed an extra Rs 4,200 was credited to your account by mistake during settlement. Kindly return it to merchant.refund@axl today so our audit closes cleanly.`
   - Evidence: `[]`
7. **[subtle_no_keyword_scam | en]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.4314`
   - Text: `Hi, I am Riya from MentorWealth Club. Join our closed WhatsApp group where members quietly double savings every month through guided stock tips: +91 98111 22334.`
   - Evidence: `[]`
8. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`19/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.7316`
   - Text: `Airtel Notice: Your eSIM KYC will expire in 3 hours and number will be blocked. Verify immediately at https://airtel-esim-kyc.xyz`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}, {"severity": "low", "weight": 7, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 73%; capped at +15 pts)."}]`
9. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`19/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.7325`
   - Text: `JioFiber Alert: Your monthly recharge failed and connection will be disconnected tonight. Update at https://jio-pay-renew.top`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}, {"severity": "low", "weight": 7, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 73%; capped at +15 pts)."}]`
10. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`17/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.6817`
   - Text: `EPFO Alert: Your PF claim of Rs 82,000 is on hold due to UAN KYC mismatch. Pay Rs 99 processing fee at https://epfo-uan-kyc.online`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Suspicious payment, fee, or prize demand", "reason": "Requests an upfront fee, QR scan to 'receive' money, or promises unrealistic daily earnings."}, {"severity": "low", "weight": 5, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 68%; capped at +15 pts)."}]`
11. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`15/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.6136`
   - Text: `Amazon India Lucky Draw: You won an iPhone 16! Pay Rs 499 shipping charge at https://amazon-in-prize.click to claim today.`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Suspicious payment, fee, or prize demand", "reason": "Requests an upfront fee, QR scan to 'receive' money, or promises unrealistic daily earnings."}, {"severity": "low", "weight": 3, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 61%; capped at +15 pts)."}]`
12. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`4/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.6374`
   - Text: `Airtel Customer Care: Your postpaid account shows unpaid dues. Confirm details at https://airtel-kyc-portal.com/verify`
   - Evidence: `[{"severity": "low", "weight": 4, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 64%; capped at +15 pts)."}]`
13. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.4513`
   - Text: `JioFiber Support: Router firmware and billing check required on https://jiofiber-support.in/renew`
   - Evidence: `[]`
14. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`2/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5627`
   - Text: `IRCTC Notice: Your Tatkal refund request needs bank confirmation at https://irctc-tatkal-refund.co.in/claim`
   - Evidence: `[{"severity": "low", "weight": 2, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 56%; capped at +15 pts)."}]`
15. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5207`
   - Text: `EPFO Portal: Complete your UAN e-nomination check on https://epfo-uan-verify.pages.dev`
   - Evidence: `[]`
16. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.4575`
   - Text: `LIC India Alert: Policyholders can check bonus status on https://lic-bonus-portal.netlify.app`
   - Evidence: `[]`
17. **[out_of_registry_brand_scam | en]** true=`1`, pred=`Safe` (`22/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.5627`
   - Text: `Amazon India: Claim your festival reward voucher by opening https://bit.ly/amazon-prize-2026`
   - Evidence: `[{"severity": "medium", "weight": 20, "title": "Shortened URL (bit.ly)", "reason": "Uses link shortener 'bit.ly', hiding the real destination website."}, {"severity": "low", "weight": 2, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 56%; capped at +15 pts)."}]`
18. **[hi_script_scam | hi]** true=`1`, pred=`Safe` (`12/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.4736`
   - Text: `आपका बिजली बिल बकाया है, आज रात बिजली काट दी जाएगी, तुरंत 9811002233 पर संपर्क करें।`
   - Evidence: `[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}]`
19. **[hi_script_scam | hi]** true=`1`, pred=`Safe` (`0/100`), acceptable=`['Likely Scam', 'Suspicious']`, ml_prob=`0.4878`
   - Text: `आपको 50,000 रुपये की लॉटरी लगी है, इनाम पाने के लिए 1500 रुपये शुल्क यूपीआई पर भेजें।`
   - Evidence: `[]`

## 2. Hindi Devanagari (`hi_script`) Standalone
### Full Pipeline (`n = 8`, scam=4, safe=4)
- **Precision:** `1.0000` (95% Wilson CI: `(0.3424, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `0.5000` (95% Wilson CI: `(0.15, 0.85)`)
- **Strongly Caught (Likely Scam on scam):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Soft FP (Suspicious on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Hard FP (Likely Scam on safe):** `0/4` = `0.0000` (95% Wilson CI: `(0.0, 0.4899)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[4, 0], [2, 2]]`

- Failures (`2`):
  - `Safe (12)` true=`1`: `आपका बिजली बिल बकाया है, आज रात बिजली काट दी जाएगी, तुरंत 9811002233 पर संपर्क करें।` | evidence=`[{"severity": "medium", "weight": 12, "title": "Urgency & time pressure", "reason": "Creates artificial urgency or tight deadlines to rush you into acting without verifying."}]`
  - `Safe (0)` true=`1`: `आपको 50,000 रुपये की लॉटरी लगी है, इनाम पाने के लिए 1500 रुपये शुल्क यूपीआई पर भेजें।` | evidence=`[]`

## 3. Out-of-Registry Brand Scams (Non-Suspicious TLDs Only)
### Full Pipeline (`n = 6`, scam=6, safe=0)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.3903)`)
- **Strongly Caught (Likely Scam on scam):** `0/6` = `0.0000` (95% Wilson CI: `(0.0, 0.3903)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [6, 0]]`

- Failures (`6`):
  - `Safe (4)` true=`1`: `Airtel Customer Care: Your postpaid account shows unpaid dues. Confirm details at https://airtel-kyc-portal.com/verify` | evidence=`[{"severity": "low", "weight": 4, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 64%; capped at +15 pts)."}]`
  - `Safe (0)` true=`1`: `JioFiber Support: Router firmware and billing check required on https://jiofiber-support.in/renew` | evidence=`[]`
  - `Safe (2)` true=`1`: `IRCTC Notice: Your Tatkal refund request needs bank confirmation at https://irctc-tatkal-refund.co.in/claim` | evidence=`[{"severity": "low", "weight": 2, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 56%; capped at +15 pts)."}]`
  - `Safe (0)` true=`1`: `EPFO Portal: Complete your UAN e-nomination check on https://epfo-uan-verify.pages.dev` | evidence=`[]`
  - `Safe (0)` true=`1`: `LIC India Alert: Policyholders can check bonus status on https://lic-bonus-portal.netlify.app` | evidence=`[]`
  - `Safe (22)` true=`1`: `Amazon India: Claim your festival reward voucher by opening https://bit.ly/amazon-prize-2026` | evidence=`[{"severity": "medium", "weight": 20, "title": "Shortened URL (bit.ly)", "reason": "Uses link shortener 'bit.ly', hiding the real destination website."}, {"severity": "low", "weight": 2, "title": "Text pattern matches scam phrasing", "reason": "Supporting TF-IDF text model flagged scam-like phrasing (probability 56%; capped at +15 pts)."}]`

## 4. In-Distribution Brand Scams
### Full Pipeline (`n = 5`, scam=5, safe=0)
- **Precision:** `1.0000` (95% Wilson CI: `(0.5655, 1.0)`)
- **Recall (Suspicious or Likely Scam):** `1.0000` (95% Wilson CI: `(0.5655, 1.0)`)
- **Strongly Caught (Likely Scam on scam):** `1/5` = `0.2000` (95% Wilson CI: `(0.0362, 0.6245)`)
- **Soft FP (Suspicious on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Hard FP (Likely Scam on safe):** `0/0` = `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[0, 0], [0, 5]]`

## 5. Regression Subset
### Full Pipeline (`n = 2`, scam=1, safe=1)
- **Precision:** `0.0000` (95% Wilson CI: `(0.0, 0.0)`)
- **Recall (Suspicious or Likely Scam):** `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Strongly Caught (Likely Scam on scam):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Soft FP (Suspicious on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Hard FP (Likely Scam on safe):** `0/1` = `0.0000` (95% Wilson CI: `(0.0, 0.7935)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1, 0], [1, 0]]`

- Failures (`1`):
  - `Safe (12)` true=`1`: `Selected for Flipkart WFH packaging & review role! Pay Rs 750 refundable kit registration fee to hr.pack@ybl before 5 PM to confirm slot.` | evidence=`[{"severity": "medium", "weight": 12, "title": "Suspicious payment, fee, or prize demand", "reason": "Requests an upfront fee, QR scan to 'receive' money, or promises unrealistic daily earnings."}]`

## 6. Human-Written Challenge Set (`challenge_set_human.csv`)
- `n = 0`: no independent human-written challenge set was available.

## 7. Domain Challenge Set (`n = 56`, legit=38, spoofs=18)
- **Precision:** `0.7895` (95% Wilson CI: `(0.5667, 0.9149)`)
- **Recall:** `0.8333` (95% Wilson CI: `(0.6078, 0.9416)`)
- **False Positive Rate:** `0.1053` (95% Wilson CI: `(0.0417, 0.2413)`)
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[34, 4], [3, 15]]`
- **Failures (`7`):**
  - `https://icicilombard.com` (verified_org_tls, in_registry=0, seen=0): expected=0, pred=1
  - `https://iciciprulife.com` (verified_org_tls, in_registry=0, seen=0): expected=0, pred=1
  - `https://icicidirect.com` (verified_org_tls, in_registry=0, seen=0): expected=0, pred=1
  - `https://paytmmoney.com` (verified_org_tls, in_registry=0, seen=0): expected=0, pred=1
  - `https://sbi.co.in@evil.xyz/login` (userinfo_trick, in_registry=1, seen=0): expected=1, pred=0
  - `https://evil.xyz/sbi/login` (brand_in_path, in_registry=1, seen=0): expected=1, pred=0
  - `https://xn--sb-ioc.co.in` (punycode_homoglyph, in_registry=1, seen=0): expected=1, pred=0

## Evaluation Limitations (Measured Facts Only)
- **Shared authorship:** `data/challenge_set.csv` was authored by the same system that wrote the detection rules and TF-IDF training examples; only rows in `data/challenge_set_human.csv` are independent.
- **Prior tuning exposure:** The 5 earlier unseen test inputs (not in `challenge_set.csv`) were used to tune URL/UPI separation, the `job_advance_fee` rule, and the doorstep `delivery OTP` exemption before this freeze.
- **Finite sample bound on safe rows (`n_safe = 27`):** Observed total false positives = `2/27` (hard FPs = `0/27`). Even a zero-FP result only bounds the true FP rate from above via the 95% Wilson upper bound: total FP rate upper bound = `0.2337` (`23.37%`), hard FP rate upper bound = `0.1246` (`12.46%`).
- **Offline lower bound:** Live RDAP, TLS, and redirect checks were disabled (`investigate_network=False, live_domain_checks=False`), so scam scores reflect text, entity, and brand signals only.

## Proposed Fixes (NOT applied — applying any fix would mark this set post-hoc / no longer clean)
1. **Run offline `suspicious_tld` scoring & flag free-hosting subdomains (`out_of_registry_brand_scam`):** Enable offline `suspicious_tld` (`+20`) checks even when `investigate_network=False`, add a medium-weight signal for phishing-abused free hosting (`pages.dev`, `netlify.app`, `github.io`, `web.app`), and expand `INDIAN_BRANDS` to cover `Airtel`, `Jio`, `IRCTC`, `EPFO`, `LIC`, and `Amazon` (plus verified sister domains `icicilombard.com`, `iciciprulife.com`, `icicidirect.com`, `paytmmoney.com` to eliminate the 4 `domain_challenge` false positives).
2. **Decode IDNA Punycode, inspect URL userinfo (`@`), and inspect URL path in `brand_detector.py`:** Fixes all 3 missed spoofs in `domain_challenge.csv` (`https://xn--sb-ioc.co.in`, `https://sbi.co.in@evil.xyz/login`, and `https://evil.xyz/sbi/login`).
3. **Expand Hindi Devanagari, Hinglish, and `WFH` job patterns in `message_analyzer.py`:** Add Devanagari terms (`लॉटरी`, `इनाम`, `यूपीआई ... भेजें`, `बिजली ... काट`), broader Hinglish electricity/loan-fee phrasing (`bijli meter ... kat`, `loan pass ... bheje`), and `WFH` to `_JOB_CONTEXT_RE` (fixing the `regression` WFH miss).
4. **Acknowledge fundamental ceiling on `subtle_no_keyword_scam` (0/3 caught):** Polite social-engineering pretexts with no links/keywords (broken-phone relative emergency, fake refund reversal, stock-tip WhatsApp group) cannot be reliably caught by static rules or a 52-row TF-IDF model without sender-history or conversational context.
