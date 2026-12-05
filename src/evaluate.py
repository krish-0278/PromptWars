"""Frozen offline evaluation & report generator for ScamShield (Step 10).

Group Definitions (frozen BEFORE running evaluation):
- headline: All rows in data/challenge_set.csv EXCEPT category == 'regression'
  and category == 'in_distribution_brand'. (Includes hi_script_safe and hi_script_scam.)
- regression: Rows in data/challenge_set.csv with category == 'regression'.
- in_distribution_brand: Rows in data/challenge_set.csv with category == 'in_distribution_brand'.
- hi_script: Rows in data/challenge_set.csv whose category starts with 'hi_script'
  (reported both inside headline AND in its own standalone section).
- out_of_registry_non_suspicious_tld: Rows in category == 'out_of_registry_brand_scam'
  whose extracted URLs do NOT use a TLD in SUSPICIOUS_TLDS.
- human_written: All rows in data/challenge_set_human.csv, reported separately.
- domain_challenge: All rows in data/domain_challenge.csv ('flagged' = brand impersonation evidence item raised).

Evaluation strictly disables network and cache lookups (investigate_network=False,
live_domain_checks=False), so scam scores represent a conservative offline lower bound.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import tldextract

from src.brand_detector import detect_brand_impersonation
from src.domain_investigator import SUSPICIOUS_TLDS
from src.extractor import extract_entities
from src.message_analyzer import analyze_message_rules, predict_message_ml
from src.risk_engine import SCORE_THRESHOLDS, score_risk

_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

CHALLENGE_SET_PATH = Path("data/challenge_set.csv")
CHALLENGE_HUMAN_PATH = Path("data/challenge_set_human.csv")
DOMAIN_CHALLENGE_PATH = Path("data/domain_challenge.csv")
DOMAIN_CACHE_PATH = Path("cache/domain_cache.json")
MODEL_PATH = Path("models/message_classifier.joblib")
REPORT_PATH = Path("reports/step10_eval.md")


def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_git_commit_hash() -> str:
    """Read the current git commit hash at evaluation runtime."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except Exception as exc:
        raise RuntimeError(f"Cannot read git commit hash at runtime: {exc}") from exc
    if not out:
        raise RuntimeError("Git commit hash is empty.")
    return out


def assert_git_clean() -> None:
    """Refuse to run evaluation if git status shows any uncommitted or untracked changes."""
    try:
        status_out = subprocess.check_output(
            ["git", "status", "--porcelain"],
            stderr=subprocess.STDOUT,
            text=True,
        )
    except Exception as exc:
        raise RuntimeError(f"Failed to check git status before evaluation: {exc}") from exc

    dirty_lines = [line for line in status_out.splitlines() if line.strip()]
    if dirty_lines:
        preview = "; ".join(dirty_lines[:5])
        raise RuntimeError(
            f"Refusing to run frozen evaluation with uncommitted git changes ({len(dirty_lines)} item(s)): {preview}"
        )


def build_freeze_record() -> dict[str, Any]:
    return {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": get_git_commit_hash(),
        "sha256": {
            str(CHALLENGE_SET_PATH): sha256_file(CHALLENGE_SET_PATH),
            str(CHALLENGE_HUMAN_PATH): sha256_file(CHALLENGE_HUMAN_PATH),
            str(DOMAIN_CHALLENGE_PATH): sha256_file(DOMAIN_CHALLENGE_PATH),
            str(MODEL_PATH): sha256_file(MODEL_PATH),
        },
    }


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute 95% Wilson score confidence interval for a binomial proportion."""
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def assert_no_cache_overlap(challenge_df: pd.DataFrame, domain_df: pd.DataFrame) -> None:
    """Assert that no challenge domain matches any key in cache/domain_cache.json."""
    if not DOMAIN_CACHE_PATH.exists():
        return
    cache_data = json.loads(DOMAIN_CACHE_PATH.read_text(encoding="utf-8"))
    cache_urls = {k.lower() for k in cache_data.keys()}
    cache_domains = {
        str(v.get("domain", "")).lower()
        for v in cache_data.values()
        if isinstance(v, dict) and v.get("domain")
    }

    for text in challenge_df["text"].astype(str):
        ents = extract_entities(text)
        for u in ents.urls:
            assert u["url"].lower() not in cache_urls, f"Challenge URL overlaps cache: {u['url']}"
            assert u["domain"].lower() not in cache_domains, f"Challenge domain overlaps cache: {u['domain']}"

    for raw_dom in domain_df["domain"].astype(str):
        ents = extract_entities(raw_dom)
        for u in ents.urls:
            assert u["url"].lower() not in cache_urls, f"Domain challenge URL overlaps cache: {u['url']}"
            assert u["domain"].lower() not in cache_domains, f"Domain challenge domain overlaps cache: {u['domain']}"


def _compute_binary_metrics(y_true: list[int], y_pred_labels: list[str]) -> dict[str, Any]:
    """Compute precision, recall, confusion matrix, rates, and 95% Wilson CIs."""
    n = len(y_true)
    tp = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 1 and yp in {"Suspicious", "Likely Scam"})
    fn = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 1 and yp == "Safe")
    tn = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 0 and yp == "Safe")
    soft_fp = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 0 and yp == "Suspicious")
    hard_fp = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 0 and yp == "Likely Scam")
    fp = soft_fp + hard_fp
    strongly_caught = sum(1 for yt, yp in zip(y_true, y_pred_labels) if yt == 1 and yp == "Likely Scam")

    n_scam = tp + fn
    n_safe = tn + fp
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / n_scam, 4) if n_scam else 0.0
    hard_fp_rate = round(hard_fp / n_safe, 4) if n_safe else 0.0
    soft_fp_rate = round(soft_fp / n_safe, 4) if n_safe else 0.0
    strongly_caught_rate = round(strongly_caught / n_scam, 4) if n_scam else 0.0

    return {
        "n": n,
        "n_scam": n_scam,
        "n_safe": n_safe,
        "confusion_matrix_TN_FP_FN_TP": [[tn, fp], [fn, tp]],
        "soft_fp": soft_fp,
        "hard_fp": hard_fp,
        "strongly_caught": strongly_caught,
        "precision": precision,
        "precision_ci95": wilson_interval(tp, tp + fp),
        "recall": recall,
        "recall_ci95": wilson_interval(tp, n_scam),
        "hard_fp_rate": hard_fp_rate,
        "hard_fp_ci95": wilson_interval(hard_fp, n_safe),
        "soft_fp_rate": soft_fp_rate,
        "soft_fp_ci95": wilson_interval(soft_fp, n_safe),
        "strongly_caught_rate": strongly_caught_rate,
        "strongly_caught_ci95": wilson_interval(strongly_caught, n_scam),
    }


def _evaluate_dataframe(df: pd.DataFrame) -> dict[str, Any]:
    if len(df) == 0:
        return {"n": 0}

    rows_eval: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        text = str(row["text"])
        label = int(row["label"])
        acceptable = {x.strip() for x in str(row.get("acceptable_labels", "")).split("|") if x.strip()}

        rules = analyze_message_rules(text)
        if rules["rule_score"] >= SCORE_THRESHOLDS["likely_scam_min"]:
            rules_label = "Likely Scam"
        elif rules["rule_score"] >= SCORE_THRESHOLDS["suspicious_min"]:
            rules_label = "Suspicious"
        else:
            rules_label = "Safe"

        ml = predict_message_ml(text, model_path=MODEL_PATH)
        ml_prob = float(ml["scam_probability"]) if ml.get("available") else 0.0
        ml_label = "Likely Scam" if ml_prob >= 0.8 else ("Suspicious" if ml_prob >= 0.5 else "Safe")

        full = score_risk(text, investigate_network=False, live_domain_checks=False, model_path=MODEL_PATH)

        rows_eval.append(
            {
                "text": text,
                "label": label,
                "category": str(row["category"]),
                "language": str(row["language"]),
                "acceptable_labels": acceptable,
                "rules_label": rules_label,
                "ml_prob": ml_prob,
                "ml_label": ml_label,
                "full_label": full["label"],
                "full_score": full["score"],
                "full_evidence": full["evidence"],
            }
        )

    y_true = [r["label"] for r in rows_eval]
    res = {
        "n": len(rows_eval),
        "rules_only": _compute_binary_metrics(y_true, [r["rules_label"] for r in rows_eval]),
        "ml_only": _compute_binary_metrics(y_true, [r["ml_label"] for r in rows_eval]),
        "full_pipeline": _compute_binary_metrics(y_true, [r["full_label"] for r in rows_eval]),
        "by_language": {},
        "by_category": {},
        "failures": [],
    }

    for lang in sorted({r["language"] for r in rows_eval}):
        sub = [r for r in rows_eval if r["language"] == lang]
        res["by_language"][lang] = _compute_binary_metrics([r["label"] for r in sub], [r["full_label"] for r in sub])

    for cat in sorted({r["category"] for r in rows_eval}):
        sub = [r for r in rows_eval if r["category"] == cat]
        res["by_category"][cat] = _compute_binary_metrics([r["label"] for r in sub], [r["full_label"] for r in sub])

    for r in rows_eval:
        binary_mismatch = (r["label"] == 1 and r["full_label"] == "Safe") or (
            r["label"] == 0 and r["full_label"] != "Safe"
        )
        outside_acceptable = bool(r["acceptable_labels"]) and r["full_label"] not in r["acceptable_labels"]
        if binary_mismatch or outside_acceptable:
            res["failures"].append(
                {
                    "text": r["text"],
                    "true_label": r["label"],
                    "category": r["category"],
                    "language": r["language"],
                    "acceptable_labels": sorted(r["acceptable_labels"]),
                    "full_label": r["full_label"],
                    "full_score": r["full_score"],
                    "ml_prob": r["ml_prob"],
                    "evidence": [
                        {"severity": e["severity"], "weight": e["weight"], "title": e["title"], "reason": e["reason"]}
                        for e in r["full_evidence"]
                    ],
                }
            )
    return res


def _has_non_suspicious_tld_only(text: str) -> bool:
    ents = extract_entities(text)
    if not ents.urls:
        return False
    return all(u.get("tld", "").lower() not in SUSPICIOUS_TLDS for u in ents.urls)


def evaluate_domain_challenge(domain_df: pd.DataFrame) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    y_true: list[int] = []
    y_pred: list[int] = []

    for _, row in domain_df.iterrows():
        raw_input = str(row["domain"]).strip()
        expected = int(row["expected_flagged"])
        ents = extract_entities(raw_input)
        if ents.urls:
            url_info = ents.urls[0]
        else:
            ext = _TLD_EXTRACT(raw_input)
            url_info = {"url": raw_input, "domain": ext.top_domain_under_public_suffix.lower(), "tld": ext.suffix.lower()}

        brand_rep = detect_brand_impersonation([url_info], text="")
        flagged = int(brand_rep["has_url_impersonation"])
        y_true.append(expected)
        y_pred.append(flagged)
        if flagged != expected:
            failures.append(
                {
                    "input": raw_input,
                    "expected_flagged": expected,
                    "predicted_flagged": flagged,
                    "category": str(row["category"]),
                    "in_registry": int(row["in_registry"]),
                    "pattern_seen": int(row["pattern_seen_in_unit_tests"]),
                    "matches": brand_rep["url_results"][0].get("matches", []),
                }
            )

    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    n = len(y_true)
    n_pos = tp + fn
    n_neg = tn + fp
    return {
        "n": n,
        "n_spoofs": n_pos,
        "n_legit": n_neg,
        "confusion_matrix_TN_FP_FN_TP": [[tn, fp], [fn, tp]],
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
        "precision_ci95": wilson_interval(tp, tp + fp),
        "recall": round(tp / n_pos, 4) if n_pos else 0.0,
        "recall_ci95": wilson_interval(tp, n_pos),
        "fp_rate": round(fp / n_neg, 4) if n_neg else 0.0,
        "fp_ci95": wilson_interval(fp, n_neg),
        "failures": failures,
    }


def _format_metrics_block(title: str, m: dict[str, Any]) -> list[str]:
    if not m or m.get("n", 0) == 0:
        return [f"### {title}", "- `n = 0` (no rows)", ""]
    return [
        f"### {title} (`n = {m['n']}`, scam={m['n_scam']}, safe={m['n_safe']})",
        f"- **Precision:** `{m['precision']:.4f}` (95% Wilson CI: `{m['precision_ci95']}`)",
        f"- **Recall (Suspicious or Likely Scam):** `{m['recall']:.4f}` (95% Wilson CI: `{m['recall_ci95']}`)",
        f"- **Strongly Caught (Likely Scam on scam):** `{m['strongly_caught']}/{m['n_scam']}` = `{m['strongly_caught_rate']:.4f}` (95% Wilson CI: `{m['strongly_caught_ci95']}`)",
        f"- **Soft FP (Suspicious on safe):** `{m['soft_fp']}/{m['n_safe']}` = `{m['soft_fp_rate']:.4f}` (95% Wilson CI: `{m['soft_fp_ci95']}`)",
        f"- **Hard FP (Likely Scam on safe):** `{m['hard_fp']}/{m['n_safe']}` = `{m['hard_fp_rate']:.4f}` (95% Wilson CI: `{m['hard_fp_ci95']}`)",
        f"- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `{m['confusion_matrix_TN_FP_FN_TP']}`",
        "",
    ]


def write_markdown_report(
    output: dict[str, Any],
    report_path: Path = REPORT_PATH,
    is_posthoc: bool = False,
    posthoc_note: str = "",
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    fr = output["freeze_record"]
    status_line = (
        f"Post-hoc run — {posthoc_note}"
        if is_posthoc
        else "Clean frozen run (no post-hoc tuning applied)"
    )
    lines: list[str] = [
        "# ScamShield Step 10 Post-Hoc Evaluation Report" if is_posthoc else "# ScamShield Step 10 Frozen Evaluation Report",
        "",
        f"- **Mode:** {output['mode']}",
        f"- **Status:** {status_line}",
        f"- **Frozen at (UTC):** `{fr['frozen_at_utc']}`",
        f"- **Git commit:** `{fr['git_commit']}`",
        "",
        "## SHA-256 Freeze Record",
    ]
    for fpath, digest in fr["sha256"].items():
        lines.append(f"- `{fpath}`: `{digest}`")
    lines.append("")

    hl = output["headline"]
    lines.append(f"## 1. Headline Set (`n = {hl['n']}` — excludes `regression` & `in_distribution_brand`; includes `hi_script`)")
    lines.extend(_format_metrics_block("Full Pipeline (Offline)", hl["full_pipeline"]))
    lines.extend(_format_metrics_block("Rules-Only", hl["rules_only"]))
    lines.extend(_format_metrics_block("ML-Only (TF-IDF + LogisticRegression)", hl["ml_only"]))

    lines.append("### Headline Breakdown by Language (Full Pipeline)")
    for lang, m in hl["by_language"].items():
        lines.extend(_format_metrics_block(f"Language `{lang}`", m))

    lines.append("### Headline Breakdown by Category (Full Pipeline)")
    for cat, m in hl["by_category"].items():
        lines.extend(_format_metrics_block(f"Category `{cat}`", m))

    lines.append(f"### Headline Failures (`{len(hl['failures'])}` rows)")
    for idx, f in enumerate(hl["failures"], start=1):
        lines.append(f"{idx}. **[{f['category']} | {f['language']}]** true=`{f['true_label']}`, pred=`{f['full_label']}` (`{f['full_score']}/100`), acceptable=`{f['acceptable_labels']}`, ml_prob=`{f['ml_prob']:.4f}`")
        lines.append(f"   - Text: `{f['text']}`")
        lines.append(f"   - Evidence: `{json.dumps(f['evidence'], ensure_ascii=False)}`")
    lines.append("")

    for key, heading in [
        ("hi_script_standalone", "2. Hindi Devanagari (`hi_script`) Standalone"),
        ("out_of_registry_non_suspicious_tld", "3. Out-of-Registry Brand Scams (Non-Suspicious TLDs Only)"),
        ("in_distribution_brand_subset", "4. In-Distribution Brand Scams"),
        ("regression_subset", "5. Regression Subset"),
        ("human_written_subset", "6. Human-Written Challenge Set (`challenge_set_human.csv`)"),
    ]:
        sub = output.get(key)
        lines.append(f"## {heading}")
        if not sub or sub.get("n", 0) == 0:
            lines.append("- `n = 0` (no rows)")
            lines.append("")
        else:
            lines.extend(_format_metrics_block("Full Pipeline", sub["full_pipeline"]))
            if sub.get("failures"):
                lines.append(f"- Failures (`{len(sub['failures'])}`):")
                for f in sub["failures"]:
                    lines.append(f"  - `{f['full_label']} ({f['full_score']})` true=`{f['true_label']}`: `{f['text']}` | evidence=`{json.dumps(f['evidence'], ensure_ascii=False)}`")
                lines.append("")

    dc = output["domain_challenge"]
    lines.extend(
        [
            f"## 7. Domain Challenge Set (`n = {dc['n']}`, legit={dc['n_legit']}, spoofs={dc['n_spoofs']})",
            f"- **Precision:** `{dc['precision']:.4f}` (95% Wilson CI: `{dc['precision_ci95']}`)",
            f"- **Recall:** `{dc['recall']:.4f}` (95% Wilson CI: `{dc['recall_ci95']}`)",
            f"- **False Positive Rate:** `{dc['fp_rate']:.4f}` (95% Wilson CI: `{dc['fp_ci95']}`)",
            f"- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `{dc['confusion_matrix_TN_FP_FN_TP']}`",
            f"- **Failures (`{len(dc['failures'])}`):**",
        ]
    )
    for f in dc["failures"]:
        lines.append(f"  - `{f['input']}` ({f['category']}, in_registry={f['in_registry']}, seen={f['pattern_seen']}): expected={f['expected_flagged']}, pred={f['predicted_flagged']}")
    lines.append("")

    lines.append("## Evaluation Limitations (Measured Facts Only)")
    fp_full = hl["full_pipeline"]
    total_fp = fp_full["soft_fp"] + fp_full["hard_fp"]
    _, fp_upper_ci = wilson_interval(total_fp, fp_full["n_safe"])
    _, hard_fp_upper_ci = wilson_interval(fp_full["hard_fp"], fp_full["n_safe"])
    lines.extend(
        [
            "- **Shared authorship:** `data/challenge_set.csv` was authored by the same system that wrote the detection rules and TF-IDF training examples; only rows in `data/challenge_set_human.csv` are independent.",
            "- **Prior tuning exposure:** The 5 earlier unseen test inputs (not in `challenge_set.csv`) were used to tune URL/UPI separation, the `job_advance_fee` rule, and the doorstep `delivery OTP` exemption before this freeze.",
            f"- **Finite sample bound on safe rows (`n_safe = {fp_full['n_safe']}`):** Observed total false positives = `{total_fp}/{fp_full['n_safe']}` (hard FPs = `{fp_full['hard_fp']}/{fp_full['n_safe']}`). Even a zero-FP result only bounds the true FP rate from above via the 95% Wilson upper bound: total FP rate upper bound = `{fp_upper_ci:.4f}` (`{fp_upper_ci * 100:.2f}%`), hard FP rate upper bound = `{hard_fp_upper_ci:.4f}` (`{hard_fp_upper_ci * 100:.2f}%`).",
            "- **Offline lower bound:** Live RDAP, TLS, and redirect checks were disabled (`investigate_network=False, live_domain_checks=False`), so scam scores reflect text, entity, and brand signals only.",
            "",
            "## Proposed Fixes (NOT applied — applying any fix would mark this set post-hoc / no longer clean)",
            "*(To be filled after inspecting measured failures.)*",
            "",
        ]
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")


def run_frozen_evaluation(
    report_path: Path = REPORT_PATH,
    is_posthoc: bool = False,
    posthoc_note: str = "",
) -> dict[str, Any]:
    assert_git_clean()

    chal_df = pd.read_csv(CHALLENGE_SET_PATH)
    dom_df = pd.read_csv(DOMAIN_CHALLENGE_PATH, comment="#")
    human_df = pd.read_csv(CHALLENGE_HUMAN_PATH)

    assert_no_cache_overlap(chal_df, dom_df)

    headline_df = chal_df[~chal_df["category"].isin(["regression", "in_distribution_brand"])].reset_index(drop=True)
    regression_df = chal_df[chal_df["category"] == "regression"].reset_index(drop=True)
    in_dist_df = chal_df[chal_df["category"] == "in_distribution_brand"].reset_index(drop=True)
    hi_script_df = chal_df[chal_df["category"].astype(str).str.startswith("hi_script")].reset_index(drop=True)
    out_reg_clean_tld_df = chal_df[
        (chal_df["category"] == "out_of_registry_brand_scam")
        & (chal_df["text"].astype(str).apply(_has_non_suspicious_tld_only))
    ].reset_index(drop=True)

    output: dict[str, Any] = {
        "mode": "OFFLINE (investigate_network=False, live_domain_checks=False; scores are a conservative lower bound)",
        "freeze_record": build_freeze_record(),
        "headline": _evaluate_dataframe(headline_df),
        "hi_script_standalone": _evaluate_dataframe(hi_script_df),
        "out_of_registry_non_suspicious_tld": _evaluate_dataframe(out_reg_clean_tld_df),
        "in_distribution_brand_subset": _evaluate_dataframe(in_dist_df),
        "regression_subset": _evaluate_dataframe(regression_df),
        "human_written_subset": _evaluate_dataframe(human_df),
        "domain_challenge": evaluate_domain_challenge(dom_df),
    }
    write_markdown_report(output, report_path=report_path, is_posthoc=is_posthoc, posthoc_note=posthoc_note)
    return output


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=REPORT_PATH)
    parser.add_argument("--posthoc", action="store_true")
    parser.add_argument("--posthoc-note", default="")
    args = parser.parse_args()
    result = run_frozen_evaluation(report_path=args.report, is_posthoc=args.posthoc, posthoc_note=args.posthoc_note)
    print(json.dumps(result, indent=2, ensure_ascii=False))
