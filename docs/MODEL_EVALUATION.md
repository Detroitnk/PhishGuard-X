# PhishGuard X — Machine Learning Evaluation & Calibration

## 1. Overview
The PhishGuard X machine learning pipeline uses **19 lexical and structural URL features** (`features.py`) plus derived ratio transforms (`LexicalRatioFeaturizer`) to provide real-time probability screening. A Soft-Voting Ensemble pairing regularized `RandomForestClassifier` and `HistGradientBoostingClassifier` is wrapped with **Platt Sigmoid probability calibration** (`LogisticRegression` fitted strictly on a held-out domain-disjoint calibration partition).

---

## 2. Model Architecture & Training Methodology

### 2.1 Feature Pipeline (`19` Base Features)
- Lengths & character structure: `url_length`, `hostname_length`, `path_length`, `count_dots`, `count_hyphens`, `count_at`, `count_question`, `count_percent`, `count_equals`, `count_slash`, `count_digits`, `count_subdomains`
- Protocol & host traits: `has_https`, `has_ip` (including octal/hex/dword IPv4 canonicalization), `has_port`, `has_punycode`, `has_suspicious_word`, `has_shortener`, `has_double_slash_path`

### 2.2 Domain-Disjoint Splitting & Regularization
- Registrable domains (`tldextract`) are split via 3-way `GroupShuffleSplit` (`domain_overlap == 0` across Train `203,706`, Calib `50,927`, and Test `63,659` held-out domains in `artifacts/training_run.json`).
- Controlled apex/subdomain debiasing synthesizes benign variations strictly from Train domains (`calibrate` and `test` partitions remain strictly natural URLs).

### 2.3 Probability Calibration
Tree ensemble margins are mapped using **Platt Sigmoid calibration** trained on the `Calib` partition (`138,338` rows) to reduce Expected Calibration Error (**ECE `0.0397 -> 0.0316`**).

---

## 3. Held-Out Performance Metrics (`Ensemble RF+HGB (Platt Calibrated)`)

| Metric | Value (`63,659` unseen test domains) |
| :--- | :--- |
| **Accuracy** | `0.8844` (`88.4%`) |
| **Precision / Recall / F1** | `0.8170` / `0.7854` / `0.8009` |
| **ROC-AUC / PR-AUC** | `0.9270` / `0.8929` |
| **FPR / FNR** | `7.39%` / `21.46%` |
| **Brier Score / ECE** | `0.0877` / `0.0316` |

---

## 4. Safe Human-in-the-Loop Retraining, Promotion Gates & Rollback
Anonymous web feedback is stored in `data/feedback.jsonl` with `pending_validation` status and never modifies `artifacts/` or live scores directly. Verified operator workflow (`feedback_pipeline.py` + `train.py --feedback-csv`):
1. **Operator Review:** Review entries explicitly (`accepted_candidate`, `rejected`, `duplicate`, `reviewed`); `incomplete_scan` cannot enter training without explicit binary verification (`0`/`1`).
2. **Curated Export:** Validate URL syntax/features, cap examples per domain, quarantine conflicts, and write CSV + SHA-256 manifest (`data/curated_feedback.csv`).
3. **Domain-Leakage-Free Candidate Retraining:** `train.py --feedback-csv ... --register-candidate` excludes any curated feedback domain present in held-out `Calib` or `Test` splits, adds remaining samples strictly to `Train`, and stores outputs separately in `artifacts_versions/<version_id>/`.
4. **Evaluation Gates & Rollback:** `evaluate_promotion_gates()` blocks candidates with `domain_overlap != 0` or ROC-AUC / F1 / FPR / Brier / ECE regressions against the active baseline. Explicit promotion archives the prior `artifacts/` snapshot for deterministic rollback (`rollback_model_version`).

### 4.1 Verification Scope & Production Promotion Evidence Requirements
- **Production Model Preserved:** Verified baseline artifacts in `artifacts/` (`model.joblib`, `calibrator.joblib`, `metadata.joblib`, `manifest.json`) remain unmodified (`0.8844` Accuracy, `0.9270` ROC-AUC, `0.0316` ECE on `63,659` unseen held-out test domains).
- **Synthetic Candidate Verification Caveat:** Automated regression tests in `tests/test_hitl_and_duplicates.py` verified the curation, leakage-isolation, promotion gate, atomic swap, and rollback mechanics using **small synthetic feedback and synthetic corpus fixtures** under relaxed test thresholds (`PromotionThresholds(min_test_rows=...)`). No synthetic or unverified candidate has ever been promoted to production `artifacts/`.
- **Mandatory Evidence Before Future Production Promotion:** Before promoting any future candidate model in production:
  1. Verified curated dataset exported via `feedback_pipeline.py curate` with domain-cap and conflict quarantine checks.
  2. Full real-corpus offline retraining run (`train.py --feedback-csv data/curated_feedback.csv --register-candidate`) confirming `domain_overlap == 0` across Train/Calib/Test partitions.
  3. Held-out real test evaluation across at least `50,000` test rows (`PromotionThresholds` defaults) demonstrating no material regression in `ROC-AUC`, `F1`, `FPR`, `Brier Score`, or `ECE` relative to baseline.
  4. Manual post-calibration false-positive / false-negative review against real benign and phishing validation URLs.
  5. Explicit local operator approval recording the baseline backup snapshot inside `artifacts_versions/` for instant rollback.

---

## 5. Detailed Reports
- [Comprehensive ML Evaluation Report](model/ML_EVALUATION_REPORT.md)
- [Probability Calibration & Synthesis Report](model/ML_CALIBRATION_REPORT.md)
