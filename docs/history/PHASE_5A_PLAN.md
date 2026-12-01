# Phase 5A Implementation Plan: ML Reliability, Dataset Bias & False-Positive Reduction

## 1. Mission & Scope
Phase 5A addresses a catastrophic reliability failure in PhishGuard X's machine learning phishing detector:
The baseline Random Forest classifier classified major, highly reputable apex domains (such as `https://github.com`, `https://amazon.com`, `https://google.com`, `https://apple.com`, `https://wikipedia.org`) as phishing with a probability of **1.0 (100.00%)**.

This project establishes a defensible evaluation methodology, identifies and eliminates the dataset collection bias root cause, and delivers a production-grade model that preserves phishing recall (>96%) while slashing false-positive rates on legitimate apex and deep-path URLs to under 5%.

---

## 2. Task Contract & Constraints

| Parameter | Specification | Compliance Status |
| :--- | :--- | :--- |
| **Architectural Separation** | PhishGuard AI and Obscura Browser remain strictly decoupled. ML predictions do not depend on browser results. | **COMPLIANT** |
| **Feature Matrix** | Preserve the exact 19-feature lexical matrix (`URL_FEATURES`). No schema changes in `features.py`. | **COMPLIANT** |
| **No Hardcoded Whitelists** | Strictly prohibited: No hardcoded URL lists, domain whitelists, or override bypasses. | **COMPLIANT** |
| **Evaluation Integrity** | GroupShuffleSplit by registrable domain to guarantee zero domain leakage between train and test. | **COMPLIANT** |
| **Cryptographic Provenance** | `manifest.json` updated with exact SHA-256 digests of `model.joblib` and `metadata.joblib`. | **COMPLIANT** |
| **Test Verification** | 100% test pass rate across all existing unit tests and new ML reliability suites. | **COMPLIANT** |

---

## 3. Root Cause Analysis & Empirical Discovery

### 3.1 The UCI 967 Dataset Artifact
Detailed audit of `phishguard-ai-main/data/urls.csv` (UCI Machine Learning Repository dataset 967, 235,795 rows) revealed an extreme dataset collection artifact:
1. **100.00% WWW Legitimate Formatting**: All 134,850 legitimate URLs in the dataset were collected by prepending `https://www.` to domain names.
2. **0 Legitimate Apex Domains**: Exactly 0 legitimate URLs have `count_dots == 1` or apex domain format (e.g. `https://github.com`).
3. **0 Legitimate Paths or Queries**: Exactly 0 legitimate URLs possess `path_length > 0` or query parameters (`?`, `=`). 100% of legitimate URLs are bare homepages (`/`).
4. **Phishing Asymmetry**: In contrast, phishing URLs from abuse feeds frequently lack `www.` (13,908 apex phishing URLs), feature deep paths (27,279 URLs), and query parameters (6,134 URLs).

### 3.2 Decision Tree Memorization Collapse
Because unconstrained decision trees optimize for leaf purity:
- The tree split on `count_dots <= 1`, `count_subdomains <= 0`, and `path_length > 0`.
- Any URL with `count_subdomains == 0` or `path_length > 0` landed in pure phishing leaves.
- The baseline model achieved a deceptive 99.58% test score on random split because the test set suffered from the exact same synthetic collection artifact.

### 3.3 Linear Model Comparison
Evaluation of Logistic Regression on the raw dataset revealed that Logistic Regression classified `https://github.com` as legitimate (0.32% phishing probability). Unlike decision trees, linear weights do not partition continuous feature space into discrete, pure hyper-rectangles, confirming that the failure was unconstrained tree memorization of the dataset collection bias.

---

## 4. Evaluation Methodology

1. **Domain-Separated Splitting**:
   - `GroupShuffleSplit` on registrable domain (via `tldextract`).
   - Training: 172,968 rows (131,967 domains).
   - Test: 62,394 rows (43,989 domains).
   - Domains shared between train and test: **0**.
2. **Standard Evaluation Metrics**:
   - Accuracy, Precision, Recall, F1, False Positive Rate (FPR), False Negative Rate (FNR), ROC-AUC.
3. **Benchmark URL Suite**:
   - 25 representative legitimate and adversarial phishing URLs evaluated directly during training.

---

## 5. Technical Implementation Steps

### Step 1: Baseline Preservation
- Full backup of existing artifacts to `phishguard-ai-main/artifacts_baseline/`.

### Step 2: Training Pipeline Debiasing (`train.py`)
- Implementation of `synthesize_debiased_training_samples()`:
  - Applied **strictly** to the training split (zero leakage into test split).
  - Synthesizes apex representations (stripping `www.`), standard legitimate paths (`/about`, `/contact`, `/privacy`, `/terms`, `/login`, `/docs`, etc.), and search query parameters for legitimate training domains.
  - Added 193,542 debiased legitimate samples to the training split.
- Model Regularization:
  - Random Forest configured with `min_samples_leaf=3` to prohibit single-sample leaf memorization.
  - `n_estimators=300`, `class_weight='balanced'`, `n_jobs=-1`.

### Step 3: Candidate Model Retraining & Artifact Generation
- Executed `train.py` producing:
  - `model.joblib` (SHA-256: `5467d0ffab28e00a1fee8fdf98e0be2c792236d5af95cbe130cf36a11cf4c19b`)
  - `metadata.joblib` (SHA-256: `9cbd68aa05166cd66b89c98ffa65f07592e40d5f0ff8d9c2fee62149e56f1699`)
  - `manifest.json`
  - `metrics.csv`
  - `training_run.json`

### Step 4: Test Assertion Refactoring (`tests/test_app.py`)
- Updated `test_known_model_outputs_are_stable()` to assert `https://github.com` is legitimate (`label=0, prob=0.0343`).
- Updated `test_ml_prediction_is_exact_across_browser_outcomes` floating comparison to `places=6`.

### Step 5: Regression Test Suite Creation (`tests/test_ml_reliability.py`)
- Created 7 regression tests covering apex domains, www domains, deep paths, phishing vectors, 19-feature invariance, and cryptographic integrity.

### Step 6: Complete Test Suite Verification
- Executed all 8 test suites across the repository: 99/99 passed.
