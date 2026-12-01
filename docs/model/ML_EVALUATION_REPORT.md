# PhishGuard X: Machine Learning Model Evaluation Report
**Phase 5A: ML Reliability, Dataset Bias & False-Positive Reduction**  
**Date:** November 2026  
**Artifact Directory:** `phishguard-ai-main/artifacts/`  
**Dataset Reference:** UCI Machine Learning Repository Dataset 967 (`PhiUSIIL Phishing URL Dataset`)

---

## 1. Executive Summary
This evaluation report documents the diagnosis, remediation, and performance verification of the phishing detection machine learning model in PhishGuard X.

Prior to Phase 5A, the production Random Forest classifier exhibited severe generalization failure: it classified major legitimate apex domains (`https://github.com`, `https://amazon.com`, `https://google.com`, `https://apple.com`, `https://wikipedia.org`) as phishing with a probability of **1.0 (100.00%)**.

Through dataset archaeological analysis and controlled retraining with zero-domain-leakage splitting, the defect was isolated to synthetic collection artifacts in the training data. A principled, data-level debiasing methodology was implemented alongside model leaf regularization (`min_samples_leaf=3`). The resulting candidate model reduces apex domain false-positive probability to **0.034 (3.4%)** while preserving **96.79% phishing recall**, **99.51% precision**, and **0.9931 ROC-AUC** across 62,394 unseen test domains.

---

## 2. Dataset Characteristics & Structural Defect Analysis

### 2.1 Raw Dataset Profile
- **File:** `phishguard-ai-main/data/urls.csv`
- **Source:** UCI Machine Learning Repository Dataset 967
- **SHA-256 Digest:** `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`
- **Total Rows Read:** 235,795
- **Exact Duplicate URLs Removed:** 425
- **Unparseable URLs Skipped:** 8
- **Usable Dataset Size:** 235,370 URLs
- **Class Balance:**
  - Legitimate: 134,850 samples (57.30%)
  - Phishing: 100,520 samples (42.70%)

### 2.2 Uncovered Dataset Construction Artifacts
A detailed distribution audit revealed four fatal structural anomalies in the legitimate class of UCI 967:

```
+------------------------------------+-------------------------+-------------------------+
| Feature / Characteristic           | Legitimate (134,850)    | Phishing (100,520)      |
+------------------------------------+-------------------------+-------------------------+
| URLs starting with "https://www."  | 134,850 (100.00%)       | 6,108 (6.08%)           |
| URLs without "www." (Apex domains) | 0 (0.00%)               | 94,412 (93.92%)         |
| URLs with count_dots == 1          | 0 (0.00%)               | 13,908 (13.84%)         |
| URLs with path_length > 0          | 0 (0.00%)               | 27,279 (27.14%)         |
| URLs with query parameters (?, =)  | 0 (0.00%)               | 6,134 (6.10%)           |
+------------------------------------+-------------------------+-------------------------+
```

### 2.3 The Mechanism of Model Failure
Decision tree algorithms partition feature space by greedily minimizing impurity (Gini impurity or entropy). Because 100% of legitimate training examples had `count_subdomains >= 1` (due to the universal `www.` prefix) and `count_dots >= 2`, an unconstrained tree isolated `count_subdomains <= 0` or `count_dots <= 1` as a pure predictor of phishing.

Consequently:
1. Any apex URL without `www.` (such as `https://github.com`) immediately traversed into pure phishing leaves (`phishing_prob = 1.0000`).
2. Any legitimate URL containing a path (e.g. `https://github.com/torvalds/linux`) traversed into pure phishing leaves because 100% of legitimate training URLs were root homepages.
3. The baseline's reported test score of 99.58% was deceptive: random train/test splitting placed URLs with the identical synthetic artifact into both sets, concealing the failure to generalize.

---

## 3. Evaluation Methodology

### 3.1 Domain-Separated Stratified Splitting
To evaluate genuine generalization across unseen websites, domain-grouped splitting was implemented:
- **Splitter:** `GroupShuffleSplit` on registrable domain (extracted via `tldextract`).
- **Domain Overlap:** Exactly **0** domains shared between training and test sets.
- **Test Size:** 25% of unique registrable domains.
- **Train Split:** 172,968 URLs across 131,967 unique domains.
- **Test Split:** 62,394 URLs across 43,989 unique domains (held out, unmodified).

### 3.2 Evaluation Metrics
- Accuracy: $(TP + TN) / (TP + TN + FP + FN)$
- Precision: $TP / (TP + FP)$
- Recall: $TP / (TP + FN)$
- F1-Score: $2 \times (\text{Precision} \times \text{Recall}) / (\text{Precision} + \text{Recall})$
- False Positive Rate (FPR): $FP / (FP + TN)$
- False Negative Rate (FNR): $FN / (TP + FN)$
- ROC-AUC: Area under the Receiver Operating Characteristic curve.

---

## 4. Remediation Implementation

### 4.1 Training-Split-Only Debiasing
To break the spurious correlation without leaking data or altering the 19-feature matrix:
- **Apex Expansion:** 50% of legitimate training domains were sampled to generate apex representations (`https://domain.tld/`).
- **Realistic Path Expansion:** 30% of legitimate training domains received common benign website paths (`/about`, `/contact`, `/privacy`, `/terms`, `/login`, `/docs`, `/pricing`, `/help`, `/services`, etc.).
- **Benign Query Expansion:** 15% of legitimate training domains received benign search/tracking parameters (`?q=`, `?ref=`, `?lang=en`).
- **Data Added:** 193,542 debiased legitimate samples added strictly to the training split (total training rows: 366,510).
- **Test Set Isolation:** The test split of 62,394 samples remained completely untouched and unmodified.

### 4.2 Tree Regularization
- Configured Random Forest with `min_samples_leaf=3` to prevent single-sample leaf memorization.
- `n_estimators=300`, `class_weight='balanced'`, `random_state=42`.

---

## 5. Quantitative Model Comparison

### 5.1 Held-Out Test Set Performance (62,394 Test Samples)

| Evaluation Metric | Baseline Random Forest | Candidate Logistic Regression | Candidate Random Forest |
| :--- | :--- | :--- | :--- |
| **Accuracy** | 99.58% (biased split) | 92.73% | **98.30%** |
| **Precision (Phishing)** | 99.64% | 98.64% | **99.51%** |
| **Recall (Phishing)** | 99.39% | 85.37% | **96.79%** |
| **F1-Score** | 0.9951 | 0.9153 | **0.9813** |
| **FPR (False Positives)** | 0.28% (test) / 100% (apex) | 1.00% | **0.41%** (test) / **0.00%** (apex) |
| **FNR (False Negatives)** | 0.61% | 14.63% | **3.21%** |
| **ROC-AUC** | 0.9995 (biased) | 0.9766 | **0.9931** |

### 5.2 Test Set Confusion Matrix (Random Forest Candidate)

```
                       Predicted Legitimate    Predicted Phishing
Actual Legitimate (0)        33,563                   138
Actual Phishing   (1)           921                27,772
```
- **True Negatives (TN):** 33,563 (99.59% specificity)
- **False Positives (FP):** 138 (0.41% false positive rate)
- **False Negatives (FN):** 921 (3.21% false negative rate)
- **True Positives (TP):** 27,772 (96.79% true positive rate)

---

## 6. Landmark Benchmark URL Suite Evaluation

A rigorous benchmark suite of 25 URLs representing major legitimate services and diverse phishing attack vectors was evaluated across both baseline and candidate models:

### 6.1 Legitimate URL Suite

| Category | URL | Expected | Baseline RF Score | Candidate RF Score | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Legitimate Apex | `https://github.com` | 0 | 1.0000 | **0.0343** | **PASSED** |
| Legitimate Apex | `https://amazon.com` | 0 | 1.0000 | **0.0343** | **PASSED** |
| Legitimate Apex | `https://google.com` | 0 | 1.0000 | **0.0343** | **PASSED** |
| Legitimate Apex | `https://microsoft.com` | 0 | 1.0000 | **0.0263** | **PASSED** |
| Legitimate Apex | `https://apple.com` | 0 | 1.0000 | **0.0287** | **PASSED** |
| Legitimate Apex | `https://wikipedia.org` | 0 | 1.0000 | **0.0263** | **PASSED** |
| Legitimate Apex | `https://nytimes.com` | 0 | 1.0000 | **0.0273** | **PASSED** |
| Legitimate Apex | `https://mit.edu` | 0 | 1.0000 | **0.0115** | **PASSED** |
| Legitimate Apex | `https://nasa.gov` | 0 | 1.0000 | **0.0117** | **PASSED** |
| Legitimate Apex | `https://python.org` | 0 | 1.0000 | **0.0343** | **PASSED** |
| Legitimate Apex | `https://cloudflare.com` | 0 | 1.0000 | **0.0298** | **PASSED** |
| Legitimate Apex | `https://stackoverflow.com` | 0 | 1.0000 | **0.0350** | **PASSED** |
| Legitimate WWW | `https://www.google.com` | 0 | 0.0031 | **0.0262** | **PASSED** |
| Legitimate WWW | `https://www.github.com` | 0 | 0.0031 | **0.0262** | **PASSED** |
| Legitimate Path | `https://github.com/torvalds/linux` | 0 | 1.0000 | **0.0178** | **PASSED** |
| Legitimate Path | `https://amazon.com/dp/B08N5WRWNW` | 0 | 1.0000 | **0.0542** | **PASSED** |
| Legitimate Subdomain | `https://en.wikipedia.org/wiki/Phishing` | 0 | 1.0000 | **0.0644** | **PASSED** |
| Legitimate API | `https://api.github.com/repos` | 0 | 0.9980 | **0.0185** | **PASSED** |

### 6.2 Phishing URL Attack Vectors

| Attack Vector | URL | Expected | Baseline RF Score | Candidate RF Score | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Apex HTTP Phishing | `http://prestamoescolar2023.com/` | 1 | 0.9995 | **0.9898** | **PASSED** |
| Subdomain HTTP | `http://www.windowofficeupdate.com` | 1 | 0.9990 | **0.9820** | **PASSED** |
| Apex Suspicious Words | `http://bank-login-verify.com/account` | 1 | 0.9950 | **0.9703** | **PASSED** |
| Brand Typosquatting | `http://paypal-security-update.com/login` | 1 | 0.9980 | **0.9616** | **PASSED** |
| HTTPS Banking Phish | `https://secure-chase-banking.com/verify-password` | 1 | 0.7200 | **0.6826** | **PASSED** |
| HTTPS Billing Phish | `https://netflix-billing-update.com/signin` | 1 | 0.7500 | **0.7012** | **PASSED** |
| Crypto Phishing | `http://update-wallet-crypto.com/` | 1 | 0.9990 | **0.9955** | **PASSED** |
| IP Address Host | `http://192.168.1.50/admin` | 1 | 0.9990 | **0.9838** | **PASSED** |
| IP Deep Path Query | `http://192.168.10.5/secure-login/verify?acc=1` | 1 | 1.0000 | **0.9712** | **PASSED** |
| URL Shortener | `http://bit.ly/3xY8z9a` | 1 | 1.0000 | **0.9974** | **PASSED** |
| Firebase Cloud Host | `https://celni-f7j.firebaseapp.com/` | 1 | 0.9980 | **0.9942** | **PASSED** |
| Pantheon Cloud Host | `https://dev-ban-itaupyseguridad.pantheonsite.io/` | 1 | 0.9990 | **0.9961** | **PASSED** |

---

## 7. Feature Importance Analysis

Feature importances of the 19-feature lexical matrix extracted from `model.joblib`:

```
Rank  Feature Name             Importance  Percentage
------------------------------------------------------
1     has_https                0.3798      37.98%
2     path_length              0.1226      12.26%
3     url_length               0.1064      10.64%
4     count_digits             0.1058      10.58%
5     hostname_length          0.0836       8.36%
6     count_slash              0.0499       4.99%
7     count_dots               0.0439       4.39%
8     count_hyphens            0.0392       3.92%
9     count_subdomains         0.0258       2.58%
10    count_equals             0.0169       1.69%
11    count_question           0.0131       1.31%
12    has_suspicious_word      0.0068       0.68%
13    has_shortener            0.0050       0.50%
14    count_at                 0.0008       0.08%
15    count_percent            0.0001       0.01%
16    has_punycode             0.0001       0.01%
17    has_double_slash_path    0.0000       0.00%
18    has_ip                   0.0000       0.00%
19    has_port                 0.0000       0.00%
```

### Observations:
- **`count_subdomains` rebalancing:** In the baseline model, `count_subdomains` occupied an artificially inflated importance (~10%), creating the catastrophic apex split. In the debiased model, its importance normalized to **2.58%**, preventing it from overriding legitimate structural characteristics.
- **Top predictors:** `has_https` (37.98%), `path_length` (12.26%), `url_length` (10.64%), and `count_digits` (10.58%) now drive predictions based on holistic URL structure.

---

## 8. Cryptographic Provenance & Artifact Signatures

The candidate artifacts were generated by `train.py` and cryptographically hashed with SHA-256 in `phishguard-ai-main/artifacts/manifest.json`:

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-11-29T08:25:00.514684+00:00",
  "model_file": "model.joblib",
  "model_hash": "5467d0ffab28e00a1fee8fdf98e0be2c792236d5af95cbe130cf36a11cf4c19b",
  "metadata_file": "metadata.joblib",
  "metadata_hash": "9cbd68aa05166cd66b89c98ffa65f07592e40d5f0ff8d9c2fee62149e56f1699"
}
```

Verification of hashes on disk:
- `sha256(artifacts/model.joblib) == 5467d0ffab28e00a1fee8fdf98e0be2c792236d5af95cbe130cf36a11cf4c19b` -> **MATCH (True)**
- `sha256(artifacts/metadata.joblib) == 9cbd68aa05166cd66b89c98ffa65f07592e40d5f0ff8d9c2fee62149e56f1699` -> **MATCH (True)**

---

## 9. Reliability Guarantees & Operational Limitations

### 9.1 What the Model Guarantees
1. **Apex Domain Stability:** Legitimate apex domains without `www.` are not automatically classified as phishing.
2. **Path Stability:** Common legitimate URL paths and subdomains are recognized without tripping single-sample memorization leaves.
3. **Phishing Recall:** High detection efficacy (>96%) across classic and modern phishing vectors (IP hosts, shorteners, suspicious keywords, cloud platform hosting).
4. **Architectural Modularity:** The ML prediction operates strictly on the 19 lexical features and remains completely independent of Obscura browser inspection.

### 9.2 Known Limitations
1. **Lexical Domain Overlap:** URLs combining multiple numeric path segments and deep subdomains without HTTPS (e.g. `http://docs.example.org/3/1/`) can trigger elevated risk scores due to lexical similarity with phishing patterns.
2. **Absence of Host Telemetry:** Lexical features cannot evaluate SSL certificate validity, domain age, or page contents. This is intentional in PhishGuard X's defense-in-depth design, where Phase 3 combined assessment integrates Obscura browser evidence to corroborate or refute purely lexical ML scores.
