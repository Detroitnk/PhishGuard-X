# Phase 5B Implementation Plan: Probability Calibration & Evidence-Based Risk Synthesis

## 1. Mission & Scope

Phase 5B advances PhishGuard X from categorical heuristic classifications to defensible, mathematically calibrated probability estimates and robust, explainable evidence-based risk synthesis.

While Phase 5A resolved the catastrophic apex-domain false-positive defect via domain-separated evaluation and training-split debiasing, Random Forest model outputs remained uncalibrated heuristic vote fractions. Vote fractions from tree ensembles tend to be compressed toward the center and fail to represent true empirical likelihoods.

Furthermore, Phase 3's risk assessment engine required rigorous alignment to handle:
- Calibrated probability estimates with transparent derivation telemetry;
- Explicit conflicting signal detection when lexical ML predicts phishing but live browser DOM reveals no material indicators;
- Browser evidence precedence when lexical ML predicts legitimate but dynamic DOM reveals high-severity threat actions;
- Collector truncation awareness;
- Fallback mechanics when calibrator artifacts are absent;
- Cryptographic provenance covering calibrator artifacts alongside models.

---

## 2. Task Contract & Constraints

| Parameter | Specification | Compliance Status |
| :--- | :--- | :--- |
| **Model Calibration Scope** | Evaluate Platt Scaling (Sigmoid) vs. Isotonic Regression vs. Uncalibrated RF. | **COMPLIANT** |
| **3-Way Domain Separation** | GroupShuffleSplit on registrable domains into Train (60%), Calibration (20%), and Test (20%). Exactly 0 domain overlap across all three splits. | **COMPLIANT** |
| **Data Integrity Invariant** | Synthetic debiasing augmentation applied **strictly to the Train split**. Calibration and Test splits must remain 100% natural, unadulterated URLs. | **COMPLIANT** |
| **19-Feature Matrix** | Preserve exact 19-feature lexical matrix (`URL_FEATURES` in `features.py`). No feature schema changes. | **COMPLIANT** |
| **Risk Synthesis Rigor** | No blind probability multiplication. No artificial combined numeric scores. Explainable rule table with explicit conflicting, corroborated, and truncation logic. | **COMPLIANT** |
| **Cryptographic Provenance** | `calibrator.joblib` SHA-256 digest tracked in `manifest.json` and verified in `app.py` with path traversal defense. | **COMPLIANT** |
| **No Hardcoded Whitelists** | Strictly prohibited: No hardcoded domain bypasses or whitelists. | **COMPLIANT** |
| **Zero Regression** | 100% pass rate across all repository unit tests and new calibration suites. | **COMPLIANT** |

---

## 3. Calibration Investigation & Theoretical Formulation

### 3.1 Random Forest Probability Distortion
A standard Random Forest calculates class probabilities by averaging the fraction of trees voting for class 1:
$$P_{RF}(y=1|x) = \frac{1}{B} \sum_{b=1}^B I(T_b(x) = 1)$$
Because decision trees partition feature space into pure hyper-rectangles and individual trees may disagree near noisy boundaries, the resulting vote distributions suffer from:
1. **Under-confidence in extreme regions**: Rarely outputting true probabilities near 0.001 or 0.999.
2. **Distorted slopes**: Vote fractions do not scale linearly with true empirical likelihood.
3. **High Brier Score and Log Loss**: Calibration error degrades decision threshold optimization.

### 3.2 Evaluation of Candidate Calibration Techniques
Two primary post-hoc calibration methods were investigated on the held-out Calibration split:

1. **Platt Scaling (Sigmoid Model)**:
   Fits a scalar logistic regression model on the uncalibrated scores $s(x)$:
   $$P_{\text{Platt}}(y=1|s) = \frac{1}{1 + \exp(A \cdot s(x) + B)}$$
   - *Advantages*: Smooth, strictly monotonic, strictly bounded in $(0, 1)$, avoids overfitting on small bins, parametric stability, avoids zero-probability division in log-loss.
   - *Considerations*: Assumes a sigmoid distortion curve.

2. **Isotonic Regression**:
   Fits a non-parametric, piece-wise constant non-decreasing step function via the Pool Adjacent Violators Algorithm (PAVA):
   - *Advantages*: Highly flexible; does not assume a sigmoid shape.
   - *Pathology Discovered*: Produces piece-wise constant step functions with flat plateaus. In empirical testing, Isotonic calibration caused multiple empty confidence bins (e.g., bins `[0.3, 0.4]`, `[0.5, 0.6]`, `[0.6, 0.7]` had exactly 0 samples) and clipped extreme predictions to absolute $0.0000$ or $1.0000$ (false statistical certainty).

**Decision**: Platt Scaling (Sigmoid) selected as the production calibration method due to continuous monotonicity, superior log loss reduction, and absence of bin-emptying step artifacts.

---

## 4. 3-Way Registrable-Domain-Separated Splitting Design

To guarantee zero data leakage during training, calibration, and final evaluation, dataset splitting is structured across three disjoint domain groups using `tldextract`:

```mermaid
flowchart TD
    Raw[Raw Dataset: 235,795 URLs] --> GroupSplit[Extract Registrable Domains: 140,764 Unique Domains]
    GroupSplit --> S1[GroupShuffleSplit: 60% Train Domains]
    GroupSplit --> S2[GroupShuffleSplit: 20% Calibration Domains]
    GroupSplit --> S3[GroupShuffleSplit: 20% Held-Out Test Domains]

    S1 --> TrainData[Train Set: 140,782 Natural Rows]
    TrainData --> Synth[Training-Only Synthetic Debiasing: +193,542 Rows]
    Synth --> ModelFit[Fit Random Forest Base Classifier]

    S2 --> CalibData[Calibration Set: 35,180 Natural Rows - 0 Synthetic]
    ModelFit --> PredCalib[Generate RF Probabilities on Calibration Set]
    CalibData --> CalibFit[Fit Calibrator: Platt Sigmoid Logistic]

    S3 --> TestData[Test Set: 46,369 Natural Rows - 0 Synthetic]
    CalibFit --> FinalEval[Held-Out Evaluation: Brier, Log Loss, ECE, Threshold Sweeps]
```

---

## 5. Risk Synthesis Architecture (`assessment.py`)

Phase 5B enhances `assessment.py` to synthesize calibrated probabilities and browser DOM observations transparently:

1. **Explicit Conflicting Signals**:
   - If ML predicts phishing ($P \ge 0.50$) but live browser DOM finds 0 material indicators:
     - Level: `LEVEL_REVIEW_RECOMMENDED`.
     - Basis: `ml_signal_only`.
     - Uncertainty Note: Explicitly flags that the page exhibits lexical phishing patterns, but live DOM showed no indicators (noting dormancy, false positive, or anti-analysis evasion).
2. **Browser Precedence**:
   - If ML predicts legitimate ($P < 0.50$) but live browser DOM observes material indicators:
     - Level: `LEVEL_REVIEW_RECOMMENDED` (single medium finding) or `LEVEL_ELEVATED` (multiple independent categories or high-severity finding).
     - Basis: `single_material_browser_finding` or `multiple_independent_browser_categories`.
     - Uncertainty Note: Documents that lexical features observed no patterns, but dynamic browser DOM evidence takes precedence.
3. **Corroborated Signals**:
   - If ML predicts phishing ($P \ge 0.50$) AND live browser DOM observes material indicators:
     - Level: `LEVEL_ELEVATED`.
     - Basis: `corroborated_ml_and_browser_evidence`.
4. **Collector Truncation Awareness**:
   - When collector limits truncate DOM excerpts, form action lists, or iframe lists:
     - Caveat appended: Explicit warning that elements may exist beyond collector limits.
5. **Calibrated Telemetry**:
   - `MLPrediction` includes `raw_probability` and `calibration_method`.
   - Assessment uncertainty notes disclose whether probabilities are calibrated and reference held-out domain separation.

---

## 6. Execution Roadmap

1. **Step 1: Pipeline Implementation (`train.py`)**
   - Implement 3-way domain-separated splitting.
   - Restrict synthetic debiasing to Train split only.
   - Train base Random Forest.
   - Fit Platt scaling and Isotonic regression on Calibration split.
   - Calculate Brier score, Log Loss, Expected Calibration Error (ECE), and threshold sweeps on held-out Test split.
2. **Step 2: Artifact Generation & Cryptographic Integrity**
   - Export `model.joblib`, `calibrator.joblib`, `metadata.joblib`.
   - Update `generate_manifest.py` and `manifest.json`.
   - Update `app.py` with `verify_artifact_integrity` (checking calibrator hash) and `load_calibrator()`.
3. **Step 3: Risk Synthesis Enhancement (`assessment.py`)**
   - Update `MLPrediction` schema.
   - Implement conflicting signals, browser precedence, and truncation caveats.
4. **Step 4: Unit & Regression Test Verification**
   - Create `tests/test_calibration.py` (15 tests).
   - Update `tests/test_app.py` and `tests/test_ml_reliability.py`.
   - Execute complete test suite (114 tests) with 100% pass rate.
5. **Step 5: Documentation & Reporting**
   - Generate `PHASE_5B_PLAN.md`, `PHASE_5B_SUMMARY.md`, and `ML_CALIBRATION_REPORT.md`.
