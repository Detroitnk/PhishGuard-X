"""
Phase 5B: Probability Calibration & Risk Synthesis Test Suite.

Covers:
1. ML Calibration:
   - Calibration artifact loading and type checks
   - Cryptographic SHA-256 integrity verification against manifest.json
   - Calibrated probability prediction output
   - Uncalibrated fallback behavior when calibrator is missing
   - Probability bounds [0.0, 1.0] and smooth monotonicity
   - Reproducibility of calibrated outputs
   - Zero-domain-leakage train/calibration/test separation validation
2. Evidence-Based Risk Synthesis:
   - ML-only evidence (when browser inspection is not requested or fails)
   - Browser-only evidence (material findings with benign ML prediction)
   - Corroborated evidence (ML and browser both flag potential risk)
   - Conflicting evidence (ML flags phishing, but browser DOM is completely clean)
   - Missing browser inspection (STATUS_NOT_REQUESTED)
   - Incomplete and truncated browser inspection (truncation notes and caveats)
   - Browser inspection errors (STATUS_TIMEOUT, STATUS_UNAVAILABLE, STATUS_FAILED)
   - Uncertainty handling and explainability
"""

from __future__ import annotations

import hashlib
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from assessment import (
    LEVEL_ELEVATED,
    LEVEL_INCONCLUSIVE,
    LEVEL_NO_STRONG_SIGNALS,
    LEVEL_NOT_ASSESSED,
    LEVEL_REVIEW_RECOMMENDED,
    MLPrediction,
    assess,
)
from browser_inspector import (
    FormAction,
    InspectionResult,
    InspectionTimeoutError,
    WorkerUnavailableError,
)
from evidence import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EvidenceCollection,
    collect_browser_evidence,
)
from features import URL_FEATURES, extract_url_features

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"


def make_inspection_result(**overrides) -> InspectionResult:
    defaults = {
        "requested_url": "https://example.com",
        "final_url": "https://example.com",
        "title": "Example Domain",
        "text_excerpt": "Example content",
        "form_count": 0,
        "password_field_count": 0,
        "form_actions": (),
        "link_count": 5,
        "iframe_count": 0,
        "meta_refresh": False,
        "script_count": 1,
        "elapsed_ms": 25,
        "image": "test-obscura-image",
    }
    defaults.update(overrides)
    return InspectionResult(**defaults)


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def inspect(self, url):
        if self.error is not None:
            raise self.error
        return self.result


class Phase5BCalibrationTests(unittest.TestCase):
    """Unit tests for ML probability calibration and artifact management."""

    @classmethod
    def setUpClass(cls):
        cls.manifest_path = ARTIFACTS_DIR / "manifest.json"
        cls.model_path = ARTIFACTS_DIR / "model.joblib"
        cls.metadata_path = ARTIFACTS_DIR / "metadata.joblib"
        cls.calibrator_path = ARTIFACTS_DIR / "calibrator.joblib"

        with open(cls.manifest_path, "r", encoding="utf-8") as f:
            cls.manifest = json.load(f)

        cls.model = joblib.load(cls.model_path)
        cls.metadata = joblib.load(cls.metadata_path)
        cls.calibrator = joblib.load(cls.calibrator_path)

    def test_calibration_artifact_loading_and_type(self):
        """Verify calibrator artifact loads and implements predict_proba."""
        self.assertIsNotNone(self.calibrator)
        self.assertTrue(hasattr(self.calibrator, "predict_proba"))
        self.assertIn("calibration", self.metadata)
        self.assertEqual(self.metadata["calibration"]["method"], "platt_sigmoid")

    def test_calibration_artifact_cryptographic_integrity(self):
        """Verify calibrator SHA-256 matches manifest entry exactly."""
        self.assertIn("calibrator_file", self.manifest)
        self.assertIn("calibrator_hash", self.manifest)
        calib_bytes = self.calibrator_path.read_bytes()
        computed_hash = hashlib.sha256(calib_bytes).hexdigest()
        self.assertEqual(computed_hash, self.manifest["calibrator_hash"])

    def test_calibrated_prediction_output(self):
        """Verify calibrated prediction on apex and phishing URLs and empirical ECE improvement."""
        # Legitimate apex URL
        feat_apex = extract_url_features("https://github.com")
        row_apex = pd.DataFrame([[feat_apex[n] for n in URL_FEATURES]], columns=URL_FEATURES)
        raw_prob_apex = float(self.model.predict_proba(row_apex)[0][1])
        cal_prob_apex = float(self.calibrator.predict_proba([[raw_prob_apex]])[0][1])

        self.assertLess(raw_prob_apex, 0.10)
        self.assertLess(cal_prob_apex, 0.10)

        cal_meta = self.metadata["calibration"]
        self.assertLess(cal_meta["calibrated_ece"], cal_meta["uncalibrated_ece"])
        self.assertLessEqual(cal_meta["calibrated_brier"], 0.10)

        # Phishing IP URL
        feat_phish = extract_url_features("http://192.168.10.5/secure-login/verify?acc=1")
        row_phish = pd.DataFrame([[feat_phish[n] for n in URL_FEATURES]], columns=URL_FEATURES)
        raw_prob_phish = float(self.model.predict_proba(row_phish)[0][1])
        cal_prob_phish = float(self.calibrator.predict_proba([[raw_prob_phish]])[0][1])

        self.assertGreater(raw_prob_phish, 0.90)
        self.assertGreater(cal_prob_phish, 0.95)
        self.assertLess(cal_prob_apex, cal_prob_phish)

    def test_uncalibrated_fallback_behavior(self):
        """Verify MLPrediction handles uncalibrated fallback gracefully."""
        pred = MLPrediction.from_model_output(
            label=1,
            phishing_probability=0.88,
            raw_probability=0.88,
            score_type="uncalibrated_model_score",
            calibration_method=None,
        )
        self.assertEqual(pred.phishing_probability, 0.88)
        self.assertEqual(pred.score_type, "uncalibrated_model_score")
        self.assertIsNone(pred.calibration_method)

    def test_probability_bounds_and_smoothness(self):
        """Verify calibrator output is strictly bounded in (0, 1) and monotonic."""
        raw_scores = np.linspace(0.0, 1.0, 100)
        cal_probs = [float(self.calibrator.predict_proba([[s]])[0][1]) for s in raw_scores]

        for p in cal_probs:
            self.assertGreater(p, 0.0, "Probability must be strictly > 0.0")
            self.assertLess(p, 1.0, "Probability must be strictly < 1.0")

        # Strict monotonicity: higher raw score produces higher calibrated probability
        for i in range(len(cal_probs) - 1):
            self.assertLessEqual(cal_probs[i], cal_probs[i + 1])

    def test_reproducibility(self):
        """Verify calibration outputs are 100% deterministic."""
        score = 0.42
        p1 = float(self.calibrator.predict_proba([[score]])[0][1])
        p2 = float(self.calibrator.predict_proba([[score]])[0][1])
        self.assertEqual(p1, p2)

    def test_domain_separation_in_telemetry(self):
        """Verify training telemetry documents 0 domain overlap across 3 splits."""
        training_info = self.metadata["training"]
        self.assertEqual(training_info["domain_overlap"], 0)
        self.assertGreater(training_info["domains_train"], 0)
        self.assertGreater(training_info["domains_calib"], 0)
        self.assertGreater(training_info["domains_test"], 0)


class Phase5BRiskSynthesisTests(unittest.TestCase):
    """Unit tests for evidence-based risk synthesis in assessment.py."""

    def test_corroborated_evidence_elevated(self):
        """Corroborated: ML predicts phishing AND browser finds material cross-host form."""
        ml = MLPrediction.from_model_output(
            label=1,
            phishing_probability=0.98,
            raw_probability=0.95,
            calibration_method="platt_sigmoid",
        )
        res = make_inspection_result(
            form_count=1,
            form_actions=(FormAction("https://collector.example/collect", "post"),),
        )
        browser = collect_browser_evidence("https://example.com/login", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_ELEVATED)
        self.assertEqual(assessment.confidence_basis, "corroborated_ml_and_browser_evidence")
        self.assertEqual(assessment.confidence, CONFIDENCE_MEDIUM)
        self.assertTrue(any("platt_sigmoid" in item for item in assessment.uncertainty))

    def test_conflicting_signals_ml_phishing_clean_browser(self):
        """Conflicting: ML predicts phishing, but browser DOM is completely clean."""
        ml = MLPrediction.from_model_output(
            label=1,
            phishing_probability=0.91,
            raw_probability=0.75,
            calibration_method="platt_sigmoid",
        )
        res = make_inspection_result(form_count=0, password_field_count=0)
        browser = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(assessment.confidence_basis, "ml_signal_only")
        # Assessment must explicitly document conflicting signals in uncertainty
        self.assertTrue(any("Conflicting signals" in item for item in assessment.uncertainty))

    def test_browser_only_evidence_with_benign_ml(self):
        """Browser-only: ML predicts legitimate, but browser finds multiple material categories."""
        ml = MLPrediction.from_model_output(
            label=0,
            phishing_probability=0.01,
            raw_probability=0.03,
            calibration_method="platt_sigmoid",
        )
        res = make_inspection_result(
            form_count=2,
            form_actions=(
                FormAction("javascript:stealCredentials()", "post"),
                FormAction("https://collector.example/collect", "post"),
            ),
        )
        browser = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_ELEVATED)
        self.assertEqual(assessment.confidence, CONFIDENCE_HIGH)
        self.assertEqual(assessment.confidence_basis, "multiple_independent_browser_categories")

    def test_browser_single_medium_finding_with_benign_ml_is_review(self):
        """Browser-only medium: single medium finding with benign ML is review recommended."""
        ml = MLPrediction.from_model_output(
            label=0,
            phishing_probability=0.01,
            raw_probability=0.03,
            calibration_method="platt_sigmoid",
        )
        res = make_inspection_result(
            form_count=1,
            form_actions=(FormAction("https://collector.example/collect", "post"),),
        )
        browser = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(assessment.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(assessment.confidence_basis, "single_material_browser_finding")

    def test_missing_browser_inspection(self):
        """Missing browser inspection: STATUS_NOT_REQUESTED produces LEVEL_NOT_ASSESSED."""
        ml = MLPrediction.from_model_output(label=0, phishing_probability=0.01)
        browser = EvidenceCollection.not_requested("https://example.com")

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_NOT_ASSESSED)
        self.assertEqual(assessment.confidence, CONFIDENCE_LOW)
        self.assertEqual(assessment.confidence_basis, "browser_not_requested")

    def test_browser_inspection_error_ml_positive(self):
        """Browser error with positive ML: LEVEL_REVIEW_RECOMMENDED from ML alone."""
        ml = MLPrediction.from_model_output(label=1, phishing_probability=0.95)
        browser = collect_browser_evidence(
            "https://example.com",
            FakeInspector(error=InspectionTimeoutError("Navigation deadline exceeded")),
        )
        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(assessment.browser_status, "timeout")
        self.assertEqual(assessment.confidence_basis, "ml_only_browser_unavailable")

    def test_browser_inspection_error_ml_negative(self):
        """Browser error with negative ML: LEVEL_INCONCLUSIVE with LOW confidence."""
        ml = MLPrediction.from_model_output(label=0, phishing_probability=0.02)
        browser = collect_browser_evidence(
            "https://example.com",
            FakeInspector(error=WorkerUnavailableError("Docker daemon unreachable")),
        )
        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_INCONCLUSIVE)
        self.assertEqual(assessment.browser_status, "unavailable")
        self.assertEqual(assessment.confidence, CONFIDENCE_LOW)

    def test_truncated_evidence_awareness(self):
        """Truncated evidence: collector limits trigger explicit caveats and uncertainty notes."""
        ml = MLPrediction.from_model_output(label=0, phishing_probability=0.02)
        res = make_inspection_result(text_truncated=True)
        browser = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertTrue(any("truncated" in c.lower() for c in assessment.caveats))


if __name__ == "__main__":
    unittest.main()
