"""Unit tests for the deterministic combined assessment rules."""

import unittest
from dataclasses import replace
from datetime import datetime, timezone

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
    BrowserInspectionError,
    FormAction,
    InspectionResult,
    InspectionTimeoutError,
    InvalidTargetError,
    WorkerUnavailableError,
)
from evidence import (
    EvidenceCollection,
    collect_browser_evidence,
    collection_from_error,
)


def make_result(**overrides):
    values = {
        "requested_url": "https://login.example/account",
        "final_url": "https://login.example/account",
        "title": "Login",
        "text_excerpt": "Sign in.",
        "form_count": 0,
        "password_field_count": 0,
        "form_actions": (),
        "link_count": 0,
        "iframe_count": 0,
        "meta_refresh": False,
        "script_count": 0,
        "elapsed_ms": 10,
        "image": "test-image",
    }
    values.update(overrides)
    return InspectionResult(**values)


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def inspect(self, url):
        if self.error is not None:
            raise self.error
        return self.result


def collected(result):
    return collect_browser_evidence(
        "https://login.example/account",
        FakeInspector(result),
        now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def failed(error):
    return collect_browser_evidence(
        "https://login.example/account",
        FakeInspector(error=error),
        now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def ml_positive():
    return MLPrediction.from_model_output(1, 0.97)


def ml_negative():
    return MLPrediction.from_model_output(0, 0.03)


class AssessmentTests(unittest.TestCase):
    def test_browser_not_requested_is_not_assessed(self):
        browser = EvidenceCollection.not_requested(
            "https://login.example/account",
            now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        combined = assess(ml_negative(), browser)

        self.assertEqual(combined.level, LEVEL_NOT_ASSESSED)
        self.assertEqual(combined.confidence, "low")
        self.assertEqual(combined.confidence_basis, "browser_not_requested")
        self.assertEqual(combined.drivers[0].source, "ml")
        self.assertNotEqual(combined.level, "safe")

    def test_collected_no_findings_and_negative_ml_is_not_a_safety_verdict(self):
        combined = assess(ml_negative(), collected(make_result()))

        self.assertEqual(combined.level, LEVEL_NO_STRONG_SIGNALS)
        self.assertEqual(combined.confidence, "low")
        self.assertEqual(combined.confidence_basis, "no_material_findings_limited_coverage")
        self.assertTrue(any("does not mean" in item for item in combined.caveats))
        self.assertTrue(any("network" in item for item in combined.uncertainty))

    def test_cross_host_finding_with_negative_ml_is_review(self):
        browser = collected(make_result(
            form_count=1,
            form_actions=(FormAction("https://collector.example/collect", "post"),),
        ))
        combined = assess(ml_negative(), browser)

        self.assertEqual(combined.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(combined.confidence, "medium")
        self.assertEqual(combined.confidence_basis, "single_material_browser_finding")
        self.assertTrue(any(driver.finding_id for driver in combined.drivers))

    def test_cross_host_finding_with_positive_ml_is_elevated(self):
        browser = collected(make_result(
            form_count=1,
            form_actions=(FormAction("https://collector.example/collect", "post"),),
        ))
        combined = assess(ml_positive(), browser)

        self.assertEqual(combined.level, LEVEL_ELEVATED)
        self.assertEqual(combined.confidence, "medium")
        self.assertEqual(combined.confidence_basis, "corroborated_ml_and_browser_evidence")

    def test_two_independent_medium_categories_are_elevated(self):
        browser = collected(make_result(
            form_count=2,
            form_actions=(
                FormAction("https://collector.example/collect", "post"),
                FormAction("javascript:alert(1)", "post"),
            ),
        ))
        combined = assess(ml_negative(), browser)

        categories = {
            finding.category for finding in browser.findings
            if finding.severity in {"medium", "high"}
        }
        self.assertEqual(categories, {"cross_host_form", "non_http_form_action"})
        self.assertEqual(combined.level, LEVEL_ELEVATED)
        self.assertEqual(combined.confidence, "high")
        self.assertEqual(combined.confidence_basis, "multiple_independent_browser_categories")

    def test_positive_ml_without_material_finding_is_review(self):
        combined = assess(ml_positive(), collected(make_result()))

        self.assertEqual(combined.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(combined.confidence, "medium")
        self.assertEqual(combined.confidence_basis, "ml_signal_only")

    def test_failed_browser_with_positive_ml_is_review_from_ml_only(self):
        for error, status in (
            (WorkerUnavailableError("docker missing"), "unavailable"),
            (InspectionTimeoutError("navigation deadline"), "timeout"),
            (InvalidTargetError("blocked target"), "blocked"),
            (BrowserInspectionError("bad payload"), "failed"),
        ):
            with self.subTest(status=status):
                combined = assess(ml_positive(), failed(error))
                self.assertEqual(combined.level, LEVEL_REVIEW_RECOMMENDED)
                self.assertEqual(combined.browser_status, status)
                self.assertEqual(combined.confidence, "low")

    def test_failed_browser_with_negative_ml_is_inconclusive(self):
        for error, status in (
            (WorkerUnavailableError("docker missing"), "unavailable"),
            (InspectionTimeoutError("navigation deadline"), "timeout"),
            (InvalidTargetError("blocked target"), "blocked"),
        ):
            with self.subTest(status=status):
                combined = assess(ml_negative(), failed(error))
                self.assertEqual(combined.level, LEVEL_INCONCLUSIVE)
                self.assertEqual(combined.confidence, "low")
                self.assertTrue(combined.uncertainty)

    def test_adapter_construction_failure_is_inconclusive_with_negative_ml(self):
        browser = collection_from_error(
            "https://login.example/account",
            RuntimeError("bad adapter option"),
        )
        combined = assess(ml_negative(), browser)
        self.assertEqual(combined.level, LEVEL_INCONCLUSIVE)
        self.assertEqual(combined.browser_status, "failed")

    def test_assessment_is_immutable_and_explainable(self):
        combined = assess(ml_positive(), collected(make_result()))
        self.assertTrue(combined.assessment_id)
        self.assertEqual(combined.schema_version, "1.0")
        self.assertEqual(combined.rules_version, "assessment.v1")
        self.assertTrue(combined.caveats)
        self.assertTrue(combined.uncertainty)
        self.assertEqual(combined.ml.label, 1)
        self.assertEqual(combined.ml.phishing_probability, 0.97)
        with self.assertRaises(Exception):
            combined.level = "safe"

    def test_invalid_ml_probability_is_rejected(self):
        with self.assertRaises(ValueError):
            MLPrediction(1, "phishing", 1.2)
        with self.assertRaises(ValueError):
            MLPrediction(2, "phishing", 0.5)
        with self.assertRaises(ValueError):
            MLPrediction(1, "", 0.5)
        with self.assertRaises(ValueError):
            MLPrediction(True, "phishing", 0.5)

    def test_high_finding_forces_elevated(self):
        browser = collected(make_result(
            form_count=1,
            form_actions=(FormAction("https://collector.example/collect", "post"),),
        ))
        high_findings = tuple(
            replace(finding, severity="high") if finding.category == "cross_host_form" else finding
            for finding in browser.findings
        )
        combined = assess(ml_negative(), replace(browser, findings=high_findings))
        self.assertEqual(combined.level, LEVEL_ELEVATED)
        self.assertEqual(combined.confidence, "high")
        self.assertEqual(combined.confidence_basis, "high_severity_browser_finding")

    def test_no_safe_level_is_defined(self):
        self.assertNotIn("safe", {
            LEVEL_ELEVATED,
            LEVEL_INCONCLUSIVE,
            LEVEL_NO_STRONG_SIGNALS,
            LEVEL_NOT_ASSESSED,
            LEVEL_REVIEW_RECOMMENDED,
        })


if __name__ == "__main__":
    unittest.main()
