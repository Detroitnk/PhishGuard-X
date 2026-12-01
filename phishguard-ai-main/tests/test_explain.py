"""Unit tests for dual-engine user report generation and assessment edge cases."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from assessment import (
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    LEVEL_ELEVATED,
    LEVEL_INCONCLUSIVE,
    LEVEL_NO_STRONG_SIGNALS,
    LEVEL_NOT_ASSESSED,
    LEVEL_REVIEW_RECOMMENDED,
    MLPrediction,
    assess,
)
from browser_inspector import (
    DnsResolutionError,
    FormAction,
    InspectionResult,
    InspectionTimeoutError,
    TlsVerificationError,
    WorkerUnavailableError,
)
from evidence import EvidenceCollection, collect_browser_evidence
from explain import build_user_report, extract_plain_indicators
from features import extract_url_features


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def inspect(self, url):
        if self.error is not None:
            raise self.error
        return self.result


def make_result(**overrides):
    values = {
        "requested_url": "https://example.com/portal",
        "final_url": "https://example.com/portal",
        "title": "Portal",
        "text_excerpt": "Sign in",
        "form_count": 0,
        "password_field_count": 0,
        "form_actions": (),
        "link_count": 2,
        "iframe_count": 0,
        "meta_refresh": False,
        "script_count": 1,
        "elapsed_ms": 10,
        "image": "test-image",
    }
    values.update(overrides)
    return InspectionResult(**values)


class DualEngineAssessmentAndExplainTests(unittest.TestCase):
    def test_borderline_ml_with_clean_dom_triggers_review_recommended(self):
        ml = MLPrediction.from_model_output(0, 0.42, raw_probability=0.38, calibration_method="platt_sigmoid")
        browser = collect_browser_evidence("https://example.com", FakeInspector(make_result()))
        res = assess(ml, browser)

        self.assertEqual(res.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(res.confidence, CONFIDENCE_LOW)
        self.assertEqual(res.confidence_basis, "borderline_ml_uncertainty")

    def test_ml_phishing_with_same_host_credential_form_escalates_to_elevated(self):
        ml = MLPrediction.from_model_output(1, 0.91, raw_probability=0.84, calibration_method="platt_sigmoid")
        browser = collect_browser_evidence(
            "https://secure-chase-verify.com/login",
            FakeInspector(make_result(
                requested_url="https://secure-chase-verify.com/login",
                final_url="https://secure-chase-verify.com/login",
                form_count=1,
                password_field_count=1,
                form_actions=(FormAction("/login", "post"),),
            )),
        )
        res = assess(ml, browser)
        self.assertEqual(res.level, LEVEL_ELEVATED)
        self.assertEqual(res.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(res.confidence_basis, "ml_phishing_with_credential_form")

    def test_weak_ml_conflict_downgrades_confidence_to_low(self):
        ml = MLPrediction.from_model_output(1, 0.58, raw_probability=0.52, calibration_method="platt_sigmoid")
        browser = collect_browser_evidence("https://example.com", FakeInspector(make_result()))
        res = assess(ml, browser)
        self.assertEqual(res.level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(res.confidence, CONFIDENCE_LOW)
        self.assertEqual(res.confidence_basis, "ml_signal_only")

    def test_report_prioritizes_plain_language_and_never_claims_safe(self):
        url = "https://github.com"
        feats = extract_url_features(url)
        ml = MLPrediction.from_model_output(0, 0.011, raw_probability=0.025, calibration_method="platt_sigmoid")
        browser = collect_browser_evidence(
            url,
            FakeInspector(make_result(requested_url=url, final_url=url)),
            now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        combined = assess(ml, browser)
        report = build_user_report(url, feats, ml, browser, combined)

        self.assertEqual(report.assessment_level, LEVEL_NO_STRONG_SIGNALS)
        self.assertNotIn("definitively safe", report.verdict_title.lower())
        self.assertNotEqual(report.verdict_badge, "SAFE")
        self.assertTrue(report.what_this_means)
        self.assertTrue(report.recommended_actions)
        self.assertIn("not certainty", report.probability_vs_certainty_note.lower())
        self.assertTrue(any(ind.label == "Clean Baseline URL Syntax" for ind in report.indicators))

    def test_report_separates_ml_and_browser_failure_states(self):
        url = "http://192.168.1.50/login"
        feats = extract_url_features(url)
        ml = MLPrediction.from_model_output(1, 0.99, raw_probability=0.98, calibration_method="platt_sigmoid")
        browser = collect_browser_evidence(
            url,
            FakeInspector(error=WorkerUnavailableError("docker daemon offline")),
        )
        combined = assess(ml, browser)
        report = build_user_report(url, feats, ml, browser, combined)

        self.assertEqual(report.assessment_level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(report.engine_state, "ml_only_no_browser")
        self.assertIn("unavailable", report.browser_status_label.lower())
        labels = {ind.label for ind in report.indicators}
        self.assertIn("Raw IP Address Host", labels)
        self.assertIn("Unencrypted HTTP Scheme", labels)
        self.assertIn("Account or Security Keywords", labels)

    def test_plain_indicators_cover_punycode_and_shortener(self):
        feats = extract_url_features("http://bit.ly/3xY8z9a")
        browser = EvidenceCollection.not_requested("http://bit.ly/3xY8z9a")
        inds = extract_plain_indicators(feats, browser)
        self.assertTrue(any("Shortened Redirect Domain" == i.label for i in inds))

        feats_p = extract_url_features("https://xn--pypal-4ve.com/login")
        inds_p = extract_plain_indicators(feats_p, browser)
        self.assertTrue(any("Punycode" in i.label for i in inds_p))

    def test_browser_timeout_with_benign_ml_produces_inconclusive_report(self):
        url = "https://example.com"
        feats = extract_url_features(url)
        ml = MLPrediction.from_model_output(0, 0.02)
        browser = collect_browser_evidence(url, FakeInspector(error=InspectionTimeoutError("timed out")))
        combined = assess(ml, browser)
        report = build_user_report(url, feats, ml, browser, combined)

        self.assertEqual(report.assessment_level, LEVEL_INCONCLUSIVE)
        self.assertEqual(report.verdict_tone, "incomplete")
        self.assertIn("not treat an inconclusive scan as a safe signal", " ".join(report.recommended_actions).lower())

    def test_dns_and_tls_failures_give_specific_guidance_without_blaming_docker(self):
        url = "https://secure-login.account-verify.example/auth/session"
        feats = extract_url_features(url)
        ml_high = MLPrediction.from_model_output(1, 0.90, raw_probability=0.84, calibration_method="platt_sigmoid")
        dns_browser = collect_browser_evidence(
            url, FakeInspector(error=DnsResolutionError("dns error: failed to lookup address information"))
        )
        dns_combined = assess(ml_high, dns_browser)
        dns_report = build_user_report(url, feats, ml_high, dns_browser, dns_combined)

        self.assertEqual(dns_report.assessment_level, LEVEL_REVIEW_RECOMMENDED)
        self.assertEqual(dns_report.browser_status_label, "Target DNS Unresolved")
        self.assertIn(".example", dns_report.observation_summary)
        self.assertNotIn("ensure Docker Desktop is running", " ".join(dns_report.recommended_actions))

        ml_benign = MLPrediction.from_model_output(0, 0.08, raw_probability=0.05, calibration_method="platt_sigmoid")
        tls_browser = collect_browser_evidence(
            "https://expired.example", FakeInspector(error=TlsVerificationError("invalid peer certificate"))
        )
        tls_combined = assess(ml_benign, tls_browser)
        tls_report = build_user_report("https://expired.example", extract_url_features("https://expired.example"), ml_benign, tls_browser, tls_combined)
        self.assertEqual(tls_report.assessment_level, LEVEL_INCONCLUSIVE)
        self.assertEqual(tls_report.browser_status_label, "TLS Verification Failed")
        self.assertIn("certificate", " ".join(tls_report.recommended_actions).lower())


if __name__ == "__main__":
    unittest.main()
