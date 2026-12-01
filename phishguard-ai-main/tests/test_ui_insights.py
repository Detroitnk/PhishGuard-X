"""Unit tests for ui_insights pure UI shaping, honest coverage, and IOC extraction."""

import json
import unittest
from datetime import datetime, timezone

from assessment import MLPrediction, assess
from browser_inspector import FormAction, InspectionResult, WorkerUnavailableError
from evidence import EvidenceCollection, collect_browser_evidence, collection_from_error
from explain import build_user_report
from features import extract_url_features
from ui_insights import (
    build_domain_summary,
    build_inspection_coverage,
    build_network_footprint,
    build_redirect_timeline,
    build_scan_indicator_pills,
    build_scan_stages,
    build_score_breakdown,
    build_signal_rows,
    extract_iocs,
    format_report_json,
    format_report_markdown,
)


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def inspect(self, url):
        if self.error is not None:
            raise self.error
        return self.result


def _now():
    return datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _sample_result(**overrides):
    defaults = {
        "requested_url": "https://portal.example.test/login?token=secret",
        "final_url": "https://verify.attacker.example/auth?token=secret",
        "title": "Sign In [click]",
        "text_excerpt": "Please verify your account.",
        "form_count": 1,
        "password_field_count": 1,
        "form_actions": (
            FormAction(
                action="https://collect.attacker.example/steal?k=secret",
                method="POST",
            ),
        ),
        "link_count": 7,
        "iframe_count": 1,
        "meta_refresh": True,
        "script_count": 3,
        "elapsed_ms": 120,
        "image": "h4ckf0r0day/obscura@sha256:test",
    }
    defaults.update(overrides)
    return InspectionResult(**defaults)


class UiInsightsTests(unittest.TestCase):
    def test_network_footprint_uses_not_available_for_uncollected_channels(self):
        url = "https://www.example.com/about"
        features = extract_url_features(url)
        browser = EvidenceCollection.not_requested(url, now=_now)
        footprint = {m["metric"]: m for m in build_network_footprint(url, features, browser)}

        self.assertEqual(footprint["Domains"]["value"], "1 parsed host")
        for key in ("IPs", "Links", "Scripts", "Forms", "Iframes", "TLS certs", "Cookies", "Files"):
            self.assertEqual(footprint[key]["value"], "Not available", f"Expected Not available for {key}")

    def test_network_footprint_shows_observed_dom_counts_when_browser_collected(self):
        url = "https://portal.example.test/login?token=secret"
        features = extract_url_features(url)
        browser = collect_browser_evidence(url, FakeInspector(_sample_result()), now=_now)
        footprint = {m["metric"]: m for m in build_network_footprint(url, features, browser)}

        self.assertEqual(footprint["Domains"]["value"], "3")
        self.assertEqual(footprint["Links"]["value"], "7")
        self.assertEqual(footprint["Scripts"]["value"], "3")
        self.assertEqual(footprint["Forms"]["value"], "1")
        self.assertEqual(footprint["Iframes"]["value"], "1")
        for uncollected in ("IPs", "TLS certs", "Cookies", "Files"):
            self.assertEqual(footprint[uncollected]["value"], "Not available")

    def test_redirect_timeline_and_iocs_redact_query_secrets_and_capture_redirect(self):
        url = "https://portal.example.test/login?token=secret"
        browser = collect_browser_evidence(url, FakeInspector(_sample_result()), now=_now)

        timeline = build_redirect_timeline(url, browser)
        self.assertEqual(timeline["status"], "collected")
        self.assertTrue(timeline["changed"])
        self.assertEqual(len(timeline["steps"]), 3)
        self.assertNotIn("secret", json.dumps(timeline))

        iocs = extract_iocs(url, browser)
        self.assertIn("portal.example.test", iocs["domains"])
        self.assertIn("verify.attacker.example", iocs["domains"])
        self.assertIn("collect.attacker.example", iocs["domains"])
        self.assertEqual(iocs["ip_addresses"], [])
        self.assertNotIn("secret", json.dumps(iocs))
        self.assertEqual(len(iocs["external_form_actions"]), 1)

    def test_extract_iocs_recognizes_literal_ip_target(self):
        url = "http://198.51.100.42:8080/login"
        browser = EvidenceCollection.not_requested(url, now=_now)
        iocs = extract_iocs(url, browser)
        self.assertIn("198.51.100.42", iocs["ip_addresses"])

    def test_scan_stages_and_pills_reflect_unavailable_browser_honestly(self):
        url = "https://www.example.com"
        features = extract_url_features(url)
        ml = MLPrediction.from_model_output(0, 0.12, model="Ensemble", raw_probability=0.09, score_type="calibrated_probability", calibration_method="platt_sigmoid")
        browser = collection_from_error(url, WorkerUnavailableError("daemon offline"))
        combined = assess(ml, browser, now=_now)

        stages = build_scan_stages(
            url=url,
            feature_dict=features,
            ml_prediction=ml,
            browser=browser,
            assessment=combined,
        )
        browser_stage = [s for s in stages if "Obscura" in s["step"]][0]
        self.assertEqual(browser_stage["status"], "unavailable")

        pills = {p["label"]: p for p in build_scan_indicator_pills(features, ml, browser, combined)}
        self.assertIn("Unavailable", pills["Browser Inspection"]["value"])
        self.assertEqual(pills["Redirect Check"]["value"], "Unavailable")

    def test_score_breakdown_signals_and_exports_never_emit_secrets_or_clickable_links(self):
        url = "https://portal.example.test/login?token=secret"
        features = extract_url_features(url)
        ml = MLPrediction.from_model_output(
            1,
            0.84,
            model="Ensemble",
            raw_probability=0.79,
            score_type="calibrated_probability",
            calibration_method="platt_sigmoid",
        )
        browser = collect_browser_evidence(url, FakeInspector(_sample_result()), now=_now)
        combined = assess(ml, browser, now=_now)
        report = build_user_report(url, features, ml, browser, combined)

        metadata = {"feature_importances": {"path_length": 0.11, "has_https": 0.08, "url_length": 0.04}}
        breakdown = build_score_breakdown(features, ml, metadata, browser, combined)
        self.assertEqual(breakdown["calibrated_pct"], 84.0)
        self.assertEqual(breakdown["raw_pct"], 79.0)
        self.assertEqual(len(breakdown["top_features"]), 3)

        rows = build_signal_rows(features, ml, browser, combined)
        self.assertTrue(any(r["category"] == "Browser DOM" for r in rows))

        domain_summary = build_domain_summary(url, features, browser)
        footprint = build_network_footprint(url, features, browser)
        iocs = extract_iocs(url, browser)

        md_export = format_report_markdown(
            url=url,
            report=report,
            assessment=combined,
            domain_summary=domain_summary,
            network_footprint=footprint,
            iocs=iocs,
        )
        json_export = format_report_json(
            url=url,
            report=report,
            ml_prediction=ml,
            assessment=combined,
            browser=browser,
            domain_summary=domain_summary,
            network_footprint=footprint,
            iocs=iocs,
        )
        self.assertIn("# PhishGuard X Security Report", md_export)
        self.assertNotIn("secret", md_export)
        self.assertNotIn("secret", json_export)
        self.assertNotIn("definitively safe", md_export.lower())
        parsed_json = json.loads(json_export)
        self.assertEqual(parsed_json["ml"]["calibrated_probability"], 0.84)

    def test_schemeless_decomposition_coverage_matrix_and_signal_explanations(self):
        bare = "example.org/signin?session=secret123&ref=abc"
        features = extract_url_features(bare)
        ml = MLPrediction.from_model_output(0, 0.22, model="Ensemble", raw_probability=0.18)
        browser = EvidenceCollection.not_requested(bare, now=_now)
        combined = assess(ml, browser, now=_now)

        summary = build_domain_summary(bare, features, browser)
        self.assertEqual(summary["hostname"], "example.org")
        self.assertEqual(summary["normalized_path"], "/signin")
        self.assertTrue(summary["has_query"])
        self.assertEqual(summary["query_param_count"], 2)
        self.assertNotIn("secret123", summary["submitted_url"])
        self.assertNotIn("[redacted URL]", summary["submitted_url"])

        cov = {c["category"]: c for c in build_inspection_coverage(features, ml, browser, combined)}
        self.assertEqual(cov["Machine Learning Analysis"]["status"], "Completed")
        self.assertEqual(cov["Isolated Browser Inspection"]["status"], "Not requested")
        self.assertEqual(cov["DNS, WHOIS, TLS & Domain Age"]["status"], "Unavailable")

        rows = build_signal_rows(features, ml, browser, combined)
        for row in rows:
            self.assertIn("signal_type", row)
            self.assertIn("why_it_matters", row)
            self.assertIn("limitation", row)


if __name__ == "__main__":
    unittest.main()
