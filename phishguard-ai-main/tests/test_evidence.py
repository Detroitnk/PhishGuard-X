"""Unit tests for the structured browser evidence layer."""

import json
import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

from browser_inspector import (
    BrowserInspectionError,
    ContainerStartupError,
    DnsResolutionError,
    FormAction,
    IframeInfo,
    InspectionResult,
    InspectionTimeoutError,
    InvalidTargetError,
    TargetNavigationError,
    TlsVerificationError,
    WorkerUnavailableError,
)
from evidence import (
    EvidenceCollection,
    collect_browser_evidence,
    collection_from_error,
    sanitize_text,
    sanitize_url,
)


def make_result(**overrides):
    values = {
        "requested_url": "https://login.example/account",
        "final_url": "https://login.example/account",
        "title": "Account login",
        "text_excerpt": "Sign in to continue.",
        "form_count": 0,
        "password_field_count": 0,
        "form_actions": (),
        "link_count": 0,
        "iframe_count": 0,
        "meta_refresh": False,
        "script_count": 0,
        "elapsed_ms": 25,
        "image": "test-image",
    }
    values.update(overrides)
    return InspectionResult(**values)


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def inspect(self, url):
        self.calls.append(url)
        if self.error is not None:
            raise self.error
        return self.result


def clock_values():
    start = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    values = iter([start, start + timedelta(seconds=2)])
    return lambda: next(values)


class EvidenceCollectionTests(unittest.TestCase):
    def test_not_requested_has_no_findings_and_is_not_a_safety_signal(self):
        collection = EvidenceCollection.not_requested(
            "https://example.test/login?token=secret",
            now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc),
        )

        self.assertEqual(collection.status, "not_requested")
        self.assertEqual(collection.findings, ())
        self.assertEqual(collection.observations, ())
        self.assertEqual(collection.schema_version, "1.0")
        self.assertEqual(collection.coverage[0].status, "not_requested")
        self.assertNotIn("secret", collection.requested_url)

    def test_successful_collection_has_provenance_and_timestamps(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result()),
            now=clock_values(),
        )

        self.assertTrue(collection.collected)
        self.assertEqual(collection.status, "collected")
        self.assertEqual(collection.started_at, "2026-01-02T03:04:05.000Z")
        self.assertEqual(collection.completed_at, "2026-01-02T03:04:07.000Z")
        self.assertEqual(collection.image, "test-image")
        self.assertEqual(collection.schema_version, "1.0")
        self.assertTrue(collection.observations)
        for observation in collection.observations:
            self.assertEqual(observation.source.system, "obscura")
            self.assertTrue(observation.observed_at)
        self.assertEqual(collection.findings, ())

    def test_structures_are_frozen(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(form_count=1, form_actions=(FormAction("/go", "post"),))),
        )
        with self.assertRaises(FrozenInstanceError):
            collection.status = "failed"
        with self.assertRaises(FrozenInstanceError):
            collection.observations[0].value = "changed"

    def test_password_and_iframe_are_informational_only(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                password_field_count=1,
                iframe_count=1,
                iframes=(IframeInfo(src="https://widgets.example/frame", title="Widget"),),
                form_actions=(FormAction("/session", "post"),),
            )),
        )

        by_category = {finding.category: finding for finding in collection.findings}
        self.assertEqual(by_category["credential_form"].severity, "info")
        self.assertEqual(by_category["iframe_present"].severity, "info")
        self.assertEqual(by_category["form_present"].severity, "info")
        self.assertEqual(by_category["credential_form"].confidence, "high")
        self.assertEqual(by_category["credential_form"].confidence_basis, "direct_observation")
        self.assertIn("not evidence of phishing", by_category["credential_form"].interpretation)

    def test_legitimate_sso_payment_and_embedded_content_is_not_high(self):
        collection = collect_browser_evidence(
            "https://shop.example/checkout",
            FakeInspector(make_result(
                form_count=1,
                password_field_count=1,
                form_actions=(
                    FormAction("https://login.identity.example/sso", "post"),
                ),
                iframe_count=1,
                iframes=(IframeInfo(src="https://payments.example/frame"),),
            )),
        )

        by_category = {finding.category: finding for finding in collection.findings}
        self.assertEqual(by_category["cross_host_form"].severity, "medium")
        self.assertIn("legitimate", by_category["cross_host_form"].interpretation)
        self.assertEqual(by_category["credential_form"].severity, "info")
        self.assertEqual(by_category["iframe_present"].severity, "info")
        self.assertNotIn("high", {finding.severity for finding in collection.findings})

    def test_navigation_change_and_meta_refresh_are_low(self):
        collection = collect_browser_evidence(
            "https://example.test/start",
            FakeInspector(make_result(
                requested_url="https://other.example/start",
                final_url="https://example.test/landing",
                meta_refresh=True,
                meta_refresh_target="https://example.test/next?token=secret",
            )),
        )

        by_category = {finding.category: finding for finding in collection.findings}
        self.assertEqual(by_category["navigation_changed"].severity, "low")
        self.assertEqual(by_category["meta_refresh"].severity, "low")
        self.assertNotIn("secret", by_category["meta_refresh"].interpretation)
        self.assertIn("?[redacted]", by_category["meta_refresh"].interpretation)

    def test_cross_host_action_is_medium_and_query_is_redacted(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                form_actions=(
                    FormAction("https://collector.example/collect?token=secret#frag", "post"),
                ),
            )),
        )

        by_category = {finding.category: finding for finding in collection.findings}
        self.assertEqual(by_category["cross_host_form"].severity, "medium")
        self.assertEqual(
            by_category["cross_host_form"].confidence_basis,
            "deterministic_url_comparison",
        )
        self.assertEqual(len(collection.form_actions), 1)
        self.assertTrue(collection.form_actions[0].cross_host)
        self.assertNotIn("secret", collection.form_actions[0].action)
        self.assertNotIn("secret", json.dumps(collection.to_dict()))

    def test_relative_action_is_resolved_against_final_url(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                form_actions=(FormAction("/session/submit?token=secret", "post"),),
            )),
        )

        self.assertEqual(len(collection.form_actions), 1)
        self.assertFalse(collection.form_actions[0].cross_host)
        self.assertEqual(collection.form_actions[0].host, "login.example")
        self.assertNotIn("secret", collection.form_actions[0].action)
        self.assertNotIn("cross_host_form", {f.category for f in collection.findings})

    def test_empty_action_resolves_to_the_page_and_is_not_cross_host(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                form_actions=(FormAction("", "get"),),
            )),
        )

        self.assertTrue(collection.form_actions[0].resolved)
        self.assertFalse(collection.form_actions[0].cross_host)
        self.assertEqual(collection.form_actions[0].host, "login.example")

    def test_non_http_action_is_medium_and_is_not_executed(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                form_actions=(FormAction("javascript:stealCredentials()", "post"),),
            )),
        )

        finding = next(f for f in collection.findings if f.category == "non_http_form_action")
        self.assertEqual(finding.severity, "medium")
        self.assertIn("javascript", finding.fact)
        self.assertEqual(collection.form_actions[0].action, "javascript:[redacted]")
        self.assertNotIn("stealCredentials", collection.form_actions[0].action)

    def test_malformed_action_does_not_crash(self):
        collection = collect_browser_evidence(
            "https://login.example/account",
            FakeInspector(make_result(
                form_count=1,
                form_actions=(FormAction("http://[broken", "post"),),
            )),
        )

        self.assertEqual(collection.status, "collected")
        self.assertEqual(len(collection.form_actions), 1)
        self.assertIn("[unparseable", collection.form_actions[0].action)

    def test_truncation_flags_are_reported(self):
        collection = collect_browser_evidence(
            "https://example.test/",
            FakeInspector(make_result(
                title="t" * 300,
                text_excerpt="x" * 2000,
                text_truncated=True,
                form_count=10,
                form_actions=tuple(FormAction("/f" + str(i), "post") for i in range(10)),
                form_actions_truncated=True,
                iframe_count=10,
                iframes=tuple(IframeInfo(src="/f" + str(i)) for i in range(10)),
                iframes_truncated=True,
            )),
        )

        flags = {item.field: item.truncated for item in collection.truncation}
        self.assertTrue(flags["title"])
        self.assertTrue(flags["text_excerpt"])
        self.assertTrue(flags["form_actions"])
        self.assertTrue(flags["iframes"])

    def test_action_cap_prevents_unbounded_findings(self):
        actions = tuple(
            FormAction("https://collector" + str(i) + ".example/collect", "post")
            for i in range(12)
        )
        collection = collect_browser_evidence(
            "https://example.test/",
            FakeInspector(make_result(form_count=12, form_actions=actions)),
        )

        self.assertEqual(10, len(collection.form_actions))
        self.assertEqual(
            10,
            len([item for item in collection.findings if item.category == "cross_host_form"]),
        )
        flags = {item.field: item.truncated for item in collection.truncation}
        self.assertTrue(flags["form_actions"])

    def test_sanitizers_remove_control_characters_and_redact_urls(self):
        self.assertEqual(sanitize_text("a\x00b\nc", 20), "a b\nc")
        self.assertEqual(
            sanitize_url("https://user:pass@example.test/a?token=secret#frag"),
            "https://example.test/a?[redacted]#[redacted]",
        )
        self.assertEqual(sanitize_url("javascript:alert(1)"), "javascript:[redacted]")
        self.assertEqual(sanitize_text("x" * 10, 4), "xxxx")

    def test_failure_statuses_are_distinct_and_have_reason_codes(self):
        cases = [
            (WorkerUnavailableError("docker missing"), "unavailable", "worker_unavailable"),
            (ContainerStartupError("oci runtime failed"), "unavailable", "container_startup_failed"),
            (InspectionTimeoutError("navigation deadline"), "timeout", "navigation_timeout"),
            (InvalidTargetError("private target"), "blocked", "invalid_target"),
            (DnsResolutionError("dns nxdomain"), "failed", "dns_resolution_failed"),
            (TlsVerificationError("invalid cert"), "failed", "tls_verification_failed"),
            (TargetNavigationError("connection refused"), "failed", "target_navigation_failed"),
            (BrowserInspectionError("bad payload"), "failed", "browser_error"),
            (RuntimeError("unexpected"), "failed", "unexpected_error"),
        ]
        for error, status, reason_code in cases:
            with self.subTest(status=status, error=type(error).__name__):
                collection = collect_browser_evidence(
                    "https://example.test/?token=secret",
                    FakeInspector(error=error),
                )
                self.assertEqual(collection.status, status)
                self.assertEqual(collection.reason_code, reason_code)
                self.assertEqual(collection.findings, ())
                self.assertNotIn("secret", collection.reason)

    def test_collection_from_adapter_error_is_failed(self):
        collection = collection_from_error(
            "https://example.test/?token=secret",
            RuntimeError("bad URL https://user:pass@example.test/a?token=secret#frag"),
        )
        self.assertEqual(collection.status, "failed")
        self.assertEqual(collection.reason_code, "adapter_error")
        self.assertNotIn("token=secret", collection.reason)
        self.assertNotIn("user:pass", collection.reason)
        self.assertNotIn("#frag", collection.reason)

    def test_coverage_documents_unobserved_channels(self):
        collection = collect_browser_evidence(
            "https://example.test/",
            FakeInspector(make_result()),
        )
        coverage = {item.channel: item.status for item in collection.coverage}
        self.assertEqual(coverage["top_level_dom"], "observed")
        self.assertEqual(coverage["network"], "not_collected")
        self.assertEqual(coverage["form_submission"], "not_performed")
        self.assertEqual(coverage["redirect_chain"], "final_url_only")

    def test_report_is_json_serializable(self):
        collection = collect_browser_evidence(
            "https://example.test/",
            FakeInspector(make_result(form_count=1, form_actions=(FormAction("/go", "post"),))),
        )
        encoded = json.dumps(collection.to_dict())
        self.assertIn("finding.form_present", encoded)
        self.assertIn("obs.forms", encoded)


if __name__ == "__main__":
    unittest.main()
