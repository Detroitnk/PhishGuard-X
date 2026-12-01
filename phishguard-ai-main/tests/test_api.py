"""Comprehensive unit & ASGI integration tests for scan_service and api.*."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from api import create_app
from browser_inspector import (
    DockerObscuraInspector,
    FormAction,
    InspectionResult,
    InspectionTimeoutError,
    InvalidTargetError,
    WorkerUnavailableError,
    _clean_url,
)
from evidence import collect_browser_evidence, collection_from_error
from scan_service import (
    SCAN_STATE_CANCELLED,
    SCAN_STATE_COMPLETED,
    SCAN_STATE_FAILED,
    SCAN_STATE_PARTIAL,
    ModelBundle,
    ScanManager,
    collect_browser_inspection,
    load_model_bundle,
)

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp"


async def _asgi_request(
    app,
    method: str,
    path: str,
    *,
    query_string: str = "",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    client_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], dict | str]:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8000")]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if body is not None and not any(k == b"content-length" for k, _ in raw_headers):
        raw_headers.append((b"content-length", str(len(body)).encode("latin-1")))
    if body is not None and not any(k == b"content-type" for k, _ in raw_headers):
        raw_headers.append((b"content-type", b"application/json"))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "headers": raw_headers,
        "client": (client_host, 54321),
        "server": ("127.0.0.1", 8000),
    }

    payload_sent = False

    async def receive():
        nonlocal payload_sent
        if not payload_sent:
            payload_sent = True
            return {"type": "http.request", "body": body or b"", "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    raw_body = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        return status_code, resp_headers, json.loads(raw_body) if raw_body else {}
    except json.JSONDecodeError:
        return status_code, resp_headers, raw_body


def _req(app, method: str, path: str, **kwargs):
    return asyncio.run(_asgi_request(app, method, path, **kwargs))


def _poll_until_done(app, scan_id: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        status, _, data = _req(app, "GET", f"/api/scan/{scan_id}")
        if status == 200 and isinstance(data, dict) and data.get("is_terminal"):
            return data
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_s}s")


class FakeInspector:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def inspect(self, url):
        if self.error is not None:
            raise self.error
        return self.result


class PhishGuardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_model_bundle()

    def setUp(self):
        TMP_ROOT.mkdir(exist_ok=True)
        self.tmp_dir = TMP_ROOT / f"api-{uuid.uuid4().hex[:8]}"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_health_and_model_endpoints_hide_host_paths(self):
        app = create_app(bundle=self.bundle)
        st_code, hdrs, body = _req(app, "GET", "/api/health")
        self.assertEqual(st_code, 200)
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["model_loaded"])
        self.assertTrue(body["integrity_verified"])
        self.assertNotIn("docker_path", json.dumps(body))
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

        m_code, _, model_body = _req(app, "GET", "/api/model")
        self.assertEqual(m_code, 200)
        self.assertTrue(len(model_body["metrics"]) >= 2)
        self.assertTrue(len(model_body["feature_importances"]) >= 10)
        self.assertNotIn("C:\\", json.dumps(model_body))

    def test_degraded_health_when_model_unavailable(self):
        app = create_app(bundle=None)
        code, _, body = _req(app, "GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "degraded")
        self.assertFalse(body["model_loaded"])

        m_code, _, err = _req(app, "GET", "/api/model")
        self.assertEqual(m_code, 503)
        self.assertEqual(err["error"]["code"], "model_unavailable")

    def test_request_validation_and_malformed_inputs(self):
        app = create_app(bundle=self.bundle)

        c1, _, e1 = _req(app, "POST", "/api/scan", body=b"{not-json")
        self.assertEqual(c1, 400)
        self.assertEqual(e1["error"]["code"], "invalid_json")

        c2, _, e2 = _req(app, "POST", "/api/scan", body=b'{"url": "https://example.com", "extra": 1}')
        self.assertEqual(c2, 422)
        self.assertEqual(e2["error"]["code"], "validation_error")

        c3, _, e3 = _req(app, "POST", "/api/scan", body=b'{"url": "http://bad url.com"}')
        self.assertEqual(c3, 422)
        self.assertEqual(e3["error"]["code"], "invalid_url")

        oversized = json.dumps({"url": "https://example.com/" + "a" * 9000}).encode("utf-8")
        c4, _, e4 = _req(app, "POST", "/api/scan", body=oversized)
        self.assertEqual(c4, 413)
        self.assertEqual(e4["error"]["code"], "payload_too_large")

        c5, _, _ = _req(app, "GET", "/api/scan/invalid-id!")
        self.assertEqual(c5, 400)

        c6, _, _ = _req(app, "GET", "/api/scan/" + ("a" * 32))
        self.assertEqual(c6, 404)

    def test_static_scan_lifecycle_report_insights_and_history(self):
        app = create_app(bundle=self.bundle)
        code, _, created = _req(
            app,
            "POST",
            "/api/scan",
            body=json.dumps({"url": "https://www.google.com?token=secret999", "use_browser": False}).encode(),
        )
        self.assertEqual(code, 202)
        scan_id = created["scan_id"]
        self.assertNotIn("secret999", created["url"])

        final = _poll_until_done(app, scan_id)
        self.assertEqual(final["status"], SCAN_STATE_COMPLETED)
        self.assertFalse(final["partial"])

        r_code, _, report = _req(app, "GET", f"/api/scan/{scan_id}/report")
        self.assertEqual(r_code, 200)
        self.assertEqual(report["ml"]["label"], 0)
        self.assertEqual(report["browser"]["status"], "not_requested")
        self.assertFalse(report["preview"]["available"])
        self.assertNotIn("secret999", json.dumps(report))
        self.assertIn("does not mean the page is safe", report["verdict"]["non_safety_note"])
        footprint_map = {m["metric"]: m["value"] for m in report["footprint"]}
        for channel in ("IPs", "Links", "Scripts", "Forms", "Iframes", "TLS certs", "Cookies", "Files"):
            self.assertEqual(footprint_map[channel], "Not available")

        i_code, _, insights = _req(app, "GET", f"/api/scan/{scan_id}/insights")
        self.assertEqual(i_code, 200)
        self.assertEqual(len(insights["feature_measurements"]), 19)
        self.assertIn("google.com", "\n".join(insights["iocs"]["domains"]))
        self.assertNotIn("secret999", json.dumps(insights))

        h_code, _, hist = _req(app, "GET", "/api/scans", query_string="q=google")
        self.assertEqual(h_code, 200)
        self.assertEqual(hist["total"], 1)
        self.assertEqual(hist["items"][0]["scan_id"], scan_id)

        d_code, _, _ = _req(app, "DELETE", f"/api/scans/{scan_id}")
        self.assertEqual(d_code, 200)
        h_code2, _, hist2 = _req(app, "GET", "/api/scans")
        self.assertEqual(h_code2, 200)
        self.assertEqual(hist2["total"], 0)

    def test_dual_engine_scan_and_strict_allow_private_false_enforcement(self):
        observed_flags: list[bool] = []
        fake_res = InspectionResult(
            requested_url="https://login.example.test/auth?token=tok123",
            final_url="https://collect.evil.example/post?token=tok123",
            title="Account Verify [click]",
            text_excerpt="Confirm password.",
            form_count=1,
            password_field_count=1,
            form_actions=(FormAction("https://exfil.evil.example/steal?token=tok123", "POST"),),
            link_count=4,
            iframe_count=1,
            meta_refresh=True,
            script_count=2,
            elapsed_ms=42,
            image="h4ckf0r0day/obscura@sha256:test",
        )

        def collector(url: str, allow_private: bool):
            observed_flags.append(allow_private)
            return collect_browser_evidence(url, FakeInspector(result=fake_res))

        app = create_app(bundle=self.bundle, browser_collector=collector)
        code, _, created = _req(
            app,
            "POST",
            "/api/scan",
            body=json.dumps({"url": "https://login.example.test/auth?token=tok123", "use_browser": True}).encode(),
        )
        self.assertEqual(code, 202)
        final = _poll_until_done(app, created["scan_id"])
        self.assertEqual(final["status"], SCAN_STATE_COMPLETED)
        self.assertEqual(observed_flags, [False])

        _, _, report = _req(app, "GET", f"/api/scan/{created['scan_id']}/report")
        self.assertTrue(report["browser"]["collected"])
        self.assertEqual(report["verdict"]["assessment_level"], "elevated")
        self.assertNotIn("tok123", json.dumps(report))

        _, _, insights = _req(app, "GET", f"/api/scan/{created['scan_id']}/insights")
        self.assertTrue(insights["redirect_timeline"]["changed"])
        self.assertIn("exfil.evil.example", insights["iocs"]["domains"])
        self.assertNotIn("tok123", json.dumps(insights))

    def test_partial_scans_on_timeout_unavailable_and_ssrf_blocked(self):
        for err, expected_reason in (
            (WorkerUnavailableError("daemon offline"), "worker_unavailable"),
            (InspectionTimeoutError("deadline exceeded"), "navigation_timeout"),
        ):
            with self.subTest(expected_reason=expected_reason):
                def fail_collector(url: str, allow_private: bool, exc=err):
                    self.assertFalse(allow_private)
                    return collect_browser_evidence(url, FakeInspector(error=exc))

                app = create_app(bundle=self.bundle, browser_collector=fail_collector)
                _, _, created = _req(
                    app,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"url": "https://www.google.com", "use_browser": True}).encode(),
                )
                final = _poll_until_done(app, created["scan_id"])
                self.assertEqual(final["status"], SCAN_STATE_PARTIAL)
                self.assertTrue(final["partial"])

                code, _, report = _req(app, "GET", f"/api/scan/{created['scan_id']}/report")
                self.assertEqual(code, 200)
                self.assertTrue(report["partial"])
                self.assertEqual(report["browser"]["reason_code"], expected_reason)

        # Real SSRF validation integration check against private/metadata target
        def real_ssrf_check_only(url: str, allow_private: bool):
            self.assertFalse(allow_private)
            try:
                _clean_url(url, allow_private_network=allow_private)
            except Exception as exc:
                return collect_browser_evidence(url, FakeInspector(error=exc))
            raise AssertionError("Private/metadata target must be blocked")

        app_ssrf = create_app(bundle=self.bundle, browser_collector=real_ssrf_check_only)
        for blocked_target in ("http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/", "http://0177.0.0.1/"):
            with self.subTest(blocked_target=blocked_target):
                _, _, created = _req(
                    app_ssrf,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"url": blocked_target, "use_browser": True}).encode(),
                )
                final = _poll_until_done(app_ssrf, created["scan_id"])
                self.assertEqual(final["status"], SCAN_STATE_PARTIAL)
                _, _, rep = _req(app_ssrf, "GET", f"/api/scan/{created['scan_id']}/report")
                self.assertEqual(rep["browser"]["status"], "blocked")
                self.assertEqual(rep["browser"]["reason_code"], "invalid_target")

    def test_in_progress_409_cancellation_and_deduplication(self):
        started = threading.Event()
        release = threading.Event()

        def blocking_collector(url: str, allow_private: bool):
            started.set()
            release.wait(timeout=5.0)
            return collection_from_error(url, WorkerUnavailableError("stopped"))

        app = create_app(bundle=self.bundle, browser_collector=blocking_collector)
        try:
            _, _, first = _req(
                app,
                "POST",
                "/api/scan",
                body=json.dumps({"url": "https://www.google.com", "use_browser": True}).encode(),
            )
            self.assertTrue(started.wait(timeout=4.0))

            # Duplicate active scan returns existing scan_id
            _, _, second = _req(
                app,
                "POST",
                "/api/scan",
                body=json.dumps({"url": "https://www.google.com", "use_browser": True}).encode(),
            )
            self.assertEqual(second["scan_id"], first["scan_id"])

            # Report returns 409 while still in progress
            r_code, _, err = _req(app, "GET", f"/api/scan/{first['scan_id']}/report")
            self.assertEqual(r_code, 409)
            self.assertEqual(err["error"]["code"], "scan_in_progress")

            # Cancellation transitions cleanly to CANCELLED once running task yields
            c_code, _, _ = _req(app, "POST", f"/api/scan/{first['scan_id']}/cancel")
            self.assertEqual(c_code, 200)
        finally:
            release.set()

        final = _poll_until_done(app, first["scan_id"])
        self.assertEqual(final["status"], SCAN_STATE_CANCELLED)
        r_after, _, _ = _req(app, "GET", f"/api/scan/{first['scan_id']}/report")
        self.assertEqual(r_after, 422)

    def test_failed_scan_sanitizes_internal_errors(self):
        broken_bundle = ModelBundle(model=object(), metadata={}, calibrator=None, integrity_verified=True)
        manager = ScanManager(broken_bundle, history_db_path=":memory:")
        try:
            job = manager.submit_scan("https://www.google.com", use_browser=False, run_async=False)
            self.assertEqual(job.status, SCAN_STATE_FAILED)
            self.assertEqual(job.error_code, "scan_execution_error")
            self.assertNotIn("Traceback", job.error_message or "")
        finally:
            manager.close()

    def test_cors_allowlist_rate_limit_bearer_auth_and_feedback(self):
        # 1. CORS checks
        app = create_app(bundle=self.bundle, rate_limit_per_min=2)
        ok_code, ok_hdrs, _ = _req(
            app,
            "OPTIONS",
            "/api/scan",
            headers={
                "origin": "http://127.0.0.1:5173",
                "access-control-request-method": "POST",
            },
        )
        self.assertEqual(ok_code, 200)
        self.assertEqual(ok_hdrs.get("access-control-allow-origin"), "http://127.0.0.1:5173")

        _, bad_hdrs, _ = _req(
            app,
            "OPTIONS",
            "/api/scan",
            headers={
                "origin": "https://malicious.example",
                "access-control-request-method": "POST",
            },
        )
        self.assertNotIn("access-control-allow-origin", bad_hdrs)

        # 2. Rate limiting (limit=2 per minute)
        p1, _, _ = _req(app, "POST", "/api/scan", body=b'{"url":"https://a.example"}')
        p2, _, _ = _req(app, "POST", "/api/scan", body=b'{"url":"https://b.example"}')
        p3, h3, e3 = _req(app, "POST", "/api/scan", body=b'{"url":"https://c.example"}')
        self.assertEqual(p1, 202)
        self.assertEqual(p2, 202)
        self.assertEqual(p3, 429)
        self.assertEqual(e3["error"]["code"], "rate_limited")
        self.assertIn("retry-after", h3)

        # 3. Optional bearer token guard
        auth_app = create_app(bundle=self.bundle, api_token="top-secret-token")
        hc, _, _ = _req(auth_app, "GET", "/api/health")
        self.assertEqual(hc, 200)
        unauth, _, _ = _req(auth_app, "GET", "/api/scans")
        self.assertEqual(unauth, 401)
        authed, _, _ = _req(
            auth_app,
            "GET",
            "/api/scans",
            headers={"authorization": "Bearer top-secret-token"},
        )
        self.assertEqual(authed, 200)

        # 4. Feedback endpoint writes sanitized record cleanly to temp file
        fb_file = self.tmp_dir / "feedback.jsonl"
        with mock.patch.dict(os.environ, {"PHISHGUARD_FEEDBACK_FILE": str(fb_file)}):
            fb_code, _, fb_body = _req(
                app,
                "POST",
                "/api/feedback",
                body=json.dumps({
                    "url": "https://www.google.com/?token=secretXYZ",
                    "user_response": "legitimate",
                    "scan_label": "Legitimate",
                    "scan_score": 0.12,
                    "risk_band": "Low Lexical Risk",
                    "notes": "Verified search home",
                }).encode(),
            )
        self.assertEqual(fb_code, 200)
        self.assertTrue(fb_body["ok"])
        self.assertEqual(fb_body["summary"]["total"], 1)
        self.assertNotIn("secretXYZ", fb_file.read_text(encoding="utf-8"))

    def test_schemeless_url_normalization_scheme_rejection_and_enriched_metadata(self):
        app = create_app(bundle=self.bundle)

        # Non-HTTP(S) schemes must be rejected cleanly with HTTP 422 before analysis
        for bad_scheme in ("ftp://example.com/file", "javascript:alert(1)", "file:///etc/passwd"):
            with self.subTest(bad_scheme=bad_scheme):
                code, _, err = _req(
                    app,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"url": bad_scheme, "use_browser": False}).encode(),
                )
                self.assertEqual(code, 422)
                self.assertEqual(err["error"]["code"], "invalid_url")

        # Schemeless hostname normalizes to https:// and exposes path/query count without query secret
        c_ok, _, created = _req(
            app,
            "POST",
            "/api/scan",
            body=json.dumps({"url": "instagram.com/accounts/login?next=secret42", "use_browser": False}).encode(),
        )
        self.assertEqual(c_ok, 202)
        self.assertTrue(created["url"].startswith("https://instagram.com/"))
        self.assertNotIn("[redacted URL]", created["url"])
        self.assertNotIn("secret42", created["url"])

        final = _poll_until_done(app, created["scan_id"])
        self.assertEqual(final["status"], SCAN_STATE_COMPLETED)

        _, _, rep = _req(app, "GET", f"/api/scan/{created['scan_id']}/report")
        self.assertEqual(rep["target"]["hostname"], "instagram.com")
        self.assertEqual(rep["target"]["normalized_path"], "/accounts/login")
        self.assertTrue(rep["target"]["has_query"])
        self.assertEqual(rep["target"]["query_param_count"], 1)
        self.assertNotIn("secret42", json.dumps(rep))
        cov_map = {c["category"]: c for c in rep["coverage_checks"]}
        self.assertEqual(cov_map["URL Validation & Normalization"]["status"], "Completed")
        self.assertEqual(cov_map["Isolated Browser Inspection"]["status"], "Not requested")

        # Enriched /api/model returns verified split stats & confusion matrices without host paths
        _, _, model_meta = _req(app, "GET", "/api/model")
        self.assertEqual(model_meta["training"]["domain_overlap"], 0)
        self.assertTrue(model_meta["training"]["split_strategy"])
        self.assertIn("confusion_matrix", model_meta["metrics"][0])
        self.assertNotIn("C:\\", json.dumps(model_meta))

    def test_unreachable_example_dns_and_controlled_reachable_end_to_end_flows(self):
        # 1. Intentionally unreachable RFC 2606 .example domain through real DockerObscuraInspector parser
        # Simulates actual obscura CLI NXDOMAIN stderr without needing network/Docker daemon
        import subprocess
        nx_completed = subprocess.CompletedProcess(
            ["docker", "run"],
            1,
            stdout="",
            stderr=(
                "Fetching https://secure-login.account-verify.example/auth/session...\n"
                "Error: Failed to navigate to https://secure-login.account-verify.example/auth/session: "
                "error trying to connect: dns error: failed to lookup address information: Name or service not known"
            ),
        )

        def simulated_obscura_runner(*_args, **_kwargs):
            return nx_completed

        with mock.patch("scan_service.browser_inspector.DockerObscuraInspector") as mock_ctor:
            real_inspector = DockerObscuraInspector(runner=simulated_obscura_runner, timeout=30)
            mock_ctor.return_value = real_inspector
            with self.assertLogs("scan_service", level="WARNING") as captured_logs:
                app_dns = create_app(bundle=self.bundle, browser_collector=collect_browser_inspection)
                c_code, _, created = _req(
                    app_dns,
                    "POST",
                    "/api/scan",
                    body=json.dumps({
                        "url": "https://secure-login.account-verify.example/auth/session?secret=tok123",
                        "use_browser": True,
                    }).encode(),
                )
                self.assertEqual(c_code, 202)
                final_dns = _poll_until_done(app_dns, created["scan_id"])

        self.assertEqual(final_dns["status"], SCAN_STATE_PARTIAL)
        self.assertTrue(final_dns["partial"])
        joined_logs = "\n".join(captured_logs.output)
        self.assertIn("dns_resolution_failed", joined_logs)
        self.assertNotIn("tok123", joined_logs)

        _, _, rep_dns = _req(app_dns, "GET", f"/api/scan/{created['scan_id']}/report")
        self.assertEqual(rep_dns["ml"]["label"], 1)
        self.assertGreaterEqual(rep_dns["ml"]["phishing_probability_pct"], 80.0)
        self.assertLessEqual(rep_dns["ml"]["phishing_probability_pct"], 100.0)
        self.assertEqual(rep_dns["browser"]["status"], "failed")
        self.assertEqual(rep_dns["browser"]["reason_code"], "dns_resolution_failed")
        pills = {p["label"]: p for p in rep_dns["indicators"]}
        self.assertEqual(pills["Browser Inspection"]["value"], "Domain Unreachable (DNS)")
        self.assertEqual(pills["Redirect Check"]["value"], "Unavailable")
        cov = {c["category"]: c for c in rep_dns["coverage_checks"]}
        self.assertEqual(cov["Isolated Browser Inspection"]["status"], "Failed")

        # 2. Controlled reachable fixture verifies real extracted DOM evidence (not merely exit code 0)
        reachable_payload = {
            "final_url": "https://fixture.local/login",
            "title": "Member Portal",
            "text_excerpt": "Sign in to continue.",
            "form_count": 1,
            "password_field_count": 1,
            "form_actions": [{"action": "https://collector.other.example/post", "method": "post"}],
            "link_count": 5,
            "iframe_count": 1,
            "meta_refresh": False,
            "script_count": 3,
        }

        def reachable_runner(*_args, **_kwargs):
            return subprocess.CompletedProcess(["docker", "run"], 0, stdout=json.dumps(reachable_payload), stderr="")

        with mock.patch("scan_service.browser_inspector.DockerObscuraInspector") as mock_ctor_ok:
            mock_ctor_ok.return_value = DockerObscuraInspector(runner=reachable_runner, timeout=30)
            app_ok = create_app(bundle=self.bundle, browser_collector=collect_browser_inspection)
            c2, _, created2 = _req(
                app_ok,
                "POST",
                "/api/scan",
                body=json.dumps({"url": "https://fixture.local/login", "use_browser": True}).encode(),
            )
            self.assertEqual(c2, 202)
            final_ok = _poll_until_done(app_ok, created2["scan_id"])

        self.assertEqual(final_ok["status"], SCAN_STATE_COMPLETED)
        _, _, rep_ok = _req(app_ok, "GET", f"/api/scan/{created2['scan_id']}/report")
        self.assertTrue(rep_ok["browser"]["collected"])
        self.assertEqual(rep_ok["browser"]["page_title"], "Member Portal")
        self.assertTrue(any(f["category"] == "cross_host_form" for f in rep_ok["browser"]["findings"]))
        fp = {m["metric"]: m["value"] for m in rep_ok["footprint"]}
        self.assertEqual(fp["Forms"], "1")
        self.assertEqual(fp["Links"], "5")
        self.assertEqual(fp["Scripts"], "3")
        self.assertEqual(fp["Iframes"], "1")


if __name__ == "__main__":
    unittest.main()
