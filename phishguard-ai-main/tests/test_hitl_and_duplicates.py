"""Phase 9 comprehensive regression tests for:
A. Duplicate URL canonical detection, idempotency, staleness, mode distinction, and grouped history.
B. Privacy-preserving feedback lifecycle, abuse rate-limiting, duplicate/conflict controls, and operator guards.
C. Safe human-in-the-loop curation, leakage-free candidate training, gate rejection, promotion, and rollback.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import threading
import time
import unittest
import uuid
from pathlib import Path
from urllib.parse import quote

from api import create_app
from feedback import (
    FEEDBACK_STATUS_ACCEPTED,
    FEEDBACK_STATUS_DUPLICATE,
    FEEDBACK_STATUS_INCLUDED_DATASET,
    FEEDBACK_STATUS_PENDING,
    FEEDBACK_STATUS_REJECTED,
    FEEDBACK_STATUS_REVIEWED,
    FEEDBACK_STATUS_USED_TRAINING,
    export_feedback_records,
    get_feedback_summary,
    sanitize_url_for_feedback,
    submit_feedback,
)
from feedback_pipeline import (
    PromotionThresholds,
    curate_feedback_dataset,
    evaluate_promotion_gates,
    get_lifecycle_status,
    promote_candidate_version,
    register_candidate_evaluation,
    review_feedback_entry,
    rollback_model_version,
    snapshot_artifacts_dir,
)
from scan_service import (
    SCAN_STATE_COMPLETED,
    SCAN_STATE_FAILED,
    SCAN_STATE_PARTIAL,
    ScanManager,
    canonicalize_url_for_lookup,
    load_model_bundle,
    verify_artifact_integrity,
)
import train

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp_hitl"


async def _asgi_request(
    app,
    method: str,
    path_and_query: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    path, _, query_string = path_and_query.partition("?")
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8000"), (b"origin", b"http://127.0.0.1:5173")]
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
        "client": ("127.0.0.1", 54321),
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
    parsed = json.loads(raw_body) if raw_body else {}
    return status_code, resp_headers, parsed


def _req(
    app,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    return asyncio.run(_asgi_request(app, method, path, body=body, headers=headers))


def _poll_until_done(app, scan_id: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        code, _, data = _req(app, "GET", f"/api/scan/{scan_id}")
        if code == 200 and data.get("is_terminal"):
            return data
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not reach terminal state in {timeout_s}s")


def _synthetic_csv(path: Path, n_pairs: int = 36) -> None:
    lines = ["url,label"]
    for i in range(n_pairs):
        lines.append(f"https://docs-portal-{i:03d}.org/guide/page,legitimate")
        lines.append(f"http://192.168.{1 + (i // 200)}.{(i % 200) + 1}/login/verify-account-{i}?acc={i},phishing")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class DuplicateScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_model_bundle()

    def test_canonical_url_preserves_query_and_path_while_normalizing_scheme_host_port(self):
        c1 = canonicalize_url_for_lookup("HTTPS://Example.COM:443")
        c2 = canonicalize_url_for_lookup("example.com/")
        self.assertEqual(c1, "https://example.com/")
        self.assertEqual(c2, "https://example.com/")

        q1 = canonicalize_url_for_lookup("https://example.com/item?id=100#top")
        q2 = canonicalize_url_for_lookup("https://example.com/item?id=200")
        self.assertNotEqual(q1, q2)

        p1 = canonicalize_url_for_lookup("https://example.com/login")
        p2 = canonicalize_url_for_lookup("https://example.com/about")
        self.assertNotEqual(p1, p2)

        http_default = canonicalize_url_for_lookup("HTTP://example.org:80/a")
        http_custom = canonicalize_url_for_lookup("http://example.org:8080/a")
        self.assertEqual(http_default, "http://example.org/a")
        self.assertEqual(http_custom, "http://example.org:8080/a")

    def test_lookup_rescan_modes_idempotency_staleness_and_grouped_history(self):
        app = create_app(bundle=self.bundle)
        try:
            # 1. Not found initially
            c0, _, lk0 = _req(app, "GET", "/api/scans/lookup?url=https://wikipedia.org")
            self.assertEqual(c0, 200)
            self.assertFalse(lk0["found"])
            self.assertEqual(lk0["total_scans"], 0)

            # 2. First scan
            _, _, s1 = _req(
                app,
                "POST",
                "/api/scan",
                body=json.dumps({
                    "url": "https://wikipedia.org?secret=abc123",
                    "use_browser": False,
                    "idempotency_key": "click-once-001",
                }).encode(),
            )
            fin1 = _poll_until_done(app, s1["scan_id"])
            self.assertEqual(fin1["status"], SCAN_STATE_COMPLETED)
            self.assertFalse(fin1["is_rescan"])
            self.assertIsNone(fin1["previous_scan_id"])

            # 3. Network retry / accidental double-click with same idempotency_key returns same job cleanly
            _, _, retry_s = _req(
                app,
                "POST",
                "/api/scan",
                body=json.dumps({
                    "url": "https://WIKIPEDIA.ORG:443/?secret=abc123",
                    "use_browser": False,
                    "idempotency_key": "click-once-001",
                }).encode(),
            )
            self.assertEqual(retry_s["scan_id"], s1["scan_id"])

            # 4. Lookup with SAME query token finds it without exposing raw secret
            _, _, lk_same = _req(
                app,
                "GET",
                f"/api/scans/lookup?url={quote('wikipedia.org/?secret=abc123', safe='')}&use_browser=false",
            )
            self.assertTrue(lk_same["found"])
            self.assertEqual(lk_same["latest_scan"]["scan_id"], s1["scan_id"])
            self.assertNotIn("abc123", json.dumps(lk_same))

            # 5. Lookup with DIFFERENT query parameter OR DIFFERENT path must NOT match as duplicate!
            _, _, lk_diff_q = _req(
                app,
                "GET",
                f"/api/scans/lookup?url={quote('https://wikipedia.org/?secret=other999', safe='')}",
            )
            self.assertFalse(lk_diff_q["found"])
            _, _, lk_diff_path = _req(
                app,
                "GET",
                f"/api/scans/lookup?url={quote('https://wikipedia.org/wiki/Phishing', safe='')}",
            )
            self.assertFalse(lk_diff_path["found"])

            # 6. Deliberate rescan (force_rescan=True) creates NEW scan record and preserves prior report
            _, _, s2 = _req(
                app,
                "POST",
                "/api/scan",
                body=json.dumps({
                    "url": "https://wikipedia.org/?secret=abc123",
                    "use_browser": True,
                    "force_rescan": True,
                    "idempotency_key": "click-rescan-002",
                }).encode(),
            )
            self.assertNotEqual(s2["scan_id"], s1["scan_id"])
            fin2 = _poll_until_done(app, s2["scan_id"])
            self.assertTrue(fin2["is_rescan"])
            self.assertEqual(fin2["previous_scan_id"], s1["scan_id"])

            # Prior report remains accessible; grouped history groups both under one canonical URL
            rep1_code, _, _ = _req(app, "GET", f"/api/scan/{s1['scan_id']}/report")
            self.assertEqual(rep1_code, 200)

            _, _, hist = _req(app, "GET", "/api/scans?grouped=true")
            self.assertEqual(hist["total"], 2)
            self.assertEqual(len(hist["groups"]), 1)
            self.assertEqual(hist["groups"][0]["scan_count"], 2)
            self.assertEqual(hist["groups"][0]["latest_scan"]["scan_id"], s2["scan_id"])
            self.assertEqual(hist["groups"][0]["previous_scans"][0]["scan_id"], s1["scan_id"])
            self.assertEqual(set(hist["groups"][0]["modes_used"]), {"Standard", "Deep Inspection"})

            # Mode filtering distinguishes Standard vs Deep Inspection cleanly
            _, _, hist_std = _req(app, "GET", "/api/scans?mode=standard")
            self.assertEqual(hist_std["total"], 1)
            _, _, hist_deep = _req(app, "GET", "/api/scans?mode=deep")
            self.assertEqual(hist_deep["total"], 1)
        finally:
            app.state.holder["manager"].close()

    def test_lookup_surfaces_active_partial_failed_and_stale_scans(self):
        mgr = ScanManager(self.bundle, freshness_window_seconds=5.0, history_db_path=":memory:")
        try:
            job = mgr.submit_scan("https://example.com/status-check", use_browser=False, run_async=False)
            self.assertEqual(job.status, SCAN_STATE_COMPLETED)
            # Simulate age > freshness_window
            job._created_mono -= 10.0
            lk_stale = mgr.lookup_url("https://example.com/status-check", use_browser=False)
            self.assertTrue(lk_stale["found"])
            self.assertTrue(lk_stale["latest_scan"]["is_stale"])

            # Verify partial and failed terminal states appear accurately in lookup
            started = threading.Event()
            release = threading.Event()

            def slow_fail(*_args, **_kwargs):
                started.set()
                release.wait(timeout=5.0)
                from evidence import EvidenceCollection
                from browser_inspector import WorkerUnavailableError
                from evidence import collection_from_error
                return collection_from_error("https://partial-site.test/", WorkerUnavailableError("offline"))

            mgr_active = ScanManager(self.bundle, browser_collector=slow_fail, history_db_path=":memory:")
            try:
                active_job = mgr_active.submit_scan("https://partial-site.test/", use_browser=True, run_async=True)
                self.assertTrue(started.wait(timeout=4.0))
                lk_active = mgr_active.lookup_url("https://partial-site.test/", use_browser=True)
                self.assertIsNotNone(lk_active["active_scan"])
                self.assertEqual(lk_active["active_scan"]["scan_id"], active_job.scan_id)

                # Simultaneous duplicate returns active job
                dup_job = mgr_active.submit_scan("HTTPS://PARTIAL-SITE.TEST:443", use_browser=True, run_async=True)
                self.assertEqual(dup_job.scan_id, active_job.scan_id)
                release.set()

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if mgr_active.get_job(active_job.scan_id).status == SCAN_STATE_PARTIAL:
                        break
                    time.sleep(0.05)
                lk_partial = mgr_active.lookup_url("https://partial-site.test/")
                self.assertEqual(lk_partial["latest_scan"]["status"], SCAN_STATE_PARTIAL)
            finally:
                release.set()
                mgr_active.close()

            # Simulate failed scan lookup
            job.status = SCAN_STATE_FAILED
            lk_failed = mgr.lookup_url("https://example.com/status-check")
            self.assertEqual(lk_failed["latest_scan"]["status"], SCAN_STATE_FAILED)
        finally:
            mgr.close()


class FeedbackGovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_model_bundle()

    def setUp(self) -> None:
        TMP_ROOT.mkdir(exist_ok=True)
        self.tmp_dir = TMP_ROOT / f"fb-{uuid.uuid4().hex[:8]}"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.fb_file = self.tmp_dir / "feedback.jsonl"
        self.curated_csv = self.tmp_dir / "curated_feedback.csv"
        self.curated_manifest = self.tmp_dir / "curated_feedback_manifest.json"
        self.versions_dir = self.tmp_dir / "artifacts_versions"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_redacted_placeholder_preserved_and_lifecycle_transitions_work(self):
        cleaned = sanitize_url_for_feedback("https://zudnwm.cyou?[redacted]")
        self.assertEqual(cleaned, "https://zudnwm.cyou/?[redacted]")
        self.assertNotIn("%5B", cleaned)

        ok1, msg1 = submit_feedback(
            url="https://phish-lure.example/login?session=secret123",
            user_response="phishing",
            issue_category="phishing",
            scan_id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            scan_label="Legitimate",
            scan_score=0.14,
            risk_band="Low",
            model_version="prod-test",
            scan_mode="standard",
            browser_status="not_requested",
            notes="Verified phishing\x00\x07 note",
            storage_path=self.fb_file,
        )
        self.assertTrue(ok1)
        self.assertIn("awaiting validation", msg1.lower())

        recs = export_feedback_records(self.fb_file)
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        self.assertTrue(rec["feedback_id"].startswith("fb_"))
        self.assertEqual(rec["validation_status"], FEEDBACK_STATUS_PENDING)
        self.assertEqual(rec["provenance"], "anonymous_web_user")
        self.assertEqual(rec["submitted_label"], 1)
        self.assertNotIn("\x00", rec["notes"])
        self.assertNotIn("secret123", rec["url"])

        # Same scan_id + category is deduplicated
        ok_dup, msg_dup = submit_feedback(
            url="https://phish-lure.example/login?session=different999",
            user_response="phishing",
            issue_category="phishing",
            scan_id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            scan_label="Legitimate",
            scan_score=0.14,
            storage_path=self.fb_file,
        )
        self.assertTrue(ok_dup)
        self.assertIn("already recorded", msg_dup)
        self.assertEqual(len(export_feedback_records(self.fb_file)), 1)

        # Incomplete scan cannot be accepted into training without explicit binary label
        submit_feedback(
            url="https://incomplete.example/path",
            user_response="unsure",
            issue_category="incomplete_scan",
            scan_id="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            scan_label="Legitimate",
            scan_score=0.22,
            storage_path=self.fb_file,
        )
        inc_rec = [r for r in export_feedback_records(self.fb_file) if r["issue_category"] == "incomplete_scan"][0]
        with self.assertRaises(ValueError):
            review_feedback_entry(inc_rec["feedback_id"], FEEDBACK_STATUS_ACCEPTED, storage_path=self.fb_file)

        # Explicitly review & curate clean feedback
        review_feedback_entry(
            rec["feedback_id"],
            FEEDBACK_STATUS_ACCEPTED,
            verified_label=1,
            reviewer_note="Confirmed lure",
            storage_path=self.fb_file,
        )
        review_feedback_entry(
            inc_rec["feedback_id"],
            FEEDBACK_STATUS_REJECTED,
            reviewer_note="No binary label",
            storage_path=self.fb_file,
        )

        # Add clean non-redacted entry + conflict entry
        submit_feedback(
            url="https://clean-new-site.example/docs",
            user_response="legitimate",
            issue_category="appears_legitimate",
            scan_label="Legitimate",
            scan_score=0.05,
            storage_path=self.fb_file,
        )
        submit_feedback(
            url="https://conflict-domain.example/pay",
            user_response="legitimate",
            scan_label="Legitimate",
            scan_score=0.05,
            storage_path=self.fb_file,
        )
        submit_feedback(
            url="https://conflict-domain.example/pay",
            user_response="suspicious",
            scan_label="Legitimate",
            scan_score=0.05,
            storage_path=self.fb_file,
        )
        summary_before_curation = get_feedback_summary(storage_path=self.fb_file)
        self.assertEqual(summary_before_curation["conflicts"], 1)

        # Approve all accepted records except conflicting pair approves conflicts cleanly quarantined
        all_recs = export_feedback_records(self.fb_file)
        for item in all_recs:
            if item["url"].startswith("https://conflict-domain.example") or item["url"].startswith("https://clean-new-site.example"):
                review_feedback_entry(item["feedback_id"], FEEDBACK_STATUS_ACCEPTED, storage_path=self.fb_file)

        manifest = curate_feedback_dataset(
            storage_path=self.fb_file,
            output_csv=self.curated_csv,
            manifest_path=self.curated_manifest,
        )
        self.assertGreaterEqual(manifest["conflicts_excluded"], 2)
        self.assertGreaterEqual(manifest["exported_rows"], 1)
        self.assertTrue(self.curated_csv.exists())
        csv_text = self.curated_csv.read_text(encoding="utf-8")
        self.assertIn("https://clean-new-site.example/docs", csv_text)
        self.assertNotIn("conflict-domain.example", csv_text)

    def test_api_feedback_rate_limit_scan_binding_and_operator_auth(self):
        saved_env = {k: os.environ.get(k) for k in (
            "PHISHGUARD_FEEDBACK_FILE",
            "PHISHGUARD_CURATED_CSV",
            "PHISHGUARD_CURATED_MANIFEST",
            "PHISHGUARD_VERSIONS_DIR",
            "PHISHGUARD_OPERATOR_TOKEN",
        )}
        os.environ["PHISHGUARD_FEEDBACK_FILE"] = str(self.fb_file)
        os.environ["PHISHGUARD_CURATED_CSV"] = str(self.curated_csv)
        os.environ["PHISHGUARD_CURATED_MANIFEST"] = str(self.curated_manifest)
        os.environ["PHISHGUARD_VERSIONS_DIR"] = str(self.versions_dir)
        os.environ.pop("PHISHGUARD_OPERATOR_TOKEN", None)

        app_no_op = create_app(bundle=self.bundle, feedback_rate_limit_per_min=2)
        app_op = create_app(bundle=self.bundle, operator_token="op-secret-xyz")
        try:
            # 1. Operator endpoints disabled by default -> 403
            op_code, _, op_err = _req(app_no_op, "GET", "/api/operator/feedback")
            self.assertEqual(op_code, 403)
            self.assertEqual(op_err["error"]["code"], "operator_disabled")

            # 2. Scan-bound feedback uses authoritative ML score from active job + enforces rate limit
            _, _, created = _req(app_no_op, "POST", "/api/scan", body=json.dumps({"url": "https://github.com"}).encode())
            _poll_until_done(app_no_op, created["scan_id"])

            f1, _, r1 = _req(
                app_no_op,
                "POST",
                "/api/feedback",
                body=json.dumps({
                    "url": "https://spoofed-client.example/",
                    "scan_id": created["scan_id"],
                    "user_response": "legitimate",
                    "issue_category": "appears_legitimate",
                    "scan_label": "Phishing",  # Client tries to spoof ML score/label
                    "scan_score": 0.99,
                }).encode(),
            )
            self.assertEqual(f1, 200)
            self.assertEqual(r1["validation_status"], FEEDBACK_STATUS_PENDING)
            stored = export_feedback_records(self.fb_file)[0]
            # Server-side ScanJob authoritative snapshot overrode forged client url & label
            self.assertIn("github.com", stored["url"])
            self.assertEqual(stored["scan_label"], "Legitimate")
            self.assertLess(stored["scan_score"], 0.5)

            f2, _, _ = _req(
                app_no_op,
                "POST",
                "/api/feedback",
                body=json.dumps({
                    "url": "https://other.example/",
                    "user_response": "suspicious",
                    "scan_label": "Legitimate",
                    "scan_score": 0.1,
                }).encode(),
            )
            self.assertEqual(f2, 200)
            f3, _, e3 = _req(
                app_no_op,
                "POST",
                "/api/feedback",
                body=json.dumps({
                    "url": "https://third.example/",
                    "user_response": "suspicious",
                    "scan_label": "Legitimate",
                    "scan_score": 0.1,
                }).encode(),
            )
            self.assertEqual(f3, 429)
            self.assertEqual(e3["error"]["code"], "rate_limited")

            # 3. With PHISHGUARD_OPERATOR_TOKEN set, wrong token -> 401, valid token -> 200
            c_unauth, _, _ = _req(app_op, "GET", "/api/operator/feedback", headers={"X-Operator-Token": "wrong"})
            self.assertEqual(c_unauth, 401)
            c_auth, _, recs_resp = _req(app_op, "GET", "/api/operator/feedback", headers={"X-Operator-Token": "op-secret-xyz"})
            self.assertEqual(c_auth, 200)
            self.assertEqual(recs_resp["total"], 2)

            # Authenticated operator review + curate over API works safely
            target_fid = recs_resp["records"][0]["feedback_id"]
            c_rev, _, rev_resp = _req(
                app_op,
                "POST",
                "/api/operator/feedback/review",
                headers={"X-Operator-Token": "op-secret-xyz"},
                body=json.dumps({"feedback_id": target_fid, "decision": "accepted_candidate", "verified_label": 0}).encode(),
            )
            self.assertEqual(c_rev, 200)
            self.assertTrue(rev_resp["ok"])

            c_cur, _, cur_resp = _req(app_op, "POST", "/api/operator/feedback/curate", headers={"X-Operator-Token": "op-secret-xyz"})
            self.assertEqual(c_cur, 200)
            self.assertEqual(cur_resp["manifest"]["exported_rows"], 1)

            c_sum, _, sum_resp = _req(app_op, "GET", "/api/feedback/summary")
            self.assertEqual(c_sum, 200)
            self.assertFalse(sum_resp["automatic_training_enabled"])
            self.assertEqual(sum_resp["feedback_summary"]["total"], 2)
            self.assertEqual(sum_resp["feedback_summary"]["curated_samples"], 1)
        finally:
            app_no_op.state.holder["manager"].close()
            app_op.state.holder["manager"].close()
            for k, val in saved_env.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val


class HitlRetrainingGateAndRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        TMP_ROOT.mkdir(exist_ok=True)
        self.tmp_dir = TMP_ROOT / f"hitl-{uuid.uuid4().hex[:8]}"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_isolated_candidate_training_leakage_guard_gate_promotion_and_rollback(self):
        pri_csv = self.tmp_dir / "primary.csv"
        _synthetic_csv(pri_csv, n_pairs=32)

        prod_dir = self.tmp_dir / "prod_artifacts"
        versions_dir = self.tmp_dir / "artifacts_versions"
        fb_file = self.tmp_dir / "feedback.jsonl"
        curated_csv = self.tmp_dir / "curated_feedback.csv"
        curated_manifest = self.tmp_dir / "curated_feedback_manifest.json"

        # 1. Train baseline production model in isolated temp prod_dir
        rc_base = train.main([
            "--csv", str(pri_csv),
            "--primary-only",
            "--cv-folds", "0",
            "--jobs", "1",
            "--version-id", "v1-baseline",
            "--output-dir", str(prod_dir),
        ])
        self.assertEqual(rc_base, 0)
        verify_artifact_integrity(prod_dir)

        # Snapshot baseline SHA-256 hashes of REAL repository artifacts/ too so we prove zero side-effects
        real_manifest_bytes = (BASE_DIR / "artifacts" / "manifest.json").read_bytes()

        # 2. Submit feedback: one domain from Calib/Test split (docs-portal-001.org -> leakage test)
        # and one brand new domain (https://fresh-brand-new-fb.org/login)
        submit_feedback(
            url="https://docs-portal-001.org/guide/page",
            user_response="suspicious",
            scan_label="Legitimate",
            scan_score=0.1,
            storage_path=fb_file,
        )
        submit_feedback(
            url="https://fresh-brand-new-fb.org/login",
            user_response="phishing",
            issue_category="phishing",
            scan_label="Legitimate",
            scan_score=0.2,
            storage_path=fb_file,
        )
        for rec in export_feedback_records(fb_file):
            review_feedback_entry(rec["feedback_id"], FEEDBACK_STATUS_ACCEPTED, verified_label=1, storage_path=fb_file)

        curated_man_data = curate_feedback_dataset(
            storage_path=fb_file,
            output_csv=curated_csv,
            manifest_path=curated_manifest,
        )
        self.assertEqual(curated_man_data["exported_rows"], 2)

        # Deterministic leakage guard unit assertion against held_out_domains
        _, _, leak_stats = train.load_curated_feedback_csv(curated_csv, held_out_domains={"docs-portal-001.org"})
        self.assertEqual(leak_stats["feedback_excluded_leakage"], 1)
        self.assertEqual(leak_stats["feedback_rows_used"], 1)

        # 3. Train candidate using curated feedback WITHOUT touching prod_dir!
        cand_id = "v2-candidate"
        cand_dir = versions_dir / cand_id
        prod_before = hashlib.sha256((prod_dir / "model.joblib").read_bytes()).hexdigest()

        rc_cand = train.main([
            "--csv", str(pri_csv),
            "--primary-only",
            "--feedback-csv", str(curated_csv),
            "--version-id", cand_id,
            "--baseline-dir", str(prod_dir),
            "--versions-dir", str(versions_dir),
            "--output-dir", str(cand_dir),
            "--register-candidate",
            "--cv-folds", "0",
            "--jobs", "1",
        ])
        self.assertEqual(rc_cand, 0)
        # Production dir & real repo artifacts must remain untouched before explicit promotion!
        self.assertEqual(hashlib.sha256((prod_dir / "model.joblib").read_bytes()).hexdigest(), prod_before)
        self.assertEqual((BASE_DIR / "artifacts" / "manifest.json").read_bytes(), real_manifest_bytes)

        # Verify domain leakage guard & metadata lineage inside candidate
        import joblib
        cand_meta = joblib.load(cand_dir / "metadata.joblib")
        self.assertEqual(cand_meta["training"]["domain_overlap"], 0)
        self.assertEqual(cand_meta["training"]["model_version"], cand_id)
        self.assertEqual(cand_meta["training"]["feedback_rows_read"], 2)
        self.assertGreaterEqual(cand_meta["training"]["feedback_rows_used"], 1)

        # Verify registry entry passed gates
        status = get_lifecycle_status(
            artifacts_dir=prod_dir,
            versions_dir=versions_dir,
            feedback_storage_path=fb_file,
            curated_manifest_path=curated_manifest,
        )
        self.assertTrue(status["latest_candidate"]["gate_passed"])

        # 4. Gate REJECTION test: forged degraded candidate is blocked by evaluate_promotion_gates + promote
        bad_meta = {
            "metrics": [{"model": "Ensemble RF+HGB (Platt Calibrated)", "roc_auc": 0.52, "f1": 0.40, "fpr": 0.35, "brier_score": 0.40, "ece": 0.30}],
            "training": {"domain_overlap": 0, "rows_test": 100},
            "calibration": {"uncalibrated_brier": 0.1, "calibrated_brier": 0.40},
        }
        prod_meta = joblib.load(prod_dir / "metadata.joblib")
        gate_bad = evaluate_promotion_gates(bad_meta, prod_meta, PromotionThresholds())
        self.assertFalse(gate_bad["passed"])
        self.assertGreaterEqual(len(gate_bad["reasons"]), 3)

        bad_dir = self.tmp_dir / "bad_cand"
        snapshot_artifacts_dir(cand_dir, bad_dir)
        joblib.dump(bad_meta, bad_dir / "metadata.joblib")
        from generate_manifest import generate_manifest
        generate_manifest(bad_dir)
        bad_entry = register_candidate_evaluation(bad_dir, version_id="v-bad-cand", production_dir=prod_dir, versions_dir=versions_dir)
        self.assertFalse(bad_entry["gate_passed"])
        with self.assertRaises(ValueError):
            promote_candidate_version("v-bad-cand", artifacts_dir=prod_dir, versions_dir=versions_dir)

        # 5. Explicit promotion of passing candidate + instant rollback back to v1-baseline
        prom_res = promote_candidate_version(
            cand_id,
            artifacts_dir=prod_dir,
            versions_dir=versions_dir,
            feedback_storage_path=fb_file,
        )
        self.assertEqual(prom_res["promoted_version"], cand_id)
        verify_artifact_integrity(prod_dir)
        promoted_meta = joblib.load(prod_dir / "metadata.joblib")
        self.assertEqual(promoted_meta["training"]["model_version"], cand_id)

        # Rollback restores v1-baseline cleanly!
        rb_res = rollback_model_version("previous", artifacts_dir=prod_dir, versions_dir=versions_dir)
        self.assertFalse(rb_res["noop"])
        verify_artifact_integrity(prod_dir)
        restored_meta = joblib.load(prod_dir / "metadata.joblib")
        self.assertEqual(restored_meta["training"]["model_version"], "v1-baseline")
        self.assertEqual(hashlib.sha256((prod_dir / "model.joblib").read_bytes()).hexdigest(), prod_before)


if __name__ == "__main__":
    unittest.main()
