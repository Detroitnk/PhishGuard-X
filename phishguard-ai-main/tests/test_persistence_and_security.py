"""Regression tests for SQLite scan persistence, fingerprint key stability/rotation, and operator security."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from api import create_app
from browser_inspector import WorkerUnavailableError
from evidence import collection_from_error
from feedback import submit_feedback
from scan_service import (
    SCAN_STATE_COMPLETED,
    SCAN_STATE_FAILED,
    SCAN_STATE_PARTIAL,
    ScanManager,
    load_model_bundle,
    resolve_fingerprint_keys,
)
from scan_store import SCHEMA_VERSION, ScanHistoryStore

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp_persist_sec"


async def _asgi_req(
    app,
    method: str,
    path_and_query: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    client_host: str = "127.0.0.1",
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
        "client": (client_host, 51234),
        "server": ("127.0.0.1", 8000),
    }

    sent_body = False

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body or b"", "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status_code, resp_headers
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            resp_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers", [])}
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    raw_text = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw_text) if raw_text else {}
    except json.JSONDecodeError:
        parsed = {"raw_text": raw_text}
    return status_code, resp_headers, parsed


def _req(
    app,
    method: str,
    path_and_query: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    client_host: str = "127.0.0.1",
):
    return asyncio.run(
        _asgi_req(app, method, path_and_query, body=body, headers=headers, client_host=client_host)
    )


def _poll_done(app, scan_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code, _, data = _req(app, "GET", f"/api/scan/{scan_id}")
        if code == 200 and data.get("is_terminal"):
            return data
        time.sleep(0.03)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout}s")


class PersistentHistoryAndKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_model_bundle()

    def setUp(self) -> None:
        TMP_ROOT.mkdir(exist_ok=True)
        self.tmp_dir = TMP_ROOT / f"run-{uuid.uuid4().hex[:8]}"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.tmp_dir / "scan_history.sqlite3"
        self.key_file = self.tmp_dir / ".fingerprint.key"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(TMP_ROOT, ignore_errors=True)

    def test_sqlite_schema_migration_and_idempotency(self):
        store = ScanHistoryStore(self.db_path)
        try:
            self.assertTrue(store.is_persistent_file)
            conn = sqlite3.connect(str(self.db_path))
            try:
                ver = int(conn.execute("PRAGMA user_version;").fetchone()[0])
                self.assertEqual(ver, SCHEMA_VERSION)
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
                }
                self.assertIn("scans", tables)
                self.assertIn("schema_migrations", tables)
            finally:
                conn.close()
        finally:
            store.close()

        # Opening a second time is cleanly idempotent
        store2 = ScanHistoryStore(self.db_path)
        try:
            self.assertEqual(store2.count_scans(), 0)
        finally:
            store2.close()

    def test_scan_history_reports_lookup_and_secret_redaction_survive_restart(self):
        def partial_browser(url: str, _allow_private: bool):
            return collection_from_error(url, WorkerUnavailableError("Docker offline in test"))

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PHISHGUARD_FINGERPRINT_KEY", None)
            os.environ.pop("PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS", None)
            app1 = create_app(
                bundle=self.bundle,
                browser_collector=partial_browser,
                history_db_path=self.db_path,
                fingerprint_key_file=self.key_file,
            )
            try:
                _, _, h1 = _req(app1, "GET", "/api/health")
                self.assertTrue(h1["storage"]["persistent"])
                self.assertEqual(h1["storage"]["mode"], "sqlite")
                self.assertEqual(h1["fingerprint_key"]["mode"], "local_key_file")
                key_id_1 = h1["fingerprint_key"]["key_id"]
                self.assertTrue(self.key_file.is_file())

                secret_target = "https://alice:topsecretpw123@github.com/login?token=jwtSecret999&api_key=k88"
                c1, _, s1 = _req(app1, "POST", "/api/scan", body=json.dumps({"url": secret_target, "use_browser": False}).encode())
                self.assertEqual(c1, 202)
                fin1 = _poll_done(app1, s1["scan_id"])
                self.assertEqual(fin1["status"], SCAN_STATE_COMPLETED)

                c2, _, s2 = _req(
                    app1,
                    "POST",
                    "/api/scan",
                    body=json.dumps({"url": secret_target, "use_browser": True, "force_rescan": True}).encode(),
                )
                self.assertEqual(c2, 202)
                fin2 = _poll_done(app1, s2["scan_id"])
                self.assertEqual(fin2["status"], SCAN_STATE_PARTIAL)
                self.assertTrue(fin2["is_rescan"])
                self.assertEqual(fin2["previous_scan_id"], s1["scan_id"])
            finally:
                app1.state.holder["manager"].close()

            # Verify no raw secret credentials or token values entered SQLite database bytes
            db_bytes = self.db_path.read_bytes()
            for leaked in (b"topsecretpw123", b"alice:", b"jwtSecret999", b"k88"):
                self.assertNotIn(leaked, db_bytes)

            # Simulate interrupted leftover row before restart
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    """
                    INSERT INTO scans (
                        scan_id, url, canonical_url, url_fingerprint, fingerprint_key_id,
                        use_browser, status, created_at, updated_at, created_epoch
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        "deadbeefdeadbeefdeadbeefdeadbeef",
                        "https://stalled.example/",
                        "https://stalled.example/",
                        "fp_stalled",
                        key_id_1,
                        0,
                        "SUBMITTED",
                        "2026-12-01T00:00:00.000Z",
                        "2026-12-01T00:00:00.000Z",
                        time.time() - 500.0,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            # Backend restart against same SQLite DB & key file
            app2 = create_app(
                bundle=self.bundle,
                browser_collector=partial_browser,
                history_db_path=self.db_path,
                fingerprint_key_file=self.key_file,
            )
            try:
                _, _, h2 = _req(app2, "GET", "/api/health")
                self.assertEqual(h2["fingerprint_key"]["key_id"], key_id_1)
                self.assertEqual(h2["storage"]["total_scans"], 3)

                # Interrupted job marked FAILED cleanly across restart
                _, _, stalled = _req(app2, "GET", "/api/scan/deadbeefdeadbeefdeadbeefdeadbeef")
                self.assertEqual(stalled["status"], SCAN_STATE_FAILED)
                self.assertEqual(stalled["error"]["code"], "interrupted_by_restart")

                # Historical report and insights remain accessible after restart
                rc, _, rep1 = _req(app2, "GET", f"/api/scan/{s1['scan_id']}/report")
                self.assertEqual(rc, 200)
                self.assertEqual(rep1["scan_id"], s1["scan_id"])
                ic, _, ins1 = _req(app2, "GET", f"/api/scan/{s1['scan_id']}/insights")
                self.assertEqual(ic, 200)
                self.assertEqual(ins1["scan_id"], s1["scan_id"])

                # Lookup preserves canonical identity across restarts using persisted key
                lkc, _, lk = _req(app2, "GET", f"/api/scans/lookup?url={quote(secret_target, safe='')}")
                self.assertEqual(lkc, 200)
                self.assertTrue(lk["found"])
                self.assertEqual(lk["total_scans"], 2)
                self.assertEqual(lk["latest_scan"]["scan_id"], s2["scan_id"])

                # Grouped history preserves scans & timestamps after restart
                hc, _, hist = _req(app2, "GET", "/api/scans?grouped=true")
                self.assertEqual(hc, 200)
                self.assertEqual(hist["storage_mode"], "sqlite")
                self.assertEqual(hist["total"], 3)

                # Submitting again on app2 links previous_scan_id to pre-restart s2!
                c3, _, s3 = _req(app2, "POST", "/api/scan", body=json.dumps({"url": secret_target, "use_browser": False}).encode())
                self.assertEqual(c3, 202)
                fin3 = _poll_done(app2, s3["scan_id"])
                self.assertTrue(fin3["is_rescan"])
                self.assertEqual(fin3["previous_scan_id"], s2["scan_id"])

                # Delete one entry persistently
                dc, _, _ = _req(app2, "DELETE", "/api/scans/deadbeefdeadbeefdeadbeefdeadbeef")
                self.assertEqual(dc, 200)
            finally:
                app2.state.holder["manager"].close()

            # Third restart confirms deletion persisted
            app3 = create_app(bundle=self.bundle, history_db_path=self.db_path, fingerprint_key_file=self.key_file)
            try:
                rc404, _, _ = _req(app3, "GET", "/api/scan/deadbeefdeadbeefdeadbeefdeadbeef")
                self.assertEqual(rc404, 404)
                cc, _, clr = _req(app3, "DELETE", "/api/scans")
                self.assertEqual(cc, 200)
                self.assertEqual(clr["cleared"], 3)
            finally:
                app3.state.holder["manager"].close()

    def test_fingerprint_key_fail_closed_in_production_and_rotation_continuity(self):
        # External / production mode without PHISHGUARD_FINGERPRINT_KEY must fail closed
        with mock.patch.dict(os.environ, {"PHISHGUARD_API_ALLOW_EXTERNAL": "1"}, clear=False):
            os.environ.pop("PHISHGUARD_FINGERPRINT_KEY", None)
            with self.assertRaises(RuntimeError):
                resolve_fingerprint_keys()
            with self.assertRaises(RuntimeError):
                ScanManager(self.bundle, history_db_path=self.db_path)

        with mock.patch.dict(os.environ, {"PHISHGUARD_ENV": "production", "PHISHGUARD_FINGERPRINT_KEY": "too-short"}, clear=False):
            with self.assertRaises(ValueError):
                resolve_fingerprint_keys()

        # Key rotation continuity: scan with key v1, rotate to key v2 keeping v1 in PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS
        old_secret = "rotation-key-v1-very-strong-0001"
        new_secret = "rotation-key-v2-very-strong-0002"
        target = "https://wikipedia.org/wiki/Phishing?secret=rot77"

        with mock.patch.dict(os.environ, {"PHISHGUARD_FINGERPRINT_KEY": old_secret}, clear=False):
            os.environ.pop("PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS", None)
            app_v1 = create_app(bundle=self.bundle, history_db_path=self.db_path)
            try:
                _, _, h1 = _req(app_v1, "GET", "/api/health")
                key_id_v1 = h1["fingerprint_key"]["key_id"]
                self.assertNotIn(old_secret, json.dumps(h1))
                _, _, s1 = _req(app_v1, "POST", "/api/scan", body=json.dumps({"url": target}).encode())
                _poll_done(app_v1, s1["scan_id"])
            finally:
                app_v1.state.holder["manager"].close()

        with mock.patch.dict(
            os.environ,
            {
                "PHISHGUARD_FINGERPRINT_KEY": new_secret,
                "PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS": old_secret,
            },
            clear=False,
        ):
            app_v2 = create_app(bundle=self.bundle, history_db_path=self.db_path)
            try:
                _, _, h2 = _req(app_v2, "GET", "/api/health")
                self.assertNotEqual(h2["fingerprint_key"]["key_id"], key_id_v1)
                self.assertEqual(h2["fingerprint_key"]["rotation_keys_loaded"], 1)
                # Ensure neither key secret leaks in health output or SQLite bytes
                self.assertNotIn(new_secret, json.dumps(h2))
                self.assertNotIn(old_secret, json.dumps(h2))

                lk_code, _, lk = _req(app_v2, "GET", f"/api/scans/lookup?url={quote(target, safe='')}")
                self.assertEqual(lk_code, 200)
                self.assertTrue(lk["found"])
                self.assertEqual(lk["total_scans"], 1)
                self.assertEqual(lk["latest_scan"]["scan_id"], s1["scan_id"])

                # New scan computes active v2 fingerprint while linking prior v1 scan as previous_scan_id
                _, _, s2 = _req(app_v2, "POST", "/api/scan", body=json.dumps({"url": target, "force_rescan": True}).encode())
                fin2 = _poll_done(app_v2, s2["scan_id"])
                self.assertTrue(fin2["is_rescan"])
                self.assertEqual(fin2["previous_scan_id"], s1["scan_id"])

                _, _, lk_after = _req(app_v2, "GET", f"/api/scans/lookup?url={quote(target, safe='')}")
                self.assertEqual(lk_after["total_scans"], 2)
            finally:
                app_v2.state.holder["manager"].close()

        raw_db = self.db_path.read_bytes()
        self.assertNotIn(old_secret.encode("utf-8"), raw_db)
        self.assertNotIn(new_secret.encode("utf-8"), raw_db)

    def test_sqlite_io_failure_and_corrupt_json_resilience(self):
        # Passing a directory path as DB triggers safe memory_fallback instead of crashing or leaking host paths
        bad_db_dir = self.tmp_dir / "not_a_file_dir"
        bad_db_dir.mkdir(parents=True, exist_ok=True)
        mgr = ScanManager(self.bundle, history_db_path=bad_db_dir)
        try:
            self.assertEqual(mgr.storage_status()["mode"], "memory_fallback")
            job = mgr.submit_scan("https://github.com", run_async=False)
            self.assertEqual(job.status, SCAN_STATE_COMPLETED)
        finally:
            mgr.close()

        # Corrupt JSON inside persisted DB row degrades gracefully without unhandled 500
        store = ScanHistoryStore(self.db_path)
        store.close()
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, url, canonical_url, url_fingerprint, use_browser,
                    status, stages_json, report_json, insights_json, created_at, updated_at, created_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "dead0001dead0001dead0001dead0001",
                    "https://corrupt.example/",
                    "https://corrupt.example/",
                    "fp_corrupt",
                    0,
                    "COMPLETED",
                    "{not-valid-json",
                    "{broken-report",
                    "{broken-insights",
                    "2026-12-01T00:00:00.000Z",
                    "2026-12-01T00:00:00.000Z",
                    time.time(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        app = create_app(bundle=self.bundle, history_db_path=self.db_path, fingerprint_key_file=self.key_file)
        try:
            hc, _, hist = _req(app, "GET", "/api/scans")
            self.assertEqual(hc, 200)
            self.assertEqual(hist["total"], 1)
            rc, _, rep_err = _req(app, "GET", "/api/scan/dead0001dead0001dead0001dead0001/report")
            self.assertEqual(rc, 422)
            self.assertEqual(rep_err["error"]["code"], "report_unavailable")
        finally:
            app.state.holder["manager"].close()


class OperatorSecurityHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_model_bundle()

    def setUp(self) -> None:
        TMP_ROOT.mkdir(exist_ok=True)
        self.tmp_dir = TMP_ROOT / f"op-{uuid.uuid4().hex[:8]}"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.fb_file = self.tmp_dir / "feedback.jsonl"
        self.curated_csv = self.tmp_dir / "curated.csv"
        self.curated_manifest = self.tmp_dir / "curated_manifest.json"
        self.versions_dir = self.tmp_dir / "versions"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(TMP_ROOT, ignore_errors=True)

    def test_explicit_empty_token_loopback_rate_limit_cors_and_path_redaction(self):
        with mock.patch.dict(
            os.environ,
            {
                "PHISHGUARD_OPERATOR_TOKEN": "env-should-not-bleed",
                "PHISHGUARD_FEEDBACK_FILE": str(self.fb_file),
                "PHISHGUARD_CURATED_CSV": str(self.curated_csv),
                "PHISHGUARD_CURATED_MANIFEST": str(self.curated_manifest),
                "PHISHGUARD_VERSIONS_DIR": str(self.versions_dir),
            },
            clear=False,
        ):
            # 1. Explicit operator_token="" must remain disabled even when env var is populated!
            app_disabled = create_app(bundle=self.bundle, operator_token="")
            try:
                c_dis, _, e_dis = _req(
                    app_disabled,
                    "GET",
                    "/api/operator/feedback",
                    headers={"X-Operator-Token": "env-should-not-bleed"},
                )
                self.assertEqual(c_dis, 403)
                self.assertEqual(e_dis["error"]["code"], "operator_disabled")
            finally:
                app_disabled.state.holder["manager"].close()

            # 2. CORS preflight must NOT allow X-Operator-Token from browser origins
            app_op = create_app(
                bundle=self.bundle,
                operator_token="local-op-secret-999",
                operator_rate_limit_per_min=3,
            )
            try:
                pref_code, pref_hdrs, _ = _req(
                    app_op,
                    "OPTIONS",
                    "/api/operator/feedback",
                    headers={
                        "origin": "http://127.0.0.1:5173",
                        "access-control-request-method": "GET",
                        "access-control-request-headers": "X-Operator-Token",
                    },
                )
                self.assertNotIn("x-operator-token", pref_hdrs.get("access-control-allow-headers", "").lower())
                self.assertIn(pref_code, (200, 400))

                # 3. Remote client rejected (403 operator_loopback_only) even with valid token
                c_rem, _, e_rem = _req(
                    app_op,
                    "GET",
                    "/api/operator/feedback",
                    headers={"X-Operator-Token": "local-op-secret-999"},
                    client_host="203.0.113.42",
                )
                self.assertEqual(c_rem, 403)
                self.assertEqual(e_rem["error"]["code"], "operator_loopback_only")

                # 4. Missing/wrong token on loopback -> 401; 4th request -> 429 rate limited
                submit_feedback("https://github.com", "legitimate", "Legitimate", 0.05, storage_path=self.fb_file)
                c_missing, _, _ = _req(app_op, "GET", "/api/operator/feedback")
                self.assertEqual(c_missing, 401)
                c_ok, _, _ = _req(
                    app_op,
                    "GET",
                    "/api/operator/feedback",
                    headers={"X-Operator-Token": "local-op-secret-999"},
                )
                self.assertEqual(c_ok, 200)
                c_err, _, err_body = _req(
                    app_op,
                    "POST",
                    "/api/operator/model/promote",
                    headers={"X-Operator-Token": "local-op-secret-999"},
                    body=json.dumps({"version_id": "nonexistent-v99"}).encode(),
                )
                self.assertEqual(c_err, 404)
                # Ensure error text never reveals full Windows/POSIX disk path
                self.assertNotIn(str(self.versions_dir), json.dumps(err_body))

                # 4th call within 60s exceeds operator_rate_limit_per_min=3 -> 429
                c_rl, hdr_rl, e_rl = _req(
                    app_op,
                    "GET",
                    "/api/operator/feedback",
                    headers={"X-Operator-Token": "local-op-secret-999"},
                )
                self.assertEqual(c_rl, 429)
                self.assertEqual(e_rl["error"]["code"], "operator_rate_limited")
                self.assertIn("retry-after", hdr_rl)
            finally:
                app_op.state.holder["manager"].close()


if __name__ == "__main__":
    unittest.main()
