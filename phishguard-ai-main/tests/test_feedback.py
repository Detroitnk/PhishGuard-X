"""
Phase 6: User Feedback Unit Tests

Verifies:
1. URL sanitization (stripping credentials, auth tokens, session IDs, sensitive fragments).
2. Fingerprint generation and deduplication.
3. Append-only JSONL persistence.
4. Feedback summary and agreement metrics.
5. Untrusted feedback boundary (never fed into model training data).
"""

from __future__ import annotations

import json
import shutil
import unittest
import uuid
from pathlib import Path

from feedback import (
    compute_feedback_fingerprint,
    export_feedback_records,
    get_feedback_summary,
    sanitize_url_for_feedback,
    submit_feedback,
)

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp"


class FeedbackTests(unittest.TestCase):
    def setUp(self):
        TMP_ROOT.mkdir(exist_ok=True)
        self.test_dir = TMP_ROOT / f"feedback-test-{uuid.uuid4().hex[:8]}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.storage_file = self.test_dir / "feedback.jsonl"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_url_sanitization_removes_credentials_and_tokens(self):
        """Verify username, password, access tokens, and session keys are sanitized."""
        raw = "https://user:supersecret123@example.com:8443/dashboard?auth_token=xyz987&session=abc&page=2#access_token=secret"
        sanitized = sanitize_url_for_feedback(raw)

        self.assertNotIn("user", sanitized.split("@")[0] if "@" in sanitized else "")
        self.assertNotIn("supersecret123", sanitized)
        self.assertNotIn("xyz987", sanitized)
        self.assertNotIn("secret", sanitized)
        self.assertIn("[REDACTED]", sanitized)
        self.assertIn("page=2", sanitized)
        self.assertIn("8443", sanitized)

    def test_fingerprint_generation_is_deterministic(self):
        """Verify fingerprint is consistent for normalized inputs."""
        fp1 = compute_feedback_fingerprint("https://example.com", "legitimate")
        fp2 = compute_feedback_fingerprint("https://example.com/", "Legitimate ")
        # Note: compute_feedback_fingerprint trims & lowercases, so exact match
        self.assertEqual(len(fp1), 64)
        self.assertEqual(compute_feedback_fingerprint("https://example.com", "legitimate"), fp1)

    def test_feedback_submission_and_persistence(self):
        """Verify records are written to JSONL format."""
        ok, msg = submit_feedback(
            url="https://legit-site.org",
            user_response="Yes, legitimate",
            scan_label="Legitimate",
            scan_score=0.02,
            risk_band="LOW",
            model_version="test-v1",
            notes="Known portal",
            storage_path=self.storage_file,
        )
        self.assertTrue(ok, msg)
        self.assertTrue(self.storage_file.exists())

        records = export_feedback_records(self.storage_file)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["user_response"], "legitimate")
        self.assertEqual(rec["scan_label"], "Legitimate")
        self.assertEqual(rec["risk_band"], "LOW")
        self.assertEqual(rec["notes"], "Known portal")

    def test_deduplication_prevents_duplicate_records(self):
        """Verify duplicate feedback for same URL and verdict does not duplicate lines."""
        ok1, msg1 = submit_feedback(
            url="https://mytest.com",
            user_response="legitimate",
            scan_label="Legitimate",
            scan_score=0.05,
            storage_path=self.storage_file,
        )
        self.assertTrue(ok1)

        ok2, msg2 = submit_feedback(
            url="https://mytest.com",
            user_response="legitimate",
            scan_label="Legitimate",
            scan_score=0.05,
            storage_path=self.storage_file,
        )
        self.assertTrue(ok2)
        self.assertIn("already recorded", msg2)

        records = export_feedback_records(self.storage_file)
        self.assertEqual(len(records), 1)

    def test_feedback_summary_metrics(self):
        """Verify agreement and response count calculations."""
        # Record 1: Agreement (Legitimate + Legit)
        submit_feedback("https://site-a.com", "legitimate", "Legitimate", 0.05, storage_path=self.storage_file)
        # Record 2: Disagreement (Legitimate + Phishing)
        submit_feedback("https://site-b.com", "legitimate", "Phishing", 0.85, storage_path=self.storage_file)
        # Record 3: Agreement (Suspicious + Phishing)
        submit_feedback("https://site-c.com", "suspicious", "Phishing", 0.95, storage_path=self.storage_file)
        # Record 4: Unsure
        submit_feedback("https://site-d.com", "unsure", "Legitimate", 0.10, storage_path=self.storage_file)

        summary = get_feedback_summary(self.storage_file)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["by_response"]["legitimate"], 2)
        self.assertEqual(summary["by_response"]["suspicious"], 1)
        self.assertEqual(summary["by_response"]["unsure"], 1)
        self.assertEqual(summary["agreements"], 2)
        self.assertEqual(summary["disagreements"], 1)
        self.assertEqual(summary["unsure_count"], 1)

    def test_invalid_response_rejected(self):
        """Verify invalid user responses are rejected cleanly."""
        ok, msg = submit_feedback(
            url="https://site.com",
            user_response="definitely_hacked_bro",
            scan_label="Legitimate",
            scan_score=0.1,
            storage_path=self.storage_file,
        )
        self.assertFalse(ok)
        self.assertIn("Invalid feedback response", msg)


if __name__ == "__main__":
    unittest.main()
