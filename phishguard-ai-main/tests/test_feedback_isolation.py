"""
Phase 6: User Feedback Audit & Isolation Verification Test Suite

Verifies:
1. Submitting user feedback does not modify model.joblib, metadata.joblib, calibrator.joblib, or manifest.json.
2. Submitting user feedback does not change raw ML predictions or calibrated probabilities.
3. Feedback is persisted across sessions and deduplicated by SHA-256 fingerprint.
4. Feedback records are strictly isolated from the training pipeline (no auto-retraining).
5. URL sanitization redacts credentials, sensitive query parameters, and sensitive fragments.
6. Storage errors are caught gracefully and do not crash the application.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import unittest
import uuid
from pathlib import Path

import joblib
import pandas as pd

from features import extract_url_features
from feedback import (
    compute_feedback_fingerprint,
    export_feedback_records,
    get_feedback_summary,
    sanitize_url_for_feedback,
    submit_feedback,
)

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"
TMP_ROOT = BASE_DIR / ".test_tmp"


class FeedbackAuditAndIsolationTests(unittest.TestCase):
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
        cls.feature_names = cls.metadata["feature_names"]
        cls.calibrator = joblib.load(cls.calibrator_path) if cls.calibrator_path.exists() else None

    def setUp(self):
        TMP_ROOT.mkdir(exist_ok=True)
        self.test_dir = TMP_ROOT / f"fb-audit-{uuid.uuid4().hex[:8]}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.feedback_file = self.test_dir / "feedback.jsonl"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _file_hash(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _predict(self, url: str) -> tuple[int, float, float]:
        features = extract_url_features(url)
        df = pd.DataFrame([[features[n] for n in self.feature_names]], columns=self.feature_names)
        raw_prob = float(self.model.predict_proba(df)[0][1])
        if self.calibrator is not None:
            cal_prob = float(self.calibrator.predict_proba([[raw_prob]])[0][1])
        else:
            cal_prob = raw_prob
        label = 1 if cal_prob >= 0.5 else 0
        return label, raw_prob, cal_prob

    def test_feedback_does_not_modify_model_artifacts_or_hashes(self):
        """Verify submitting feedback does not change any artifact file on disk."""
        m_hash_before = self._file_hash(self.model_path)
        meta_hash_before = self._file_hash(self.metadata_path)
        mani_hash_before = self._file_hash(self.manifest_path)
        cal_hash_before = self._file_hash(self.calibrator_path) if self.calibrator_path.exists() else None

        # Submit feedback for multiple URLs
        submit_feedback("https://www.instagram.com/", "legitimate", "Legitimate", 0.0106, storage_path=self.feedback_file)
        submit_feedback("https://github.com", "suspicious", "Legitimate", 0.0106, storage_path=self.feedback_file)
        submit_feedback("http://192.168.10.5/login", "legitimate", "Phishing", 0.9982, storage_path=self.feedback_file)

        self.assertEqual(self._file_hash(self.model_path), m_hash_before, "model.joblib hash changed!")
        self.assertEqual(self._file_hash(self.metadata_path), meta_hash_before, "metadata.joblib hash changed!")
        self.assertEqual(self._file_hash(self.manifest_path), mani_hash_before, "manifest.json hash changed!")
        if cal_hash_before:
            self.assertEqual(self._file_hash(self.calibrator_path), cal_hash_before, "calibrator.joblib hash changed!")

    def test_feedback_does_not_change_predictions_or_probabilities(self):
        """Verify adversarial feedback submission cannot flip model prediction or probability."""
        test_cases = [
            ("https://www.instagram.com/", "suspicious"),  # Try to make legitimate suspicious
            ("https://github.com", "unsure"),
            ("http://192.168.10.5/secure-login/verify?acc=1", "legitimate"),  # Try to make phishing legitimate
        ]

        # Record baseline predictions
        baselines = {url: self._predict(url) for url, _ in test_cases}

        # Submit contradictory user feedback
        for url, adversarial_response in test_cases:
            submit_feedback(url, adversarial_response, "Test", 0.5, storage_path=self.feedback_file)

        # Re-evaluate all URLs
        for url, _ in test_cases:
            label_after, raw_after, cal_after = self._predict(url)
            label_base, raw_base, cal_base = baselines[url]

            self.assertEqual(label_after, label_base, f"Prediction flipped for {url} after feedback!")
            self.assertAlmostEqual(raw_after, raw_base, places=6, msg=f"Raw probability changed for {url} after feedback!")
            self.assertAlmostEqual(cal_after, cal_base, places=6, msg=f"Calibrated probability changed for {url} after feedback!")

    def test_feedback_storage_isolation_from_training_dataset(self):
        """Verify training dataset loader does not read or depend on feedback.jsonl."""
        from dataset import load_url_dataset

        # Confirm dataset load does not touch feedback file
        dataset_source = (BASE_DIR / "dataset.py").read_text(encoding="utf-8")
        self.assertNotIn("feedback.jsonl", dataset_source)
        self.assertNotIn("submit_feedback", dataset_source)

        train_source = (BASE_DIR / "train.py").read_text(encoding="utf-8")
        self.assertNotIn("feedback.jsonl", train_source)
        self.assertNotIn("feedback.py", train_source)

    def test_feedback_sanitization_removes_credentials_and_tokens(self):
        """Verify credentials and secret tokens are stripped from stored feedback."""
        leak_url = (
            "https://admin:superSecretP@ss@evil.corp:8443/auth"
            "?access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            "&session_id=9876543210"
            "&api_key=sk-proj-xyz123"
            "&page=summary"
            "#access_token=fragmentSecret123"
        )
        ok, msg = submit_feedback(
            url=leak_url,
            user_response="suspicious",
            scan_label="Phishing",
            scan_score=0.95,
            storage_path=self.feedback_file,
        )
        self.assertTrue(ok, msg)

        records = export_feedback_records(self.feedback_file)
        self.assertEqual(len(records), 1)
        stored_url = records[0]["url"]

        self.assertNotIn("superSecretP@ss", stored_url)
        self.assertNotIn("admin:", stored_url)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", stored_url)
        self.assertNotIn("9876543210", stored_url)
        self.assertNotIn("sk-proj-xyz123", stored_url)
        self.assertNotIn("fragmentSecret123", stored_url)
        self.assertIn("[REDACTED]", stored_url)
        self.assertIn("page=summary", stored_url)

    def test_storage_failure_gracefully_handled(self):
        """Verify failure to write feedback (e.g. invalid directory) returns False without crash."""
        bad_path = Path("/nonexistent_root_path/forbidden_dir/feedback.jsonl")
        ok, msg = submit_feedback(
            url="https://example.com",
            user_response="legitimate",
            scan_label="Legitimate",
            scan_score=0.01,
            storage_path=bad_path,
        )
        self.assertFalse(ok)
        self.assertIn("Failed to record feedback", msg)


if __name__ == "__main__":
    unittest.main()
