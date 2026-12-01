"""
Phase 5A: ML Reliability & False-Positive Regression Test Suite.

Verifies:
1. Legitimate apex domains (e.g. github.com, amazon.com) are classified as legitimate (label=0, prob < 0.10).
2. Legitimate www domains are classified as legitimate (label=0, prob < 0.10).
3. Legitimate deep paths and query parameters are classified as legitimate (label=0, prob < 0.15).
4. Phishing attacks across diverse vectors (apex, subdomains, IPs, words, cloud) remain strongly detected (label=1, prob > 0.60).
5. The 19-feature matrix schema and feature extraction invariance.
6. Cryptographic SHA-256 artifact manifest integrity.
7. Subdomain count zero does not cause false positive collapse.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

import joblib
import pandas as pd

from features import URL_FEATURES, extract_url_features

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"


class MLReliabilityTests(unittest.TestCase):
    """Regression test suite for ML model reliability and false-positive reduction."""

    @classmethod
    def setUpClass(cls):
        cls.manifest_path = ARTIFACTS_DIR / "manifest.json"
        cls.model_path = ARTIFACTS_DIR / "model.joblib"
        cls.metadata_path = ARTIFACTS_DIR / "metadata.joblib"

        with open(cls.manifest_path, "r", encoding="utf-8") as f:
            cls.manifest = json.load(f)

        cls.model = joblib.load(cls.model_path)
        cls.metadata = joblib.load(cls.metadata_path)
        cls.feature_names = cls.metadata["feature_names"]
        cls.phishing_class_idx = list(cls.model.classes_).index(1)

    def _predict(self, url: str) -> tuple[int, float]:
        features = extract_url_features(url)
        row = pd.DataFrame([[features[n] for n in self.feature_names]], columns=self.feature_names)
        label = int(self.model.predict(row)[0])
        prob = float(self.model.predict_proba(row)[0][self.phishing_class_idx])
        return label, prob

    def test_artifact_cryptographic_integrity(self):
        """Verify model and metadata SHA-256 hashes match manifest.json exactly."""
        with open(self.model_path, "rb") as f:
            model_hash = hashlib.sha256(f.read()).hexdigest()
        with open(self.metadata_path, "rb") as f:
            meta_hash = hashlib.sha256(f.read()).hexdigest()

        self.assertEqual(model_hash, self.manifest["model_hash"])
        self.assertEqual(meta_hash, self.manifest["metadata_hash"])
        if "calibrator_file" in self.manifest:
            with open(ARTIFACTS_DIR / self.manifest["calibrator_file"], "rb") as f:
                calib_hash = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(calib_hash, self.manifest["calibrator_hash"])

    def test_19_feature_matrix_invariance(self):
        """Verify feature names match EXPECTED_FEATURE_NAMES and the 19-feature matrix."""
        self.assertEqual(len(self.feature_names), 19)
        self.assertEqual(self.feature_names, list(URL_FEATURES))

        # Test extraction output matches exactly
        sample_features = extract_url_features("https://github.com")
        self.assertEqual(set(sample_features.keys()), set(self.feature_names))

    def test_legitimate_apex_domains_are_not_flagged(self):
        """Verify legitimate apex domains are classified as legitimate with very low phishing score (< 0.10)."""
        apex_urls = [
            "https://github.com",
            "https://amazon.com",
            "https://google.com",
            "https://microsoft.com",
            "https://apple.com",
            "https://wikipedia.org",
            "https://python.org",
            "https://cloudflare.com",
            "https://mit.edu",
            "https://nasa.gov",
            "https://stackoverflow.com",
            "https://nytimes.com",
        ]
        for url in apex_urls:
            with self.subTest(url=url):
                label, prob = self._predict(url)
                self.assertEqual(label, 0, f"Expected legitimate (0) for {url}, got {label} with prob {prob}")
                self.assertLess(prob, 0.10, f"Expected phishing probability < 0.10 for {url}, got {prob}")

    def test_legitimate_www_domains_are_not_flagged(self):
        """Verify legitimate www domains remain classified as legitimate with very low phishing score (< 0.10)."""
        www_urls = [
            "https://www.google.com",
            "https://www.github.com",
            "https://www.amazon.com",
            "https://www.microsoft.com",
            "https://www.instagram.com",
            "https://www.instagram.com/",
            "https://instagram.com",
            "https://instagram.com/",
            "https://google.com/",
            "https://github.com/",
        ]
        for url in www_urls:
            with self.subTest(url=url):
                label, prob = self._predict(url)
                self.assertEqual(label, 0, f"Expected legitimate (0) for {url}, got {label}")
                self.assertLess(prob, 0.10, f"Expected phishing probability < 0.10 for {url}, got {prob}")

    def test_legitimate_paths_and_subdomains_are_not_flagged(self):
        """Verify legitimate paths and subdomains are classified as legitimate (< 0.15)."""
        legit_complex_urls = [
            "https://github.com/torvalds/linux",
            "https://amazon.com/dp/B08N5WRWNW",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://api.github.com/repos",
        ]
        for url in legit_complex_urls:
            with self.subTest(url=url):
                label, prob = self._predict(url)
                self.assertEqual(label, 0, f"Expected legitimate (0) for {url}, got {label}")
                self.assertLess(prob, 0.15, f"Expected phishing probability < 0.15 for {url}, got {prob}")

    def test_subdomain_zero_does_not_force_phishing(self):
        """Verify count_subdomains == 0 does not inherently cause a phishing classification."""
        url = "https://github.com"
        feat = extract_url_features(url)
        self.assertEqual(feat["count_subdomains"], 0)
        self.assertEqual(feat["count_dots"], 1)

        label, prob = self._predict(url)
        self.assertEqual(label, 0)
        self.assertLess(prob, 0.05)

    def test_phishing_attacks_remain_strongly_detected(self):
        """Verify diverse phishing attack URLs continue to be flagged as phishing (prob > 0.60)."""
        phishing_cases = [
            ("http://prestamoescolar2023.com/", "Apex HTTP Phishing"),
            ("http://www.windowofficeupdate.com", "Subdomain HTTP Phishing"),
            ("http://bank-login-verify.com/account", "Apex Suspicious Words"),
            ("http://paypal-security-update.com/login", "Apex Brand Typosquat"),
            ("https://secure-chase-banking.com/verify-password", "HTTPS Credential Phishing"),
            ("https://netflix-billing-update.com/signin", "HTTPS Billing Phishing"),
            ("http://update-wallet-crypto.com/", "Crypto Phishing"),
            ("http://192.168.1.50/admin", "IP Address Host"),
            ("http://192.168.10.5/secure-login/verify?acc=1", "IP with Deep Login Query"),
            ("http://bit.ly/3xY8z9a", "URL Shortener"),
            ("https://celni-f7j.firebaseapp.com/", "Cloud Host Phishing (Firebase)"),
            ("https://dev-ban-itaupyseguridad.pantheonsite.io/", "Cloud Host Phishing (Pantheon)"),
        ]
        for url, desc in phishing_cases:
            with self.subTest(url=url, description=desc):
                label, prob = self._predict(url)
                self.assertEqual(label, 1, f"Expected phishing (1) for {desc} ({url}), got {label} with prob {prob}")
                self.assertGreater(prob, 0.60, f"Expected phishing prob > 0.60 for {desc} ({url}), got {prob}")


if __name__ == "__main__":
    unittest.main()
