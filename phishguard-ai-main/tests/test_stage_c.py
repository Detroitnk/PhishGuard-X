"""Comprehensive unit tests for Phase 4 Stage C Security Hardening.

Covers:
- C-01 (INPUT-01): URL length limits in features, browser inspector, and app
- C-02 (INPUT-02): IP canonicalization (octal, hex, dword, dotted-hex, dotted-octal)
- C-03 (ML-02): Model artifact cryptographic SHA-256 integrity and manifest verification
- C-04 (SUPPLY-01): Dependency pinning and requirements.lock presence
- C-05 (SUPPLY-02): Dataset download SHA-256 integrity verification
- C-06 (DOCKER-02): Docker runtime override validation and image reference sanity
- C-07 (DOCKER-01): Docker network name validation and insecure network mode rejection
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import browser_inspector
from browser_inspector import (
    BrowserInspectionError,
    DockerObscuraInspector,
    InvalidTargetError,
    OBSCURA_IMAGE,
    URL_LENGTH_LIMIT,
    _clean_url,
)
from download_dataset import (
    EXPECTED_DATASET_HASH,
    compute_file_sha256,
    verify_dataset_hash,
)
from features import (
    canonicalize_ipv4,
    extract_url_features,
)
from generate_manifest import generate_manifest

BASE_DIR = Path(__file__).resolve().parent.parent


class StageCInputHardeningTests(unittest.TestCase):
    """C-01 & C-02: Input length limits and IP canonicalization."""

    def test_c01_url_length_boundary_features(self):
        valid_url = "https://example.com/" + "a" * (URL_LENGTH_LIMIT - len("https://example.com/"))
        self.assertEqual(len(valid_url), URL_LENGTH_LIMIT)
        features = extract_url_features(valid_url)
        self.assertEqual(features["url_length"], URL_LENGTH_LIMIT)

        oversized_url = valid_url + "b"
        self.assertEqual(len(oversized_url), URL_LENGTH_LIMIT + 1)
        with self.assertRaises(ValueError) as ctx:
            extract_url_features(oversized_url)
        self.assertIn("exceeds maximum allowed length", str(ctx.exception))

    def test_c01_url_length_boundary_browser_inspector(self):
        valid_url = "https://example.com/" + "a" * (URL_LENGTH_LIMIT - len("https://example.com/"))
        cleaned = _clean_url(valid_url, allow_private_network=False)
        self.assertIn("https://example.com/", cleaned)

        oversized_url = valid_url + "x"
        with self.assertRaises(InvalidTargetError) as ctx:
            _clean_url(oversized_url, allow_private_network=False)
        self.assertIn("exceeds maximum allowed length", str(ctx.exception))

    def test_c01_url_rejects_control_characters_and_null_bytes(self):
        insecure_inputs = [
            "https://example.com/\x00",
            "https://example.com/test\x00extra",
            "https://example.com/\x1b",
            "https://example.com/\x7f",
            "https://example.com/hello\x08world",
            "https://example.com/hello\x1fworld",
        ]
        for url in insecure_inputs:
            with self.subTest(url=repr(url)):
                with self.assertRaises(ValueError) as ctx:
                    extract_url_features(url)
                self.assertIn("control characters", str(ctx.exception))

                with self.assertRaises(InvalidTargetError) as ctx2:
                    _clean_url(url, allow_private_network=False)
                self.assertIn("control characters", str(ctx2.exception))

    def test_c02_canonicalize_ipv4_representations(self):
        cases = [
            ("127.0.0.1", "127.0.0.1"),
            ("0177.0.0.1", "127.0.0.1"),       # Octal loopback
            ("0x7f000001", "127.0.0.1"),       # Hex dword
            ("2130706433", "127.0.0.1"),       # Decimal dword
            ("0x7f.0.0.1", "127.0.0.1"),       # Dotted hex
            ("012.0.0.1", "10.0.0.1"),         # Octal 10.0.0.1
            ("127.1", "127.0.0.1"),            # 2-part BSD shorthand
            ("10.0.0.1", "10.0.0.1"),          # Standard dotted decimal
            ("192.168.1.1", "192.168.1.1"),    # Standard private RFC 1918
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw, expected=expected):
                self.assertEqual(canonicalize_ipv4(raw), expected)

    def test_c02_canonicalize_ipv4_rejects_non_ip(self):
        non_ips = [
            "example.com",
            "localhost",
            "127.0.0.1.nip.io",
            "127.0.0.1.com",
            "google.com",
            "0x7f.com",
            "256.0.0.1",
            "0x100000000",
            "",
            "   ",
        ]
        for item in non_ips:
            with self.subTest(item=item):
                self.assertIsNone(canonicalize_ipv4(item))

    def test_c02_extract_url_features_has_ip_for_nonstandard_ips(self):
        ip_urls = [
            "http://127.0.0.1/path",
            "http://0177.0.0.1/path",
            "http://0x7f000001/path",
            "http://2130706433/path",
            "http://0x7f.0.0.1/path",
            "http://10.0.0.1/path",
            "http://192.168.1.1/path",
        ]
        for url in ip_urls:
            with self.subTest(url=url):
                feats = extract_url_features(url)
                self.assertEqual(feats["has_ip"], 1)

        domain_urls = [
            "https://example.com/path",
            "https://google.com/search",
            "https://my-bank.verify-account.com",
        ]
        for url in domain_urls:
            with self.subTest(url=url):
                feats = extract_url_features(url)
                self.assertEqual(feats["has_ip"], 0)

    def test_c02_browser_inspector_blocks_nonstandard_loopback_ips(self):
        forbidden_targets = [
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://012.0.0.1/",
            "http://127.1/",
        ]
        for url in forbidden_targets:
            with self.subTest(url=url):
                with self.assertRaises(InvalidTargetError):
                    _clean_url(url, allow_private_network=False)


class StageCSupplyChainHardeningTests(unittest.TestCase):
    """C-03, C-04 & C-05: Artifact, dependency and dataset integrity."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="phishguard_stage_c_"))

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_c03_manifest_generation_and_verification(self):
        model_file = self.temp_dir / "model.joblib"
        meta_file = self.temp_dir / "metadata.joblib"
        model_file.write_bytes(b"dummy_model_bytes_12345")
        meta_file.write_bytes(b"dummy_metadata_bytes_67890")

        manifest = generate_manifest(self.temp_dir)
        self.assertEqual(manifest["model_hash"], hashlib.sha256(b"dummy_model_bytes_12345").hexdigest())
        self.assertEqual(manifest["metadata_hash"], hashlib.sha256(b"dummy_metadata_bytes_67890").hexdigest())

        manifest_path = self.temp_dir / "manifest.json"
        self.assertTrue(manifest_path.exists())

    def test_c03_manifest_tamper_detection(self):
        from app import verify_artifact_integrity

        model_file = self.temp_dir / "model.joblib"
        meta_file = self.temp_dir / "metadata.joblib"
        model_file.write_bytes(b"original_model")
        meta_file.write_bytes(b"original_meta")
        generate_manifest(self.temp_dir)

        # Verification passes on untampered files
        m_path, meta_p = verify_artifact_integrity(self.temp_dir)
        self.assertEqual(m_path, model_file)
        self.assertEqual(meta_p, meta_file)

        # Tampering model.joblib fails integrity
        model_file.write_bytes(b"tampered_payload_evil_pickle")
        with self.assertRaises(ValueError) as ctx:
            verify_artifact_integrity(self.temp_dir)
        self.assertIn("Model artifact integrity verification failed", str(ctx.exception))

        # Missing manifest fails safely
        (self.temp_dir / "manifest.json").unlink()
        with self.assertRaises(FileNotFoundError) as ctx:
            verify_artifact_integrity(self.temp_dir)
        self.assertIn("manifest missing", str(ctx.exception).lower())

    def test_c03_manifest_rejects_path_traversal(self):
        from app import verify_artifact_integrity

        model_file = self.temp_dir / "model.joblib"
        meta_file = self.temp_dir / "metadata.joblib"
        model_file.write_bytes(b"safe_model")
        meta_file.write_bytes(b"safe_metadata")

        traversal_attempts = [
            "../evil.joblib",
            "../../etc/passwd",
            "..\\evil.joblib",
            "/evil.joblib",
            "subdir/evil.joblib",
        ]
        for bad_filename in traversal_attempts:
            with self.subTest(bad_filename=bad_filename):
                manifest_data = {
                    "model_file": bad_filename,
                    "model_hash": hashlib.sha256(b"safe_model").hexdigest(),
                    "metadata_file": "metadata.joblib",
                    "metadata_hash": hashlib.sha256(b"safe_metadata").hexdigest(),
                }
                (self.temp_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    verify_artifact_integrity(self.temp_dir)
                self.assertTrue(
                    "Invalid or unsafe artifact filename" in str(ctx.exception)
                    or "Artifact path traversal detected" in str(ctx.exception)
                )

    def test_c04_dependency_pinning_and_lockfile(self):
        req_file = BASE_DIR / "requirements.txt"
        lock_file = BASE_DIR / "requirements.lock"
        alt_lock_file = BASE_DIR / "requirements-lock"

        self.assertTrue(req_file.exists(), "requirements.txt must exist")
        self.assertTrue(lock_file.exists(), "requirements.lock must exist")
        self.assertTrue(alt_lock_file.exists(), "requirements-lock must exist")

        req_text = req_file.read_text(encoding="utf-8")
        # Ensure core dependencies are pinned with ==
        for pkg in ["streamlit==", "pandas==", "numpy==", "scikit-learn==", "joblib=="]:
            self.assertIn(pkg, req_text, f"{pkg} must be pinned with ==")

        lock_text = lock_file.read_text(encoding="utf-8")
        self.assertIn("joblib==", lock_text)
        self.assertIn("scikit-learn==", lock_text)

    def test_c05_dataset_hash_verification(self):
        dummy_csv = self.temp_dir / "test_data.csv"
        dummy_content = b"url,label\nhttps://example.com,legitimate\n"
        dummy_csv.write_bytes(dummy_content)

        dummy_hash = hashlib.sha256(dummy_content).hexdigest()
        self.assertTrue(verify_dataset_hash(dummy_csv, dummy_hash))

        with self.assertRaises(ValueError) as ctx:
            verify_dataset_hash(dummy_csv, "0000000000000000000000000000000000000000000000000000000000000000")
        self.assertIn("Dataset integrity verification failed", str(ctx.exception))

        missing_csv = self.temp_dir / "non_existent.csv"
        with self.assertRaises(FileNotFoundError):
            verify_dataset_hash(missing_csv, dummy_hash)


class StageCDockerHardeningTests(unittest.TestCase):
    """C-06 & C-07: Docker runtime overrides and network isolation."""

    def test_c06_docker_image_sanitization(self):
        # Invalid image references should raise BrowserInspectionError
        insecure_images = [
            "-v /:/host",
            "--privileged",
            "obscura; rm -rf /",
            "obscura && echo pwned",
            "image with spaces",
            "obscura@sha256:not-valid-hex",
        ]
        for img in insecure_images:
            with self.subTest(img=img):
                with self.assertRaises(BrowserInspectionError):
                    DockerObscuraInspector(image=img)

    def test_c06_pinned_digest_enforcement(self):
        with mock.patch.dict(os.environ, {"PHISHGUARD_REQUIRE_PINNED_IMAGE": "1"}):
            # Valid pinned image succeeds
            pinned = "myregistry.local/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a"
            insp = DockerObscuraInspector(image=pinned)
            self.assertEqual(insp.image, pinned)

            # Unpinned tag fails in strict mode
            with self.assertRaises(BrowserInspectionError) as ctx:
                DockerObscuraInspector(image="myregistry.local/obscura:latest")
            self.assertIn("immutable digest pin", str(ctx.exception))

    def test_c07_network_validation(self):
        valid_networks = [
            "bridge",
            "phishguard-isolated",
            "internal_net",
            "sec.net-1",
        ]
        for net in valid_networks:
            with self.subTest(net=net):
                insp = DockerObscuraInspector(network=net)
                self.assertEqual(insp.network, net)

        insecure_networks = [
            "host",
            "HOST",
            "container:other_container",
            "CONTAINER:web",
            "net with spaces",
            "net;rm -rf",
            "-badprefix",
        ]
        for net in insecure_networks:
            with self.subTest(net=net):
                with self.assertRaises(BrowserInspectionError):
                    DockerObscuraInspector(network=net)


if __name__ == "__main__":
    unittest.main()
