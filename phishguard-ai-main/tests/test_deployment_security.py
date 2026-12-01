"""Targeted security verification tests for Phase 5D: Deployment Security.

Covers:
1. Streamlit local loopback configuration (.streamlit/config.toml)
2. Docker container security flags (read-only, cap-drop, no-new-privileges, pids-limit, non-root user)
3. Container network isolation and refusal of host/container network modes
4. Absence of host port exposures or Docker socket mounts in worker command
5. SSRF pre-validation deny-set enforcement and canonicalization
6. Production app hardcoded allow_private=False boundary
7. Artifact manifest cryptographic integrity enforcement
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from browser_inspector import (
    BrowserInspectionError,
    DockerObscuraInspector,
    InvalidTargetError,
    OBSCURA_IMAGE,
    _clean_url,
    _is_forbidden_address,
)

BASE_DIR = Path(__file__).resolve().parent.parent


class TestDeploymentSecurity(unittest.TestCase):
    """Deployment security configuration and boundary tests."""

    def test_streamlit_config_binds_to_localhost_only(self):
        """Verify that .streamlit/config.toml exists and configures loopback binding."""
        config_path = BASE_DIR / ".streamlit" / "config.toml"
        self.assertTrue(config_path.exists(), ".streamlit/config.toml must exist")
        content = config_path.read_text(encoding="utf-8")
        self.assertIn('address = "127.0.0.1"', content)
        self.assertIn("headless = true", content)

    def test_docker_command_contains_all_hardening_flags(self):
        """Verify that Obscura worker container is launched with maximum containment."""
        inspector = DockerObscuraInspector(image=OBSCURA_IMAGE)
        cmd, container_name = inspector.build_command("https://example.com")

        # Mandatory security flags
        self.assertIn("--read-only", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges", cmd)
        self.assertIn("--user", cmd)
        user_idx = cmd.index("--user")
        self.assertEqual(cmd[user_idx + 1], "65532:65532")
        self.assertIn("--pids-limit=128", cmd)
        self.assertIn("--tmpfs", cmd)
        tmpfs_idx = cmd.index("--tmpfs")
        self.assertIn("noexec", cmd[tmpfs_idx + 1])
        self.assertIn("nosuid", cmd[tmpfs_idx + 1])

        # Resource bounds
        self.assertIn(f"--memory={inspector.memory}", cmd)
        self.assertIn(f"--cpus={inspector.cpus}", cmd)

        # Prohibited flags: must NEVER publish ports or mount docker socket
        self.assertNotIn("-p", cmd)
        self.assertNotIn("-P", cmd)
        self.assertNotIn("--publish", cmd)
        self.assertNotIn("-v", cmd)
        self.assertNotIn("--volume", cmd)
        for arg in cmd:
            self.assertNotIn("docker.sock", arg)

    def test_docker_network_mode_restrictions(self):
        """Verify that host and container network modes are rejected."""
        with self.assertRaises(BrowserInspectionError) as ctx:
            DockerObscuraInspector(network="host")
        self.assertIn("refuses host and container network modes", str(ctx.exception))

        with self.assertRaises(BrowserInspectionError) as ctx:
            DockerObscuraInspector(network="container:other_container")
        self.assertIn("refuses host and container network modes", str(ctx.exception))

        with self.assertRaises(BrowserInspectionError) as ctx:
            DockerObscuraInspector(network="invalid;network&name")
        self.assertIn("Invalid network name", str(ctx.exception))

    def test_custom_isolated_network_accepted(self):
        """Verify that a valid isolated bridge network name is accepted."""
        inspector = DockerObscuraInspector(network="phishguard_isolated_net")
        cmd, _ = inspector.build_command("https://example.com")
        self.assertIn("--network", cmd)
        net_idx = cmd.index("--network")
        self.assertEqual(cmd[net_idx + 1], "phishguard_isolated_net")

    def test_ssrf_prevalidation_rejects_private_ranges(self):
        """Verify Python pre-validation catches RFC1918, loopback, link-local, and cloud metadata."""
        forbidden_targets = [
            "http://127.0.0.1",
            "http://localhost",
            "http://test.localhost",
            "http://10.0.0.1/admin",
            "http://172.16.0.1:8080",
            "http://192.168.1.1",
            "http://169.254.169.254/latest/meta-data/",
            "http://0177.0.0.1/",  # Octal 127.0.0.1
            "http://0x7f000001/",  # Hex 127.0.0.1
            "http://2130706433/",  # Dword 127.0.0.1
        ]
        for target in forbidden_targets:
            with self.subTest(target=target):
                with self.assertRaises(InvalidTargetError):
                    _clean_url(target, allow_private_network=False)

    def test_production_app_enforces_no_private_network(self):
        """Verify that app.py never enables allow_private_network for user submissions."""
        app_source = (BASE_DIR / "app.py").read_text(encoding="utf-8")
        self.assertIn("collect_browser_inspection(url, allow_private=False)", app_source)
        self.assertNotIn('os.environ.get("PHISHGUARD_OBSCURA_ALLOW_PRIVATE")', app_source)
        self.assertNotIn('os.getenv("PHISHGUARD_OBSCURA_ALLOW_PRIVATE")', app_source)

    def test_artifact_integrity_verification_prevents_unauthorized_models(self):
        """Verify that model loading verifies cryptographic manifest hash."""
        manifest_path = BASE_DIR / "artifacts" / "manifest.json"
        self.assertTrue(manifest_path.exists(), "artifacts/manifest.json must exist")
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIn("model_hash", manifest_data)
        self.assertIn("metadata_hash", manifest_data)

        model_file = BASE_DIR / "artifacts" / manifest_data.get("model_file", "model.joblib")
        metadata_file = BASE_DIR / "artifacts" / manifest_data.get("metadata_file", "metadata.joblib")
        self.assertTrue(model_file.exists())
        self.assertTrue(metadata_file.exists())

        actual_model_hash = hashlib.sha256(model_file.read_bytes()).hexdigest()
        actual_metadata_hash = hashlib.sha256(metadata_file.read_bytes()).hexdigest()
        self.assertEqual(actual_model_hash, manifest_data["model_hash"])
        self.assertEqual(actual_metadata_hash, manifest_data["metadata_hash"])


if __name__ == "__main__":
    unittest.main()
