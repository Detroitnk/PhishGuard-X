"""Contract tests for the optional Obscura worker adapter.

These tests use a fake process runner. They verify command construction,
parsing, timeout cleanup, and failure handling without claiming a live
browser test.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import browser_inspector
from browser_inspector import (
    OBSCURA_IMAGE,
    BrowserInspectionError,
    ContainerStartupError,
    DnsResolutionError,
    DockerObscuraInspector,
    InspectionTimeoutError,
    InvalidTargetError,
    TargetNavigationError,
    TlsVerificationError,
    WorkerReadiness,
    WorkerUnavailableError,
    check_worker_readiness,
    diagnose_worker_failure,
    get_process_integrity_level,
    resolve_docker_binary,
)

PAYLOAD = {
    "final_url": "https://example.com/login",
    "title": "Sign in",
    "text_excerpt": "Welcome to the account sign-in page.",
    "form_count": 1,
    "password_field_count": 1,
    "form_actions": [{"action": "https://example.com/collect", "method": "post"}],
    "link_count": 3,
    "iframe_count": 0,
    "meta_refresh": False,
    "script_count": 2,
}


class FakeRunner:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def completed(command=None, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(command or ["docker"], returncode, stdout, stderr)


class BrowserInspectorTests(unittest.TestCase):
    def test_host_and_container_network_modes_are_rejected(self):
        for network in ("host", "HOST", "container:other"):
            with self.subTest(network=network):
                with self.assertRaises(BrowserInspectionError):
                    DockerObscuraInspector(network=network)

    def test_docker_binary_uses_explicit_environment_override(self):
        expected = r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
        with mock.patch.dict(os.environ, {"PHISHGUARD_OBSCURA_DOCKER": expected}):
            inspector = DockerObscuraInspector()
        self.assertEqual(expected, inspector.docker_bin)

    def test_successful_inspection_parses_structured_result(self):
        runner = FakeRunner([completed(stdout=json.dumps(PAYLOAD))])
        inspector = DockerObscuraInspector(runner=runner, timeout=45)

        result = inspector.inspect("https://example.com/login")

        self.assertEqual(result.requested_url, "https://example.com/login")
        self.assertEqual(result.title, "Sign in")
        self.assertEqual(result.password_field_count, 1)
        self.assertEqual(result.form_actions[0].method, "post")
        self.assertEqual(result.image, OBSCURA_IMAGE)
        self.assertIn("@sha256:", result.image)
        self.assertFalse(result.redirected)

        command = runner.calls[0][0]
        joined = " ".join(command)
        self.assertIn("--rm", command)
        self.assertIn(OBSCURA_IMAGE, command)
        self.assertIn("--read-only", command)
        self.assertIn("--user", command)
        self.assertIn("65532:65532", command)
        self.assertIn("--cap-drop=ALL", command)
        self.assertIn("--security-opt=no-new-privileges", command)
        self.assertIn("--pids-limit=128", command)
        self.assertIn("--memory=4g", command)
        self.assertIn("--cpus=2", command)
        self.assertIn("fetch", command)
        self.assertIn("--eval", command)
        self.assertNotIn("--volume", command)
        self.assertNotIn("-v", command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("OBSCURA_CDP_TOKEN", joined)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn("--network", command)

    def test_private_target_is_blocked_by_default(self):
        runner = FakeRunner([])
        inspector = DockerObscuraInspector(runner=runner)

        with self.assertRaises(BrowserInspectionError):
            inspector.inspect("http://127.0.0.1:8000/login.html")

        self.assertEqual(runner.calls, [])

    def test_private_target_is_allowed_when_explicitly_enabled(self):
        runner = FakeRunner([completed(stdout=json.dumps(PAYLOAD))])
        inspector = DockerObscuraInspector(runner=runner, allow_private_network=True)

        inspector.inspect("http://127.0.0.1:8000/login.html")

        command = runner.calls[0][0]
        self.assertIn("--allow-private-network", command)
        self.assertLess(command.index("--allow-private-network"), command.index("fetch"))

    def test_missing_docker_is_reported_as_worker_unavailable(self):
        runner = FakeRunner([FileNotFoundError("docker")])
        inspector = DockerObscuraInspector(runner=runner)

        with self.assertRaises(WorkerUnavailableError):
            inspector.inspect("https://example.com")

    def test_daemon_permission_error_is_worker_unavailable(self):
        runner = FakeRunner([
            completed(
                returncode=1,
                stderr="permission denied while trying to connect to the docker API",
            )
        ])
        inspector = DockerObscuraInspector(runner=runner)

        with self.assertRaises(WorkerUnavailableError):
            inspector.inspect("https://example.com")

    def test_timeout_stops_the_named_container(self):
        runner = FakeRunner([
            subprocess.TimeoutExpired(cmd=["docker", "run"], timeout=45),
            completed(stdout="obscura"),
        ])
        inspector = DockerObscuraInspector(runner=runner, timeout=45)

        with self.assertRaises(InspectionTimeoutError):
            inspector.inspect("https://example.com")

        self.assertEqual(len(runner.calls), 2)
        cleanup = runner.calls[1][0]
        self.assertEqual(cleanup[:4], ["docker", "rm", "-f", cleanup[3]])

    def test_obscura_navigation_deadline_is_a_timeout_and_cleans_container(self):
        runner = FakeRunner([
            completed(
                returncode=1,
                stdout=(
                    "Fetching https://example.com/slow... "
                    "Network error: navigation exceeded 5000ms deadline"
                ),
            ),
            completed(stdout="obscura"),
        ])
        inspector = DockerObscuraInspector(runner=runner, timeout=6)

        with self.assertRaises(InspectionTimeoutError) as caught:
            inspector.inspect("https://example.com/slow")

        self.assertIn("navigation exceeded 5000ms deadline", str(caught.exception))
        command = runner.calls[0][0]
        self.assertEqual("5", command[command.index("--timeout") + 1])
        self.assertIn("OBSCURA_NAV_TIMEOUT_MS=5000", command)
        self.assertIn("OBSCURA_SCRIPT_DEADLINE_MS=5000", command)

        self.assertEqual(len(runner.calls), 2)
        cleanup = runner.calls[1][0]
        self.assertEqual(cleanup[:4], ["docker", "rm", "-f", cleanup[3]])

    def test_malformed_worker_output_is_rejected(self):
        runner = FakeRunner([completed(stdout="not json")])
        inspector = DockerObscuraInspector(runner=runner)

        with self.assertRaises(BrowserInspectionError):
            inspector.inspect("https://example.com")

    def test_nonzero_worker_error_is_not_misreported_as_unavailable(self):
        runner = FakeRunner([
            completed(returncode=1, stderr="navigation failed: connection reset")
        ])
        inspector = DockerObscuraInspector(runner=runner)

        with self.assertRaises(BrowserInspectionError) as caught:
            inspector.inspect("https://example.com")

        self.assertNotIsInstance(caught.exception, WorkerUnavailableError)
        self.assertIn("navigation failed", str(caught.exception))

    def test_url_without_scheme_is_normalized(self):
        runner = FakeRunner([completed(stdout=json.dumps(PAYLOAD))])
        inspector = DockerObscuraInspector(runner=runner)

        inspector.inspect("example.com/login")

        command = runner.calls[0][0]
        self.assertIn("https://example.com/login", command)

    def test_credentials_in_url_are_rejected(self):
        inspector = DockerObscuraInspector(runner=FakeRunner([]))

        with self.assertRaises(InvalidTargetError):
            inspector.inspect("https://user:secret@example.com")

    def test_default_image_is_the_accepted_digest(self):
        inspector = DockerObscuraInspector()
        self.assertEqual(inspector.image, OBSCURA_IMAGE)
        self.assertIn("@sha256:", inspector.image)

    def test_explicit_and_environment_image_overrides_are_preserved(self):
        explicit = DockerObscuraInspector(image="registry.example/obscura:reviewed")
        self.assertEqual(explicit.image, "registry.example/obscura:reviewed")

        with mock.patch.dict(os.environ, {"PHISHGUARD_OBSCURA_IMAGE": "local/obscura:test"}):
            from_env = DockerObscuraInspector()
        self.assertEqual(from_env.image, "local/obscura:test")

    def test_private_target_uses_typed_invalid_target_error(self):
        inspector = DockerObscuraInspector(runner=FakeRunner([]))
        with self.assertRaises(InvalidTargetError):
            inspector.inspect("http://127.0.0.1/")

    def test_wrong_payload_field_types_are_rejected(self):
        broken_payloads = [
            {**PAYLOAD, "form_count": "one"},
            {**PAYLOAD, "meta_refresh": "false"},
            {**PAYLOAD, "title_truncated": "false"},
            {**PAYLOAD, "title": 12},
            {**PAYLOAD, "form_actions": "not-a-list"},
            {**PAYLOAD, "form_actions": [{"action": 7, "method": "post"}]},
            {**PAYLOAD, "iframes": "not-a-list"},
        ]
        for payload in broken_payloads:
            with self.subTest(payload=payload):
                runner = FakeRunner([completed(stdout=json.dumps(payload))])
                inspector = DockerObscuraInspector(runner=runner)
                with self.assertRaises(BrowserInspectionError):
                    inspector.inspect("https://example.com")

    def test_oversized_worker_payload_is_rejected(self):
        runner = FakeRunner([completed(stdout=json.dumps(PAYLOAD))])
        inspector = DockerObscuraInspector(runner=runner)
        with mock.patch("browser_inspector.MAX_STDOUT_BYTES", 50):
            with self.assertRaises(BrowserInspectionError):
                inspector.inspect("https://example.com")

    def test_iframe_meta_refresh_and_truncation_metadata_are_parsed(self):
        payload = {
            **PAYLOAD,
            "iframes": [{"src": "https://widgets.example/frame", "title": "Widget", "sandbox": "allow-scripts"}],
            "iframe_count": 1,
            "meta_refresh": True,
            "meta_refresh_target": "https://example.com/next",
            "title_truncated": True,
            "text_truncated": True,
            "form_actions_truncated": True,
            "iframes_truncated": False,
        }
        runner = FakeRunner([completed(stdout=json.dumps(payload))])
        result = DockerObscuraInspector(runner=runner).inspect("https://example.com/login")

        self.assertEqual(len(result.iframes), 1)
        self.assertEqual(result.iframes[0].src, "https://widgets.example/frame")
        self.assertEqual(result.meta_refresh_target, "https://example.com/next")
        self.assertTrue(result.title_truncated)
        self.assertTrue(result.text_truncated)
        self.assertTrue(result.form_actions_truncated)
        self.assertFalse(result.iframes_truncated)

    def test_too_many_actions_are_capped_and_flagged(self):
        actions = [{"action": "/f" + str(i), "method": "post"} for i in range(11)]
        payload = {**PAYLOAD, "form_count": 11, "form_actions": actions}
        runner = FakeRunner([completed(stdout=json.dumps(payload))])
        result = DockerObscuraInspector(runner=runner).inspect("https://example.com")

        self.assertEqual(len(result.form_actions), 10)
        self.assertTrue(result.form_actions_truncated)

    def test_error_detail_removes_control_characters(self):
        runner = FakeRunner([
            completed(
                returncode=1,
                stderr="navigation failed\x00: https://user:pass@example.test/path?token=secret#frag",
            )
        ])
        inspector = DockerObscuraInspector(runner=runner)
        with self.assertRaises(BrowserInspectionError) as caught:
            inspector.inspect("https://example.com")
        self.assertNotIn("\x00", str(caught.exception))
        self.assertNotIn("token=secret", str(caught.exception))
        self.assertNotIn("user:pass", str(caught.exception))
        self.assertNotIn("#frag", str(caught.exception))
        self.assertIn("?[redacted]", str(caught.exception))
        self.assertIn("#[redacted]", str(caught.exception))
        self.assertIn("navigation failed", str(caught.exception))

    def test_get_process_integrity_level_returns_valid_state(self):
        level = get_process_integrity_level()
        self.assertIn(level, {"Untrusted", "Low", "Medium", "High", "System", "Unknown", "N/A"})

    def test_resolve_docker_binary_falls_back_to_per_user_install(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            docker_exe = Path(tmpdir) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe"
            docker_exe.parent.mkdir(parents=True, exist_ok=True)
            docker_exe.write_bytes(b"stub")

            with mock.patch.dict(os.environ, {"LOCALAPPDATA": tmpdir}, clear=False):
                os.environ.pop("PHISHGUARD_OBSCURA_DOCKER", None)
                with mock.patch.object(os, "name", "nt"):
                    with mock.patch.object(shutil, "which", return_value=None):
                        found, resolved = resolve_docker_binary()
                        self.assertTrue(found)
                        self.assertEqual(resolved, str(docker_exe))

                        inspector = DockerObscuraInspector()
                        self.assertEqual(inspector.docker_bin, str(docker_exe))

    def test_check_worker_readiness_low_integrity_skips_daemon_and_explains_fix(self):
        runner = FakeRunner([])
        with mock.patch.object(browser_inspector, "get_process_integrity_level", return_value="Low"):
            with mock.patch.object(browser_inspector, "resolve_docker_binary", return_value=(True, "docker")):
                readiness = check_worker_readiness(probe_daemon=True, runner=runner)

        self.assertIsInstance(readiness, WorkerReadiness)
        self.assertFalse(readiness.ready)
        self.assertEqual(readiness.status, "low_integrity")
        self.assertIn("Low Mandatory Level", readiness.remediation)
        self.assertIn("start_phishguard.ps1", readiness.remediation)
        self.assertEqual(runner.calls, [])

    def test_check_worker_readiness_ready_under_medium_integrity(self):
        runner = FakeRunner([
            completed(returncode=0, stdout="29.8.2\n"),
            completed(returncode=0, stdout="sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a\n"),
        ])
        with mock.patch.object(browser_inspector, "get_process_integrity_level", return_value="Medium"):
            with mock.patch.object(browser_inspector, "resolve_docker_binary", return_value=(True, "docker")):
                readiness = check_worker_readiness(probe_daemon=True, runner=runner)

        self.assertTrue(readiness.ready)
        self.assertEqual(readiness.status, "ready")
        self.assertTrue(readiness.daemon_reachable)
        self.assertTrue(readiness.image_present)
        self.assertEqual(len(runner.calls), 2)

    def test_check_worker_readiness_missing_image_gives_pull_guidance(self):
        runner = FakeRunner([
            completed(returncode=0, stdout="29.8.2\n"),
            completed(returncode=1, stderr="Error: No such image"),
        ])
        with mock.patch.object(browser_inspector, "get_process_integrity_level", return_value="Medium"):
            with mock.patch.object(browser_inspector, "resolve_docker_binary", return_value=(True, "docker")):
                readiness = check_worker_readiness(probe_daemon=True, runner=runner)

        self.assertFalse(readiness.ready)
        self.assertEqual(readiness.status, "image_missing")
        self.assertTrue(readiness.daemon_reachable)
        self.assertFalse(readiness.image_present)
        self.assertIn("docker pull", readiness.remediation)

    def test_diagnose_worker_failure_never_recommends_admin_elevation(self):
        pipe_err = "permission denied while trying to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine"
        with mock.patch.object(browser_inspector, "get_process_integrity_level", return_value="Low"):
            low_msg = diagnose_worker_failure(pipe_err)
        self.assertIn("Low integrity", low_msg)
        self.assertIn("no Administrator required", low_msg)

        with mock.patch.object(browser_inspector, "get_process_integrity_level", return_value="Medium"):
            med_msg = diagnose_worker_failure(pipe_err)
        self.assertIn("docker-users", med_msg)
        self.assertIn("no Administrator", med_msg)

    def test_missing_local_image_raises_worker_unavailable_with_pull_guidance(self):
        runner = FakeRunner([
            completed(
                returncode=1,
                stderr=f"Unable to find image '{OBSCURA_IMAGE}' locally",
            )
        ])
        inspector = DockerObscuraInspector(runner=runner)
        with self.assertRaises(WorkerUnavailableError) as caught:
            inspector.inspect("https://example.com")
        self.assertIn("docker pull", str(caught.exception))

    def test_obscura_cli_timeout_variants_raise_timeout_and_cleanup(self):
        cases = [
            (1, "Error: Timed out navigating to https://slow.example after 35s", ""),
            (124, "", "obscura: hard timeout exceeded (55s); forcing exit"),
        ]
        for code, out, err in cases:
            with self.subTest(code=code):
                runner = FakeRunner([completed(returncode=code, stdout=out, stderr=err), completed(stdout="ok")])
                inspector = DockerObscuraInspector(runner=runner, timeout=45)
                with self.assertRaises(InspectionTimeoutError):
                    inspector.inspect("https://slow.example")
                self.assertEqual(len(runner.calls), 2)
                self.assertEqual(runner.calls[1][0][:3], ["docker", "rm", "-f"])

    def test_docker_pipe_variants_and_user_path_redaction(self):
        pipe_errors = [
            r"WARNING: Error loading config file: open C:\Users\alice\.docker\config.json: Access is denied. "
            "permission denied while trying to connect to the docker API at npipe:////./pipe/docker_engine",
            "failed to connect to the docker API at npipe:////./pipe/docker_cli: Access is denied.",
            "Cannot connect: Docker daemon is not running",
        ]
        for err in pipe_errors:
            with self.subTest(err=err):
                runner = FakeRunner([completed(returncode=1, stderr=err)])
                with self.assertRaises(WorkerUnavailableError) as caught:
                    DockerObscuraInspector(runner=runner).inspect("https://example.com")
                self.assertNotIn("alice", str(caught.exception))

    def test_container_startup_ssrf_and_navigation_errors_are_typed(self):
        # 1. Container startup failure (Docker exit 125)
        startup_runner = FakeRunner([
            completed(returncode=125, stderr="docker: Error response from daemon: oci runtime error: start failed")
        ])
        with self.assertRaises(ContainerStartupError) as st_err:
            DockerObscuraInspector(runner=startup_runner).inspect("https://example.com")
        self.assertIsInstance(st_err.exception, BrowserInspectionError)
        self.assertNotIsInstance(st_err.exception, WorkerUnavailableError)

        # 2. Runtime SSRF block emitted inside Obscura
        ssrf_runner = FakeRunner([
            completed(returncode=1, stderr="Failed to navigate: SSRF blocked: 'rebind.example' resolves to forbidden address 127.0.0.1")
        ])
        with self.assertRaises(InvalidTargetError):
            DockerObscuraInspector(runner=ssrf_runner).inspect("https://rebind.example")

        # 3. Target DNS NXDOMAIN failure (matches .example documentation domain)
        dns_runner = FakeRunner([
            completed(
                returncode=1,
                stderr="Error: Failed to navigate to https://secure-login.account-verify.example/auth/session: error trying to connect: dns error: failed to lookup address information: Name or service not known",
            )
        ])
        with self.assertRaises(DnsResolutionError) as dns_err:
            DockerObscuraInspector(runner=dns_runner).inspect("https://secure-login.account-verify.example/auth/session")
        self.assertIsInstance(dns_err.exception, TargetNavigationError)
        self.assertNotIsInstance(dns_err.exception, WorkerUnavailableError)

        # 4. Target TLS failure
        tls_runner = FakeRunner([
            completed(returncode=1, stderr="Error: Failed to navigate to https://badcert.example: invalid peer certificate: UnknownIssuer")
        ])
        with self.assertRaises(TlsVerificationError) as tls_err:
            DockerObscuraInspector(runner=tls_runner).inspect("https://badcert.example")
        self.assertIsInstance(tls_err.exception, TargetNavigationError)

        # 5. Generic target connection failure
        net_runner = FakeRunner([
            completed(returncode=1, stderr="Error: Failed to navigate to https://down.example: tcp connect error: connection refused")
        ])
        with self.assertRaises(TargetNavigationError) as net_err:
            DockerObscuraInspector(runner=net_runner).inspect("https://down.example")
        self.assertNotIsInstance(net_err.exception, DnsResolutionError)
        self.assertNotIsInstance(net_err.exception, WorkerUnavailableError)


if __name__ == "__main__":
    unittest.main()