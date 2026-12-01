"""Regression tests for the manual browser smoke fixture lifecycle."""

import contextlib
import importlib.util
import io
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from browser_inspector import InspectionTimeoutError, WorkerUnavailableError


SMOKE_PATH = Path(__file__).with_name("manual_browser_smoke.py")


def load_smoke():
    spec = importlib.util.spec_from_file_location("manual_browser_smoke", SMOKE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inspection_result():
    return SimpleNamespace(
        requested_url="http://host.docker.internal:1/normal.html",
        final_url="http://host.docker.internal:1/normal.html",
        title="fixture",
        form_count=0,
        password_field_count=0,
        iframe_count=0,
        meta_refresh=False,
        form_actions=[],
        redirected=False,
        elapsed_ms=1,
    )


class FakeServer:
    def __init__(self):
        self.server_address = ("127.0.0.1", 12345)
        self.daemon_threads = False
        self._stopped = threading.Event()
        self.shutdown_calls = 0
        self.close_calls = 0

    def serve_forever(self):
        self._stopped.wait(5)

    def shutdown(self):
        self.shutdown_calls += 1
        self._stopped.set()

    def server_close(self):
        self.close_calls += 1


class SmokeCleanupTests(unittest.TestCase):
    def test_low_integrity_blocks_before_fixture_and_docker(self):
        smoke = load_smoke()
        output = io.StringIO()
        inspector = mock.Mock()
        with mock.patch.object(smoke, "_integrity_level", return_value="Low"):
            with mock.patch.object(smoke, "ThreadingHTTPServer") as server_type:
                with mock.patch.object(smoke, "DockerObscuraInspector", inspector):
                    with contextlib.redirect_stdout(output):
                        result = smoke.main()

        self.assertEqual(2, result)
        self.assertIn("Low integrity", output.getvalue())
        self.assertIn("Medium-integrity", output.getvalue())
        self.assertIn("Python executable:", output.getvalue())
        self.assertNotIn("icacls", output.getvalue())
        inspector.assert_not_called()
        server_type.assert_not_called()

    def test_integrity_level_parses_mandatory_sid(self):
        smoke = load_smoke()
        cases = [("S-1-16-4096", "Low"), ("S-1-16-8192", "Medium"), ("S-1-16-12288", "High")]
        for sid, expected in cases:
            completed = SimpleNamespace(stdout=f"Mandatory Label ... {sid}")
            with mock.patch.object(smoke.subprocess, "run", return_value=completed):
                self.assertEqual(expected, smoke._integrity_level())

    def test_integrity_level_is_unknown_when_whoami_is_missing(self):
        smoke = load_smoke()
        with mock.patch.object(smoke.subprocess, "run", side_effect=OSError("missing")):
            self.assertEqual("Unknown", smoke._integrity_level())

    def run_main(self, inspector_type, server):
        smoke = load_smoke()
        output = io.StringIO()
        with mock.patch.object(smoke, "_integrity_level", return_value="Medium"):
            with mock.patch.object(smoke, "ThreadingHTTPServer", return_value=server):
                with mock.patch.object(smoke, "DockerObscuraInspector", inspector_type):
                    with contextlib.redirect_stdout(output):
                        result = smoke.main()
        return result, output.getvalue()

    def test_unavailable_worker_closes_fixture_server(self):
        class UnavailableInspector:
            def __init__(self, **kwargs):
                self.docker_bin = kwargs.get("docker_bin", "docker")

            def inspect(self, url):
                raise WorkerUnavailableError("permission denied")

        server = FakeServer()
        result, output = self.run_main(UnavailableInspector, server)

        self.assertEqual(2, result)
        self.assertIn("BLOCKED normal page", output)
        self.assertEqual(1, server.shutdown_calls)
        self.assertEqual(1, server.close_calls)

    def test_success_timeout_and_missing_worker_close_fixture_server(self):
        class MixedInspector:
            def __init__(self, **kwargs):
                self.docker_bin = kwargs.get("docker_bin", "docker")

            def inspect(self, url):
                if url.endswith("/slow"):
                    raise InspectionTimeoutError("timed out")
                if "definitely-not-docker" in self.docker_bin:
                    raise WorkerUnavailableError("missing")
                return inspection_result()

        server = FakeServer()
        result, output = self.run_main(MixedInspector, server)

        self.assertEqual(0, result)
        self.assertIn("PASS timeout case", output)
        self.assertIn("PASS unavailable-worker case", output)
        self.assertEqual(1, server.shutdown_calls)
        self.assertEqual(1, server.close_calls)

    def test_unexpected_error_still_closes_fixture_server(self):
        class ExplodingResult:
            @property
            def requested_url(self):
                raise RuntimeError("unexpected")

        class ExplodingInspector:
            def __init__(self, **kwargs):
                self.docker_bin = kwargs.get("docker_bin", "docker")

            def inspect(self, url):
                return ExplodingResult()

        server = FakeServer()
        smoke = load_smoke()
        with mock.patch.object(smoke, "_integrity_level", return_value="Medium"):
            with mock.patch.object(smoke, "ThreadingHTTPServer", return_value=server):
                with mock.patch.object(smoke, "DockerObscuraInspector", ExplodingInspector):
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(RuntimeError):
                            smoke.main()

        self.assertEqual(1, server.shutdown_calls)
        self.assertEqual(1, server.close_calls)


if __name__ == "__main__":
    unittest.main()
