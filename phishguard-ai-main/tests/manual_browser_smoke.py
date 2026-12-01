r"""Manual smoke test for the optional Obscura worker.

This script is deliberately not named test_*.py so it is not part of the
normal unittest suite. It starts a small local HTTP server with harmless
pages, then asks the one-shot Docker worker to render them.

Requirements: Docker Desktop with a reachable daemon and the official image
h4ckf0r0day/obscura. Do not point this at live malicious sites.

Run through the Medium-integrity development runner:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve

The runner selects the unlabeled base 3.12 interpreter. A direct venv run is
expected to print "Python integrity: Low" and exit 2 before any fixture.
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PROJECT = Path(__file__).resolve().parent.parent
PAGES = Path(__file__).resolve().parent / "browser_pages"
sys.path.insert(0, str(PROJECT))

from browser_inspector import (
    BrowserInspectionError,
    DockerObscuraInspector,
    InspectionTimeoutError,
    WorkerUnavailableError,
)


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/slow":
            time.sleep(8)
            path = "/slow.html"

        candidate = (PAGES / path.lstrip("/")).resolve()
        if not candidate.is_relative_to(PAGES) or not candidate.is_file():
            body = b"<!doctype html><title>Not Found</title><h1>404</h1>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = candidate.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def summarize(name, result):
    print(f"PASS {name}")
    print(json.dumps({
        "requested_url": result.requested_url,
        "final_url": result.final_url,
        "title": result.title,
        "forms": result.form_count,
        "password_fields": result.password_field_count,
        "iframes": result.iframe_count,
        "meta_refresh": result.meta_refresh,
        "form_actions": [item.action for item in result.form_actions],
        "redirected": result.redirected,
        "elapsed_ms": result.elapsed_ms,
    }, indent=2))


def _integrity_level():
    """Return this Python process integrity level without changing anything."""
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    whoami = os.path.join(system_root, "System32", "whoami.exe")
    try:
        result = subprocess.run(
            [whoami, "/groups"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "Unknown"

    match = re.search(r"S-1-16-(4096|8192|12288|16384)", result.stdout or "")
    return {
        "4096": "Low",
        "8192": "Medium",
        "12288": "High",
        "16384": "System",
    }.get(match.group(1), "Unknown") if match else "Unknown"


def main():
    integrity = _integrity_level()
    print(f"Python integrity: {integrity}")
    print(f"Python executable: {sys.executable}")
    if integrity == "Low":
        print("BLOCKED: this Python process is running at Low integrity.")
        print("Docker Desktop denies its named pipe to Low-integrity processes.")
        print("Run the runner from ordinary Medium-integrity PowerShell, not as administrator.")
        print("The runner selects the base 3.12 interpreter for this stdlib-only harness;")
        print("raising the project tree label needs administrator SeRelabelPrivilege.")
        print("Do not change Docker pipe permissions or the runner policy.")
        return 2

    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://host.docker.internal:{port}"
        print(f"Controlled fixture server: {base} (only during this script)")
        print("The worker must reach the host through host.docker.internal.")

        failures = 0
        inspector = DockerObscuraInspector(timeout=35, allow_private_network=True)
        print(f"Docker executable: {inspector.docker_bin}")
        cases = [
            ("normal page", base + "/normal.html"),
            ("login form", base + "/login.html"),
            ("suspicious page", base + "/suspicious.html"),
            ("meta refresh redirect", base + "/redirect.html"),
            ("missing page", base + "/missing.html"),
        ]

        for name, url in cases:
            try:
                summarize(name, inspector.inspect(url))
            except WorkerUnavailableError as error:
                print(f"BLOCKED {name}: {error}")
                print("Stopping: Docker or the Obscura image is not available.")
                return 2
            except BrowserInspectionError as error:
                print(f"FAIL {name}: {error}")
                failures += 1

        slow_inspector = DockerObscuraInspector(timeout=6, allow_private_network=True)
        try:
            slow_inspector.inspect(base + "/slow")
            print("FAIL timeout case: the slow page returned instead of timing out")
            failures += 1
        except InspectionTimeoutError:
            print("PASS timeout case")
        except BrowserInspectionError as error:
            print(f"FAIL timeout case: {error}")
            failures += 1

        missing_inspector = DockerObscuraInspector(
            docker_bin=str(PROJECT / "definitely-not-docker"),
            timeout=5,
        )
        try:
            missing_inspector.inspect(base + "/normal.html")
            print("FAIL unavailable-worker case: an unexpected result was returned")
            failures += 1
        except WorkerUnavailableError:
            print("PASS unavailable-worker case")
        except BrowserInspectionError as error:
            print(f"FAIL unavailable-worker case: {error}")
            failures += 1

        print(f"Smoke test finished with {failures} failure(s).")
        return 1 if failures else 0
    finally:
        try:
            server.shutdown()
        finally:
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())