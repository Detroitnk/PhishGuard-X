# PhishGuard X — Troubleshooting Guide

## 1. Docker Pipe Access Denied / "Blocked: Low Integrity"
- **Symptom:** Security Center shows `Blocked: Low Integrity`, or Deep Inspection returns `worker_unavailable` with Windows named-pipe access denied (`//./pipe/docker_engine`).
- **Cause:** Processes launched from `.venv` inside a Low-labeled workspace inherit Windows Low Mandatory Integrity, which Windows blocks from opening Docker Desktop's named pipe.
- **Fix (Standard User, No Admin Required):**
  1. Ensure Docker Desktop is running and your user is in `docker-users`.
  2. Launch the backend using `.\phishguard-ai-main\start_api.ps1` (or `start_phishguard.ps1`) from an ordinary Medium-integrity PowerShell window. The script automatically resolves the unlabeled Python 3.12 executable while adding `.venv\Lib\site-packages`.

## 2. `PHISHGUARD_FINGERPRINT_KEY` Startup Failure
- **Symptom:** Backend refuses to start with `PHISHGUARD_FINGERPRINT_KEY must be configured (minimum 16 characters)...`.
- **Cause:** `PHISHGUARD_API_ALLOW_EXTERNAL=1` or `PHISHGUARD_ENV=production` is set without a strong key.
- **Fix:** Generate and set a key (`python -c "import secrets; print(secrets.token_urlsafe(32))"`). For localhost development (`127.0.0.1`), leave both external/production flags unset to use auto-managed `data/.fingerprint.key`.

## 3. Obscura Image Missing
- **Symptom:** Deep Inspection fails with `worker_unavailable` ("Obscura container image not found locally").
- **Fix:** Pull the pinned digest image once:
  ```powershell
  docker pull h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
  ```

## 4. Target DNS / TLS Failure (`PARTIAL` Scan)
- **Symptom:** Deep Inspection finishes as `PARTIAL` with `dns_resolution_failed`, `tls_verification_failed`, or `target_navigation_failed`.
- **Cause:** Reserved/offline domain (such as `.example`) or unreachable target host inside Obscura's isolated network.
- **Behavior:** Expected—static ML screening completes normally while the report marks live browser evidence unavailable rather than claiming the page is safe.

## 5. `Model files are missing` / Integrity Mismatch
- **Symptom:** `FileNotFoundError` or SHA-256 verification error at startup.
- **Fix:** Ensure `phishguard-ai-main/artifacts/` contains `model.joblib`, `calibrator.joblib`, `metadata.joblib`, and `manifest.json`. Do not mix artifacts from different training runs without regenerating `manifest.json` (`python generate_manifest.py`).
