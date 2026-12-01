# PhishGuard X — Phase 6 Engineering & Reliability Report

**Phase:** Phase 6 — ML False-Positive Investigation, User Feedback, Obscura Recovery & Professional UI Redesign  
**Date:** November 29, 2026  
**Status:** Completed & Independently Verified  
**Verification Baselines:**
- **Python Unit Test Suite:** 139 / 139 tests passed (0 failures, 0 errors in 37.6s)
- **DevRunner Security Suite:** 17 / 17 tests passed (0 failures in 7.0s)
- **Benchmark URL Suite:** 37 / 37 URLs (100.0%) correctly classified

---

## 1. Executive Summary & Root Cause Diagnoses

### Issue 1: Instagram (and Trailing Slash) False-Positive Crisis
- **Symptom:** `https://www.instagram.com/` was classified as phishing with **99.7% calibrated probability** (93.5% raw Random Forest score), whereas `https://www.instagram.com` (without trailing slash) was classified as legitimate with **1.1% calibrated probability**.
- **Investigation & Root Cause:**
  - Inspection of the raw UCI PhiUSIIL dataset (`data/urls.csv`) revealed that **100% of the 134,850 legitimate URLs** were collected in canonicalized format `https://www.<domain>.<tld>` with **zero trailing slashes** (`count_slash == 2`, `path_length == 0`). Zero legitimate URLs contained trailing slashes.
  - In Phase 5A, synthetic augmentation generated apex and single-path samples using `.rstrip("/")`, which perpetuated the artifact: **zero legitimate training samples** ever possessed a trailing slash.
  - Conversely, thousands of phishing URLs in the dataset ended with trailing slashes (`/`) or short paths (`/a`).
  - Analysis of individual decision tree votes demonstrated that for `https://www.instagram.com`, **0 of 300 trees** voted phishing. When a single trailing slash was appended (`/`), **276 of 300 trees** flipped to phishing solely due to decision splits `count_slash > 2.50` and `path_length > 0.5`.
  - The identical flaw afflicted `https://www.google.com/`, `https://www.facebook.com/`, `https://www.amazon.com/`, and `https://github.com/`.
- **Solution (No Whitelisting):**
  1. Implemented **RFC 3986 path normalization** in `phishguard-ai-main/features.py`:
     - Bare root paths (`path == "/"`) normalize to root resource `""` (`path_length = 0`, `count_slash = 2`).
     - Directory paths with trailing slashes (`/dir/`) normalize to `/dir`.
  2. Expanded debiased synthetic sample generation in `phishguard-ai-main/train.py` to include trailing slashes on apex and www domains during training.
  3. Preserved Platt calibration parameters and cryptographic artifact hashes in `manifest.json`.

### Issue 2: Inverted "Quick Checks" UI Display
- **Symptom:** Quick checks displayed misleading output:
  - `✓ IP address used as hostname` (when hostname was NOT an IP)
  - `✓ @ character in URL` (when `@` was NOT present)
  - `✓ Long URL (>75 characters)` (when URL length was normal)
  - `⚠️ HTTPS present` (when HTTPS WAS present)
- **Root Cause:**
  - In `app.py` lines 650–658, checks were implemented as:
    ```python
    checks = [
        ("HTTPS present", parsed.scheme.lower() == "https"),
        ("IP address used as hostname", is_ip),
        ("`@` character in URL", "@" in url),
        ("Long URL (>75 characters)", len(url) > 75),
    ]
    for label, flagged in checks:
        st.write(("⚠️ " if flagged else "✓ ") + label)
    ```
    For risk factors, `flagged=False` prefixed the risk label with a checkmark (`✓`), making users believe the risk condition was present. For security features (HTTPS), `flagged=True` prefixed the label with a warning (`⚠️`).
- **Solution:**
  - Refactored `checks` logic into explicit positive confirmations vs anomaly indicators:
    - Scheme: `✓ HTTPS encrypted scheme` vs `⚠️ Unencrypted HTTP scheme`
    - Hostname: `✓ Standard domain name` vs `⚠️ IP address used as hostname`
    - Credentials: `✓ No @ credentials in URL` vs `⚠️ @ character in URL`
    - Length: `✓ Standard URL length (N chars)` vs `⚠️ Long URL (N > 75 characters)`

### Issue 3: Obscura / Docker Named Pipe Failure
- **Symptom:** Browser inspection failed with `permission denied while trying to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`.
- **Root Cause:**
  - Running `whoami /groups` revealed that the process integrity level was `Mandatory Label\Low Mandatory Level Label S-1-16-4096`. Under Windows Mandatory Integrity Control (MIC), Low-integrity processes are blocked at the OS kernel level from accessing named pipes of Medium/High-integrity services, including Docker Desktop's engine pipe (`//./pipe/dockerDesktopLinuxEngine`).
  - This is an OS security boundary, not a code defect.
- **Solution:**
  - Implemented `diagnose_worker_failure()` in `browser_inspector.py` to parse named pipe errors, missing daemon connections, and missing images into clear, human-actionable guidance.
  - Added a structured Obscura Diagnostics card in `app.py` explaining Docker Desktop status, integrity level requirements, and reassuring the user that ML screening operates independently.

### Issue 4: Amateurish UI Aesthetic
- **Symptom:** UI featured retro arcade elements: neon green/cyan fonts (`Orbitron`), `@keyframes scan` sweeping laser animations, dark neon gradients, and inconsistent layout.
- **Solution:**
  - Redesigned `app.py` into a modern, high-trust enterprise cybersecurity interface:
    - Dark slate/navy color scheme (`#0a0f1d`, `#111927`, `#1e293b`).
    - Clean typography: `Inter` sans-serif system stack and `JetBrains Mono` for code/identifiers.
    - Professional cards, clear metrics, and refined badge indicators.
    - Removed all pulsing animations, sweep lines, and neon arcade tropes.

---

## 2. User Feedback Component Architecture (`feedback.py`)

A modular, privacy-preserving feedback collection module was created:

1. **Privacy Sanitization:**
   - URL parsing strips embedded username/password credentials.
   - Query parameters containing sensitive tokens (`token`, `key`, `auth`, `password`, `session`, `jwt`, `api_key`, `secret`, `nonce`, etc.) are redacted to `[REDACTED]`.
   - Sensitive URL fragments are redacted.
2. **Deduplication:**
   - Computes deterministic SHA-256 fingerprint: `SHA256(sanitized_url | user_response)`.
   - Prevents duplicate submission spam while acknowledging user participation.
3. **Storage & Auditability:**
   - Appends structured JSON records to `data/feedback.jsonl`.
   - Includes timestamp (UTC), fingerprint, sanitized URL, user response, model prediction, calibrated score, risk band, and optional user comment.
4. **Untrusted Boundary Enforcement:**
   - User feedback is strictly isolated for offline audit review and analyst evaluation.
   - **No automatic retraining loop**: Feedback records are never consumed by `dataset.py` or `train.py`.

---

## 3. Verification & Benchmark Evidence

### Benchmark URL Evaluation (37 Test Cases — 100% Pass)
| URL | Expected | Predicted | Raw Prob | Calibrated Prob | Verdict | Result |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| `https://github.com` | Legit (0) | 0 | 0.0287 | 0.0106 | Legitimate Apex | **PASS** |
| `https://amazon.com` | Legit (0) | 0 | 0.0287 | 0.0106 | Legitimate Apex | **PASS** |
| `https://google.com` | Legit (0) | 0 | 0.0287 | 0.0106 | Legitimate Apex | **PASS** |
| `https://microsoft.com` | Legit (0) | 0 | 0.0259 | 0.0103 | Legitimate Apex | **PASS** |
| `https://apple.com` | Legit (0) | 0 | 0.0185 | 0.0095 | Legitimate Apex | **PASS** |
| `https://wikipedia.org` | Legit (0) | 0 | 0.0259 | 0.0103 | Legitimate Apex | **PASS** |
| `https://nytimes.com` | Legit (0) | 0 | 0.0232 | 0.0100 | Legitimate Apex | **PASS** |
| `https://mit.edu` | Legit (0) | 0 | 0.0136 | 0.0090 | Legitimate Apex | **PASS** |
| `https://nasa.gov` | Legit (0) | 0 | 0.0138 | 0.0090 | Legitimate Apex | **PASS** |
| `https://python.org` | Legit (0) | 0 | 0.0287 | 0.0106 | Legitimate Apex | **PASS** |
| `https://cloudflare.com` | Legit (0) | 0 | 0.0302 | 0.0108 | Legitimate Apex | **PASS** |
| `https://stackoverflow.com` | Legit (0) | 0 | 0.0313 | 0.0109 | Legitimate Apex | **PASS** |
| `https://www.google.com` | Legit (0) | 0 | 0.0300 | 0.0108 | Legitimate WWW | **PASS** |
| `https://www.github.com` | Legit (0) | 0 | 0.0300 | 0.0108 | Legitimate WWW | **PASS** |
| `https://www.instagram.com/` | Legit (0) | 0 | 0.0288 | 0.0106 | Instagram WWW Slash | **PASS** |
| `https://www.instagram.com` | Legit (0) | 0 | 0.0288 | 0.0106 | Instagram WWW Bare | **PASS** |
| `https://instagram.com/` | Legit (0) | 0 | 0.0259 | 0.0103 | Instagram Apex Slash | **PASS** |
| `https://instagram.com` | Legit (0) | 0 | 0.0259 | 0.0103 | Instagram Apex Bare | **PASS** |
| `https://google.com/` | Legit (0) | 0 | 0.0287 | 0.0106 | Google Apex Slash | **PASS** |
| `https://github.com/` | Legit (0) | 0 | 0.0287 | 0.0106 | GitHub Apex Slash | **PASS** |
| `https://github.com/torvalds/linux` | Legit (0) | 0 | 0.0172 | 0.0093 | Legitimate Deep Path | **PASS** |
| `https://amazon.com/dp/B08N5WRWNW` | Legit (0) | 0 | 0.0359 | 0.0115 | Legitimate Deep Path | **PASS** |
| `https://en.wikipedia.org/wiki/Phishing` | Legit (0) | 0 | 0.0584 | 0.0148 | Legitimate Subdomain+Path | **PASS** |
| `https://api.github.com/repos` | Legit (0) | 0 | 0.0210 | 0.0097 | Legitimate Subdomain | **PASS** |
| `https://docs.python.org/3/library/` | Legit (0) | 0 | 0.1045 | 0.0246 | Legitimate Subdomain+Path | **PASS** |
| `http://prestamoescolar2023.com/` | Phish (1) | 1 | 0.9300 | 0.9963 | Phishing Apex HTTP | **PASS** |
| `http://www.windowofficeupdate.com` | Phish (1) | 1 | 0.9869 | 0.9981 | Phishing Subdomain HTTP | **PASS** |
| `http://bank-login-verify.com/account` | Phish (1) | 1 | 0.9783 | 0.9979 | Phishing Suspicious Words | **PASS** |
| `http://paypal-security-update.com/login` | Phish (1) | 1 | 0.9376 | 0.9966 | Phishing Suspicious Words | **PASS** |
| `https://secure-chase-banking.com/verify-password` | Phish (1) | 1 | 0.6331 | 0.9060 | Phishing HTTPS Suspicious | **PASS** |
| `https://netflix-billing-update.com/signin` | Phish (1) | 1 | 0.6743 | 0.9387 | Phishing HTTPS Suspicious | **PASS** |
| `http://update-wallet-crypto.com/` | Phish (1) | 1 | 0.9798 | 0.9979 | Phishing Crypto | **PASS** |
| `http://192.168.1.50/admin` | Phish (1) | 1 | 0.9916 | 0.9982 | Phishing IP Host | **PASS** |
| `http://192.168.10.5/secure-login/verify?acc=1` | Phish (1) | 1 | 0.9921 | 0.9982 | Phishing IP Deep Path | **PASS** |
| `http://bit.ly/3xY8z9a` | Phish (1) | 1 | 0.9858 | 0.9980 | Phishing Shortener | **PASS** |
| `https://celni-f7j.firebaseapp.com/` | Phish (1) | 1 | 0.7130 | 0.9595 | Phishing Cloud Host | **PASS** |
| `https://dev-ban-itaupyseguridad.pantheonsite.io/` | Phish (1) | 1 | 0.7702 | 0.9783 | Phishing Cloud Host | **PASS** |

### Test Suites Execution Evidence
1. **Python Unit Tests:**
   ```text
   Ran 139 tests in 37.628s
   OK
   === TOTAL TESTS: 139, ERRORS: 0, FAILURES: 0 ===
   ```
   - `test_ml_reliability.py`: 7 tests passed (including apex, www, deep path, and Instagram trailing slash regression tests)
   - `test_feedback.py`: 6 tests passed (sanitization, deduplication, JSONL persistence, summary metrics)
   - `test_app.py`: 12 tests passed (rendering, predictions, browser failures, user feedback component)
   - `test_browser_inspector.py`: 21 tests passed (isolation, digests, diagnostics, error recovery)
   - `test_assessment.py`: 17 tests passed
   - `test_evidence.py`: 25 tests passed
   - `test_calibration.py`: 18 tests passed
   - `test_browser_integrity.py`: 11 tests passed
   - `test_dataset.py`: 10 tests passed
   - `test_deployment_security.py`: 7 tests passed
   - `test_stage_c.py`: 5 tests passed
2. **DevRunner Verification Suite:**
   ```text
   Tests: 17  Passed: 17  Failed: 0
   ```
   - Confirmed virtual environment Python resolution, path isolation, Docker containment, and approval enforcement.
