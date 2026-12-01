# PhishGuard X — Phase 4 Stage D: Security Verification & Adversarial Acceptance Summary

**Execution Date:** 2026-11-29  
**Auditor:** Senior Application Security & Systems Engineer  
**Framework:** Gravitas Engineering Runtime (Adversarial Verification Mode)  
**Acceptance Verdict:** **PARTIALLY VERIFIED — material limitations remain**  

---

## 1. Executive Summary

Phase 4 Stage D was executed as an independent, adversarial security audit and targeted remediation phase to challenge prior claims regarding Stage C security controls (C-01 through C-07). Under the Gravitas task contract, prior AI completion reports were treated as untrusted hypotheses.

Through rigorous static analysis, executable adversarial probing, and test execution:
1. **Two genuine vulnerabilities were discovered and remediated during Stage D:**
   - **C-03 Manifest Path Traversal:** In `app.py`, `verify_artifact_integrity()` accepted relative filenames like `"model_file": "../outside.joblib"`, permitting directory traversal outside `artifacts/`. Remediated by adding basename enforcement, path separator rejection, and `Path.is_relative_to()` boundary checks.
   - **C-01 URL Null Byte & Control Character Handling:** In `features.py` and `browser_inspector.py`, URLs containing embedded null bytes (`\x00`) or control characters passed validation because `char.isspace()` does not cover ASCII 0x00–0x1B, causing unhandled `ValueError: embedded null byte` exceptions in `subprocess.run()`. Remediated by adding explicit ASCII control character and null byte checks.
2. **Two critical architectural and model limitations were confirmed as open:**
   - **BROWSER-01 (DOM Inspection Tampering):** Upstream Obscura (`obscura-main/crates/obscura/src/page.rs`) executes JavaScript evaluation directly in the page's global execution context without isolated worlds or CDP domain isolation. Phishing pages can monkey-patch DOM APIs to blind browser evidence collection.
   - **ML-01 (Apex Domain False Positive):** The trained Random Forest classifier classifies major legitimate apex domains (`https://github.com`, `https://amazon.com`) as phishing with **100.00% probability** (`pred=1, prob=1.0000`) due to feature weighting on `count_subdomains == 0` with short paths, inherited from the UCI 967 training dataset bias.
3. **Docker Network Isolation (C-07) Operational Reality:** While PhishGuard X strictly validates Docker network names and rejects dangerous modes (`host`, `container:*`), it falls back to Docker's standard bridge network (unrestricted outbound egress) when `PHISHGUARD_OBSCURA_NETWORK` is unset. Outbound network denial requires operator-level creation of an internal network (`docker network create --internal phishguard-isolated`).
4. **DevRunner Smoke Test Status:** 16 of 17 tests passed in DevRunner. The single failing test was verified to be an environment discrepancy (`pyvenv.cfg` hardcoding a non-existent Python 3.12 path on the host), while DevRunner's fallback logic to the active venv Python operated safely.
5. **Regression Verification:** All 92 Python unit tests across 7 test suites passed completely (0 failures, 0 errors).

---

## 2. Stage C Control Verification & Adversarial Audit

| Control ID | Hardening Claim | Verification Method | Adversarial Challenge Result | Final Status |
|------------|-----------------|---------------------|------------------------------|--------------|
| **C-01** | URL length limits (2048 chars) | Executable testing in `features.py`, `browser_inspector.py`, `app.py` | 2048 chars accepted; 2049 chars rejected with `ValueError` / `InvalidTargetError`. **Discovered:** Null bytes and control characters bypassed `isspace()`. Remediated in Stage D. | **VERIFIED & REMEDIATED** |
| **C-02** | IPv4 canonicalization | Probed `canonicalize_ipv4` with octal, hex, dword, classful notations | Correctly resolved `0177.0.0.1`, `0x7f000001`, `2130706433`, `0x7f.0.0.1`, `012.0.0.1`, and `127.1`. Pre-resolution blocks non-standard IPs before container launch. | **VERIFIED** |
| **C-03** | Model artifact integrity & SHA-256 manifest | Verified `generate_manifest.py` and `app.py` hash checks | Model tampering detected; corrupted hashes rejected. **Discovered:** Path traversal vulnerability in manifest file references. Remediated in Stage D with regression tests. | **VERIFIED & REMEDIATED** |
| **C-04** | Pinned dependencies & lockfile | Inspected `requirements.txt` and `requirements.lock` | All top-level dependencies pinned with `==`. Lockfile contains 44 pinned packages. Note: pip hash checking (`--hash`) not yet enforced by pip runner. | **VERIFIED** |
| **C-05** | Dataset SHA-256 download verification | Tested `download_dataset.py` with valid and tampered hashes | Valid hash `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` matches `data/urls.csv`. Mismatched hash raises `ValueError`. | **VERIFIED** |
| **C-06** | Docker runtime overrides & image sanitization | Tested CLI argument injection in `DockerObscuraInspector` | Malicious image names (`-v /:/host`, `--privileged`, `; rm -rf /`) raise `BrowserInspectionError`. Strict mode (`PHISHGUARD_REQUIRE_PINNED_IMAGE=1`) enforces immutable digests. | **VERIFIED** |
| **C-07** | Docker network mode validation | Tested network name patterns and insecure modes | Insecure modes (`host`, `container:web`, semicolons, spaces) rejected. Operational fallback to bridge network when unset confirmed. | **VERIFIED** |

---

## 3. Discovered Defects & Remediations Applied

### Defect 1: Manifest Path Traversal Vulnerability (C-03 / Arbitrary File Resolution)
- **Vulnerability:** In `phishguard-ai-main/app.py`, `verify_artifact_integrity()` read `"model_file"` and `"metadata_file"` from `manifest.json` and constructed paths via `directory / model_name`. If a compromised or hostile manifest specified `"model_file": "../outside.joblib"` or `"/tmp/evil.joblib"`, the application read and validated files outside the designated `artifacts/` folder.
- **Remediation:**
  ```python
  model_name = manifest.get("model_file", "model.joblib")
  if not model_name or Path(model_name).name != model_name or "\\" in model_name or "/" in model_name:
      raise ValueError(f"Invalid or unsafe artifact filename in manifest: {model_name!r}")
  model_path = directory / model_name
  if not model_path.resolve().is_relative_to(directory.resolve()):
      raise ValueError(f"Artifact path traversal detected in manifest: {model_name!r}")
  ```
- **Verification:** Added `test_c03_manifest_rejects_path_traversal` in `tests/test_stage_c.py` challenging 5 traversal vectors (`../evil.joblib`, `../../etc/passwd`, `..\evil.joblib`, `/evil.joblib`, `subdir/evil.joblib`). All are rejected.

### Defect 2: URL Control Character & Null Byte Ingestion (C-01 / Subprocess Crash)
- **Vulnerability:** `extract_url_features()` and `_clean_url()` checked `any(char.isspace() for char in raw)`. Non-whitespace control characters such as null bytes (`\x00`), escape (`\x1b`), and backspace (`\x08`) evaluated to `isspace() == False`. An attacker submitting `https://example.com/\x00` caused `subprocess.run()` in `DockerObscuraInspector.inspect()` to raise an unhandled `ValueError: embedded null byte`.
- **Remediation:** Updated input validation in both `features.py` and `browser_inspector.py`:
  ```python
  if not raw or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw):
      raise ValueError("Enter a URL without spaces or control characters.")
  ```
- **Verification:** Added `test_c01_url_rejects_control_characters_and_null_bytes` in `tests/test_stage_c.py` covering embedded null bytes and control characters across both features and browser inspector.

---

## 4. Deep-Dive Audits of Known Material Weaknesses

### 4.1 BROWSER-01: In-Page DOM Inspection Tampering
- **Source Inspection:** Inspected `obscura-main/crates/obscura/src/page.rs` line 253:
  ```rust
  pub async fn evaluate<T: DeserializeOwned>(&self, script: &str) -> Result<T, ObscuraError>
  ```
  This calls Chrome DevTools Protocol `Runtime.evaluate` without specifying an isolated execution context (`contextId` targeting a CDP isolated world).
- **Security Consequence:** Malicious pages can override global DOM prototypes:
  ```javascript
  document.querySelectorAll = () => [];
  Object.defineProperty(document, 'forms', { get: () => [] });
  ```
  When the inspection script runs, it observes 0 forms, 0 password fields, and 0 iframes, presenting clean browser evidence to the assessment engine.
- **Architectural Reality:** This cannot be solved inside Python application code. It requires an upstream enhancement to Obscura to support `Page.createIsolatedWorld` or evaluate scripts within a dedicated extension realm.
- **Status:** **UNRESOLVED / OPEN ARCHITECTURAL LIMITATION** (Documented as caveat in UI; slated for Phase 5).

### 4.2 ML-01: Model False Positive on Apex Domains
- **Empirical Evaluation:** Evaluated `model.joblib` with live feature extraction:
  - `https://github.com`: `prediction = 1`, `phishing_probability = 100.00%`
  - `https://amazon.com`: `prediction = 1`, `phishing_probability = 100.00%`
  - `https://www.google.com`: `prediction = 0`, `phishing_probability = 0.31%`
- **Root Cause Analysis:** The Random Forest model heavily weights `count_subdomains == 0` combined with short paths (`/`) as phishing indicators. Legitimate URLs without `www.` lack subdomains and trigger this rule. This stems directly from class distribution bias in UCI Dataset 967.
- **Status:** **UNRESOLVED / OPEN MODEL LIMITATION** (Altering the 19-feature matrix or retraining during verification is out of scope; full retraining against Tranco top domains is scheduled for Phase 5).

### 4.3 SSRF & DNS Security Architecture
- **Pre-Resolution vs Connection-Time Resolution:**
  - Python pre-validation (`_clean_url`) performs best-effort `socket.getaddrinfo()` to detect loopback/private IPs and rejects them before container creation.
  - Obscura's Rust networking layer (`SsrfGuardResolver` in `obscura-main/crates/obscura-render/src/paint.rs` and `obscura-ssrf/src/lib.rs`) enforces **connection-time IP validation across all HTTP redirects**. If a DNS rebinding domain switches to `127.0.0.1` or `169.254.169.254` post-launch, Obscura terminates the connection.
- **Residual SSRF Risk:** If `PHISHGUARD_OBSCURA_NETWORK` is unset, the container connects to the host's default Docker bridge, allowing outbound Internet egress and lateral bridge subnet traffic.

---

## 5. Test Suite Execution & Evidence Record

### Python Unit Test Execution (All 7 Suites Passed)

```
Test Module                      Tests  Failures  Errors  Execution Time  Status
--------------------------------------------------------------------------------
test_stage_c.py                     15         0       0          8.08s    PASS
test_browser_inspector.py          21         0       0          0.04s    PASS
test_dataset.py                      8         0       0          0.22s    PASS
test_assessment.py                  13         0       0          0.20s    PASS
test_evidence.py                    18         0       0          0.01s    PASS
test_manual_browser_smoke.py         6         0       0          0.03s    PASS
test_app.py                         11         0       0         41.89s    PASS
--------------------------------------------------------------------------------
TOTAL                               92         0       0         50.47s    PASS (100%)
```

### DevRunner Harness Verification
- **Test Result:** 16/17 passed.
- **Failing Assertion:** `Assert-True ($mock.State.Calls[1].FilePath -ne $config.PythonPath)`
- **Diagnosis:** `pyvenv.cfg` on this machine contains `home = C:\Users\gurja\AppData\Local\Programs\Python\Python312`, but Python 3.12 is not installed at that location. DevRunner's fallback helper `Get-DevRunnerSmokePython` detects this discrepancy and safely falls back to `$VenvPython`. The test assertion assumes a host Python distinct from the virtual environment exists. This is an environment configuration discrepancy, not a code defect.

---

## 6. Phase 4 Acceptance Verdict

### Verdict: **PARTIALLY VERIFIED — material limitations remain**

### Justification:
1. **Strengths:**
   - All Stage C controls (C-01 to C-07) are genuinely implemented in source code and backed by passing unit tests.
   - Stage D successfully uncovered and fixed two subtle vulnerabilities (manifest path traversal and URL null byte handling).
   - The ML feature extraction and browser evidence pipelines remain strictly isolated.
   - All 92 Python unit tests pass with zero errors.
2. **Material Limitations Requiring Phase 5:**
   - **BROWSER-01 remains open:** Obscura cannot execute JavaScript in an isolated world, leaving browser evidence vulnerable to in-page prototype pollution and DOM tampering.
   - **ML-01 remains open:** Model exhibits catastrophic false positives on apex domains (`github.com`, `amazon.com` flagged as 100% phishing).
   - **Docker network isolation relies on host setup:** PhishGuard X defaults to standard Docker bridge networking unless the operator explicitly provisions and configures an isolated Docker network.

---

## 7. Recommended Next Steps (Phase 5)

1. **Obscura Upstream Enhancement:** Upgrade or patch Obscura to expose CDP `Page.createIsolatedWorld` or equivalent script evaluation realms.
2. **Model Retraining & Dataset Expansion:** Retrain the Random Forest model on modern datasets incorporating the Tranco top 100k legitimate apex domains to resolve the subdomain bias.
3. **Automated Docker Network Provisioning:** Update DevRunner and deployment scripts to automatically create the `phishguard-isolated` internal Docker network on startup.
4. **Pip Hash Enforcement:** Enable `--require-hashes` in production container build pipelines to enforce dependency hash verification.
