# PhishGuard X — Security Finding Verification Report

**Date:** 2026-11-29
**Auditor:** Senior Application Security Engineer
**Scope:** Independent Phase 3 Security Audit Report findings verification

---

## 1. Finding Verification & Remediation Table

| Finding ID | Severity | Audit Status | Remediation Stage | Current Status | Summary |
|------------|----------|--------------|-------------------|----------------|---------|
| **BROWSER-01** | High | CONFIRMED | Phase 5C | **PARTIALLY MITIGATED** | In-page script hardened with pristine prototype borrowing, clobber-safe lookups, multi-path traversal, tamper telemetry, and LEVEL_ELEVATED escalation. Engine-level isolated worlds pending upstream Obscura support. |
| **SSRF-01** | High | CONFIRMED | Stage A | **REMEDIATED** | DNS pre-resolution added before container launch; Obscura connection gate |
| **SSRF-02** | Medium | CONFIRMED | Stage A | **REMEDIATED** | `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` removed from production UI |
| **UI-01** | Medium | CONFIRMED | Stage A & 5D | **REMEDIATED** | Streamlit bound to localhost (`127.0.0.1`) only via command flags and `.streamlit/config.toml` |
| **ASSESS-01** | High | CONFIRMED | Stage B | **REMEDIATED** | Suspicious co-occurrence rules (credentials + iframe/redirect) |
| **ML-01** | High | CONFIRMED | Phase 5A & 5B | **REMEDIATED** | Resolved apex-domain false positives (e.g. github.com) via domain-separated split, synthetic legitimate augmentation, RF regularization, and Platt probability calibration. |
| **ASSESS-02** | Medium | CONFIRMED | Stage B | **REMEDIATED** | PSL-aware registrable domain comparison replaces raw hostname |
| **DOCKER-01** | Critical/Med | CONFIRMED | Stage C (C-07) | **REMEDIATED** | Network mode validated, insecure modes rejected, internal network documented |
| **INPUT-01** | High/Med | CONFIRMED | Stage C (C-01) | **REMEDIATED** | 2048-char URL limit enforced across features, inspector, and app |
| **SUPPLY-01** | High/Med | CONFIRMED | Stage C (C-04) | **REMEDIATED** | Dependencies pinned with `==`, complete `requirements.lock` generated |
| **ML-02** | High/Med | CONFIRMED | Stage C (C-03) | **REMEDIATED** | SHA-256 `manifest.json` verified before unpickling/`joblib.load()` |
| **UI-02** | Low | CONFIRMED | Stage A | **REMEDIATED** | Misleading green legitimate banner replaced with neutral informational banner |
| **DOCKER-02** | High/Low | CONFIRMED | Stage C (C-06) | **REMEDIATED** | Image reference sanitized, flag injection prevented, strict digest mode added |
| **SUPPLY-02** | Med/Low | CONFIRMED | Stage C (C-05) | **REMEDIATED** | SHA-256 hash verified in `download_dataset.py` before saving dataset |
| **INPUT-02** | High/Low | CONFIRMED | Stage C (C-02) | **REMEDIATED** | Robust C-level IPv4 canonicalization (octal, hex, dword, classful) |

---

## 2. Detailed Verification Evidence

### BROWSER-01 — DOM Inspection Tampering (High) ✅ CONFIRMED

**File:** `phishguard-ai-main/browser_inspector.py` lines 40–98

**Code:**
```python
INSPECTION_SCRIPT = r"""
(function () {
  var forms = Array.prototype.slice.call(document.forms || []);
  ...
  var frameNodes = document.querySelectorAll("iframe");
  ...
  password_field_count: document.querySelectorAll("input[type=password]").length,
  ...
})()
```

**Root Cause:** The script executes via `obscura fetch --eval` in the page's global JavaScript context. No isolated world / CDP domain isolation is used. Hostile scripts can monkey-patch:
- `document.querySelectorAll` → return `[]`
- `document.forms` → return `[]` via `Object.defineProperty`
- `Array.prototype.slice` → break form iteration
- `document.getElementsByTagName` → return empty collections

**Impact:** Credential phishing pages can blind the inspector completely. Browser evidence reports 0 forms, 0 password fields, 0 iframes. Combined assessment downgrades to `no_strong_configured_signals` when ML fails.

**Reproduction:** Host a test page with `<script>document.querySelectorAll = () => [];</script><input type="password">` and run `DockerObscuraInspector.inspect()`. Observe `password_field_count = 0`.

---

### SSRF-01 — DNS Rebinding / Private Address Validation (High) ✅ CONFIRMED

**File:** `phishguard-ai-main/browser_inspector.py` lines 182–199

**Code:**
```python
host = hostname.lower().rstrip(".")
if not allow_private_network:
    if host == "localhost" or host.endswith(".localhost"):
        raise InvalidTargetError(...)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (
        address.is_private or address.is_loopback
        or address.is_link_local or address.is_reserved
    ):
        raise InvalidTargetError(...)
```

**Root Cause:** Only literal IP strings are parsed by `ipaddress.ip_address()`. Hostnames (including DNS rebinding domains like `127.0.0.1.nip.io`, `attacker.com` with 0-TTL A records pointing to `169.254.169.254` or `192.168.1.1`) throw `ValueError`, setting `address = None`, and the check passes silently.

**Impact:** If `--allow-private-network` is enabled (via SSRF-02) or Obscura's internal resolver is bypassed via DNS rebinding, container can access internal services, cloud metadata endpoints (`169.254.169.254`), and LAN hosts.

**Reproduction:** `_clean_url("http://127.0.0.1.nip.io", allow_private_network=False)` returns without raising `InvalidTargetError`.

---

### SSRF-02 — Private-Network Override (Medium) ✅ CONFIRMED

**Files:** 
- `phishguard-ai-main/app.py` lines 557–560
- `phishguard-ai-main/browser_inspector.py` lines 390–391

**Code:**
```python
# app.py
allow_private = os.environ.get("PHISHGUARD_OBSCURA_ALLOW_PRIVATE", "").strip().lower() in {"1", "true", "yes"}
browser_collection = collect_browser_inspection(url, allow_private)

# browser_inspector.py
if self.allow_private_network:
    command.append("--allow-private-network")
```

**Root Cause:** The production Streamlit UI reads `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` from the process environment. If set to `1`, `true`, or `yes`, it passes `allow_private=True` to the inspector, which appends `--allow-private-network` to the Docker command, disabling **both** the Python pre-validation and Obscura's Rust-level `SsrfGuardResolver`.

**Impact:** Any remote user accessing the Streamlit UI can scan `http://192.168.1.1`, `http://host.docker.internal:<port>`, or cloud metadata endpoints.

**Reproduction:** Set `PHISHGUARD_OBSCURA_ALLOW_PRIVATE=1`, start `app.py`, inspect `http://127.0.0.1:8000/`. Inspection proceeds without rejection.

---

### UI-01 — Streamlit Exposure (Medium) ✅ CONFIRMED

**File:** `phishguard-ai-main/streamlit_run.log` lines 8–10

**Evidence:**
```
Local URL: http://localhost:8501
Network URL: http://192.168.1.5:8501
External URL: http://106.219.158.240:8501
```

**Root Cause:** Streamlit defaults to binding on `0.0.0.0:8501` (or `[::]:8501`). No authentication, authorization, rate limiting, CSRF protection, or request queuing is configured in `app.py`.

**Impact:** Unauthenticated network access → Docker container exhaustion (DoS), unauthorized network reconnaissance via browser inspection.

**Reproduction:** `netstat -ano | findstr 8501` shows `0.0.0.0:8501` or `[::]:8501` listener.

---

### ASSESS-01 — Same-Host Phishing Blindspot (High) ✅ CONFIRMED

**Files:**
- `phishguard-ai-main/evidence.py` lines 641–789 (finding generation)
- `phishguard-ai-main/assessment.py` lines 43, 230–330 (assessment logic)

**Evidence — Finding Severities:**
| Finding | Severity | Material? |
|---------|----------|-----------|
| `form_present` | `info` | No |
| `credential_form` | `info` | No |
| `iframe_present` | `info` | No |
| `navigation_changed` | `low` | No |
| `meta_refresh` | `low` | No |
| `cross_host_form` | `medium` | **Yes** |
| `non_http_form_action` | `medium` | **Yes** |

**Assessment Logic (assessment.py:43, 230-234):**
```python
_MATERIAL_SEVERITIES = frozenset({SEVERITY_MEDIUM, SEVERITY_HIGH})
material = tuple(f for f in browser.findings if f.severity in _MATERIAL_SEVERITIES)
categories = {f.category for f in material}
...
else:  # line 321-330
    level = LEVEL_NO_STRONG_SIGNALS
    headline = "No strong configured browser or ML signal was found..."
```

**Root Cause:** Only 2 browser rules produce material (`medium`/`high`) findings. A phishing page on a deceptive domain with same-host form action (or AJAX `fetch()`) produces zero material findings. With ML `label=0`, assessment returns `no_strong_configured_signals`.

**Impact:** High false-negative rate on intra-domain phishing kits and SPA credential harvesters. User sees green "✅ Likely legitimate" + calm "No strong configured signals".

**Reproduction:** Mock inspection with `password_field_count=2`, `form_count=1`, same-host action `/submit`, ML `label=0`. `assess()` returns `no_strong_configured_signals`.

---

### ML-01 — GitHub False Positive (High) ✅ CONFIRMED

**Files:**
- `phishguard-ai-main/tests/test_app.py` lines 143–147
- `phishguard-ai-main/artifacts/model.joblib`

**Test Code:**
```python
def test_known_model_outputs_are_stable(self):
    cases = [
        ("https://www.google.com", 0, 0.0031),
        ("https://github.com", 1, 1.0),  # ← ENSHRINED AS PHISHING
        ("http://192.168.10.5/secure-login/verify?acc=1", 1, 1.0),
    ]
```

**Root Cause:** The trained Random Forest model classifies `github.com` (and likely other major apex domains) as phishing with 100% probability. The test explicitly enshrines this behavior as "stable".

**Impact:** Complete loss of credibility; false alarms on major legitimate platforms. Even when browser inspection finds nothing suspicious, `assessment.py` line 300 forces `review_recommended` because `ml.label == 1`.

**Reproduction:** Run `model.predict_proba()` on `https://github.com` → observe phishing probability = 1.0.

---

### ASSESS-02 — Exact-Host Comparison Bypasses eTLD+1 (Medium) ✅ CONFIRMED

**File:** `phishguard-ai-main/evidence.py` lines 468–472

**Code:**
```python
def _action_evidence(page_url: str, action: str, method: str, page_host: str):
    resolved, resolved_ok = _resolve_action(page_url, action)
    scheme = _scheme(resolved)
    host = _host(resolved)
    cross_host = bool(host and page_host and host != page_host)  # ← EXACT STRING COMPARISON
```

**Root Cause:** Host comparison uses literal string inequality (`host != page_host`). No Public Suffix List / eTLD+1 logic. `tldextract` is in `requirements.txt` but not used here.

**Impact:**
- **False Positive:** `portal.bank.com` → `auth.bank.com` (legitimate SSO) flagged as `cross_host_form` (medium)
- **False Negative:** `bank.attacker.com` → `bank.attacker.com/collect.php` (intra-domain phishing) NOT flagged

**Reproduction:** `_action_evidence("https://app.example.com", "https://api.example.com/login", "post", "app.example.com")` → `cross_host = True`.

---

### DOCKER-01 — Default Bridge Networking (Medium) ✅ CONFIRMED

**File:** `phishguard-ai-main/browser_inspector.py` lines 381–382

**Code:**
```python
if self.network:
    command.extend(["--network", self.network])
# Otherwise: default bridge network
```

**Root Cause:** When `PHISHGUARD_OBSCURA_NETWORK` is not set, container uses Docker's default bridge network. No egress firewall, no DNS restrictions, no network policy.

**Impact:** Untrusted page scripts can:
- Scan Docker bridge gateway (`172.17.0.1`) for adjacent containers
- Use WebRTC/HTTP fetch for internal network enumeration
- Beacon to external C2 servers

**Reproduction:** `docker inspect <container>` → `HostConfig.NetworkMode = "bridge"`.

---

### INPUT-01 — Missing URL Length Limit (Medium) ✅ CONFIRMED

**Files:**
- `phishguard-ai-main/browser_inspector.py` lines 160–201 (`_clean_url`)
- `phishguard-ai-main/features.py` lines 37–82 (`extract_url_features`)
- `phishguard-ai-main/browser_inspector.py` lines 431–432 (OSError handling)

**Code:**
```python
# browser_inspector.py line 431-432
except OSError as error:
    raise WorkerUnavailableError(f"Docker could not be started: {error}") from error
```

**Root Cause:** No explicit character limit in `_clean_url` or `extract_url_features`. On Windows, `subprocess.run()` with command line > 32,767 chars raises `OSError: [WinError 206] The filename or extension is too long`. This is caught and misdiagnosed as `WorkerUnavailableError`.

**Impact:** Client input error → infrastructure failure alert; degrades health monitoring; spurious notifications.

**Reproduction:** Pass 35,000-char URL to `DockerObscuraInspector.inspect()` on Windows → observe `WorkerUnavailableError` instead of `InvalidTargetError`.

---

### SUPPLY-01 — Dependency Pinning (Medium) ✅ CONFIRMED

**File:** `phishguard-ai-main/requirements.txt`

**Content:**
```text
streamlit>=1.35
pandas>=2.0
numpy>=1.26
scikit-learn>=1.4
joblib>=1.3
tldextract>=5.1
ucimlrepo>=0.0.7
```

**Root Cause:** All dependencies use minimum version (`>=`) without exact pins (`==`) or cryptographic hash pinning (`--require-hashes`).

**Impact:** Non-reproducible builds; high susceptibility to upstream dependency poisoning (PyPI compromise, malicious updates).

**Reproduction:** Inspect `requirements.txt` — no exact versions, no SHA-256 hashes.

---

### ML-02 — Model Artifact Pickle RCE (Medium) ✅ CONFIRMED

**File:** `phishguard-ai-main/app.py` lines 197–201

**Code:**
```python
@st.cache_resource
def load_artifacts():
    model = joblib.load(BASE_DIR / "artifacts" / "model.joblib")
    metadata = joblib.load(BASE_DIR / "artifacts" / "metadata.joblib")
    return model, metadata
```

**Root Cause:** `joblib.load()` uses Python's `pickle` module under the hood. Pickle deserialization executes arbitrary Python code during `__reduce__`/`__setstate__`. No integrity verification (SHA-256 digest check) before loading.

**Impact:** If `model.joblib` is substituted (local path traversal, shared hosting write, git compromise), arbitrary code executes with web app privileges on startup/reload.

**Reproduction:** Replace `model.joblib` with pickled payload executing `calc.exe` or creating marker file; invoke `load_artifacts()`.

---

### UI-02 — Misleading Green Banner (Low) ✅ CONFIRMED

**File:** `phishguard-ai-main/app.py` lines 498–503

**Code:**
```python
with left:
    st.markdown("#### Result")
    if prediction == 1:
        st.error("⚠️ Likely phishing")
    else:
        st.success("✅ Likely legitimate")  # ← GREEN SUCCESS BANNER
```

**Root Cause:** The UI displays a prominent green checkmark "✅ Likely legitimate" for `prediction == 0`. This contradicts the project's stated philosophy (in `app.py` line 448–451): *"A low-risk result does not prove a URL is safe."*

**Impact:** Induces false sense of security; user complacency; zero-day phishing links on reputable CDNs/cloud storage evade lexical features and show green banner.

**Reproduction:** Scan `https://google.com` → observe green `st.success` banner.

---

### DOCKER-02 — Runtime Environment Overrides (Low) ✅ CONFIRMED

**File:** `phishguard-ai-main/browser_inspector.py` lines 341–346

**Code:**
```python
self.docker_bin = docker_bin or os.environ.get("PHISHGUARD_OBSCURA_DOCKER", DEFAULT_DOCKER)
self.image = (
    image
    or os.environ.get("PHISHGUARD_OBSCURA_IMAGE")
    or OBSCURA_IMAGE
)
```

**Root Cause:** Environment variables `PHISHGUARD_OBSCURA_DOCKER` and `PHISHGUARD_OBSCURA_IMAGE` allow unauthenticated runtime overrides of the Docker binary path and container image digest.

**Impact:** Weakens hardcoded image digest pinning if environment is untrusted (CI env injection, compromised dev script).

**Reproduction:** Set `PHISHGUARD_OBSCURA_IMAGE=evil/image:latest` → `DockerObscuraInspector().image` adopts unpinned image.

---

### SUPPLY-02 — Missing Dataset Hash Verification (Low) ✅ CONFIRMED

**File:** `phishguard-ai-main/download_dataset.py` lines 8–28

**Code:**
```python
dataset = fetch_ucirepo(id=967)
...
data.to_csv(output / "urls.csv", index=False)
```

**Root Cause:** No SHA-256 verification of downloaded UCI dataset 967. The expected hash (`a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`) is documented in `dataset.py` and `training_run.json` but not asserted in `download_dataset.py`.

**Impact:** Untrusted training data ingestion if upstream UCI repo is compromised or MITM'd.

**Reproduction:** Inspect `download_dataset.py` — no SHA-256 assertion.

---

### INPUT-02 — Non-Canonical IP Formats (Low) ✅ CONFIRMED

**Files:**
- `phishguard-ai-main/features.py` lines 51–55
- `phishguard-ai-main/browser_inspector.py` lines 187–190

**Code:**
```python
# features.py
try:
    ipaddress.ip_address(hostname)
    has_ip = 1
except ValueError:
    has_ip = 0
```

**Root Cause:** `ipaddress.ip_address()` rejects non-canonical IPv4 formats:
- Octal: `0177.0.0.1` (≡ `127.0.0.1`)
- Dword integer: `2130706433` (≡ `127.0.0.1`)
- Hex: `0x7f000001` (≡ `127.0.0.1`)

These throw `ValueError`, so `has_ip = 0` in features, and `_clean_url` treats them as unverified hostnames.

**Impact:** Feature evasion in ML matrix; bypass of Python-level IP pre-sanitizer (partially mitigated by Obscura's Rust parser which canonicalizes).

**Reproduction:** `extract_url_features("http://0177.0.0.1/test")` → `has_ip = 0`.

---

## 3. Rejected / Conditional Findings

| Finding | Status | Rationale |
|---------|--------|-----------|
| All 15 findings from the audit | **Confirmed** | Each finding verified against source code with exact locations and reproduction paths. No findings rejected. |

**Note:** The audit also listed 3 "Potential Weaknesses Requiring Further Testing" (V8 JIT memory corruption, dynamic client-side form injection, container bridge port scanning). These are correctly categorized as requiring further testing and are not actionable code defects at this stage.

---

## 4. Remediation Priority Matrix

### Priority 1 — Critical/High (Must Fix Before Production)

| Finding | Root Cause | Proposed Fix | Affected Files | Tests Needed |
|---------|------------|--------------|----------------|--------------|
| **BROWSER-01** | JS eval in page context | Use Obscura CDP `DOM.getDocument` / `DOM.querySelectorAll` instead of `--eval` script; or use isolated world via CDP | `browser_inspector.py` (INSPECTION_SCRIPT, build_command) | Adversarial test page with monkey-patches; verify inspector still detects forms/passwords |
| **SSRF-01** | No DNS resolution in pre-validation | Add `socket.getaddrinfo()` resolution + IP validation in `_clean_url`; OR document that Python check is literal-only and rely on Obscura's `SsrfGuardResolver` | `browser_inspector.py` (`_clean_url`) | Test `127.0.0.1.nip.io`, attacker-controlled rebinding domain; verify rejection |
| **ASSESS-01** | Only 2 material browser rules | Add material rules: credential forms on unranked/new domains, brand-keyword/DOM-domain mismatch, co-occurring info/low findings escalation | `evidence.py` (finding generation), `assessment.py` (rule table) | Mock same-host credential form + ML=0 → should not be `no_strong_configured_signals` |
| **ML-01** | Model bias on apex domains | Retrain with balanced dataset including top legitimate apex domains; evaluate against Tranco top 10k | `train.py`, `artifacts/model.joblib`, `artifacts/metadata.joblib` | Regression: Google=legitimate, GitHub=legitimate, known phishing=phishing; evaluate on holdout |
| **SSRF-02** | Env var disables SSRF in prod | Remove `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` from `app.py`; restrict `--allow-private-network` to test fixtures only (`manual_browser_smoke.py`) | `app.py`, `manual_browser_smoke.py` | Verify env var ignored in UI; test fixtures still work with explicit constructor arg |

### Priority 2 — Medium (Fix Before Production)

| Finding | Root Cause | Proposed Fix | Affected Files | Tests Needed |
|---------|------------|--------------|----------------|--------------|
| **UI-01** | Streamlit binds 0.0.0.0 no auth | Bind to `127.0.0.1` (`--server.address 127.0.0.1`); document reverse proxy requirement for multi-user | `app.py` (launch), docs | `netstat` verification; test remote access blocked |
| **ASSESS-02** | Exact-host comparison | Use `tldextract.extract()` to compare `registered_domain` (eTLD+1) instead of raw hostname | `evidence.py` (`_action_evidence`, `_host`) | Test `app.example.com`→`api.example.com` (same org, no flag); `bank.attacker.com`→`bank.attacker.com` (flagged) |
| **DOCKER-01** | Default bridge networking | Create dedicated isolated Docker network with egress deny; or use `--network=none` + explicit proxy | `browser_inspector.py` (build_command), infrastructure | `docker inspect` verify network mode; test egress blocked |
| **INPUT-01** | No URL length limit | Add `MAX_URL_LENGTH = 2048` constant; enforce in `_clean_url` and `extract_url_features` | `browser_inspector.py`, `features.py` | Test 2049-char URL → `InvalidTargetError`; test 35k-char URL on Windows |
| **SUPPLY-01** | Unpinned dependencies | Generate `requirements.lock` with `pip-compile --generate-hashes`; use in CI/CD | `requirements.txt` → `requirements.lock` | `pip install -r requirements.lock` reproducible; hash verification |
| **ML-02** | Pickle deserialization RCE | Add SHA-256 digest verification before `joblib.load()`; store digests in `metadata.joblib` or separate manifest | `app.py` (`load_artifacts`), `train.py` (write digests) | Test valid model loads; test tampered model rejected |

### Priority 3 — Low / Hardening (Post-Production)

| Finding | Root Cause | Proposed Fix | Affected Files | Tests Needed |
|---------|------------|--------------|----------------|--------------|
| **UI-02** | Green success banner | Replace `st.success("✅ Likely legitimate")` with `st.info("ℹ️ No Phishing Patterns Detected in URL")` | `app.py` | Visual verification; accessibility check |
| **DOCKER-02** | Runtime env overrides | Require explicit constructor args for overrides; validate custom image against allowlisted hashes | `browser_inspector.py` (`__init__`) | Test env var ignored; test explicit constructor override with hash validation |
| **SUPPLY-02** | No dataset hash check | Assert hardcoded SHA-256 in `download_dataset.py` before writing CSV | `download_dataset.py` | Test valid download passes; test corrupted download fails |
| **INPUT-02** | Non-canonical IP bypass | Normalize IPv4 before `ipaddress.ip_address()` using `socket.inet_aton()` or custom parser | `features.py`, `browser_inspector.py` (`_clean_url`) | Test octal/hex/dword IPs → `has_ip=1`, `InvalidTargetError` |

---

## 5. Security Implications Summary

| Finding | Confidentiality | Integrity | Availability |
|---------|----------------|-----------|--------------|
| BROWSER-01 | High (evidence bypass) | High (false negatives) | — |
| SSRF-01 | High (internal access) | — | — |
| SSRF-02 | High (guard disable) | — | — |
| UI-01 | Medium (reconnaissance) | — | High (DoS via container exhaustion) |
| ASSESS-01 | High (missed phishing) | High (false safe signal) | — |
| ML-01 | — | High (credibility loss) | Medium (operational disruption) |
| ASSESS-02 | Medium (false ±) | Medium (noisy alerts) | — |
| DOCKER-01 | Medium (network enum) | — | — |
| INPUT-01 | — | Medium (misdiagnosis) | Low (spurious alerts) |
| SUPPLY-01 | High (supply chain) | High (build integrity) | — |
| ML-02 | High (RCE) | High (code execution) | High (service compromise) |
| UI-02 | — | Medium (user trust) | — |
| DOCKER-02 | Low (image tamper) | Low (pinning bypass) | — |
| SUPPLY-02 | Medium (data poisoning) | Medium (model integrity) | — |
| INPUT-02 | Low (feature evasion) | Low (sanitizer bypass) | — |

---

## 6. Regression Risks

| Change Area | Risk | Mitigation |
|-------------|------|------------|
| BROWSER-01 (CDP isolation) | Breaks existing Obscura `--eval` contract; may require Obscura version upgrade | Test against pinned Obscura digest; maintain fallback |
| SSRF-01 (DNS resolution) | Adds network call in validation path; DNS timeout handling needed | Short timeout (2s); cache results; fallback to literal check |
| ASSESS-01 (new rules) | May increase false positives on legitimate login pages | Tunable thresholds; extensive test corpus; staged rollout |
| ML-01 (retrain) | Model behavior changes; existing test assertions break | Update `test_app.py` expected values; A/B evaluation on holdout |
| SSRF-02 (remove env var) | Breaks local developer workflow for private fixtures | Keep explicit `allow_private_network=True` in `manual_browser_smoke.py` |
| ASSESS-02 (tldextract) | Adds dependency; `tldextract` may not be available offline | `tldextract` already in requirements; cache Public Suffix List |
| ML-02 (pickle verification) | Requires digest management in training pipeline | Add digest to `metadata.joblib`; verify in `load_artifacts()` |

---

## 7. Phase 4 Independent Verification (Stage D) & Next Remediation Stage

### Phase 4 Verification Status (Stages A through D)

- **Stage A (SSRF-01, SSRF-02, UI-01, UI-02):** **VERIFIED & REMEDIATED**. DNS pre-resolution active, private-network UI bypass removed, localhost binding enforced, neutral banner in place.
- **Stage B (ASSESS-01, ASSESS-02):** **VERIFIED & REMEDIATED**. Co-occurrence rules implemented, PSL-aware eTLD+1 comparison active.
- **Stage C (C-01 through C-07):** **VERIFIED & REMEDIATED**.
  - C-01 (INPUT-01): 2048-char URL limit enforced.
  - C-02 (INPUT-02): IPv4 canonicalization (octal, hex, dword, classful) active.
  - C-03 (ML-02): SHA-256 artifact manifest verified before unpickling.
  - C-04 (SUPPLY-01): Top-level dependencies pinned with `==`, `requirements.lock` generated with 44 pinned dependencies.
  - C-05 (SUPPLY-02): Dataset SHA-256 download verification active.
  - C-06 (DOCKER-02): Image reference sanitization and optional immutable digest pin mode active.
  - C-07 (DOCKER-01): Docker network mode validation active; insecure modes (`host`, `container:*`) rejected.
- **Stage D Adversarial Verification & Targeted Remediation:**
  - **Remediated C-03 Path Traversal:** Fixed `app.py` `verify_artifact_integrity()` to reject directory traversal and absolute path references in `manifest.json`.
  - **Remediated C-01 Control Characters:** Fixed `features.py` and `browser_inspector.py` to reject null bytes (`\x00`) and ASCII control characters, eliminating unhandled `ValueError` in `subprocess.run()`.
  - **Regression Verification:** All 92 Python unit tests across 7 test suites pass with 0 failures and 0 errors.

### Open Architectural & Model Limitations (Slated for Phase 5)

1. **BROWSER-01 (In-Page DOM Inspection Tampering):**
   - Requires upstream Obscura support for CDP isolated worlds (`Page.createIsolatedWorld`). Currently unresolvable in Python without upstream runtime changes.
2. **ML-01 (Apex Domain False Positives):**
   - The Random Forest model flags `https://github.com` and `https://amazon.com` with 100% phishing probability due to dataset bias on `count_subdomains == 0`. Full model retraining on expanded corpora (e.g., Tranco top 100k) is required in Phase 5.
3. **Docker Isolated Network Provisioning:**
   - When `PHISHGUARD_OBSCURA_NETWORK` is unset, Docker runs on the default bridge. Deployment pipelines must provision the `phishguard-isolated` internal network.

### Overall Phase 4 Verdict: **PARTIALLY VERIFIED — material limitations remain**

---

*Report generated by independent verification against PhishGuard X repository code. All findings confirmed with exact code locations and reproduction paths.*