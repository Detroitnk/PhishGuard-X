# PhishGuard X — Phase 4 Stage D: Verification & Adversarial Acceptance Plan

**Date:** 2026-11-29  
**Auditor:** Senior Application Security & Systems Engineer  
**Framework:** Gravitas Engineering Runtime (Adversarial Verification Mode)  
**Status:** Executed & Completed  

---

## 1. Task Contract & Objectives

### 1.1 Objective
Execute **Phase 4 Stage D — Independent Security Verification & Adversarial Acceptance** for PhishGuard X. Prior AI agents claimed completion of Stage C hardening (C-01 through C-07). Under the Gravitas task contract, prior completion reports and claims are treated as untrusted until verified against executable evidence, code inspections, and adversarial challenge tests.

### 1.2 Scope & Boundaries
- **In Scope:**
  - Independent code inspection of Stage C security implementations (C-01 through C-07).
  - Adversarial verification across input sanitization, IPv4 canonicalization, artifact integrity, dependency locking, dataset hashing, and Docker network/runtime configurations.
  - In-depth security analysis of SSRF, DNS rebinding, connection-time vs resolution-time guarantees.
  - Audit of **BROWSER-01** (DOM inspection tampering and CDP isolated world support in Obscura).
  - Audit of **ML-01** (Apex domain false positive behavior on `github.com` and `amazon.com`).
  - Audit of DevRunner test status (16/17 passed) and root cause diagnosis.
  - Narrowly scoped, targeted remediation of confirmed defects within scope.
  - Execution and verification of the full Python test suite (92 tests across 7 test suites).
  - Comprehensive documentation and defensible acceptance determination.
- **Out of Scope:**
  - Model retraining or dataset expansion (allocated to Phase 5).
  - Altering the 19-feature ML matrix (ML pipeline and browser evidence must remain strictly independent).
  - Live container execution requiring elevated host permissions.

---

## 2. Targeted Verification Workstreams

### Workstream 1: Input Hardening & IP Canonicalization (C-01 & C-02)
- **Target:** `features.py`, `browser_inspector.py`.
- **Adversarial Tests:**
  - Boundary lengths: 2048 chars (valid), 2049 chars (rejected).
  - Control characters and null bytes (`\x00`, `\x1b`, `\x7f`, `\x08`, `\x1f`).
  - Non-standard IPv4 notations: octal (`0177.0.0.1`), hex dword (`0x7f000001`), decimal dword (`2130706433`), dotted-hex (`0x7f.0.0.1`), octal class-A (`012.0.0.1`), BSD shorthand (`127.1`).
- **Remediation Target:** Prevent unhandled `ValueError: embedded null byte` during `subprocess.run` by rejecting control characters and null bytes at validation time.

### Workstream 2: Supply Chain & Model Artifact Integrity (C-03, C-04, C-05)
- **Target:** `app.py`, `generate_manifest.py`, `download_dataset.py`, `requirements.txt`, `requirements.lock`.
- **Adversarial Tests:**
  - Model and metadata SHA-256 hash validation before deserialization.
  - Manifest manipulation and **path traversal attacks** (`"model_file": "../outside.joblib"`).
  - Pinned dependencies in `requirements.txt` (`==`) and lockfile completeness.
  - Dataset SHA-256 verification in `download_dataset.py`.
- **Remediation Target:** Prevent arbitrary file reads or path traversal in `app.py` by enforcing strict basename and relative-path validation on manifest file entries.

### Workstream 3: Docker Runtime & Network Isolation (C-06 & C-07)
- **Target:** `browser_inspector.py`.
- **Adversarial Tests:**
  - Image reference flag injection (`-v /:/host`, `--privileged`, `; rm -rf /`).
  - Network mode injection (`host`, `container:web`, `-badprefix`).
  - Operational behavior when `PHISHGUARD_OBSCURA_NETWORK` is unset vs set.
- **Verification:** Inspect whether Docker defaults to the default bridge (unrestricted outbound egress) when unset, and verify network mode enforcement.

### Workstream 4: Architectural & Model Limitations (BROWSER-01 & ML-01)
- **Target:** `obscura-main/crates/obscura/src/page.rs`, `model.joblib`, `features.py`.
- **Audit Points:**
  - Investigate whether Obscura supports isolated worlds or CDP `Page.createIsolatedWorld`.
  - Measure actual model predictions and class probabilities for `https://github.com`, `https://amazon.com`, and `https://www.google.com`.
  - Trace root cause in the 19-feature matrix and training distribution.

### Workstream 5: DevRunner Infrastructure Diagnosis
- **Target:** `tools/devrunner/DevRunner.psm1`, `tests/DevRunner.Tests.ps1`.
- **Audit Points:**
  - Diagnose the 1 failing test out of 17: `BrowserSmoke verifies image before running controlled harness: BrowserSmoke must not launch the Low-labeled venv Python`.
  - Isolate environment configuration issues from software logic bugs.

---

## 3. Acceptance Criteria
1. All Stage C controls (C-01 to C-07) verified with executable evidence.
2. Verified vulnerabilities (C-01 null bytes / control characters, C-03 manifest path traversal) remediated and covered by unit regression tests.
3. 100% of Python unit tests pass (92/92 tests across 7 test suites).
4. Truthful, transparent documentation of all open limitations (BROWSER-01, ML-01, Docker network prerequisites).
5. Defensible Phase 4 acceptance verdict: **PARTIALLY VERIFIED — material limitations remain**.
