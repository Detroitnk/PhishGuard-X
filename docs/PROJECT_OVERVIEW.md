# PhishGuard X — Project Overview

## 1. Introduction
**PhishGuard X** is an enterprise-grade, dual-engine phishing detection and cyber-threat intelligence platform. It combines static machine learning URL heuristic screening with dynamic, container-isolated browser DOM inspection (Obscura) to deliver defensible, high-accuracy risk assessments.

---

## 2. Core Pillars & Capabilities

```mermaid
flowchart LR
    A["Target URL"] --> B["URL Validation & SSRF Guard"]
    B --> C["Engine 1: URL Screening Model<br/>(Regularized RF + Isotonic Calibration)"]
    B --> D["Engine 2: Obscura Sandbox<br/>(Isolated Headless Chromium)"]
    C --> E["Unified Security Assessment<br/>(assessment.py)"]
    D --> E
    E --> F["Analyst Action & Feedback"]
```

### Pillar 1: Calibrated URL Screening Engine
- **Model:** Regularized Random Forest classifier with Isotonic Probability Calibration (`CalibratedClassifierCV`).
- **Feature Pipeline:** 18 lexical and structural features (character counts, entropy, token positions, brand heuristics).
- **Apex Domain Bias Mitigation:** Zero false positives on top legitimate apex domains (Instagram, GitHub, Amazon).

### Pillar 2: Obscura Browser Container Isolation
- **Container Sandbox:** Hardened Docker container (`h4ckf0r0day/obscura`) executing unprivileged (`--user 65532:65532`, `--cap-drop=ALL`, `--read-only`).
- **DOM Inspection:** Safely collects final redirected URLs, page titles, DOM tree structural properties, password/credential inputs, and renders visual screenshots.
- **SSRF Defense:** Strict pre-resolution IP checking prevents container dispatch to internal networks (RFC 1918), link-local (`169.254.0.0/16`), and loopback addresses.

### Pillar 3: Unified Risk Assessment
- Single source of truth derived from `assessment.py`.
- Replaces binary "Safe / Phish" declarations with a graduated, evidence-backed hierarchy:
  - `⚠️ Elevated Risk` (High probability or critical credential threats)
  - `⚠️ Review Recommended` (Intermediate signals or structural anomalies)
  - `✓ No Significant Indicators Observed` (No known threat patterns observed)
  - `● Incomplete Assessment / Not Assessed` (Sandbox inspection unavailable or unrequested)

### Pillar 4: Secure User Feedback Loop
- Enables human analysts to flag discrepancies (`Legitimate`, `Suspicious`, `Unsure`).
- **Strict Model Isolation:** Feedback is sanitized (credentials/tokens stripped) and stored in `data/feedback.jsonl` under an unverified analyst queue.
- **Poisoning Prevention:** Feedback is cryptographically decoupled from active model artifacts and never modifies production weights in real-time.

---

## 3. Repository Navigation

- **Application Core:** `phishguard-ai-main/`
  - `app.py`: Streamlit security web interface
  - `assessment.py`: Assessment logic and verdict synthesis
  - `browser_inspector.py`: Obscura container client
  - `features.py`: URL lexical feature extraction
  - `feedback.py`: Sanitized feedback logger
  - `artifacts/`: Cryptographically signed active model artifacts
- **Obscura Engine:** `obscura-main/` (Rust/browser sandbox subsystem)
- **Operations & DevRunner:** `tools/devrunner/` (Deterministic task execution and test harness)
- **Documentation:** `docs/`
