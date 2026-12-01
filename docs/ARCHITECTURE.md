# PhishGuard X — System Architecture

## 1. System Architecture Overview

PhishGuard X operates on a multi-tiered architecture bridging locally verified machine learning classification, optional containerized dynamic DOM inspection (Obscura), canonical session duplicate management, and human-in-the-loop governance.

```mermaid
graph TD
    User["Security Analyst / User"] --> WebUI["React + TypeScript UI (frontend/)"]
    User -. Fallback .-> Streamlit["Streamlit Dashboard (app.py)"]

    subgraph "API & Scan Service"
        WebUI --> ApiGateway["Starlette ASGI API (api/)"]
        ApiGateway --> ScanMgr["ScanManager & HMAC URL Lookup (scan_service.py)"]
        ScanMgr --> Feat["19-Feature Extractor (features.py)"]
        Feat --> Model["Soft-Voting RF+HGB + Platt Calibrator (artifacts/)"]
    end

    subgraph "Obscura Isolation Subsystem (Optional)"
        ScanMgr --> Inspector["Browser Inspector Client (browser_inspector.py)"]
        Inspector --> SSRF["SSRF & IP Canonicalization Guard"]
        SSRF --> DockerEngine["Docker Runtime (non-root pinned digest)"]
        DockerEngine --> Evidence["Evidence Aggregator (evidence.py)"]
    end

    subgraph "Synthesis, Exports & HITL Governance"
        Model --> Assess["Deterministic Assessment Engine (assessment.py)"]
        Evidence --> Assess
        Assess --> Report["Structured Report, Print PDF & Insights"]
        Report --> Feedback["Rate-Limited Feedback Store (feedback.py)"]
        Feedback -. Offline Operator Curation & Gates .-> Pipeline["feedback_pipeline.py & train.py"]
    end
```

---

## 2. Component Breakdown

### 2.1 Web Application & API Layer (`frontend/` + `phishguard-ai-main/api/`)
- **Primary UI:** React 19, TypeScript, Vite, and Tailwind CSS across 5 focused sections (`Scanner`, `History`, `Detection Engine`, `Security Center`, `About & Docs`) with canonical duplicate URL recognition, grouped session history, and isolated `@media print` PDF reports.
- **API Backend:** Starlette + Uvicorn loopback ASGI server (`scan_service.py`) validating SHA-256 manifests at startup, deduplicating active/idempotent requests, and isolating untrusted feedback cleanly. Legacy Streamlit UI (`app.py`) remains available as a local fallback.

### 2.2 ML Screening Pipeline (`train.py`, `features.py`)
- **Lexical Extraction:** Computes 19 static features directly from normalized URLs without network calls.
- **Ensemble & Calibration:** Combines regularized Random Forest + HistGradientBoosting with Platt Sigmoid calibration trained and evaluated on registrable-domain-disjoint partitions (`domain_overlap = 0`).
- **Safe HITL Governance (`feedback_pipeline.py`):** Offline review ledger, curated candidate export, held-out metric promotion gates, and snapshot rollback via `artifacts_versions/`.

### 2.3 Obscura Container Subsystem (`obscura-main/` & `browser_inspector.py`)
- One-shot `obscura fetch` executed in a disposable non-root (`65532:65532`), read-only, capability-dropped (`--cap-drop=ALL`) Docker container pinned by SHA-256 digest.
- Distinguishes target reachability failures (`dns_resolution_failed`, `tls_verification_failed`, `target_navigation_failed`) and navigation timeouts cleanly from Docker worker unavailability, keeping failed scans `PARTIAL`.

### 2.4 DevRunner Operations Harness (`tools/devrunner/`)
- PowerShell 5.1 operational harness enforcing least-privilege execution (Category A read-only, Category B controlled smoke/test, Category C denied destructive primitives).

---

## 3. Detailed Component References
- [Obscura Architecture Deep Dive](OBSCURA_ARCHITECTURE.md)
- [DevRunner Architecture Deep Dive](DEV_RUNNER_ARCHITECTURE.md)
- [Security Architecture & Controls](SECURITY.md)
