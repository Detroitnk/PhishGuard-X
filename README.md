# PhishGuard X

An explainable, defense-in-depth phishing URL risk assessment platform combining a calibrated machine learning URL classifier, optional disposable containerized DOM inspection (**Obscura**), persistent redacted scan history, and a controlled human-in-the-loop governance pipeline.

---

## Table of Contents

- [1. Project Purpose & Problem Statement](#1-project-purpose--problem-statement)
- [2. Solution Overview & Key Features](#2-solution-overview--key-features)
- [3. Technology Stack](#3-technology-stack)
- [4. Architecture Overview](#4-architecture-overview)
- [5. Prerequisites](#5-prerequisites)
- [6. Installation](#6-installation)
- [7. Environment Configuration](#7-environment-configuration)
- [8. Running the Application](#8-running-the-application)
- [9. Usage & Example Workflow](#9-usage--example-workflow)
- [10. Testing & Verification](#10-testing--verification)
- [11. Project Directory Structure](#11-project-directory-structure)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Security Considerations](#13-security-considerations)
- [14. Known Limitations](#14-known-limitations)
- [15. Future Improvements](#15-future-improvements)
- [16. Contributing](#16-contributing)
- [17. License & Acknowledgements](#17-license--acknowledgements)

---

## 1. Project Purpose & Problem Statement

Phishing URLs frequently disguise malicious intent using IP hosts, Punycode encoding (`xn--`), deceptive subdomains, URL shorteners, or ordinary HTTPS certificates paired with fake credential-harvesting pages. Static URL classifiers alone cannot observe webpage DOM behavior, whereas visiting untrusted URLs directly in a host browser risks client-side compromise or SSRF exposure.

**PhishGuard X** bridges this gap by pairing fast lexical URL screening with optional passive DOM inspection inside an isolated, non-root, capability-dropped Docker container—while keeping ML predictions, live browser observations, and coverage boundaries transparently separated.

---

## 2. Solution Overview & Key Features

- **Calibrated Lexical ML Engine:** Extracts 19 URL features (`features.py`) and 14 scale-invariant ratio/interaction features (`LexicalRatioFeaturizer`), scored by a `Soft-Voting Ensemble (RandomForestClassifier + HistGradientBoostingClassifier)` with **Platt Sigmoid** probability calibration (`artifacts/model.joblib`, `artifacts/calibrator.joblib`), verified via SHA-256 `manifest.json`.
- **Optional Isolated Browser Inspection:** Executes one-shot `obscura fetch` inside a disposable non-root (`65532:65532`), read-only, capability-dropped (`--cap-drop=ALL`) Docker container pinned by SHA-256 digest (`browser_inspector.py`), enforcing pre-flight and connection-time SSRF protection (`allow_private=False`).
- **Deterministic Dual-Engine Synthesis:** Combines immutable ML outputs and browser evidence via a fixed rule table (`assessment.py`) into categorical review levels (`ELEVATED RISK`, `REVIEW RECOMMENDED`, `LOW OBSERVED RISK`, `NOT FULLY ASSESSED`, `INCONCLUSIVE`)—never claiming any site is definitively "safe."
- **Modern Full-Stack Web UI & Fallback:** 5-view React + TypeScript + Tailwind SPA (`Scanner`, `History`, `Detection Engine`, `Security Center`, `About & Docs`) with `@media print` PDF export, sanitized Markdown/JSON exports, and non-clickable plain-text IOCs—plus a preserved Streamlit fallback (`app.py`).
- **Persistent Redacted Scan History & Duplicate Lookup:** Zero-dependency SQLite WAL store (`scan_store.py`) retains redacted history across restarts, using canonical URL normalization and rotatable keyed HMAC-SHA256 fingerprints (`PHISHGUARD_FINGERPRINT_KEY`).
- **Controlled Human-in-the-Loop Governance:** Rate-limited user feedback (`POST /api/feedback`) writes to append-only `data/feedback.jsonl` (`pending_validation`) without automatic retraining; offline operator workflows (`feedback_pipeline.py`) enforce domain-disjoint curation, evaluation gates, and atomic rollback.

---

## 3. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, TypeScript, Vite 6, Tailwind CSS v4, Lucide Icons |
| **Backend API** | Python 3.12, Starlette, Uvicorn, `jsonschema`, SQLite (`sqlite3` WAL) |
| **Machine Learning** | `scikit-learn` (`VotingClassifier`, `RandomForestClassifier`, `HistGradientBoostingClassifier`, `LogisticRegression`), `pandas`, `numpy`, `joblib`, `tldextract` |
| **Browser Isolation** | Docker Desktop + digest-pinned Obscura (`h4ckf0r0day/obscura@sha256:e70c2abc...`) |
| **Fallback UI & Ops** | Streamlit (`app.py`), PowerShell 5.1 DevRunner (`tools/devrunner/`) |
| **Testing** | Python `unittest`, Vitest, React Testing Library, Playwright, Pester |

See [docs/TECH_STACK.md](docs/TECH_STACK.md) for exact pinned versions.

---

## 4. Architecture Overview

```text
React SPA (frontend/, :5173) ──[/api proxy]──> Starlette ASGI API (phishguard-ai-main/api/, :8000)
                                                       │
                                                       ▼
                                          ScanManager (scan_service.py)
                                            ├── SQLite WAL History (scan_store.py)
                                            ├── 19 URL Features (features.py) -> RF+HGB + Platt (artifacts/)
                                            └── Optional: Browser Adapter (browser_inspector.py -> evidence.py)
                                                             └── Non-root Read-Only Obscura Container
                                                       │
                                                       ▼
                                          Rule Synthesis & Report (assessment.py, explain.py, ui_insights.py)
```

Detailed diagrams and module docs: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/FULLSTACK_MIGRATION.md](docs/FULLSTACK_MIGRATION.md).

---

## 5. Prerequisites

- **Windows 10/11** (standard user account; no Administrator privileges required)
- **Python 3.12** (`phishguard-ai-main/.venv` for dependencies)
- **Node.js 18+ & npm** (for `frontend/`)
- **Docker Desktop** *(optional, only required for Deep Browser Inspection; standard user in `docker-users`)*

---

## 6. Installation

```powershell
# 1. Backend virtual environment and pinned dependencies
cd phishguard-ai-main
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check

# 2. Frontend dependencies
cd ..\frontend
npm install
```

Pre-trained, SHA-256 verified ML artifacts are already included under `phishguard-ai-main/artifacts/`, so retraining is not required to run the app. See [docs/INSTALLATION.md](docs/INSTALLATION.md) for full details and optional Obscura image pulling.

---

## 7. Environment Configuration

Localhost development requires **zero** manual secrets. Copy `.env.example` to `.env` (gitignored) or set environment variables when customizing host binding, bearer tokens, SQLite path, or key rotation:

- `PHISHGUARD_API_HOST` / `PHISHGUARD_API_PORT` (defaults: `127.0.0.1:8000`)
- `PHISHGUARD_FINGERPRINT_KEY` (auto-managed locally in `data/.fingerprint.key`; **required `>=16` chars** if `PHISHGUARD_API_ALLOW_EXTERNAL=1` or `PHISHGUARD_ENV=production`)
- `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` (comma-separated retired keys for rotation continuity)
- `PHISHGUARD_OPERATOR_TOKEN` (disabled `403` by default; enables local loopback `/api/operator/*`)

Full reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md) and [.env.example](.env.example).

---

## 8. Running the Application

### Option A — Full-Stack Web App (Recommended)

From an ordinary (non-Administrator) PowerShell prompt:

```powershell
# Terminal 1: Start Python ASGI backend (http://127.0.0.1:8000)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_api.ps1

# Terminal 2: Start React + Vite frontend (http://127.0.0.1:5173)
npm --prefix .\frontend run dev
```

### Option B — Streamlit Fallback (`http://127.0.0.1:8501`)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_phishguard.ps1
```

---

## 9. Usage & Example Workflow

1. Open `http://127.0.0.1:5173` and enter an HTTP/HTTPS URL (e.g., `instagram.com` or `https://secure-login.account-verify.example/auth/session`).
2. Leave **Deep Inspection** unchecked for fast static ML screening, or enable it (when Docker Desktop is running) for passive top-level DOM inspection inside Obscura.
3. Review the **Verdict Banner**, **Inspection Coverage Matrix**, **Domain & Inspection Summary**, **Advanced Insights** (lexical feature measurements and plain-text IOCs), and export via **Markdown**, **JSON**, or **Print / Save as PDF**.
4. Revisit prior scans across restarts in the **History** tab, or inspect held-out metrics (`88.44%` Accuracy, `0.9270` ROC-AUC, `0.0316` ECE on `138,273` unseen test URLs across `63,659` domains) in **Detection Engine**.

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) and [docs/API_REFERENCE.md](docs/API_REFERENCE.md).

---

## 10. Testing & Verification

```powershell
# Backend & ML test suite (202 tests)
Set-Location .\phishguard-ai-main
$env:PYTHONNOUSERSITE = "1"
$env:PYTHONPATH = "$PWD;$PWD\tests;$PWD\.venv\Lib\site-packages"
C:\Users\gurja\AppData\Local\Programs\Python\Python312\python.exe -m unittest discover -s tests -p "test_*.py" -v

# Frontend typecheck, unit tests (5 tests), and build
npm --prefix ..\frontend run typecheck
npm --prefix ..\frontend test
npm --prefix ..\frontend run build

# DevRunner offline Pester suite (17 tests)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ..\tools\devrunner\tests\Test-DevRunner.ps1

# Optional live Obscura container smoke suite (ordinary Medium-integrity PowerShell)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ..\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke
```

See [docs/TESTING.md](docs/TESTING.md) for verified results and test boundaries.

---

## 11. Project Directory Structure

```text
PhishGuard-X/
├── .env.example                 # Safe placeholder environment template
├── .gitignore                   # Excludes secrets, .venv, node_modules, CSV datasets, SQLite DBs
├── README.md                    # Project overview and release guide
├── docs/                        # Technical, API, ML, security, testing, and troubleshooting docs
├── frontend/                    # React 19 + TypeScript + Vite 6 + Tailwind CSS v4 web app
├── phishguard-ai-main/          # ASGI API (api/), scan orchestration, ML training/artifacts, tests
│   ├── api/                     # Starlette routes, security middleware, ASGI launcher
│   ├── artifacts/               # SHA-256 verified production model, calibrator, metadata & manifest
│   └── tests/                   # 202 Python unit & integration tests
├── obscura-main/                # Upstream Obscura Rust source reference (unmodified, not built locally)
└── tools/devrunner/             # Least-privilege PowerShell 5.1 runner & Pester tests
```

---

## 12. Troubleshooting

Common issues—including Windows Low-integrity Docker pipe denial, missing `PHISHGUARD_FINGERPRINT_KEY` in external mode, missing Obscura image, and `PARTIAL` scans on unreachable domains—are covered in [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

---

## 13. Security Considerations

- **No Automatic Retraining:** Public feedback (`POST /api/feedback`) never modifies `artifacts/`.
- **SSRF & Container Hardening:** Private, loopback, link-local, metadata, and obfuscated IPv4 targets are blocked (`allow_private=False`); containers run non-root with `--read-only` and `--cap-drop=ALL`.
- **Loopback & Token Hardening:** Non-loopback API binding requires `PHISHGUARD_API_ALLOW_EXTERNAL=1` and a configured `PHISHGUARD_FINGERPRINT_KEY`; `/api/operator/*` routes enforce loopback restriction, rate limiting, and constant-time token checks.
- **Secret Redaction & XSS Prevention:** Persisted SQLite scans and exports strip credentials/query tokens; untrusted page titles and IOCs render strictly as plain text.

See [docs/SECURITY.md](docs/SECURITY.md) for vulnerability reporting and detailed controls.

---

## 14. Known Limitations

- Static ML features are purely lexical (`33` derived/base URL features) and cannot inspect webpage content when Deep Inspection is off or unavailable.
- Obscura captures a single passive top-level DOM snapshot (`no` iframe internals, `no` screenshots, `no` HAR/network logs, `no` console logs, `no` multi-hop redirect chain, and in-page JS realm per `BROWSER-01`).
- Automated HITL candidate/rollback tests (`test_hitl_and_duplicates.py`) verified pipeline mechanics on synthetic fixtures; real-corpus retraining gates must pass before any future production promotion ([docs/MODEL_EVALUATION.md](docs/MODEL_EVALUATION.md)).
- Under Windows Low-integrity shells, Docker Desktop blocks named-pipe access; use `start_api.ps1` from a normal Medium-integrity PowerShell session.

---

## 15. Future Improvements

Tracked in [docs/ROADMAP.md](docs/ROADMAP.md) (real-corpus HITL retraining validation, ensemble-level cross-validation, automated hyperparameter search, and expanded isolated browser telemetry).

---

## 16. Contributing

See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and [docs/CHANGELOG.md](docs/CHANGELOG.md).

---

## 17. License & Acknowledgements

- **Repository License:** [MIT License](LICENSE) (Copyright © 2026 Nishant Kumar).
- **Upstream ML Baseline Reference:** PhishGuard AI by `KadeejaHibaPT` (no separate upstream license file was included in the source copy; verify licensing before commercial redistribution).
- **Containerized Browser Engine:** Obscura by `h4ckf0r0day` (`Apache-2.0`).
- **Datasets (excluded from repository):** PhiUSIIL Phishing URL Dataset (UCI ML Repository Dataset 967) and curated secondary URL corpus (`phishing_site_urls.csv`).
