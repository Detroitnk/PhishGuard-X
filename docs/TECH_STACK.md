# PhishGuard X — Technology Stack

| Layer | Technology | Version / Pin | Role in Project |
| :--- | :--- | :--- | :--- |
| **Backend Language** | Python | `3.12.10` | Core ML, orchestration, API server, and tests |
| **ASGI Web Framework** | Starlette + Uvicorn | `1.10.0` / `0.54.0` (in `requirements.lock`) | Lightweight async REST API, CORS, security headers, lifespan loading |
| **Request Validation** | `jsonschema` | `4.26.0` (in `requirements.lock`) | Strict API payload schema validation (`additionalProperties: false`) |
| **Machine Learning** | `scikit-learn`, `pandas`, `numpy`, `joblib` | `1.9.1`, `3.1.1`, `2.5.5`, `1.6.0` | `VotingClassifier` (RF + HistGradientBoosting), Platt `LogisticRegression`, feature pipeline |
| **Domain Parsing** | `tldextract` | `5.4.0` | Offline public-suffix registrable-domain extraction (`GroupShuffleSplit` & `eTLD+1` form check) |
| **Database** | SQLite (`sqlite3` stdlib) | Python stdlib (WAL mode) | Zero-dependency persistent scan history (`scan_store.py`) |
| **Fallback UI** | Streamlit | `1.67.0` | Local secondary dashboard (`phishguard-ai-main/app.py`) |
| **Frontend Framework** | React + TypeScript | `19.0.0` / `~5.7.2` | Decoupled 5-view SPA (`frontend/`) |
| **Build & Styling** | Vite + Tailwind CSS v4 + Lucide | `6.2.0` / `4.0.9` / `0.475.0` | Fast HMR dev proxy, production bundle, responsive light UI, `@media print` PDF |
| **Testing** | `unittest`, Vitest, Playwright, Pester | Vitest `3.0.7` | Backend/ML tests, React component tests, live Chrome E2E, PowerShell runner checks |
| **Container Isolation** | Docker + Obscura | Digest-pinned `@sha256:e70c2abc...` | Disposable non-root headless browser worker for passive DOM inspection |
| **Ops Runner** | PowerShell 5.1 | Windows built-in | Least-privilege development runner (`tools/devrunner/`) |
