# Installation and Local Setup

This guide covers setting up **PhishGuard X** (React + TypeScript frontend, Python ASGI API backend, calibrated ML inference pipeline, optional containerized Obscura browser worker, and Streamlit fallback) on Windows without Administrator privileges.

---

## 1. Prerequisites & Verified Environment

| Component | Verified Version / Requirement | Notes |
| :--- | :--- | :--- |
| **OS** | Windows 11 / 10 (PowerShell 5.1) | Standard user account (no Admin elevation needed) |
| **Python** | `3.12.10` | Base Python + `phishguard-ai-main/.venv` |
| **Node.js & npm** | Node 18+ / npm | Required for `frontend/` Vite dev server & build |
| **Docker Desktop** | `29.8.2` (`desktop-linux` context) | Optional; required only for live Obscura DOM inspection |
| **Docker Permissions** | Standard user in `docker-users` | Medium-integrity PowerShell required for Docker pipe |

---

## 2. Backend Setup (`phishguard-ai-main/`)

### 2.1 Create or Reuse the Python Virtual Environment

```powershell
cd phishguard-ai-main
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2.2 Install Pinned Python Dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

`requirements.lock` pins the full reproducible closure (`starlette`, `uvicorn`, `jsonschema`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `streamlit`, `tldextract`, `ucimlrepo`). Verify installation integrity with:

```powershell
.\.venv\Scripts\python.exe -m pip check
```

### 2.3 Verify Pre-Trained ML Artifacts

Production artifacts are included in `phishguard-ai-main/artifacts/` (`model.joblib`, `calibrator.joblib`, `metadata.joblib`, `manifest.json`, `training_run.json`). Verify SHA-256 integrity before starting:

```powershell
.\.venv\Scripts\python.exe -c "from scan_service import verify_artifact_integrity; print(verify_artifact_integrity())"
```

> **Note:** `model.joblib` is a `sklearn.pipeline.Pipeline` (`LexicalRatioFeaturizer` + `VotingClassifier` combining `RandomForestClassifier` and `HistGradientBoostingClassifier`), paired with `calibrator.joblib` (`LogisticRegression` Platt Sigmoid calibrator). Training (`train.py`) is **not** required to run the application. See [DATASET_SETUP.md](DATASET_SETUP.md) if you wish to retrain from scratch.

---

## 3. Frontend Setup (`frontend/`)

```powershell
cd ..\frontend
npm install
```

Verify TypeScript compilation and tests:

```powershell
npm run typecheck
npm test
npm run build
```

---

## 4. Environment Configuration (Optional)

Copy `.env.example` at the repository root to `.env` (never commit `.env`) or set variables in your PowerShell session. Localhost defaults require zero manual secrets—an ephemeral or local `data/.fingerprint.key` is managed automatically for local SQLite persistence. See [CONFIGURATION.md](CONFIGURATION.md) for all environment variables.

---

## 5. Optional Obscura Container Setup

Standard lexical ML scans work out of the box without Docker. To enable **Deep Inspection (ML + Obscura)**:

1. Install Docker Desktop and start it as a standard user (`docker-users` membership).
2. Pull the digest-pinned Obscura image:
   ```powershell
   docker pull h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
   ```
3. Launch the backend from an ordinary **Medium-integrity** PowerShell window using `.\phishguard-ai-main\start_api.ps1` (which avoids Low-integrity `.venv` launcher inheritance). See [OBSCURA_INSTALLATION.md](OBSCURA_INSTALLATION.md) for details.

---

## 6. Post-Installation Verification

```powershell
# 1. Start Python ASGI API (127.0.0.1:8000)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_api.ps1

# 2. In a second terminal, start Vite frontend (127.0.0.1:5173)
npm --prefix .\frontend run dev
```

Visit `http://127.0.0.1:5173` (or verify API health at `http://127.0.0.1:8000/api/health`).
