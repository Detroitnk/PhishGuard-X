# PhishGuard X — Testing & Verification Guide

## 1. Test Commands

### Backend & ML Regression Suite (`unittest`, 202 tests)

```powershell
Set-Location .\phishguard-ai-main
$env:PYTHONNOUSERSITE = "1"
$env:PYTHONPATH = "$PWD;$PWD\tests;$PWD\.venv\Lib\site-packages"
C:\Users\gurja\AppData\Local\Programs\Python\Python312\python.exe -m unittest discover -s tests -p "test_*.py" -v
```

### Frontend Typecheck, Unit Tests & Production Build (`frontend/`)

```powershell
Set-Location .\frontend
npm run typecheck
npm test
npm run build
```

### DevRunner Offline Safety Suite (PowerShell Pester, 17 tests)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
```

### Live Container Browser Smoke Test (Medium-Integrity Non-Admin PowerShell)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke
```

---

## 2. Test Coverage & Verified Results (2026-12-01)

| Suite | Scope | Verified Result | Notes / Limitations |
| :--- | :--- | :--- | :--- |
| **Python `unittest` Suite** | Dataset loading, 19-feature extractor, browser adapter contracts, evidence rules, assessment synthesis, Streamlit smoke, ASGI API security, SQLite persistence & key rotation, HITL governance | **202 / 202 passed** (`97.626s`) | HITL candidate/gate/rollback tests use synthetic fixtures |
| **Frontend Vitest + TypeScript** | URL validation, scan polling, report/insights rendering, XSS/link safety, duplicate banner, grouped history, Print/PDF | **5 / 5 passed**, `tsc --noEmit` **0 errors**, `vite build` **OK** | Vitest mocks `apiClient` network calls |
| **Live Chrome Playwright E2E** | End-to-end UI flows against real `python -m api` + Vite dev server, including real backend process kill/restart SQLite persistence | **PASS** (`0` console/page/`>=500` errors; `0px` overflow) | Browser container inspection unavailable in Low-integrity agent sandbox |
| **DevRunner Pester Suite** | Allowlists, approval gates, Low-integrity Docker block, path/secret redaction | **17 / 17 passed** | Offline runner validation |
| **Obscura `BrowserSmoke`** | 7-case controlled fixture server (normal, login form, suspicious, meta-refresh, missing page, timeout, unavailable worker) | **7 / 7 passed** (`20261201-083751-273-BrowserSmoke.json`, Medium integrity) | Cannot run from Low-integrity agent sandboxes because Docker named pipe is blocked |

> **Important Distinction:** Software integration pass rates (`202/202`, `5/5`, `17/17`) measure code correctness—**not** ML classification accuracy. Real-corpus ML evaluation (`88.44%` accuracy, `0.9270` ROC-AUC on `138,273` unseen URLs) is recorded in [MODEL_EVALUATION.md](MODEL_EVALUATION.md).
