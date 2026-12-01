# PhishGuard X — Full-Stack Web Architecture & Migration Guide

## Architecture Overview

PhishGuard X runs as a decoupled client–server web application while keeping local execution, artifact verification, and the existing Streamlit fallback intact:

- **Shared Detection Service ([scan_service.py](../phishguard-ai-main/scan_service.py)):** Extracts UI-agnostic SHA-256 artifact verification, 19-feature calibrated ML inference, isolated Obscura browser collection (`allow_private=False`), evidence/assessment builders, structured report/insights shaping, and async job orchestration (`ScanManager`).
- **Python ASGI Backend ([api/](../phishguard-ai-main/api/)):** Uses `starlette==1.10.0`, `uvicorn==0.54.0`, and `jsonschema==4.26.0` already pinned in [requirements.lock](../phishguard-ai-main/requirements.lock). No extra Python packages or lockfile changes are required.
- **React + TypeScript Frontend ([frontend/](../frontend/)):** Built with React 19, TypeScript, Vite 6, Tailwind CSS v4, and Lucide icons across 5 top-level views (`Scanner`, `History`, `Detection Engine`, `Security Center`, `About & Docs`) plus a dedicated zero-dependency `@media print` / Save PDF layout. Calls the backend via same-origin `/api` proxy during Vite development or `VITE_API_BASE_URL` for split deployments.
- **Streamlit Fallback ([app.py](../phishguard-ai-main/app.py)):** Preserved alongside the new stack and shares core inference/integrity helpers from `scan_service.py`.

## REST API Surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Engine readiness, SHA-256 integrity status, non-secret `storage` (`sqlite`/`memory`) and `fingerprint_key` status, and Obscura Windows/Docker readiness snapshot. |
| `GET` | `/api/model` | Sanitized model metrics (`Accuracy`, `Precision`, `Recall`, `F1`, `ROC-AUC`, `PR-AUC`, `Brier`, `ECE`), confusion matrices, `GroupShuffleSplit` split sizes (`domain_overlap = 0`), Platt calibration reliability bins, and global feature importances (host paths stripped). |
| `POST` | `/api/scan` | Enforce HTTP/HTTPS schemes (normalizing bare hostnames to `https://`), validate request JSON (`url`, optional `use_browser`, `force_rescan`, `idempotency_key`), enqueue/coalesce scan job, return HTTP `202` with initial stage state. |
| `GET` | `/api/scan/{scan_id}` | Poll asynchronous scan pipeline stages (`SUBMITTED`, `VALIDATION`, `ANALYSIS`, `BROWSER_INSPECTION`, `REPORT_GENERATION` -> terminal `COMPLETED`, `PARTIAL`, `FAILED`, or `CANCELLED`). |
| `POST` | `/api/scan/{scan_id}/cancel` | Best-effort cooperative cancellation for queued/in-flight scans. |
| `GET` | `/api/scan/{scan_id}/report` | Return verdict banner metadata, Inspection Coverage matrix, Domain & Inspection Summary (with normalized path & query metrics), Network & DOM Footprint (`"Not available"` for uncollected channels), narrative sections, feedback summary, and sanitized Markdown/JSON exports. |
| `GET` | `/api/scan/{scan_id}/insights` | Return structured signal telemetry (with plain-language explanations and explicit limitations), global permutation score breakdown, redirect steps, 19 lexical feature measurements, and non-clickable plain-text IOCs. |
| `GET` | `/api/scans/lookup` | Check canonical URL history (`url`, optional `use_browser`) using keyed HMAC-SHA256 fingerprints (`canonicalize_url_for_lookup`, preserving paths and meaningful query params while keeping raw secrets redacted; matches `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` across key rotations) and return latest/active/staleness metadata. |
| `GET` | `/api/scans` | Query persistent redacted SQLite scan history across restarts (`q`, `status`, `tone`, `mode`, `sort`, `grouped=true`), returning `storage_mode`. |
| `DELETE` | `/api/scans` / `/api/scans/{scan_id}` | Remove one persisted scan history record or clear persistent SQLite scan history. |
| `POST` | `/api/feedback` | Rate-limited (`15 req / 60s`) feedback endpoint validating issue categories, binding authoritative scan snapshots when `scan_id` matches, and appending unverified records cleanly into `data/feedback.jsonl` (`pending_validation`). |
| `GET` | `/api/feedback/summary` | Read-only governance telemetry showing live collected, pending, curated, candidate evaluation, and production/rollback status (`automatic_training_enabled: false`). |
| `*` | `/api/operator/*` | Loopback-restricted, rate-limited (`20 req / 60s`), constant-time token-guarded local governance routes (`PHISHGUARD_OPERATOR_TOKEN` required; disabled `403` by default) for reviewing feedback, curating `curated_feedback.csv`, promoting verified candidates, or rolling back snapshots. |

## Typed Obscura Inspection Outcomes

Failed or unavailable browser runs degrade cleanly to `PARTIAL` status without masking uninspected DOM state as safe, and distinguish target reachability failures from Docker worker issues:

- `dns_resolution_failed` (`failed`): Target host failed DNS resolution (e.g., offline lure or RFC 2606 `.example` test host).
- `tls_verification_failed` (`failed`): Target TLS certificate or handshake validation failed inside Obscura.
- `target_navigation_failed` (`failed`): Target host refused, reset, or dropped isolated HTTP navigation.
- `navigation_timeout` (`timeout`): Navigation deadline or container subprocess hard timeout elapsed.
- `invalid_target` (`blocked`): Strict SSRF policy rejected a private, loopback, metadata, or non-HTTP(S) address.
- `worker_unavailable` / `container_startup_failed` (`unavailable`): Docker daemon unreachable (including Low-integrity Windows pipe denial), image missing, or container startup failure.
- `browser_error` / `unexpected_error` (`failed`): Unclassified worker output or malformed JSON inspection payload.

## Verified Obscura Runtime Evidence (2026-12-01)

Real Windows 11 execution in standard non-Administrator PowerShell 5.1 (Medium integrity, Python 3.12, Docker available, pinned image `h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a`):

- **Controlled Local Fixture Smoke Tests (`BrowserSmoke`):**
  - `tools/devrunner/reports/20261201-082350-946-BrowserSmoke.json`: **7/7 cases passed** (normal page, login form, suspicious page, meta-refresh redirect, missing page, timeout, unavailable worker), **exit code 0**.
  - `tools/devrunner/reports/20261201-082720-742-BrowserSmoke.json`: **7/7 cases passed**, **exit code 0**.
- **Live Public Website (`https://www.instagram.com/`):** `COMPLETED`, ML probability `4.7%`, live DOM telemetry collected (`18` links, `97` scripts, `1` form, `0` iframes), assessment confidence `LOW`, non-collected channels honestly marked unavailable (no full redirect-chain hops, no HAR/network logs, no TLS certificates, no screenshots, no console logs, no form submission, no temporal observation).
- **Unreachable Reserved Domain (`https://secure-login.account-verify.example/auth/session`):** ML probability `90.0%`, `dns_resolution_failed` (`browser: failed`), scan `PARTIAL`, zero fabricated DOM evidence.

## Security Architecture & Threat Model

1. **Cryptographic Model Integrity:** `verify_artifact_integrity()` validates SHA-256 digests of `model.joblib`, `metadata.joblib`, and `calibrator.joblib` against `artifacts/manifest.json` prior to `joblib.load()`.
2. **SSRF & DNS Rebinding Controls:** All user-initiated browser inspections enforce `allow_private=False`, rejecting loopback, link-local, metadata, and RFC-1918 addresses across pre-flight and connection-time DNS resolution (`SsrfGuardResolver`), plus URL canonicalization blocking octal/hex/dword IPv4 encodings.
3. **Host Binding & API Hardening:**
   - Default bind host is `127.0.0.1:8000` (`api/__main__.py` refuses non-loopback hosts unless `PHISHGUARD_API_ALLOW_EXTERNAL=1` is explicitly set).
   - Wildcard CORS (`*`) is rejected by `resolve_allowed_origins()`. Default origins are local Vite dev (`127.0.0.1:5173`, `localhost:5173`) and preview (`127.0.0.1:4173`, `localhost:4173`); override with comma-separated origins in `PHISHGUARD_ALLOWED_ORIGINS`.
   - Security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`) apply to API responses.
   - Sliding-window per-IP rate limiting defaults to `30` scan submissions per 60 seconds (`PHISHGUARD_RATE_LIMIT_PER_MIN`).
   - Strict `jsonschema` validation rejects unknown keys (`additionalProperties: false`) and bounds request bodies to `8192` bytes (`413 payload_too_large`).
   - Optional bearer token enforcement is enabled when `PHISHGUARD_API_TOKEN` is non-empty.
4. **Secret Redaction & XSS Prevention:** Stored history, insights, exports, and logs strip userinfo credentials, query parameters, and fragments via `sanitize_url()`. Untrusted target page titles, DOM excerpts, and IOC strings render strictly inside escaped React text nodes (`<code>` / `<pre>`) without clickable target `<a href>` links or `dangerouslySetInnerHTML`.
5. **Known Residual Limitations & Storage:**
   - Persistent local SQLite scan history (`data/scan_history.sqlite3`, bounded to `2000` rows) survives backend restarts while storing only redacted URLs and keyed HMAC-SHA256 `url_fingerprint` digests (`data/.fingerprint.key` locally or `PHISHGUARD_FINGERPRINT_KEY`). Multi-user/external deployments (`PHISHGUARD_API_ALLOW_EXTERNAL=1` or `PHISHGUARD_ENV=production`) must explicitly set `PHISHGUARD_FINGERPRINT_KEY` (>= 16 chars) and `PHISHGUARD_API_TOKEN`; zero-downtime key rotation is supported via `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS`.
   - Operator governance endpoints (`/api/operator/*`) reject non-loopback clients (`403 operator_loopback_only`), are disabled by default (`403 operator_disabled` without `PHISHGUARD_OPERATOR_TOKEN`), enforce dedicated rate limits (`20 req / 60s`), and exclude `X-Operator-Token` from browser CORS headers.
   - Under Windows Low Mandatory Integrity shells (such as inherited `.venv` launchers), Docker Desktop blocks named-pipe access for Obscura; `start_api.ps1` detects Low-integrity `.venv` binaries and automatically resolves the unlabeled Medium-integrity base Python 3.12 with `.venv\Lib\site-packages`.

## Launch Commands

### 1. Start the Python ASGI Backend (`127.0.0.1:8000`)

From an ordinary (non-Administrator) Windows PowerShell prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_api.ps1
```

Optional environment variables: `PHISHGUARD_API_HOST`, `PHISHGUARD_API_PORT`, `PHISHGUARD_API_TOKEN`, `PHISHGUARD_ALLOWED_ORIGINS`, `PHISHGUARD_RATE_LIMIT_PER_MIN`, `PHISHGUARD_HISTORY_DB`, `PHISHGUARD_FINGERPRINT_KEY`, `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS`, `PHISHGUARD_OPERATOR_TOKEN`, `PHISHGUARD_OPERATOR_RATE_LIMIT_PER_MIN`.

Safe key generation (`>= 16` chars):

```powershell
C:\Users\gurja\AppData\Local\Programs\Python\Python312\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 2. Start the React Frontend (`http://127.0.0.1:5173`)

```powershell
npm --prefix .\frontend run dev
```

Vite proxies `/api/*` directly to `http://127.0.0.1:8000`. For a standalone production build (`frontend/dist/`), run `npm --prefix .\frontend run build`.

### 3. Legacy Streamlit Fallback (`http://localhost:8501`)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_phishguard.ps1
```

## Verification Commands

```powershell
# Backend & regression suite (PowerShell with base Python 3.12 + .venv packages)
$env:PYTHONNOUSERSITE = "1"
$env:PYTHONPATH = "c:\Users\gurja\Desktop\Machine\PhishGuard-X\phishguard-ai-main;c:\Users\gurja\Desktop\Machine\PhishGuard-X\phishguard-ai-main\tests;c:\Users\gurja\Desktop\Machine\PhishGuard-X\phishguard-ai-main\.venv\Lib\site-packages"
C:\Users\gurja\AppData\Local\Programs\Python\Python312\python.exe -m unittest discover -s phishguard-ai-main\tests -p "test_*.py" -v

# DevRunner offline Pester suite
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1

# Frontend typecheck, production build, and Vitest suite
npm --prefix .\frontend run typecheck
npm --prefix .\frontend run build
npm --prefix .\frontend test
```
