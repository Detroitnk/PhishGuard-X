# PhishGuard X — REST API Reference

Base URL (local dev): `http://127.0.0.1:8000` (proxied from `http://127.0.0.1:5173/api`).  
All JSON error responses use `{"error": {"code": "<error_code>", "message": "<details>"}}`.

## Public / Analyst Endpoints

| Method | Path | Purpose & Key Parameters | Success / Error Codes |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Returns `status` (`ok`/`degraded`), `model_loaded`, `calibration_active`, `integrity_verified`, `worker_readiness`, non-secret `storage` (`mode`, `persistent`, `total_scans`), and `fingerprint_key` (`configured`, `mode`, `key_id`). | `200 OK` |
| `GET` | `/api/model` | Returns sanitized `metrics`, `split_evaluations`, `cv_results`, `calibration`, `feature_importances`, `dataset`, and `training` metadata (host paths stripped). | `200 OK`, `503 model_unavailable` |
| `POST` | `/api/scan` | Body (`max 8192B`, `additionalProperties: false`): `{"url": string, "use_browser"?: bool, "force_rescan"?: bool, "idempotency_key"?: string}`. Normalizes bare hosts to `https://` and rejects non-HTTP(S) schemes. | `202 Accepted`, `400`, `413`, `422 invalid_url`, `429 rate_limited`, `503` |
| `GET` | `/api/scan/{scan_id}` | Poll asynchronous scan status (`SUBMITTED`, `VALIDATION`, `ANALYSIS`, `BROWSER_INSPECTION`, `REPORT_GENERATION` -> `COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`). `scan_id` must be 32-char lowercase hex. | `200 OK`, `400`, `404 scan_not_found` |
| `POST` | `/api/scan/{scan_id}/cancel` | Cooperative best-effort cancellation for active scans. | `200 OK`, `400`, `404` |
| `GET` | `/api/scan/{scan_id}/report` | Returns verdict, coverage checks, domain summary, ML results, browser results, narrative, footprint, feedback summary, and sanitized Markdown/JSON exports. | `200 OK`, `409 scan_in_progress`, `422 report_unavailable`, `404` |
| `GET` | `/api/scan/{scan_id}/insights` | Returns signal rows, score breakdown, 19 feature measurements, redirect timeline, and plain-text IOCs. | `200 OK`, `409 scan_in_progress`, `422 insights_unavailable`, `404` |
| `GET` | `/api/scans/lookup` | Query params: `url` (required), `use_browser` (`true`/`false`, optional). Returns `found`, `canonical_sanitized_url`, `url_fingerprint`, `active_scan`, `latest_scan`, and `previous_scans`. | `200 OK`, `422 invalid_url` |
| `GET` | `/api/scans` | Query params: `q`, `status`, `tone`, `mode` (`standard`/`deep`), `sort` (`newest`/`oldest`/`risk_desc`/`risk_asc`), `grouped` (`true`/`false`). Returns `items`, `total`, `storage_mode`, and optional `groups`. | `200 OK`, `503` |
| `DELETE` | `/api/scans/{scan_id}` | Deletes a single persisted scan record from memory and SQLite. | `200 OK`, `400`, `404` |
| `DELETE` | `/api/scans` | Clears all persisted scan history records. | `200 OK` |
| `POST` | `/api/feedback` | Rate-limited (`15 req / 60s`). Body: `{"url", "user_response" ("legitimate"|"suspicious"|"unsure"), "scan_label", "scan_score", "scan_id"?, "issue_category"?, "notes"?}`. Writes sanitized entry to `data/feedback.jsonl` (`pending_validation`). | `200 OK`, `422`, `429 rate_limited` |
| `GET` | `/api/feedback/summary` | Read-only lifecycle telemetry (`automatic_training_enabled: false`, counts, candidate gate status). | `200 OK` |

## Local Operator Governance Endpoints (`/api/operator/*`)

Restricted to loopback clients (`127.0.0.1`, `::1`, `localhost`) unless `PHISHGUARD_OPERATOR_ALLOW_REMOTE=1`. Disabled (`403 operator_disabled`) unless `PHISHGUARD_OPERATOR_TOKEN` is set; rate-limited (`20 req / 60s`, `429`); requires `X-Operator-Token` header (`401` on mismatch); excluded from browser CORS `Allow-Headers`.

- `GET /api/operator/feedback` — List sanitized feedback records.
- `POST /api/operator/feedback/review` — Review a `feedback_id` (`decision`, optional `verified_label`, `note`).
- `POST /api/operator/feedback/curate` — Export verified records into `curated_feedback.csv` + SHA-256 manifest.
- `POST /api/operator/model/promote` — Promote a gate-passed `version_id` from `artifacts_versions/` into `artifacts/`.
- `POST /api/operator/model/rollback` — Atomically restore a previous verified snapshot from `artifacts_versions/`.
