# Changelog

All notable verified changes in **PhishGuard X** up to the current release.

## [1.0.0] — 2026-12-01 (Current Release)

### Added
- **Full-Stack Web Platform:** React 19 + TypeScript + Vite 6 + Tailwind CSS v4 frontend (`frontend/`) backed by Starlette/Uvicorn ASGI REST API (`phishguard-ai-main/api/`).
- **Persistent Redacted SQLite History (`scan_store.py`):** WAL-mode SQLite persistence across backend restarts, storing only redacted URLs, HMAC fingerprints, and sanitized reports/insights.
- **Key Stability & Rotation (`scan_service.py`):** Auto-managed local `data/.fingerprint.key`, fail-closed `PHISHGUARD_FINGERPRINT_KEY` check in external/production mode, and zero-downtime `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` lookup rotation.
- **Duplicate & Rescan Management:** Canonical URL lookup (`GET /api/scans/lookup`), active-scan coalescing, idempotency window, and grouped URL history.
- **Human-in-the-Loop Governance (`feedback_pipeline.py`):** Rate-limited feedback queue (`data/feedback.jsonl`), operator review ledger, domain-disjoint curated CSV export, held-out promotion gates, atomic rollback, and loopback-only rate-limited `/api/operator/*` controls.
- **Zero-Dependency Print/PDF Export:** Dedicated semantic `@media print` report view (`PrintableReport.tsx`).

### Improved
- **ML Ensemble & Calibration (`train.py`):** Combined UCI 967 + curated secondary URLs (`730,345` natural URLs across `318,292` registrable domains, `0` domain overlap) using `LexicalRatioFeaturizer` + `Soft-Voting Ensemble (RF + HistGradientBoosting)` + Platt Sigmoid calibration.
- **Typed Browser Error Classification (`browser_inspector.py`, `evidence.py`):** Separates target reachability (`dns_resolution_failed`, `tls_verification_failed`, `target_navigation_failed`) from Docker worker/startup errors and timeouts while keeping failed runs `PARTIAL`.
- **Non-Administrator Windows Support (`start_api.ps1`, `start_phishguard.ps1`):** Resolves Medium-integrity base Python 3.12 with `.venv` site-packages so Docker Obscura works without Admin elevation.
