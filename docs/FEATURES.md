# PhishGuard X — Implemented Features

## 1. Static Calibrated ML URL Screening (`features.py`, `scan_service.py`)
- **How it works:** Normalizes HTTP/HTTPS targets (prepending `https://` for bare hostnames, canonicalizing octal/hex/dword IPv4 hosts, stripping root `/`), extracts 19 base lexical/structural features (`URL_FEATURES`), derives 14 ratio/interaction features (`LexicalRatioFeaturizer`), scores via `Soft-Voting Ensemble (RandomForestClassifier + HistGradientBoostingClassifier)` (`artifacts/model.joblib`), and applies Platt Sigmoid calibration (`artifacts/calibrator.joblib`).
- **Inputs / Outputs:** Input: HTTP/HTTPS URL string (max 2048 chars). Output: binary label (`0=legitimate`, `1=phishing`), raw ensemble score, Platt-calibrated probability (`0–100%`), risk band (`Low Lexical Risk`, `Borderline / Ambiguous`, `Elevated Lexical Risk`, `High Lexical Risk`), and 19 feature measurements.
- **Limitations:** Purely lexical; cannot observe page HTML/DOM or post-click redirects.

## 2. Optional Isolated Browser Inspection (`browser_inspector.py`, `evidence.py`)
- **How it works:** Runs one-shot `obscura fetch` inside a non-root (`65532:65532`), read-only, capability-dropped (`--cap-drop=ALL`) Docker container pinned by SHA-256 digest with pre-flight SSRF/DNS rebinding validation (`allow_private=False`).
- **Inputs / Outputs:** Collects `final_url`, `title` (300 chars), `text_excerpt` (2000 chars), `form_count`, `password_field_count`, up to `10` `form_actions`, `link_count`, `iframe_count`, up to `10` iframe summaries, `meta_refresh`, `script_count`, and runtime `tamper_detected` probes. `evidence.py` maps these to deterministic findings (`credential_form`, `cross_host_form`, `non_http_form_action`, `suspicious_credential_form`, `dom_tampering`, etc.).
- **Limitations:** Single top-level DOM observation only; no iframe contents, HAR/network logs, console logs, screenshots, multi-hop redirect chain, or form submission. Requires Docker Desktop at Medium Windows integrity.

## 3. Deterministic Dual-Engine Assessment & Reporting (`assessment.py`, `explain.py`, `ui_insights.py`)
- **How it works:** Combines the immutable `MLPrediction` and `EvidenceCollection` via a fixed rule table (`assess()`) into categorical levels (`elevated`, `review_recommended`, `no_strong_configured_signals`, `inconclusive`, `not_assessed`) and confidence tiers (`high`, `medium`, `low`). Never alters ML probabilities and never emits a "safe" verdict.
- **Exports:** Sanitized Markdown, sanitized JSON, non-clickable plain-text IOCs, and browser-native `@media print` PDF report (`PrintableReport.tsx`).

## 4. Persistent Redacted Scan History & Duplicate Lookup (`scan_store.py`, `scan_service.py`)
- **How it works:** Stores sanitized scan records, stages, reports, and insights in SQLite WAL (`data/scan_history.sqlite3`, max 2000 rows). Uses `canonicalize_url_for_lookup()` + keyed HMAC-SHA256 `url_fingerprint` (`PHISHGUARD_FINGERPRINT_KEY` or `data/.fingerprint.key`, with `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` rotation) to detect in-flight duplicates and prior scans across restarts without persisting raw query tokens or credentials.

## 5. Human-in-the-Loop Feedback & Offline Model Governance (`feedback.py`, `feedback_pipeline.py`)
- **How it works:** Rate-limited (`15 req / 60s`) `POST /api/feedback` writes sanitized, scan-bound feedback to append-only `data/feedback.jsonl` with `pending_validation`. Offline operator CLI/API routes (`feedback_pipeline.py`, `/api/operator/*`) support manual review, domain-capped CSV curation, domain-leakage-free candidate training (`train.py --feedback-csv`), held-out regression gates, and atomic rollback via `artifacts_versions/`.
- **Important Constraint:** Automatic retraining is permanently disabled (`automatic_training_enabled: false`).
