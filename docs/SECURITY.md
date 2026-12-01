# PhishGuard X — Security Architecture & Hardening Controls

## 1. Security Philosophy
PhishGuard X operates in adversarial environments where submitted URLs and inspected web applications are assumed hostile. The platform enforces defense-in-depth across the entire request lifecycle.

---

## 2. Security Boundaries & Controls

```
+-------------------------------------------------------------------------+
|                              HOST SYSTEM                                |
|                                                                         |
|  +--------------------+     SSRF Guard     +-------------------------+  |
|  | PhishGuard App     | === [IP Check] ==> | Obscura Docker Bridge   |  |
|  | (Streamlit / .venv)|                    | (phishguard-isolated)   |  |
|  +--------------------+                    +------------+------------+  |
|                                                         |               |
|                                             Docker API  |               |
|                                                         v               |
|                                            +-------------------------+  |
|                                            | Hardened Container      |  |
|                                            | - --cap-drop=ALL        |  |
|                                            | - --user 65532:65532    |  |
|                                            | - --read-only           |  |
|                                            | - Ephemeral 64MB tmpfs  |  |
|                                            | - Pinned Digest SHA-256 |  |
|                                            +-------------------------+  |
+-------------------------------------------------------------------------+
```

### 2.1 SSRF & DNS Rebinding Defenses
- Target domains are resolved to IPv4/IPv6 addresses before any HTTP request or container invocation.
- Resolved IPs are strictly evaluated against private, reserved, loopback, and cloud metadata ranges:
  - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918 Private)
  - `127.0.0.0/8` (IPv4 Loopback) and `::1` (IPv6 Loopback)
  - `169.254.0.0/16` (RFC 3927 Link-Local / Cloud Instance Metadata)
  - `fc00::/7` (IPv6 Unique Local)
- Requests resolving to blocked addresses are aborted immediately with high-priority SSRF alerts.

### 2.2 Obscura Container Hardening
- **Dropped Capabilities:** `--cap-drop=ALL` removes all root capabilities (preventing raw socket creation, device access, and privilege escalation).
- **Unprivileged User:** `--user 65532:65532` executes processes as non-root `nobody:nogroup`.
- **Read-Only Root Filesystem:** `--read-only` enforces immutable disk state. Only `/tmp` is mounted as a size-limited (`64MB`), `noexec`, `nosuid` tmpfs.
- **Image Digest Pinning:** Pulls and runs the exact multi-arch digest (`sha256:...`) to eliminate tag-hijacking and supply-chain tampering.

### 2.3 User Feedback Isolation, Governance & Poisoning Defense
- Feedback submitted via `POST /api/feedback` is rate-limited (`15 req / 60s` per IP), linked to server-side scan snapshots when `scan_id` matches an active job, tagged `provenance: "anonymous_web_user"` and `validation_status: "pending_validation"`, and written strictly to append-only `data/feedback.jsonl` alongside an immutable review ledger (`data/feedback_reviews.jsonl`).
- Sensitive credentials, basic authentication (`admin:pass@`), authorization tokens, and pre-redacted `?[redacted]` query markers are sanitized automatically.
- Duplicate suppression prevents same-scan/category flooding and tracks conflicting submissions; `feedback_pipeline.py` requires explicit operator binary label validation, applies per-domain caps (`max_per_domain = 5`), quarantines conflicts, and excludes any registrable domain appearing in held-out `Calib`/`Test` splits inside `train.py`.
- Production artifacts (`model.joblib`, `calibrator.joblib`, `metadata.joblib`, `manifest.json`) are SHA-256 verified and completely isolated from anonymous feedback.
- `/api/operator/*` governance routes enforce local loopback client restriction (`127.0.0.1` / `::1` / `localhost` unless `PHISHGUARD_OPERATOR_ALLOW_REMOTE=1`), dedicated sliding-window rate limiting (`20 req / 60s`, HTTP `429`), constant-time `X-Operator-Token` validation (`PHISHGUARD_OPERATOR_TOKEN`, disabled `403` by default, zero CORS preflight header grant for `X-Operator-Token`), and path-redacted error responses. Built frontend bundles (`frontend/dist/`) contain zero operator tokens or operator UI flows.
- Candidate promotion enforces held-out regression gates and backs up active artifacts cleanly into `artifacts_versions/` for atomic rollback.
- `feedback.jsonl`, `feedback_reviews.jsonl`, `curated_feedback*`, `data/scan_history.sqlite3*`, `data/.fingerprint.key`, and `artifacts_versions/` are excluded in `.gitignore`.

### 2.4 Persistent Scan History & Fingerprint Key Management
- **Persistent SQLite History (`scan_store.py`):** Stores strictly redacted URLs, keyed HMAC-SHA256 `url_fingerprint` digests, sanitized stages, report JSON, and insights JSON in `data/scan_history.sqlite3` (SQLite WAL mode, schema tracked via `schema_migrations` / `PRAGMA user_version = 1`, bounded retention `2000` rows). Raw credentials (`user:pass@`) and raw query parameter values are never persisted to SQLite. Interrupted in-flight scans from ungraceful exits are automatically marked `FAILED` (`interrupted_by_restart`) on startup.
- **Stable Key Configuration & Fail-Closed Production Check:**
  - Generate a strong secret passphrase via Python:
    `python -c "import secrets; print(secrets.token_urlsafe(32))"`
  - Set `PHISHGUARD_FINGERPRINT_KEY` in the process environment. For local loopback persistence without an explicit environment variable, PhishGuard X auto-generates and reuses `data/.fingerprint.key`.
  - When `PHISHGUARD_API_ALLOW_EXTERNAL=1` or `PHISHGUARD_ENV=production`, startup **fails closed** unless `PHISHGUARD_FINGERPRINT_KEY` is explicitly configured with at least 16 characters.
  - Secret keys are never logged or returned by `/api/health`, `/api/model`, or `/api/scans*` (only non-secret `mode`, `configured`, and opaque `key_id` are reported).
- **Zero-Downtime Key Rotation (`PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS`):** When rotating `PHISHGUARD_FINGERPRINT_KEY` to a new secret, set `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` to the comma-separated retired key passphrase(s). New scans sign with the active key while `GET /api/scans/lookup` and rescan lineage seamlessly match historical records keyed under prior secrets.

---

## 3. Dedicated Security Reports & Audits
- [Security Verification & Adversarial Acceptance Report](security/SECURITY_VERIFICATION_REPORT.md)
- [Deployment Security & Container Verification](security/DEPLOYMENT_SECURITY.md)
- [Browser Inspection Integrity & BROWSER-01 Remediation](security/BROWSER_INSPECTION_SECURITY.md)
- [DevRunner Security Specification](security/DEV_RUNNER_SECURITY.md)

---

## 4. Vulnerability Reporting & Responsible Disclosure
- **Do not** open public GitHub issues containing active exploit payloads targeting third-party sites, leaked tokens, or private dataset URLs.
- Report security findings privately to the repository maintainers (`Detroitnk`) via GitHub Security Advisories or private contact, including reproduction steps, affected component (`api/`, `browser_inspector.py`, `frontend/`), and impact assessment.
- **Credential Rotation Guidance:** If `PHISHGUARD_FINGERPRINT_KEY` is ever rotated or suspected exposed, generate a new key (`python -c "import secrets; print(secrets.token_urlsafe(32))"`) and place the retired key in `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` only for lookup continuity, or clear `data/scan_history.sqlite3` and rotate immediately without keeping the compromised key.
