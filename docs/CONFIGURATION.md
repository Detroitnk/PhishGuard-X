# PhishGuard X — Configuration Reference

All settings use environment variables (see `.env.example` at the repository root). Localhost execution works with safe defaults and requires no manual secrets.

## API Server & Security

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_API_HOST` | `127.0.0.1` | Bind host (`api/__main__.py` refuses non-loopback unless `PHISHGUARD_API_ALLOW_EXTERNAL=1`) |
| `PHISHGUARD_API_PORT` | `8000` | API TCP port |
| `PHISHGUARD_API_ALLOW_EXTERNAL` | `0` | Set to `1` only behind an authenticating TLS reverse proxy |
| `PHISHGUARD_ENV` | `development` | Set `production` to enforce strict key requirements |
| `PHISHGUARD_API_TOKEN` | *(empty)* | Optional `Authorization: Bearer <token>` guard on `/api/*` (except `/api/health`) |
| `PHISHGUARD_ALLOWED_ORIGINS` | Local Vite origins (`5173`, `4173`) | Comma-separated CORS allowlist (`*` is rejected) |
| `PHISHGUARD_RATE_LIMIT_PER_MIN` | `30` | Sliding-window scan submission limit per client IP (`60s`) |
| `PHISHGUARD_FEEDBACK_RATE_LIMIT_PER_MIN` | `15` | Sliding-window `/api/feedback` limit per client IP (`60s`) |

## Persistent History & Fingerprint Keys

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_HISTORY_DB` | `phishguard-ai-main/data/scan_history.sqlite3` | SQLite history file path (`:memory:` disables disk persistence) |
| `PHISHGUARD_FINGERPRINT_KEY` | Auto-managed `data/.fingerprint.key` locally | Secret passphrase for HMAC-SHA256 `url_fingerprint`. **Required (>=16 chars)** when `PHISHGUARD_API_ALLOW_EXTERNAL=1` or `PHISHGUARD_ENV=production` |
| `PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS` | *(empty)* | Comma-separated retired keys for zero-downtime lookup continuity during key rotation |
| `PHISHGUARD_SCAN_FRESHNESS_SECONDS` | `1800` | Staleness window (`30m`) for duplicate URL lookup prompts |

Generate a strong key:
```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## Optional Local Operator Governance (`/api/operator/*`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_OPERATOR_TOKEN` | *(empty — disabled `403`)* | Enables `/api/operator/*` via `X-Operator-Token` header |
| `PHISHGUARD_OPERATOR_ALLOW_REMOTE` | `0` | Must remain `0` to restrict `/api/operator/*` strictly to loopback clients |
| `PHISHGUARD_OPERATOR_RATE_LIMIT_PER_MIN` | `20` | Sliding-window limit per client IP (`60s`) |

## Obscura Browser Worker & Frontend

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHGUARD_OBSCURA_TIMEOUT` | `45` | Subprocess timeout in seconds (navigation deadline = `timeout - 10s`) |
| `PHISHGUARD_OBSCURA_IMAGE` | Pinned `@sha256:e70c2abc...` | Container image reference |
| `PHISHGUARD_REQUIRE_PINNED_IMAGE` | `0` | Set `1` to reject unpinned tags lacking `@sha256:` |
| `PHISHGUARD_OBSCURA_DOCKER` | `docker` | Override path to `docker.exe` |
| `PHISHGUARD_OBSCURA_NETWORK` | *(default bridge)* | Optional Docker bridge network (`host` and `container:` are rejected) |
| `VITE_API_BASE_URL` | *(empty — same-origin proxy)* | Override API base URL in `frontend/` production builds |
