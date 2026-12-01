"""CLI module launcher for the PhishGuard X Python ASGI backend."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import uvicorn

_APP_ROOT = Path(__file__).resolve().parent.parent
if str(_APP_ROOT) not in sys.path:
    sys.path.insert(0, str(_APP_ROOT))

from scan_service import _is_external_or_production_env, resolve_fingerprint_keys


def main() -> int:
    host = (os.environ.get("PHISHGUARD_API_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    allow_external = os.environ.get("PHISHGUARD_API_ALLOW_EXTERNAL", "").lower() in ("1", "true", "yes")
    if host not in ("127.0.0.1", "localhost", "::1") and not allow_external:
        raise SystemExit(
            f"Refusing non-loopback bind host {host!r}. Use 127.0.0.1 or set PHISHGUARD_API_ALLOW_EXTERNAL=1 behind an authenticating reverse proxy."
        )

    if _is_external_or_production_env():
        try:
            resolve_fingerprint_keys(require_persistent_key=True)
        except Exception as exc:
            raise SystemExit(f"Startup security check failed: {exc}") from exc

    try:
        port = int(os.environ.get("PHISHGUARD_API_PORT", "8000"))
    except ValueError:
        port = 8000

    uvicorn.run(
        "api.app:app",
        host=host,
        port=port,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
