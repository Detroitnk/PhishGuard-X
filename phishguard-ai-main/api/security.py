"""API security controls: strict CORS allowlist, headers, rate limiting, and optional token auth."""

from __future__ import annotations

import hmac
import os
import threading
import time
from collections import deque
from typing import Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from .schemas import api_error

DEFAULT_ALLOWED_ORIGINS = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
)


def resolve_allowed_origins() -> list[str]:
    raw = (os.environ.get("PHISHGUARD_ALLOWED_ORIGINS") or "").strip()
    if not raw:
        return list(DEFAULT_ALLOWED_ORIGINS)
    origins: list[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        # Refuse wildcard origins to protect local API/Obscura triggers from cross-site abuse
        if origin and origin != "*" and (origin.startswith("http://") or origin.startswith("https://")):
            origins.append(origin)
    return origins or list(DEFAULT_ALLOWED_ORIGINS)


class SlidingWindowRateLimiter:
    """In-memory per-client IP sliding-window rate limiter for scan submissions."""

    def __init__(self, max_requests: int = 30, window_seconds: float = 60.0) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1.0, float(window_seconds))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check_and_record(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.setdefault(client_key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            # Evict stale idle keys cleanly to bound memory
            if len(self._buckets) > 2048:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)
            return True, 0


class SecurityHeadersAndAuthMiddleware(BaseHTTPMiddleware):
    """Attach security headers, guard optional bearer token, and prevent error leakage."""

    def __init__(self, app, *, api_token: str | None = None) -> None:
        super().__init__(app)
        self._api_token = (api_token if api_token is not None else os.environ.get("PHISHGUARD_API_TOKEN", "")).strip()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if self._api_token and request.method != "OPTIONS" and request.url.path != "/api/health":
            auth_header = request.headers.get("authorization", "")
            prefix = "Bearer "
            supplied = auth_header[len(prefix):].strip() if auth_header.startswith(prefix) else ""
            if not supplied or not hmac.compare_digest(supplied, self._api_token):
                resp = api_error(401, "unauthorized", "Missing or invalid API bearer token.")
                self._apply_headers(resp)
                return resp

        try:
            response = await call_next(request)
        except Exception:
            response = api_error(500, "internal_error", "An internal server error occurred.")

        self._apply_headers(response)
        return response

    @staticmethod
    def _apply_headers(response: Response) -> None:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'",
        )
