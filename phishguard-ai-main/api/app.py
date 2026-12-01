"""Starlette ASGI application factory for PhishGuard X."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable

from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware

from scan_service import (
    ModelBundle,
    ScanManager,
    _is_external_or_production_env,
    load_model_bundle,
    resolve_fingerprint_keys,
    resolve_history_db_path,
)

from .routes import build_routes
from .security import (
    SecurityHeadersAndAuthMiddleware,
    SlidingWindowRateLimiter,
    resolve_allowed_origins,
)

logger = logging.getLogger(__name__)


def create_app(
    *,
    bundle: ModelBundle | None = None,
    artifacts_dir: Path | None = None,
    browser_collector: Callable[..., Any] | None = None,
    rate_limit_per_min: int | None = None,
    feedback_rate_limit_per_min: int | None = None,
    operator_rate_limit_per_min: int | None = None,
    api_token: str | None = None,
    operator_token: str | None = None,
    history_db_path: Path | str | None = None,
    fingerprint_key: bytes | None = None,
    fingerprint_key_file: Path | None = None,
) -> Starlette:
    """Create the configured Starlette ASGI app with lifespan model loading."""
    if history_db_path is not None or (os.environ.get("PHISHGUARD_HISTORY_DB") or "").strip():
        effective_history_db = resolve_history_db_path(history_db_path)
    elif bundle is not None:
        effective_history_db = ":memory:"
    else:
        effective_history_db = resolve_history_db_path(None)

    state_holder: dict[str, Any] = {
        "bundle": bundle,
        "manager": (
            ScanManager(
                bundle,
                browser_collector=browser_collector,
                history_db_path=effective_history_db,
                fingerprint_key=fingerprint_key,
                fingerprint_key_file=fingerprint_key_file,
            )
            if bundle is not None
            else None
        ),
        "artifacts_dir": artifacts_dir,
    }

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        if state_holder["bundle"] is None:
            if _is_external_or_production_env() and fingerprint_key is None:
                resolve_fingerprint_keys(require_persistent_key=True)
            try:
                loaded = load_model_bundle(artifacts_dir)
                state_holder["bundle"] = loaded
                state_holder["manager"] = ScanManager(
                    loaded,
                    browser_collector=browser_collector,
                    history_db_path=effective_history_db,
                    fingerprint_key=fingerprint_key,
                    fingerprint_key_file=fingerprint_key_file,
                )
            except (RuntimeError, ValueError):
                raise
            except Exception as exc:
                logger.error("Failed to load model artifacts on startup: %s", exc)
        try:
            yield
        finally:
            manager = state_holder.get("manager")
            if manager is not None:
                manager.close()

    try:
        limit = (
            int(rate_limit_per_min)
            if rate_limit_per_min is not None
            else int(os.environ.get("PHISHGUARD_RATE_LIMIT_PER_MIN", "30"))
        )
    except ValueError:
        limit = 30

    try:
        fb_limit = (
            int(feedback_rate_limit_per_min)
            if feedback_rate_limit_per_min is not None
            else int(os.environ.get("PHISHGUARD_FEEDBACK_RATE_LIMIT_PER_MIN", "15"))
        )
    except ValueError:
        fb_limit = 15

    try:
        op_limit = (
            int(operator_rate_limit_per_min)
            if operator_rate_limit_per_min is not None
            else int(os.environ.get("PHISHGUARD_OPERATOR_RATE_LIMIT_PER_MIN", "20"))
        )
    except ValueError:
        op_limit = 20

    limiter = SlidingWindowRateLimiter(max_requests=limit, window_seconds=60.0)
    feedback_limiter = SlidingWindowRateLimiter(max_requests=fb_limit, window_seconds=60.0)
    operator_limiter = SlidingWindowRateLimiter(max_requests=op_limit, window_seconds=60.0)
    resolved_op_token = (
        operator_token if operator_token is not None else os.environ.get("PHISHGUARD_OPERATOR_TOKEN", "")
    ).strip()

    def _reload_bundle() -> ModelBundle:
        loaded = load_model_bundle(artifacts_dir)
        state_holder["bundle"] = loaded
        mgr = state_holder.get("manager")
        if mgr is not None:
            mgr.bundle = loaded
        return loaded

    routes = build_routes(
        get_manager=lambda: state_holder.get("manager"),
        get_bundle=lambda: state_holder.get("bundle"),
        rate_limiter=limiter,
        feedback_rate_limiter=feedback_limiter,
        operator_rate_limiter=operator_limiter,
        operator_token=resolved_op_token,
        get_artifacts_dir=lambda: state_holder.get("artifacts_dir"),
        reload_bundle=_reload_bundle,
    )

    app = Starlette(debug=False, routes=routes, lifespan=lifespan)
    app.add_middleware(SecurityHeadersAndAuthMiddleware, api_token=api_token)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolve_allowed_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )
    app.state.holder = state_holder
    return app


app = create_app()
