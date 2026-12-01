"""REST API route handlers delegating strictly to PhishGuard X services."""

from __future__ import annotations

import hmac
import logging
import os
import re
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from feedback import export_feedback_records, get_feedback_summary, submit_feedback
from feedback_pipeline import (
    curate_feedback_dataset,
    get_lifecycle_status,
    promote_candidate_version,
    review_feedback_entry,
    rollback_model_version,
)
from scan_service import (
    SCAN_STATE_CANCELLED,
    SCAN_STATE_FAILED,
    TERMINAL_SCAN_STATES,
    ModelBundle,
    ScanManager,
    get_worker_readiness_snapshot,
    sanitize_model_metadata_public,
)

from .schemas import (
    FEEDBACK_REQUEST_SCHEMA,
    OPERATOR_REVIEW_SCHEMA,
    OPERATOR_VERSION_SCHEMA,
    SCAN_REQUEST_SCHEMA,
    ApiValidationError,
    api_error,
    parse_and_validate_json,
    validate_scan_id,
)
from .security import SlidingWindowRateLimiter


logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"})
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s'\"]+")
_POSIX_PATH_RE = re.compile(r"/(?:[A-Za-z0-9._-]+/){2,}[^\s'\"]*")


def _client_key(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "local"


def _is_loopback_client(request: Request) -> bool:
    if not request.client or not request.client.host:
        return True
    return request.client.host.strip().lower() in _LOOPBACK_HOSTS


def _allow_remote_operator() -> bool:
    return (os.environ.get("PHISHGUARD_OPERATOR_ALLOW_REMOTE") or "").strip().lower() in {"1", "true", "yes"}


def _safe_operator_error_text(exc: Exception, fallback: str) -> str:
    msg = str(exc or "").strip()
    if not msg:
        return fallback
    msg = _WIN_PATH_RE.sub("[redacted-path]", msg)
    msg = _POSIX_PATH_RE.sub("[redacted-path]", msg)
    if len(msg) > 220:
        msg = msg[:217] + "..."
    return msg or fallback


def build_routes(
    *,
    get_manager: Any,
    get_bundle: Any,
    rate_limiter: SlidingWindowRateLimiter,
    feedback_rate_limiter: SlidingWindowRateLimiter | None = None,
    operator_rate_limiter: SlidingWindowRateLimiter | None = None,
    operator_token: str | None = None,
    get_artifacts_dir: Any = None,
    reload_bundle: Any = None,
) -> list[Route]:
    fb_limiter = feedback_rate_limiter or rate_limiter
    op_limiter = operator_rate_limiter or SlidingWindowRateLimiter(max_requests=20, window_seconds=60.0)

    def _feedback_path() -> Path | None:
        raw = os.environ.get("PHISHGUARD_FEEDBACK_FILE")
        return Path(raw) if raw else None

    def _curated_csv_path() -> Path | None:
        raw = os.environ.get("PHISHGUARD_CURATED_CSV")
        return Path(raw) if raw else None

    def _curated_manifest_path() -> Path | None:
        raw = os.environ.get("PHISHGUARD_CURATED_MANIFEST")
        return Path(raw) if raw else None

    def _versions_dir() -> Path | None:
        raw = os.environ.get("PHISHGUARD_VERSIONS_DIR")
        return Path(raw) if raw else None

    def _require_operator(request: Request) -> JSONResponse | None:
        if not _allow_remote_operator() and not _is_loopback_client(request):
            return api_error(
                403,
                "operator_loopback_only",
                "Operator governance endpoints are restricted to local loopback requests.",
            )
        active_token = (
            operator_token if operator_token is not None else os.environ.get("PHISHGUARD_OPERATOR_TOKEN", "")
        ).strip()
        if not active_token:
            return api_error(
                403,
                "operator_disabled",
                "Operator governance endpoints are disabled unless PHISHGUARD_OPERATOR_TOKEN is configured locally.",
            )
        allowed, retry_after = op_limiter.check_and_record(_client_key(request))
        if not allowed:
            return JSONResponse(
                {"error": {"code": "operator_rate_limited", "message": "Too many operator requests. Retry shortly."}},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        supplied = (request.headers.get("x-operator-token") or "").strip()
        if not supplied or not hmac.compare_digest(supplied, active_token):
            return api_error(401, "operator_unauthorized", "Missing or invalid operator token.")
        return None
    async def health(_request: Request) -> JSONResponse:
        bundle: ModelBundle | None = get_bundle()
        manager: ScanManager | None = get_manager()
        worker = get_worker_readiness_snapshot()
        return JSONResponse(
            {
                "status": "ok" if bundle is not None else "degraded",
                "api_version": "1.0",
                "model_loaded": bundle is not None,
                "calibration_active": bool(bundle and bundle.calibrator is not None),
                "integrity_verified": bool(bundle and bundle.integrity_verified),
                "worker_readiness": worker,
                "storage": (
                    manager.storage_status()
                    if manager is not None
                    else {"mode": "unavailable", "persistent": False, "total_scans": 0}
                ),
                "fingerprint_key": (
                    manager.fingerprint_status()
                    if manager is not None
                    else {"configured": False, "mode": "unavailable", "key_id": "", "rotation_keys_loaded": 0}
                ),
            }
        )

    async def model_info(_request: Request) -> JSONResponse:
        bundle: ModelBundle | None = get_bundle()
        if bundle is None:
            return api_error(503, "model_unavailable", "ML artifacts are not loaded.")
        return JSONResponse(sanitize_model_metadata_public(bundle.metadata))

    async def create_scan(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        allowed, retry_after = rate_limiter.check_and_record(_client_key(request))
        if not allowed:
            return JSONResponse(
                {"error": {"code": "rate_limited", "message": "Too many scan requests. Retry shortly."}},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        try:
            body = await parse_and_validate_json(request, SCAN_REQUEST_SCHEMA)
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        url_raw = str(body["url"]).strip()
        use_browser = bool(body.get("use_browser", False))
        force_rescan = bool(body.get("force_rescan", False))
        idempotency_key = body.get("idempotency_key")

        try:
            job = manager.submit_scan(
                url_raw,
                use_browser=use_browser,
                run_async=True,
                force_rescan=force_rescan,
                idempotency_key=str(idempotency_key) if idempotency_key else None,
            )
        except ValueError as exc:
            return api_error(422, "invalid_url", str(exc))

        return JSONResponse(job.to_status_dict(), status_code=202)

    async def scan_status(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        try:
            scan_id = validate_scan_id(request.path_params["scan_id"])
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        job = manager.get_job(scan_id)
        if job is None:
            return api_error(404, "scan_not_found", "Scan ID not found.")
        return JSONResponse(job.to_status_dict())

    async def cancel_scan(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        try:
            scan_id = validate_scan_id(request.path_params["scan_id"])
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        job = manager.cancel_scan(scan_id)
        if job is None:
            return api_error(404, "scan_not_found", "Scan ID not found.")
        return JSONResponse(job.to_status_dict())

    async def scan_report(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        try:
            scan_id = validate_scan_id(request.path_params["scan_id"])
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        job = manager.get_job(scan_id)
        if job is None:
            return api_error(404, "scan_not_found", "Scan ID not found.")
        if job.status not in TERMINAL_SCAN_STATES:
            return api_error(409, "scan_in_progress", "Scan is still running; poll status until terminal.")
        if job.status in (SCAN_STATE_FAILED, SCAN_STATE_CANCELLED) or job.report is None:
            return api_error(
                422,
                job.error_code or "report_unavailable",
                job.error_message or f"Report unavailable because scan finished with status {job.status}.",
            )
        payload = dict(job.report)
        payload["feedback_summary"] = get_feedback_summary(
            storage_path=_feedback_path(),
            curated_manifest_path=_curated_manifest_path(),
        )
        return JSONResponse(payload)

    async def scan_insights(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        try:
            scan_id = validate_scan_id(request.path_params["scan_id"])
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        job = manager.get_job(scan_id)
        if job is None:
            return api_error(404, "scan_not_found", "Scan ID not found.")
        if job.status not in TERMINAL_SCAN_STATES:
            return api_error(409, "scan_in_progress", "Scan is still running; poll status until terminal.")
        if job.status in (SCAN_STATE_FAILED, SCAN_STATE_CANCELLED) or job.insights is None:
            return api_error(
                422,
                job.error_code or "insights_unavailable",
                job.error_message or f"Insights unavailable because scan finished with status {job.status}.",
            )
        return JSONResponse(job.insights)

    async def lookup_scan(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        raw_url = (request.query_params.get("url") or "").strip()
        if not raw_url:
            return api_error(422, "invalid_url", "Query parameter 'url' is required.")

        mode_raw = (request.query_params.get("use_browser") or "").strip().lower()
        use_browser: bool | None = None
        if mode_raw in {"true", "1", "yes"}:
            use_browser = True
        elif mode_raw in {"false", "0", "no"}:
            use_browser = False

        try:
            summary = manager.lookup_url(raw_url, use_browser=use_browser)
        except ValueError as exc:
            return api_error(422, "invalid_url", str(exc))
        return JSONResponse(summary)

    async def list_scans(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        items = manager.list_history(limit=100)
        q = (request.query_params.get("q") or "").strip().lower()
        status_filter = (request.query_params.get("status") or "").strip().upper()
        tone_filter = (request.query_params.get("tone") or "").strip().lower()
        mode_filter = (request.query_params.get("mode") or "all").strip().lower()
        sort_by = (request.query_params.get("sort") or "newest").strip().lower()
        grouped_flag = (request.query_params.get("grouped") or "").strip().lower() in {"true", "1", "yes"}

        if q:
            items = [
                it
                for it in items
                if q in str(it.get("url", "")).lower()
                or q in str(it.get("registrable_domain", "")).lower()
                or q in str(it.get("verdict_title", "")).lower()
            ]
        if status_filter and status_filter != "ALL":
            items = [it for it in items if str(it.get("status", "")).upper() == status_filter]
        if tone_filter and tone_filter != "all":
            items = [it for it in items if str(it.get("verdict_tone", "")).lower() == tone_filter]
        if mode_filter in {"standard", "ml"}:
            items = [it for it in items if not it.get("use_browser")]
        elif mode_filter in {"deep", "deep_inspection", "browser"}:
            items = [it for it in items if bool(it.get("use_browser"))]

        if sort_by == "oldest":
            items = list(reversed(items))
        elif sort_by == "risk_desc":
            items = sorted(items, key=lambda x: float(x.get("ml_probability_pct") or -1.0), reverse=True)
        elif sort_by == "risk_asc":
            items = sorted(items, key=lambda x: float(x.get("ml_probability_pct") or 101.0))

        payload: dict[str, Any] = {
            "items": items,
            "total": len(items),
            "storage_mode": manager.storage_status()["mode"],
        }
        if grouped_flag:
            payload["groups"] = manager.group_history_items(items)
        return JSONResponse(payload)

    async def delete_scan(request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")

        try:
            scan_id = validate_scan_id(request.path_params["scan_id"])
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        removed = manager.delete_scan(scan_id)
        if not removed:
            return api_error(404, "scan_not_found", "Scan ID not found.")
        return JSONResponse({"deleted": True, "scan_id": scan_id})

    async def clear_scans(_request: Request) -> JSONResponse:
        manager: ScanManager | None = get_manager()
        if manager is None:
            return api_error(503, "service_unavailable", "Scan service is not ready.")
        cleared = manager.clear_history()
        return JSONResponse({"cleared": cleared})

    async def post_feedback(request: Request) -> JSONResponse:
        allowed, retry_after = fb_limiter.check_and_record(_client_key(request))
        if not allowed:
            return JSONResponse(
                {"error": {"code": "rate_limited", "message": "Too many feedback submissions. Retry shortly."}},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        try:
            body = await parse_and_validate_json(request, FEEDBACK_REQUEST_SCHEMA)
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)

        storage_path = _feedback_path()
        scan_id = str(body.get("scan_id") or "").strip().lower()
        target_url = str(body["url"])
        scan_label = str(body["scan_label"])
        scan_score = float(body["scan_score"])
        risk_band = str(body.get("risk_band", "UNKNOWN"))
        model_version = str(body.get("model_version", "1.0"))
        scan_mode = str(body.get("scan_mode", ""))
        browser_status = str(body.get("browser_status", ""))
        scan_timestamp = str(body.get("scan_timestamp", ""))

        # Bind authoritative server-side snapshot values when scan_id matches an active job
        manager: ScanManager | None = get_manager()
        if manager is not None and scan_id:
            job = manager.get_job(scan_id)
            if job is not None and job.report:
                rep_ml = job.report.get("ml") or {}
                rep_browser = job.report.get("browser") or {}
                target_url = job.raw_url
                scan_label = "Phishing" if rep_ml.get("label") == 1 else "Legitimate"
                scan_score = float(rep_ml.get("phishing_probability", scan_score))
                risk_band = str(rep_ml.get("risk_band") or risk_band)
                model_version = str(rep_ml.get("model_version") or rep_ml.get("model") or model_version)
                scan_mode = str(job.report.get("scan_mode") or scan_mode)
                browser_status = str(rep_browser.get("status") or browser_status)
                scan_timestamp = str(job.report.get("completed_at") or job.created_at or scan_timestamp)

        ok, msg = submit_feedback(
            url=target_url,
            user_response=str(body["user_response"]),
            scan_label=scan_label,
            scan_score=scan_score,
            risk_band=risk_band,
            model_version=model_version,
            notes=str(body.get("notes", "")),
            storage_path=storage_path,
            scan_id=scan_id,
            issue_category=body.get("issue_category"),
            scan_mode=scan_mode,
            browser_status=browser_status,
            scan_timestamp=scan_timestamp,
            provenance="anonymous_web_user",
        )
        status_code = 200 if ok else 422
        return JSONResponse(
            {
                "ok": ok,
                "message": msg,
                "validation_status": "pending_validation",
                "summary": get_feedback_summary(storage_path=storage_path),
            },
            status_code=status_code,
        )

    async def feedback_summary(_request: Request) -> JSONResponse:
        art_dir = get_artifacts_dir() if get_artifacts_dir else None
        return JSONResponse(
            get_lifecycle_status(
                artifacts_dir=art_dir,
                versions_dir=_versions_dir(),
                feedback_storage_path=_feedback_path(),
                curated_manifest_path=_curated_manifest_path(),
            )
        )

    async def operator_list_feedback(request: Request) -> JSONResponse:
        denied = _require_operator(request)
        if denied is not None:
            return denied
        try:
            records = export_feedback_records(storage_path=_feedback_path())
        except OSError as exc:
            logger.warning("Operator feedback export failed (%s).", exc.__class__.__name__)
            return api_error(500, "feedback_store_error", "Unable to read feedback store.")
        return JSONResponse({"records": records[-100:], "total": len(records)})

    async def operator_review_feedback(request: Request) -> JSONResponse:
        denied = _require_operator(request)
        if denied is not None:
            return denied
        try:
            body = await parse_and_validate_json(request, OPERATOR_REVIEW_SCHEMA)
            ev = review_feedback_entry(
                str(body["feedback_id"]),
                str(body["decision"]),
                verified_label=body.get("verified_label"),
                reviewer_note=str(body.get("note", "")),
                reviewer_provenance="operator_token",
                storage_path=_feedback_path(),
            )
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)
        except LookupError as exc:
            return api_error(404, "feedback_not_found", _safe_operator_error_text(exc, "Feedback entry not found."))
        except ValueError as exc:
            return api_error(422, "invalid_review", _safe_operator_error_text(exc, "Invalid operator review input."))
        except OSError as exc:
            logger.warning("Operator review write failed (%s).", exc.__class__.__name__)
            return api_error(500, "feedback_store_error", "Unable to record operator review.")
        return JSONResponse({
            "ok": True,
            "review": ev,
            "summary": get_feedback_summary(
                storage_path=_feedback_path(),
                curated_manifest_path=_curated_manifest_path(),
            ),
        })

    async def operator_curate_feedback(request: Request) -> JSONResponse:
        denied = _require_operator(request)
        if denied is not None:
            return denied
        try:
            manifest = curate_feedback_dataset(
                storage_path=_feedback_path(),
                output_csv=_curated_csv_path(),
                manifest_path=_curated_manifest_path(),
            )
        except ValueError as exc:
            return api_error(422, "curation_rejected", _safe_operator_error_text(exc, "Curation validation failed."))
        except OSError as exc:
            logger.warning("Operator curation IO failed (%s).", exc.__class__.__name__)
            return api_error(500, "curation_io_error", "Unable to write curated feedback dataset.")
        return JSONResponse({"ok": True, "manifest": manifest})

    async def operator_promote_model(request: Request) -> JSONResponse:
        denied = _require_operator(request)
        if denied is not None:
            return denied
        try:
            body = await parse_and_validate_json(request, OPERATOR_VERSION_SCHEMA)
            art_dir = get_artifacts_dir() if get_artifacts_dir else None
            res = promote_candidate_version(
                str(body["version_id"]),
                artifacts_dir=art_dir,
                versions_dir=_versions_dir(),
                feedback_storage_path=_feedback_path(),
            )
            if reload_bundle is not None:
                reload_bundle()
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)
        except LookupError as exc:
            return api_error(404, "version_not_found", _safe_operator_error_text(exc, "Candidate version not found."))
        except ValueError as exc:
            return api_error(422, "promotion_rejected", _safe_operator_error_text(exc, "Promotion gate rejected candidate."))
        except OSError as exc:
            logger.warning("Operator model promotion failed (%s).", exc.__class__.__name__)
            return api_error(500, "promotion_io_error", "Unable to swap model artifacts cleanly.")
        return JSONResponse({"ok": True, **res})

    async def operator_rollback_model(request: Request) -> JSONResponse:
        denied = _require_operator(request)
        if denied is not None:
            return denied
        try:
            body = await parse_and_validate_json(request, OPERATOR_VERSION_SCHEMA)
            art_dir = get_artifacts_dir() if get_artifacts_dir else None
            res = rollback_model_version(
                str(body["version_id"]),
                artifacts_dir=art_dir,
                versions_dir=_versions_dir(),
            )
            if reload_bundle is not None:
                reload_bundle()
        except ApiValidationError as exc:
            return api_error(exc.status_code, exc.code, exc.message)
        except LookupError as exc:
            return api_error(404, "version_not_found", _safe_operator_error_text(exc, "Rollback version not found."))
        except ValueError as exc:
            return api_error(422, "rollback_rejected", _safe_operator_error_text(exc, "Rollback validation failed."))
        except OSError as exc:
            logger.warning("Operator model rollback failed (%s).", exc.__class__.__name__)
            return api_error(500, "rollback_io_error", "Unable to restore previous model artifacts.")
        return JSONResponse({"ok": True, **res})

    return [
        Route("/api/health", health, methods=["GET"]),
        Route("/api/model", model_info, methods=["GET"]),
        Route("/api/scan", create_scan, methods=["POST"]),
        Route("/api/scan/{scan_id}", scan_status, methods=["GET"]),
        Route("/api/scan/{scan_id}/cancel", cancel_scan, methods=["POST"]),
        Route("/api/scan/{scan_id}/report", scan_report, methods=["GET"]),
        Route("/api/scan/{scan_id}/insights", scan_insights, methods=["GET"]),
        Route("/api/scans", list_scans, methods=["GET"]),
        Route("/api/scans", clear_scans, methods=["DELETE"]),
        Route("/api/scans/lookup", lookup_scan, methods=["GET"]),
        Route("/api/scans/{scan_id}", delete_scan, methods=["DELETE"]),
        Route("/api/feedback", post_feedback, methods=["POST"]),
        Route("/api/feedback/summary", feedback_summary, methods=["GET"]),
        Route("/api/operator/feedback", operator_list_feedback, methods=["GET"]),
        Route("/api/operator/feedback/review", operator_review_feedback, methods=["POST"]),
        Route("/api/operator/feedback/curate", operator_curate_feedback, methods=["POST"]),
        Route("/api/operator/model/promote", operator_promote_model, methods=["POST"]),
        Route("/api/operator/model/rollback", operator_rollback_model, methods=["POST"]),
    ]
