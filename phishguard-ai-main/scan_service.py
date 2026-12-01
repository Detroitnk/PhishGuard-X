"""Shared, UI-agnostic detection, artifact verification, and async scan orchestration service.

Used by both the ASGI API (`api/`) and the Streamlit fallback (`app.py`).
Never executes user targets without passing `allow_private=False`, and never
exposes raw query tokens, credentials, or internal stack traces in scan records.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import joblib
import pandas as pd

import browser_inspector
from assessment import CombinedAssessment, MLPrediction, assess
from evidence import (
    EvidenceCollection,
    collect_browser_evidence,
    collection_from_error,
    sanitize_text,
    sanitize_url,
)
from explain import UserSecurityReport, build_user_report, ml_risk_band_label
from features import URL_FEATURES, canonicalize_ipv4, extract_url_features
from feedback import get_feedback_summary
from scan_store import (
    DEFAULT_MAX_PERSISTENT_SCANS,
    DEFAULT_SCAN_HISTORY_DB,
    ScanHistoryStore,
)
from ui_insights import (
    FEATURE_DISPLAY_CATALOG,
    build_domain_summary,
    build_inspection_coverage,
    build_network_footprint,
    build_redirect_timeline,
    build_scan_indicator_pills,
    build_scan_stages,
    build_score_breakdown,
    build_signal_rows,
    extract_iocs,
    format_report_json,
    format_report_markdown,
)

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent

SCAN_STATE_SUBMITTED = "SUBMITTED"
SCAN_STATE_VALIDATION = "VALIDATION"
SCAN_STATE_ANALYSIS = "ANALYSIS"
SCAN_STATE_BROWSER_INSPECTION = "BROWSER_INSPECTION"
SCAN_STATE_REPORT_GENERATION = "REPORT_GENERATION"
SCAN_STATE_COMPLETED = "COMPLETED"
SCAN_STATE_PARTIAL = "PARTIAL"
SCAN_STATE_FAILED = "FAILED"
SCAN_STATE_CANCELLED = "CANCELLED"

TERMINAL_SCAN_STATES = frozenset({
    SCAN_STATE_COMPLETED,
    SCAN_STATE_PARTIAL,
    SCAN_STATE_FAILED,
    SCAN_STATE_CANCELLED,
})

MAX_HISTORY_JOBS = 100
DEFAULT_JOB_TTL_SECONDS = 3600.0
DEFAULT_SCAN_FRESHNESS_SECONDS = 1800.0
DEFAULT_IDEMPOTENCY_WINDOW_SECONDS = 15.0
DEFAULT_BROWSER_CONCURRENCY = 2
DEFAULT_EXECUTOR_WORKERS = 4
DEFAULT_FINGERPRINT_KEY_FILE = BASE_DIR / "data" / ".fingerprint.key"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(value: datetime | None = None) -> str:
    dt = value or _utc_now()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_iso_utc_epoch(value: str | None) -> float | None:
    if not value:
        return None
    try:
        raw = str(value).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def verify_artifact_integrity(artifacts_dir: Path | None = None) -> tuple[Path, Path]:
    """Verify cryptographic SHA-256 integrity of model artifacts against manifest.json.

    Returns (model_path, metadata_path) on success.
    Raises FileNotFoundError if artifacts or manifest are missing.
    Raises ValueError if hashes do not match manifest expectations or if manifest is invalid.
    """
    directory = artifacts_dir or (BASE_DIR / "artifacts")
    manifest_path = directory / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(
            f"Artifact manifest missing at {manifest_path}. Re-train or run generate_manifest.py."
        )

    with manifest_path.open("r", encoding="utf-8") as handle:
        try:
            manifest = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed manifest JSON at {manifest_path}: {exc}") from exc

    if not isinstance(manifest, dict):
        raise ValueError("Artifact manifest must be a valid JSON dictionary.")

    expected_model_hash = manifest.get("model_hash")
    expected_metadata_hash = manifest.get("metadata_hash")
    if not expected_model_hash or not expected_metadata_hash:
        raise ValueError("Artifact manifest is missing required hash entries.")

    model_name = manifest.get("model_file", "model.joblib")
    if not model_name or Path(model_name).name != model_name or "\\" in model_name or "/" in model_name:
        raise ValueError(f"Invalid or unsafe artifact filename in manifest: {model_name!r}")
    model_path = directory / model_name
    if not model_path.resolve().is_relative_to(directory.resolve()):
        raise ValueError(f"Artifact path traversal detected in manifest: {model_name!r}")
    if not model_path.exists():
        raise FileNotFoundError(f"Model artifact missing at {model_path}.")

    actual_model_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if actual_model_hash != expected_model_hash:
        raise ValueError(
            f"Model artifact integrity verification failed for {model_path.name}. "
            f"Expected SHA-256 {expected_model_hash}, computed {actual_model_hash}."
        )

    metadata_name = manifest.get("metadata_file", "metadata.joblib")
    if not metadata_name or Path(metadata_name).name != metadata_name or "\\" in metadata_name or "/" in metadata_name:
        raise ValueError(f"Invalid or unsafe artifact filename in manifest: {metadata_name!r}")
    metadata_path = directory / metadata_name
    if not metadata_path.resolve().is_relative_to(directory.resolve()):
        raise ValueError(f"Artifact path traversal detected in manifest: {metadata_name!r}")
    if not metadata_path.exists():
        raise FileNotFoundError(f"Metadata artifact missing at {metadata_path}.")

    actual_metadata_hash = hashlib.sha256(metadata_path.read_bytes()).hexdigest()
    if actual_metadata_hash != expected_metadata_hash:
        raise ValueError(
            f"Metadata artifact integrity verification failed for {metadata_path.name}. "
            f"Expected SHA-256 {expected_metadata_hash}, computed {actual_metadata_hash}."
        )

    calibrator_name = manifest.get("calibrator_file")
    if calibrator_name:
        if Path(calibrator_name).name != calibrator_name or "\\" in calibrator_name or "/" in calibrator_name:
            raise ValueError(f"Invalid or unsafe calibrator filename in manifest: {calibrator_name!r}")
        calibrator_path = directory / calibrator_name
        if not calibrator_path.resolve().is_relative_to(directory.resolve()):
            raise ValueError(f"Artifact path traversal detected in manifest: {calibrator_name!r}")
        if not calibrator_path.exists():
            raise FileNotFoundError(f"Calibrator artifact missing at {calibrator_path}.")
        expected_calib_hash = manifest.get("calibrator_hash")
        if not expected_calib_hash:
            raise ValueError("Artifact manifest lists calibrator_file but is missing calibrator_hash.")
        actual_calib_hash = hashlib.sha256(calibrator_path.read_bytes()).hexdigest()
        if actual_calib_hash != expected_calib_hash:
            raise ValueError(
                f"Calibrator artifact integrity verification failed for {calibrator_path.name}. "
                f"Expected SHA-256 {expected_calib_hash}, computed {actual_calib_hash}."
            )

    return model_path, metadata_path


def load_calibrator(artifacts_dir: Path | None = None):
    directory = artifacts_dir or (BASE_DIR / "artifacts")
    calibrator_file = directory / "calibrator.joblib"
    if calibrator_file.exists():
        try:
            return joblib.load(calibrator_file)
        except Exception:
            return None
    return None


@dataclass(frozen=True)
class ModelBundle:
    model: Any
    metadata: dict[str, Any]
    calibrator: Any | None
    integrity_verified: bool = True
    manifest_digest: str = ""


def _read_manifest_digest(artifacts_dir: Path) -> str:
    manifest_path = artifacts_dir / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        model_hash = str(manifest.get("model_hash") or "")
        return model_hash[:12]
    except Exception:
        return ""


def load_model_bundle(artifacts_dir: Path | None = None) -> ModelBundle:
    """Verify SHA-256 manifest hashes and load ML model, metadata, and optional calibrator."""
    directory = artifacts_dir or (BASE_DIR / "artifacts")
    model_file = directory / "model.joblib"
    metadata_file = directory / "metadata.joblib"
    if not model_file.exists() or not metadata_file.exists():
        raise FileNotFoundError("Model files are missing. Run `python train.py` first.")
    model_path, metadata_path = verify_artifact_integrity(directory)
    model = joblib.load(model_path)
    metadata = joblib.load(metadata_path)
    calibrator = load_calibrator(directory)
    return ModelBundle(
        model=model,
        metadata=metadata,
        calibrator=calibrator,
        integrity_verified=True,
        manifest_digest=_read_manifest_digest(directory),
    )


def collect_browser_inspection(url: str, allow_private: bool) -> EvidenceCollection:
    """Invoke disposable Obscura container while enforcing production SSRF policy."""
    try:
        timeout = float(os.environ.get("PHISHGUARD_OBSCURA_TIMEOUT", "45"))
    except ValueError:
        timeout = 45.0

    try:
        inspector = browser_inspector.DockerObscuraInspector(
            timeout=timeout,
            allow_private_network=allow_private,
            network=os.environ.get("PHISHGUARD_OBSCURA_NETWORK") or None,
        )
    except Exception as error:
        collection = collection_from_error(url, error)
        logger.warning(
            "Obscura adapter initialization failed: target=%s reason_code=%s detail=%s",
            sanitize_url(url),
            collection.reason_code,
            sanitize_text(collection.reason, limit=240),
        )
        return collection

    collection = collect_browser_evidence(url, inspector)
    if not collection.collected and collection.status != "not_requested":
        logger.warning(
            "Obscura inspection ended without DOM collection: target=%s status=%s reason_code=%s detail=%s",
            sanitize_url(url),
            collection.status,
            collection.reason_code,
            sanitize_text(collection.reason, limit=240),
        )
    return collection


def get_worker_readiness_snapshot() -> dict[str, Any]:
    """Return non-sensitive worker readiness diagnostics (strips host paths)."""
    docker_override = (os.environ.get("PHISHGUARD_OBSCURA_DOCKER") or "").strip()
    image_override = (os.environ.get("PHISHGUARD_OBSCURA_IMAGE") or "").strip()
    readiness = browser_inspector.check_worker_readiness(
        docker_bin=docker_override or None,
        image=image_override or None,
    )
    return {
        "ready": bool(readiness.ready),
        "status": readiness.status,
        "process_integrity": readiness.process_integrity,
        "docker_available": bool(readiness.docker_available),
        "daemon_reachable": bool(readiness.daemon_reachable),
        "image_present": bool(readiness.image_present),
        "summary": readiness.summary,
        "remediation": readiness.remediation,
    }


def score_url_ml(
    url: str,
    model: Any,
    metadata: dict[str, Any],
    calibrator: Any | None,
) -> tuple[dict[str, Any], int, float, float, MLPrediction]:
    """Validate URL, extract 19 lexical features, and run calibrated ML classification."""
    feature_dict = extract_url_features(url)
    feature_names = metadata.get("feature_names") or URL_FEATURES
    feature_row = pd.DataFrame(
        [[feature_dict.get(name, 0) for name in feature_names]],
        columns=feature_names,
    )

    probabilities = model.predict_proba(feature_row)[0]
    classes = list(model.classes_)
    raw_probability = float(probabilities[classes.index(1)])
    cal_method = metadata.get("calibration", {}).get("method")

    if calibrator is not None:
        calibrated_probabilities = calibrator.predict_proba([[raw_probability]])[0]
        phishing_probability = float(calibrated_probabilities[1])
        prediction = 1 if phishing_probability >= 0.50 else 0
        score_type = "calibrated_probability"
        active_cal_method = cal_method or "platt_sigmoid"
    else:
        phishing_probability = raw_probability
        prediction = int(model.predict(feature_row)[0])
        score_type = "uncalibrated_model_score"
        active_cal_method = None

    ml_prediction = MLPrediction.from_model_output(
        label=prediction,
        phishing_probability=phishing_probability,
        model=metadata.get("training", {}).get("model_saved", "Ensemble RF+HGB"),
        raw_probability=raw_probability,
        score_type=score_type,
        calibration_method=active_cal_method,
    )
    return feature_dict, prediction, raw_probability, phishing_probability, ml_prediction


def sanitize_model_metadata_public(metadata: dict[str, Any]) -> dict[str, Any]:
    """Return benchmark, calibration, and feature importance data without host file paths."""
    dataset = dict(metadata.get("dataset") or {})
    dataset.pop("path", None)
    if isinstance(dataset.get("secondary"), dict):
        sec = dict(dataset["secondary"])
        sec.pop("path", None)
        dataset["secondary"] = sec

    calibration = dict(metadata.get("calibration") or {})
    training = dict(metadata.get("training") or {})
    training.pop("output_dir", None)
    feat_imp = metadata.get("feature_importances") or {}
    sorted_importances = (
        sorted(
            ({"feature": str(k), "importance": float(v)} for k, v in feat_imp.items()),
            key=lambda x: abs(x["importance"]),
            reverse=True,
        )
        if isinstance(feat_imp, dict)
        else []
    )

    return {
        "metrics": list(metadata.get("metrics") or []),
        "calibration": {
            "method": calibration.get("method"),
            "calibration_domains": calibration.get("calibration_domains"),
            "calibration_rows": calibration.get("calibration_rows"),
            "uncalibrated_brier": calibration.get("uncalibrated_brier"),
            "calibrated_brier": calibration.get("calibrated_brier"),
            "uncalibrated_log_loss": calibration.get("uncalibrated_log_loss"),
            "calibrated_log_loss": calibration.get("calibrated_log_loss"),
            "uncalibrated_ece": calibration.get("uncalibrated_ece"),
            "calibrated_ece": calibration.get("calibrated_ece"),
            "bins_platt": list(calibration.get("bins_platt") or []),
            "bins_uncalibrated": list(calibration.get("bins_uncalibrated") or []),
        },
        "feature_importances": sorted_importances,
        "dataset": {
            "name": dataset.get("name"),
            "source": dataset.get("source"),
            "sha256": dataset.get("sha256"),
            "rows_used": dataset.get("rows_used"),
            "label_counts": dataset.get("label_counts"),
        },
        "training": {
            "model_saved": training.get("model_saved"),
            "calibrator_saved": training.get("calibrator_saved"),
            "run_at_utc": training.get("run_at_utc"),
            "model_version": training.get("model_version") or training.get("run_at_utc"),
            "split_strategy": training.get("split_strategy") or training.get("splitter"),
            "rows_train": training.get("rows_train"),
            "rows_calib": training.get("rows_calib"),
            "rows_test": training.get("rows_test"),
            "domains_train": training.get("domains_train"),
            "domains_calib": training.get("domains_calib"),
            "domains_test": training.get("domains_test"),
            "domain_overlap": training.get("domain_overlap"),
        },
    }


def build_api_scan_payloads(
    *,
    scan_id: str,
    scan_status: str,
    created_at: str,
    completed_at: str,
    url: str,
    use_browser: bool,
    feature_dict: dict[str, Any],
    prediction: int,
    raw_probability: float,
    phishing_probability: float,
    ml_prediction: MLPrediction,
    browser_collection: EvidenceCollection,
    assessment: CombinedAssessment,
    metadata: dict[str, Any],
    model_version: str = "",
    url_fingerprint: str = "",
    is_rescan: bool = False,
    previous_scan_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build structured JSON report & advanced insights payloads backed strictly by real outputs."""
    report: UserSecurityReport = build_user_report(
        url, feature_dict, ml_prediction, browser_collection, assessment
    )
    domain_summary = build_domain_summary(url, feature_dict, browser_collection)
    coverage_checks = build_inspection_coverage(
        feature_dict, ml_prediction, browser_collection, assessment
    )
    indicator_pills = build_scan_indicator_pills(
        feature_dict, ml_prediction, browser_collection, assessment
    )
    network_footprint = build_network_footprint(url, feature_dict, browser_collection)
    signal_rows = build_signal_rows(
        feature_dict, ml_prediction, browser_collection, assessment
    )
    score_breakdown = build_score_breakdown(
        feature_dict, ml_prediction, metadata, browser_collection, assessment
    )
    redirect_timeline = build_redirect_timeline(url, browser_collection)
    iocs = extract_iocs(url, browser_collection)
    stages = build_scan_stages(
        url=url,
        feature_dict=feature_dict,
        ml_prediction=ml_prediction,
        browser=browser_collection,
        assessment=assessment,
    )

    md_export = format_report_markdown(
        url=url,
        report=report,
        assessment=assessment,
        domain_summary=domain_summary,
        network_footprint=network_footprint,
        iocs=iocs,
    )
    json_export = format_report_json(
        url=url,
        report=report,
        ml_prediction=ml_prediction,
        assessment=assessment,
        browser=browser_collection,
        domain_summary=domain_summary,
        network_footprint=network_footprint,
        iocs=iocs,
    )

    non_safety_note = (
        "Not assessed: live browser inspection was not requested. "
        "Absence of static URL alerts does not mean the page is safe."
        if browser_collection.status == "not_requested"
        else "Coverage boundary: isolated DOM analysis is non-exhaustive; "
        "absence of configured findings does not mean the page is safe."
    )

    if browser_collection.collected:
        preview_obj = {
            "available": False,
            "reason": (
                "Visual screenshot preview is unavailable in isolated DOM-eval mode. "
                "Obscura extracts structured DOM telemetry via JSON over stdout without writing PNG files inside the read-only container."
            ),
        }
    elif browser_collection.status == "not_requested":
        preview_obj = {
            "available": False,
            "reason": "Site preview not captured because Deep Browser Inspection was disabled for this scan.",
        }
    else:
        preview_obj = {
            "available": False,
            "reason": f"Site preview unavailable ({browser_collection.reason_code}): {browser_collection.reason}",
        }

    resolved_model_version = (
        model_version
        or str((metadata.get("training") or {}).get("model_version") or (metadata.get("training") or {}).get("run_at_utc") or ml_prediction.model)
    )

    report_payload = {
        "scan_id": scan_id,
        "status": scan_status,
        "partial": scan_status == SCAN_STATE_PARTIAL,
        "scan_mode": "deep_inspection" if use_browser else "standard",
        "url_fingerprint": url_fingerprint,
        "is_rescan": is_rescan,
        "previous_scan_id": previous_scan_id,
        "created_at": created_at,
        "completed_at": completed_at,
        "target": domain_summary,
        "coverage_checks": coverage_checks,
        "verdict": {
            "title": report.verdict_title,
            "badge": report.verdict_badge,
            "tone": report.verdict_tone,
            "assessment_level": report.assessment_level,
            "confidence": report.confidence_level,
            "confidence_explanation": report.confidence_explanation,
            "confidence_basis": assessment.confidence_basis,
            "headline": assessment.headline,
            "what_this_means": report.what_this_means,
            "engine_state": report.engine_state,
            "non_safety_note": non_safety_note,
        },
        "indicators": indicator_pills,
        "ml": {
            "model": ml_prediction.model,
            "model_version": resolved_model_version,
            "label": prediction,
            "label_name": ml_prediction.label_name,
            "phishing_probability": round(phishing_probability, 6),
            "phishing_probability_pct": round(phishing_probability * 100.0, 2),
            "raw_probability": round(raw_probability, 6),
            "raw_probability_pct": round(raw_probability * 100.0, 2),
            "score_type": ml_prediction.score_type,
            "calibration_method": ml_prediction.calibration_method,
            "risk_band": report.ml_risk_band,
            "prediction_summary": report.prediction_summary,
            "calibration_note": report.ml_calibration_note,
        },
        "browser": {
            "requested": use_browser,
            "collected": browser_collection.collected,
            "status": browser_collection.status,
            "status_label": report.browser_status_label,
            "reason_code": browser_collection.reason_code,
            "reason": browser_collection.reason,
            "image": browser_collection.image,
            "page_title": browser_collection.page_title,
            "page_excerpt": browser_collection.page_excerpt,
            "observation_summary": report.observation_summary,
            "summary_metrics": report.browser_summary_metrics,
            "findings": [f.to_dict() for f in browser_collection.findings],
            "form_actions": [fa.to_dict() for fa in browser_collection.form_actions],
            "coverage": [c.to_dict() for c in browser_collection.coverage],
            "truncation": [t.to_dict() for t in browser_collection.truncation],
            "limitations": list(browser_collection.limitations),
        },
        "narrative": {
            "prediction_summary": report.prediction_summary,
            "observation_summary": report.observation_summary,
            "inference_summary": report.inference_summary,
            "why_points": list(report.why_points),
            "probability_vs_certainty_note": report.probability_vs_certainty_note,
            "limitations": list(report.limitations),
            "recommended_actions": list(report.recommended_actions),
        },
        "preview": preview_obj,
        "footprint": network_footprint,
        "stages": stages,
        "feedback_summary": get_feedback_summary(
            storage_path=Path(os.environ["PHISHGUARD_FEEDBACK_FILE"])
            if os.environ.get("PHISHGUARD_FEEDBACK_FILE")
            else None,
            curated_manifest_path=Path(os.environ["PHISHGUARD_CURATED_MANIFEST"])
            if os.environ.get("PHISHGUARD_CURATED_MANIFEST")
            else None,
        ),
        "exports": {
            "markdown": md_export,
            "json_text": json_export,
        },
    }

    insights_payload = {
        "scan_id": scan_id,
        "status": scan_status,
        "signals": signal_rows,
        "plain_indicators": [
            {
                "source": item.source,
                "label": item.label,
                "status": item.status,
                "detail": item.detail,
            }
            for item in report.indicators
        ],
        "score_breakdown": score_breakdown,
        "feature_measurements": [
            {
                "key": item["key"],
                "label": item["label"],
                "value": feature_dict.get(item["key"], 0),
                "description": item["description"],
                "severity": item["severity"],
            }
            for item in FEATURE_DISPLAY_CATALOG
        ],
        "redirect_timeline": redirect_timeline,
        "iocs": iocs,
    }
    return report_payload, insights_payload


def _stage_entry(name: str, label: str, status: str, detail: str = "", timestamp: str | None = None) -> dict[str, Any]:
    return {
        "key": name,
        "label": label,
        "status": status,
        "detail": detail,
        "updated_at": timestamp or _iso_utc(),
    }


@dataclass
class ScanJob:
    scan_id: str
    raw_url: str
    sanitized_url: str
    use_browser: bool
    status: str
    current_stage: str
    stages: list[dict[str, Any]]
    created_at: str
    updated_at: str
    completed_at: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    report: dict[str, Any] | None = None
    insights: dict[str, Any] | None = None
    cancel_requested: bool = False
    canonical_sanitized_url: str = ""
    url_fingerprint: str = ""
    fingerprint_key_id: str = ""
    is_rescan: bool = False
    previous_scan_id: str | None = None
    created_epoch: float = 0.0
    _idempotency_key: str = ""
    _created_mono: float = 0.0

    def to_status_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "url": self.sanitized_url,
            "canonical_url": self.canonical_sanitized_url or self.sanitized_url,
            "url_fingerprint": self.url_fingerprint,
            "use_browser": self.use_browser,
            "scan_mode": "deep_inspection" if self.use_browser else "standard",
            "status": self.status,
            "is_terminal": self.status in TERMINAL_SCAN_STATES,
            "partial": self.status == SCAN_STATE_PARTIAL,
            "is_rescan": self.is_rescan,
            "previous_scan_id": self.previous_scan_id,
            "current_stage": self.current_stage,
            "stages": [dict(s) for s in self.stages],
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "completed_at": self.completed_at,
            "error": (
                {"code": self.error_code or "scan_error", "message": self.error_message}
                if self.error_message
                else None
            ),
        }

    def to_history_item(
        self,
        *,
        now_mono: float | None = None,
        now_epoch: float | None = None,
        freshness_window_seconds: float = DEFAULT_SCAN_FRESHNESS_SECONDS,
    ) -> dict[str, Any]:
        verdict = (self.report or {}).get("verdict") or {}
        ml = (self.report or {}).get("ml") or {}
        browser = (self.report or {}).get("browser") or {}
        target = (self.report or {}).get("target") or {}
        effective_epoch = time.time() if now_epoch is None else now_epoch
        if self._created_mono > 0 and now_mono is not None:
            age_seconds: float | None = max(0.0, round(now_mono - self._created_mono, 1))
        else:
            ref_epoch = self.created_epoch if self.created_epoch > 0 else (_parse_iso_utc_epoch(self.created_at) or 0.0)
            age_seconds = max(0.0, round(effective_epoch - ref_epoch, 1)) if ref_epoch > 0 else None
        is_stale = bool(age_seconds is not None and age_seconds > freshness_window_seconds)
        return {
            "scan_id": self.scan_id,
            "url": self.sanitized_url,
            "canonical_url": self.canonical_sanitized_url or self.sanitized_url,
            "url_fingerprint": self.url_fingerprint,
            "registrable_domain": target.get("registrable_domain", ""),
            "use_browser": self.use_browser,
            "scan_mode": "deep_inspection" if self.use_browser else "standard",
            "status": self.status,
            "partial": self.status == SCAN_STATE_PARTIAL,
            "is_rescan": self.is_rescan,
            "previous_scan_id": self.previous_scan_id,
            "verdict_title": verdict.get("title", self.status),
            "verdict_badge": verdict.get("badge", self.status),
            "verdict_tone": verdict.get("tone", "incomplete"),
            "assessment_level": verdict.get("assessment_level", ""),
            "ml_probability_pct": ml.get("phishing_probability_pct"),
            "risk_band": ml.get("risk_band", ""),
            "browser_status": browser.get("status", "not_requested" if not self.use_browser else "unknown"),
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "age_seconds": age_seconds,
            "is_stale": is_stale,
        }

    def to_store_record(self) -> dict[str, Any]:
        """Serialize strictly redacted fields for persistent SQLite storage (never includes raw_url)."""
        return {
            "scan_id": self.scan_id,
            "url": self.sanitized_url,
            "canonical_url": self.canonical_sanitized_url or self.sanitized_url,
            "url_fingerprint": self.url_fingerprint,
            "fingerprint_key_id": self.fingerprint_key_id,
            "use_browser": self.use_browser,
            "status": self.status,
            "partial": self.status == SCAN_STATE_PARTIAL,
            "is_rescan": self.is_rescan,
            "previous_scan_id": self.previous_scan_id,
            "current_stage": self.current_stage,
            "stages": [dict(s) for s in self.stages],
            "error_code": self.error_code,
            "error_message": self.error_message,
            "report": self.report,
            "insights": self.insights,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "completed_at": self.completed_at,
            "created_epoch": self.created_epoch or (_parse_iso_utc_epoch(self.created_at) or time.time()),
        }

    @classmethod
    def from_store_record(cls, rec: dict[str, Any]) -> "ScanJob":
        """Reconstruct a ScanJob from a persisted SQLite record using only sanitized URL data."""
        sanitized = str(rec.get("url") or "")
        return cls(
            scan_id=str(rec["scan_id"]),
            raw_url=sanitized,
            sanitized_url=sanitized,
            use_browser=bool(rec.get("use_browser")),
            status=str(rec.get("status") or SCAN_STATE_FAILED),
            current_stage=str(rec.get("current_stage") or "report_generation"),
            stages=list(rec.get("stages") or []),
            created_at=str(rec.get("created_at") or ""),
            updated_at=str(rec.get("updated_at") or ""),
            completed_at=rec.get("completed_at"),
            error_code=rec.get("error_code"),
            error_message=rec.get("error_message"),
            report=rec.get("report"),
            insights=rec.get("insights"),
            cancel_requested=False,
            canonical_sanitized_url=str(rec.get("canonical_url") or sanitized),
            url_fingerprint=str(rec.get("url_fingerprint") or ""),
            fingerprint_key_id=str(rec.get("fingerprint_key_id") or ""),
            is_rescan=bool(rec.get("is_rescan")),
            previous_scan_id=rec.get("previous_scan_id"),
            created_epoch=float(rec.get("created_epoch") or (_parse_iso_utc_epoch(rec.get("created_at")) or 0.0)),
            _created_mono=0.0,
        )


def canonicalize_url_for_lookup(raw_url: str) -> str:
    """Return canonical HTTP/HTTPS URL key for duplicate detection while preserving query params.

    - Lowercases scheme and hostname (strips trailing dots, canonicalizes obfuscated IPv4)
    - Drops default ports (:80 for http, :443 for https) while retaining custom ports
    - Normalizes empty path to '/' while preserving path specificity
    - Preserves query parameters intact (distinct queries remain distinct URLs)
    - Strips client-only #fragment and userinfo before storage/keying
    """
    normalized = normalize_http_target_url(raw_url)
    parsed = urlsplit(normalized)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    canonical_ip = canonicalize_ipv4(host)
    if canonical_ip is not None:
        host = canonical_ip
    host_netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a URL with a valid TCP port number.") from exc

    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host_netloc}:{port}"
    else:
        netloc = host_netloc

    path = parsed.path if parsed.path else "/"
    query_part = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query_part}"


def compute_url_fingerprint(canonical_url: str, key: bytes) -> str:
    """Compute keyed HMAC-SHA256 digest of a canonical URL to avoid exposing low-entropy targets."""
    return hmac.new(key, canonical_url.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class FingerprintKeyBundle:
    active_key: bytes
    previous_keys: tuple[bytes, ...]
    key_id: str
    mode: str
    configured: bool


def _is_external_or_production_env() -> bool:
    allow_ext = (os.environ.get("PHISHGUARD_API_ALLOW_EXTERNAL") or "").strip().lower() in {"1", "true", "yes", "on"}
    env_name = (os.environ.get("PHISHGUARD_ENV") or "").strip().lower()
    return allow_ext or env_name in {"production", "prod"}


def _derive_key_id(key_bytes: bytes) -> str:
    return hashlib.sha256(key_bytes + b":pgx-key-id").hexdigest()[:12]


def _parse_previous_keys(raw: str | None) -> list[bytes]:
    out: list[bytes] = []
    if not raw:
        return out
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned:
            out.append(hashlib.sha256(cleaned.encode("utf-8")).digest())
    return out


def resolve_history_db_path(explicit: Path | str | None = None) -> Path | str:
    if explicit is not None:
        return ":memory:" if str(explicit).strip() == ":memory:" else Path(explicit)
    env_db = (os.environ.get("PHISHGUARD_HISTORY_DB") or "").strip()
    if env_db:
        return ":memory:" if env_db == ":memory:" else Path(env_db)
    return DEFAULT_SCAN_HISTORY_DB


def resolve_fingerprint_keys(
    *,
    explicit_key: bytes | None = None,
    key_file: Path | None = None,
    previous_keys: list[bytes] | None = None,
    require_persistent_key: bool | None = None,
) -> FingerprintKeyBundle:
    """Resolve active and retired URL HMAC keys without leaking secret values or breaking restarts."""
    strict = _is_external_or_production_env() if require_persistent_key is None else require_persistent_key
    prev_candidates: list[bytes] = list(previous_keys or [])
    prev_candidates.extend(_parse_previous_keys(os.environ.get("PHISHGUARD_PREVIOUS_FINGERPRINT_KEYS")))

    if explicit_key:
        active = explicit_key
        mode = "explicit"
        configured = True
    else:
        env_key = (os.environ.get("PHISHGUARD_FINGERPRINT_KEY") or "").strip()
        if env_key:
            if strict and len(env_key) < 16:
                raise ValueError(
                    "PHISHGUARD_FINGERPRINT_KEY must be at least 16 characters when PHISHGUARD_API_ALLOW_EXTERNAL=1 or PHISHGUARD_ENV=production."
                )
            active = hashlib.sha256(env_key.encode("utf-8")).digest()
            mode = "env"
            configured = True
        elif strict:
            raise RuntimeError(
                "PHISHGUARD_FINGERPRINT_KEY must be configured (minimum 16 characters) when PHISHGUARD_API_ALLOW_EXTERNAL=1 or PHISHGUARD_ENV=production."
            )
        elif key_file is not None:
            secret_text = ""
            if key_file.is_file():
                try:
                    secret_text = key_file.read_text(encoding="utf-8").strip()
                except OSError:
                    secret_text = ""
            if not secret_text:
                secret_text = secrets.token_urlsafe(32)
                key_file.parent.mkdir(parents=True, exist_ok=True)
                key_file.write_text(secret_text + "\n", encoding="utf-8")
                try:
                    os.chmod(key_file, 0o600)
                except OSError:
                    pass
            active = hashlib.sha256(secret_text.encode("utf-8")).digest()
            mode = "local_key_file"
            configured = True
        else:
            active = secrets.token_bytes(32)
            mode = "ephemeral"
            configured = False

    dedup_prev: list[bytes] = []
    seen = {active}
    for candidate in prev_candidates:
        if candidate not in seen:
            seen.add(candidate)
            dedup_prev.append(candidate)

    return FingerprintKeyBundle(
        active_key=active,
        previous_keys=tuple(dedup_prev),
        key_id=_derive_key_id(active),
        mode=mode,
        configured=configured,
    )


def _resolve_fingerprint_key(explicit_key: bytes | None = None) -> bytes:
    return resolve_fingerprint_keys(explicit_key=explicit_key).active_key


_DISALLOWED_NON_AUTHORITY_SCHEMES = (
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "mailto:",
    "tel:",
    "blob:",
    "about:",
)


def normalize_http_target_url(raw_url: str) -> str:
    """Validate HTTP/HTTPS scheme cleanly and prepend https:// for schemeless hostnames."""
    clean = (raw_url or "").strip()
    if not clean or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise ValueError("Enter a URL without spaces or control characters.")

    lowered = clean.lower()
    if any(lowered.startswith(prefix) for prefix in _DISALLOWED_NON_AUTHORITY_SCHEMES):
        raise ValueError("Only http:// and https:// URLs are supported.")

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", clean)
    if scheme_match:
        if scheme_match.group(1).lower() not in {"http", "https"}:
            raise ValueError("Only http:// and https:// URLs are supported.")
        normalized = clean
    else:
        normalized = f"https://{clean}"

    parsed = urlsplit(normalized)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a valid http:// or https:// URL.")
    return normalized


class ScanManager:
    """Thread-safe async scan lifecycle orchestrator with concurrency and retention limits."""

    def __init__(
        self,
        bundle: ModelBundle,
        *,
        browser_collector: Callable[[str, bool], EvidenceCollection] | None = None,
        max_jobs: int = MAX_HISTORY_JOBS,
        job_ttl_seconds: float = DEFAULT_JOB_TTL_SECONDS,
        freshness_window_seconds: float | None = None,
        idempotency_window_seconds: float = DEFAULT_IDEMPOTENCY_WINDOW_SECONDS,
        fingerprint_key: bytes | None = None,
        fingerprint_key_file: Path | None = None,
        previous_fingerprint_keys: list[bytes] | None = None,
        history_db_path: Path | str | None = None,
        max_persistent_scans: int = DEFAULT_MAX_PERSISTENT_SCANS,
        max_concurrent_browser_scans: int = DEFAULT_BROWSER_CONCURRENCY,
        executor_workers: int = DEFAULT_EXECUTOR_WORKERS,
    ) -> None:
        self.bundle = bundle
        self._browser_collector = browser_collector or collect_browser_inspection
        self._max_jobs = max(5, int(max_jobs))
        self._job_ttl_seconds = max(60.0, float(job_ttl_seconds))
        if freshness_window_seconds is None:
            try:
                freshness_window_seconds = float(
                    os.environ.get("PHISHGUARD_SCAN_FRESHNESS_SECONDS", str(DEFAULT_SCAN_FRESHNESS_SECONDS))
                )
            except ValueError:
                freshness_window_seconds = DEFAULT_SCAN_FRESHNESS_SECONDS
        self._freshness_window_seconds = max(5.0, float(freshness_window_seconds))
        self._idempotency_window_seconds = max(1.0, float(idempotency_window_seconds))

        resolved_db = resolve_history_db_path(history_db_path)
        is_file_db = str(resolved_db) != ":memory:"
        if fingerprint_key_file is not None:
            resolved_key_file: Path | None = fingerprint_key_file
        elif is_file_db:
            resolved_key_file = (
                DEFAULT_FINGERPRINT_KEY_FILE
                if Path(resolved_db) == DEFAULT_SCAN_HISTORY_DB
                else Path(resolved_db).parent / ".fingerprint.key"
            )
        else:
            resolved_key_file = None

        self._key_bundle = resolve_fingerprint_keys(
            explicit_key=fingerprint_key,
            key_file=resolved_key_file,
            previous_keys=previous_fingerprint_keys,
        )
        self._fingerprint_key = self._key_bundle.active_key
        self._previous_fingerprint_keys = self._key_bundle.previous_keys

        self._store: ScanHistoryStore | None = None
        self._storage_mode = "memory_fallback"
        try:
            self._store = ScanHistoryStore(db_path=resolved_db, max_rows=max_persistent_scans)
            if self._store.is_persistent_file:
                interrupted = self._store.mark_interrupted_scans_failed()
                if interrupted:
                    logger.warning("Marked %d interrupted scan(s) from prior run as FAILED.", interrupted)
                self._storage_mode = "sqlite"
            else:
                self._storage_mode = "memory"
        except Exception as exc:
            logger.error(
                "Failed to initialize SQLite scan store (%s); continuing in-memory.",
                exc.__class__.__name__,
            )
            self._store = None
            self._storage_mode = "memory_fallback"

        self._browser_semaphore = threading.Semaphore(max(1, int(max_concurrent_browser_scans)))
        self._executor = ThreadPoolExecutor(max_workers=max(1, int(executor_workers)), thread_name_prefix="pgx-scan")
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}
        self._job_order: list[str] = []

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
        if self._store is not None:
            try:
                self._store.close()
            except Exception:
                pass

    def _all_fingerprints(self, canonical_raw: str) -> list[str]:
        fps = [compute_url_fingerprint(canonical_raw, self._fingerprint_key)]
        for prev_key in self._previous_fingerprint_keys:
            fp = compute_url_fingerprint(canonical_raw, prev_key)
            if fp not in fps:
                fps.append(fp)
        return fps

    def _persist_snapshot(self, snapshot: dict[str, Any] | None) -> None:
        if self._store is None or snapshot is None:
            return
        try:
            self._store.save_scan(snapshot)
        except Exception as exc:
            logger.warning(
                "Failed to persist scan_id=%s (%s).",
                snapshot.get("scan_id", ""),
                exc.__class__.__name__,
            )

    def storage_status(self) -> dict[str, Any]:
        total = 0
        if self._store is not None:
            try:
                total = self._store.count_scans()
            except Exception:
                total = len(self._jobs)
        else:
            total = len(self._jobs)
        return {
            "mode": self._storage_mode,
            "persistent": self._storage_mode == "sqlite",
            "total_scans": total,
        }

    def fingerprint_status(self) -> dict[str, Any]:
        return {
            "configured": self._key_bundle.configured,
            "mode": self._key_bundle.mode,
            "key_id": self._key_bundle.key_id,
            "rotation_keys_loaded": len(self._key_bundle.previous_keys),
        }

    def _evict_expired_locked(self, now_mono: float) -> None:
        while len(self._job_order) >= self._max_jobs:
            oldest_id = self._job_order.pop(0)
            self._jobs.pop(oldest_id, None)
        expired_ids = [
            jid
            for jid in self._job_order
            if jid in self._jobs
            and self._jobs[jid].status in TERMINAL_SCAN_STATES
            and (now_mono - self._jobs[jid]._created_mono) > self._job_ttl_seconds
        ]
        for jid in expired_ids:
            self._jobs.pop(jid, None)
            if jid in self._job_order:
                self._job_order.remove(jid)

    def _update_stage(
        self,
        job: ScanJob,
        *,
        state: str,
        current_stage: str,
        stage_key: str,
        stage_status: str,
        detail: str = "",
    ) -> None:
        ts = _iso_utc()
        with self._lock:
            if job.cancel_requested and state not in TERMINAL_SCAN_STATES:
                return
            job.status = state
            job.current_stage = current_stage
            job.updated_at = ts
            for entry in job.stages:
                if entry["key"] == stage_key:
                    entry["status"] = stage_status
                    entry["detail"] = detail
                    entry["updated_at"] = ts
                    break

    def _resolve_model_version(self) -> str:
        training = (self.bundle.metadata.get("training") or {}) if self.bundle else {}
        base = str(training.get("model_version") or training.get("run_at_utc") or training.get("model_saved") or "1.0")
        digest = getattr(self.bundle, "manifest_digest", "") or ""
        return f"{base} ({digest})" if digest and digest not in base else base

    def submit_scan(
        self,
        url: str,
        *,
        use_browser: bool = False,
        run_async: bool = True,
        force_rescan: bool = False,
        idempotency_key: str | None = None,
    ) -> ScanJob:
        """Validate target input synchronously, normalize canonical identity, coalesce accidental retries, and dispatch."""
        normalized_raw = normalize_http_target_url(url)
        # Synchronous syntax & length validation before spawning any background job
        extract_url_features(normalized_raw)
        canonical_raw = canonicalize_url_for_lookup(normalized_raw)
        canonical_sanitized = sanitize_url(canonical_raw) or sanitize_text(canonical_raw, limit=500)
        sanitized = sanitize_url(normalized_raw) or canonical_sanitized
        all_fps = self._all_fingerprints(canonical_raw)
        url_fp = all_fps[0]
        fp_set = set(all_fps)
        clean_idem = sanitize_text(idempotency_key or "", limit=64) if idempotency_key else ""

        now_mono = time.monotonic()
        now_epoch = time.time()
        now_iso = _iso_utc()
        mode_flag = bool(use_browser)

        db_prior_id: str | None = None
        if self._store is not None:
            try:
                for rec in self._store.find_by_fingerprints(all_fps, limit=10):
                    if rec.get("status") in TERMINAL_SCAN_STATES:
                        db_prior_id = str(rec["scan_id"])
                        break
            except Exception as exc:
                logger.warning("SQLite prior-scan lookup failed (%s).", exc.__class__.__name__)

        init_snapshot: dict[str, Any] | None = None
        with self._lock:
            self._evict_expired_locked(now_mono)
            prior_id: str | None = None
            for jid in reversed(self._job_order):
                existing = self._jobs.get(jid)
                if existing is None:
                    continue
                if existing.url_fingerprint in fp_set:
                    # 1. Always coalesce identical in-flight active scans of the same mode
                    if existing.status not in TERMINAL_SCAN_STATES and existing.use_browser == mode_flag:
                        return existing
                    # 2. Prevent accidental double-click/network-retry duplicates within short idempotency window
                    if (
                        not force_rescan
                        and clean_idem
                        and existing._idempotency_key == clean_idem
                        and existing.use_browser == mode_flag
                        and (now_mono - existing._created_mono) <= self._idempotency_window_seconds
                    ):
                        return existing
                    if prior_id is None and existing.status in TERMINAL_SCAN_STATES:
                        prior_id = existing.scan_id

            if prior_id is None:
                prior_id = db_prior_id

            scan_id = uuid.uuid4().hex
            stages = [
                _stage_entry("validation", "URL Validation & Normalization", "completed", "Input validated.", now_iso),
                _stage_entry("ml_analysis", "ML Classification & Lexical Signals", "pending", "", now_iso),
                _stage_entry(
                    "browser_inspection",
                    "Obscura Isolated Browser Inspection",
                    "pending" if use_browser else "skipped",
                    "" if use_browser else "Skipped — Deep Browser Inspection disabled.",
                    now_iso,
                ),
                _stage_entry("report_generation", "Report & Insights Synthesis", "pending", "", now_iso),
            ]
            job = ScanJob(
                scan_id=scan_id,
                raw_url=normalized_raw,
                sanitized_url=sanitized,
                use_browser=mode_flag,
                status=SCAN_STATE_SUBMITTED,
                current_stage="validation",
                stages=stages,
                created_at=now_iso,
                updated_at=now_iso,
                canonical_sanitized_url=canonical_sanitized,
                url_fingerprint=url_fp,
                fingerprint_key_id=self._key_bundle.key_id,
                is_rescan=bool(force_rescan or prior_id is not None),
                previous_scan_id=prior_id,
                created_epoch=now_epoch,
                _idempotency_key=clean_idem,
                _created_mono=now_mono,
            )
            self._jobs[scan_id] = job
            self._job_order.append(scan_id)
            init_snapshot = job.to_store_record()

        self._persist_snapshot(init_snapshot)

        if run_async:
            self._executor.submit(self._execute_job, job)
        else:
            self._execute_job(job)
        return job

    def _execute_job(self, job: ScanJob) -> None:
        try:
            cancel_snap: dict[str, Any] | None = None
            with self._lock:
                if job.cancel_requested:
                    cancel_snap = self._mark_cancelled_locked(job)
            if cancel_snap is not None:
                self._persist_snapshot(cancel_snap)
                return

            self._update_stage(
                job,
                state=SCAN_STATE_ANALYSIS,
                current_stage="ml_analysis",
                stage_key="ml_analysis",
                stage_status="in_progress",
                detail="Evaluating 19 lexical URL signals and ensemble classifier.",
            )

            feature_dict, prediction, raw_prob, cal_prob, ml_prediction = score_url_ml(
                job.raw_url,
                self.bundle.model,
                self.bundle.metadata,
                self.bundle.calibrator,
            )

            self._update_stage(
                job,
                state=SCAN_STATE_ANALYSIS,
                current_stage="ml_analysis",
                stage_key="ml_analysis",
                stage_status="completed",
                detail=f"Scored {cal_prob * 100:.1f}% phishing probability ({ml_risk_band_label(cal_prob)}).",
            )

            cancel_snap = None
            with self._lock:
                if job.cancel_requested:
                    cancel_snap = self._mark_cancelled_locked(job)
            if cancel_snap is not None:
                self._persist_snapshot(cancel_snap)
                return

            if job.use_browser:
                self._update_stage(
                    job,
                    state=SCAN_STATE_BROWSER_INSPECTION,
                    current_stage="browser_inspection",
                    stage_key="browser_inspection",
                    stage_status="in_progress",
                    detail="Inspecting live DOM inside isolated Obscura container.",
                )
                with self._browser_semaphore:
                    cancel_snap = None
                    with self._lock:
                        if job.cancel_requested:
                            cancel_snap = self._mark_cancelled_locked(job)
                    if cancel_snap is not None:
                        self._persist_snapshot(cancel_snap)
                        return
                    # Hardcoded production SSRF policy: allow_private=False
                    browser_collection = self._browser_collector(job.raw_url, False)

                if browser_collection.collected:
                    b_status = "completed"
                    b_detail = f"Collected top-level DOM evidence ({len(browser_collection.findings)} finding(s))."
                else:
                    if browser_collection.status == "failed":
                        b_status = "failed"
                        prefix = "Target unreachable / inspection failed"
                    elif browser_collection.status == "blocked":
                        b_status = "unavailable"
                        prefix = "Blocked by security policy"
                    elif browser_collection.status == "timeout":
                        b_status = "unavailable"
                        prefix = "Navigation timed out"
                    else:
                        b_status = "unavailable"
                        prefix = "Worker unavailable"
                    b_detail = f"{prefix} ({browser_collection.reason_code}): {browser_collection.reason}"

                self._update_stage(
                    job,
                    state=SCAN_STATE_BROWSER_INSPECTION,
                    current_stage="browser_inspection",
                    stage_key="browser_inspection",
                    stage_status=b_status,
                    detail=b_detail,
                )
            else:
                browser_collection = EvidenceCollection.not_requested(job.raw_url)

            cancel_snap = None
            with self._lock:
                if job.cancel_requested:
                    cancel_snap = self._mark_cancelled_locked(job)
            if cancel_snap is not None:
                self._persist_snapshot(cancel_snap)
                return

            self._update_stage(
                job,
                state=SCAN_STATE_REPORT_GENERATION,
                current_stage="report_generation",
                stage_key="report_generation",
                stage_status="in_progress",
                detail="Synthesizing dual-engine risk assessment and structured insights.",
            )

            combined_assessment = assess(ml_prediction, browser_collection)
            final_state = (
                SCAN_STATE_PARTIAL
                if (job.use_browser and not browser_collection.collected)
                else SCAN_STATE_COMPLETED
            )
            completed_ts = _iso_utc()

            report_payload, insights_payload = build_api_scan_payloads(
                scan_id=job.scan_id,
                scan_status=final_state,
                created_at=job.created_at,
                completed_at=completed_ts,
                url=job.raw_url,
                use_browser=job.use_browser,
                feature_dict=feature_dict,
                prediction=prediction,
                raw_probability=raw_prob,
                phishing_probability=cal_prob,
                ml_prediction=ml_prediction,
                browser_collection=browser_collection,
                assessment=combined_assessment,
                metadata=self.bundle.metadata,
                model_version=self._resolve_model_version(),
                url_fingerprint=job.url_fingerprint,
                is_rescan=job.is_rescan,
                previous_scan_id=job.previous_scan_id,
            )

            terminal_snapshot: dict[str, Any] | None = None
            cancel_snap = None
            with self._lock:
                if job.cancel_requested:
                    cancel_snap = self._mark_cancelled_locked(job)
                else:
                    job.status = final_state
                    job.current_stage = "report_generation"
                    job.completed_at = completed_ts
                    job.updated_at = completed_ts
                    job.report = report_payload
                    job.insights = insights_payload
                    for entry in job.stages:
                        if entry["key"] == "report_generation":
                            entry["status"] = "completed"
                            entry["detail"] = "Security report and insights ready."
                            entry["updated_at"] = completed_ts
                            break
                    terminal_snapshot = job.to_store_record()
            if cancel_snap is not None:
                self._persist_snapshot(cancel_snap)
                return
            self._persist_snapshot(terminal_snapshot)

        except ValueError as exc:
            self._fail_job(job, "validation_error", sanitize_text(str(exc), limit=300))
        except Exception as exc:
            logger.exception("Scan execution failed for scan_id=%s", job.scan_id)
            self._fail_job(
                job,
                "scan_execution_error",
                f"Scan failed during processing ({exc.__class__.__name__}).",
            )

    def _fail_job(self, job: ScanJob, code: str, message: str) -> None:
        ts = _iso_utc()
        with self._lock:
            job.status = SCAN_STATE_FAILED
            job.error_code = code
            job.error_message = sanitize_text(message, limit=300)
            job.completed_at = ts
            job.updated_at = ts
            for entry in job.stages:
                if entry["status"] in ("pending", "in_progress"):
                    entry["status"] = "failed"
                    entry["detail"] = job.error_message
                    entry["updated_at"] = ts
            fail_snapshot = job.to_store_record()
        self._persist_snapshot(fail_snapshot)

    def _mark_cancelled_locked(self, job: ScanJob) -> dict[str, Any]:
        ts = _iso_utc()
        job.status = SCAN_STATE_CANCELLED
        job.completed_at = ts
        job.updated_at = ts
        for entry in job.stages:
            if entry["status"] in ("pending", "in_progress"):
                entry["status"] = "cancelled"
                entry["detail"] = "Scan cancelled by caller."
                entry["updated_at"] = ts
        return job.to_store_record()

    def get_job(self, scan_id: str) -> ScanJob | None:
        with self._lock:
            mem_job = self._jobs.get(scan_id)
        if mem_job is not None:
            return mem_job
        if self._store is not None:
            try:
                rec = self._store.get_scan(scan_id)
                if rec is not None:
                    return ScanJob.from_store_record(rec)
            except Exception as exc:
                logger.warning("SQLite get_scan failed (%s).", exc.__class__.__name__)
        return None

    def cancel_scan(self, scan_id: str) -> ScanJob | None:
        cancel_snapshot: dict[str, Any] | None = None
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is not None:
                if job.status in TERMINAL_SCAN_STATES:
                    return job
                job.cancel_requested = True
                if job.status in (SCAN_STATE_SUBMITTED, SCAN_STATE_VALIDATION):
                    cancel_snapshot = self._mark_cancelled_locked(job)
        if cancel_snapshot is not None:
            self._persist_snapshot(cancel_snapshot)
        if job is not None:
            return job
        if self._store is not None:
            try:
                rec = self._store.get_scan(scan_id)
                if rec is not None:
                    return ScanJob.from_store_record(rec)
            except Exception as exc:
                logger.warning("SQLite cancel lookup failed (%s).", exc.__class__.__name__)
        return None

    def lookup_url(self, url: str, *, use_browser: bool | None = None) -> dict[str, Any]:
        """Look up previous or active scans matching canonical URL identity without exposing raw secrets."""
        normalized_raw = normalize_http_target_url(url)
        extract_url_features(normalized_raw)
        canonical_raw = canonicalize_url_for_lookup(normalized_raw)
        canonical_sanitized = sanitize_url(canonical_raw) or sanitize_text(canonical_raw, limit=500)
        all_fps = self._all_fingerprints(canonical_raw)
        url_fp = all_fps[0]
        fp_set = set(all_fps)

        now_mono = time.monotonic()
        now_epoch = time.time()
        by_id: dict[str, tuple[float, dict[str, Any]]] = {}
        active_candidates: list[tuple[float, dict[str, Any], bool]] = []

        with self._lock:
            self._evict_expired_locked(now_mono)
            for jid in reversed(self._job_order):
                job = self._jobs.get(jid)
                if job is None or job.url_fingerprint not in fp_set:
                    continue
                item = job.to_history_item(
                    now_mono=now_mono,
                    now_epoch=now_epoch,
                    freshness_window_seconds=self._freshness_window_seconds,
                )
                ep = job.created_epoch or now_epoch
                by_id[jid] = (ep, item)
                if job.status not in TERMINAL_SCAN_STATES:
                    active_candidates.append((ep, item, job.use_browser))

        if self._store is not None:
            try:
                for rec in self._store.find_by_fingerprints(all_fps, limit=50):
                    sid = str(rec["scan_id"])
                    if sid in by_id:
                        continue
                    item = ScanJob.from_store_record(rec).to_history_item(
                        now_epoch=now_epoch,
                        freshness_window_seconds=self._freshness_window_seconds,
                    )
                    by_id[sid] = (float(rec.get("created_epoch") or 0.0), item)
            except Exception as exc:
                logger.warning("SQLite lookup_url failed (%s).", exc.__class__.__name__)

        sorted_pairs = sorted(
            by_id.values(),
            key=lambda pair: (pair[0], str(pair[1].get("created_at") or "")),
            reverse=True,
        )
        matches = [pair[1] for pair in sorted_pairs]

        active_scan: dict[str, Any] | None = None
        if active_candidates:
            if use_browser is not None:
                mode_match = next((it for _, it, ub in active_candidates if ub == bool(use_browser)), None)
                active_scan = mode_match or active_candidates[0][1]
            else:
                active_scan = active_candidates[0][1]

        terminal_matches = [m for m in matches if m["status"] in TERMINAL_SCAN_STATES]
        preferred_terminal = [m for m in terminal_matches if m["status"] != SCAN_STATE_CANCELLED] or terminal_matches
        latest_scan = preferred_terminal[0] if preferred_terminal else None
        latest_standard = next((m for m in preferred_terminal if not m["use_browser"]), None)
        latest_deep = next((m for m in preferred_terminal if m["use_browser"]), None)
        latest_same_mode = (
            (latest_deep if use_browser else latest_standard)
            if use_browser is not None
            else latest_scan
        )

        return {
            "found": bool(matches),
            "canonical_sanitized_url": canonical_sanitized,
            "url_fingerprint": url_fp,
            "total_scans": len(matches),
            "freshness_window_seconds": self._freshness_window_seconds,
            "active_scan": active_scan,
            "latest_scan": latest_scan,
            "latest_same_mode_scan": latest_same_mode,
            "latest_standard_scan": latest_standard,
            "latest_deep_scan": latest_deep,
            "previous_scans": matches[:25],
        }

    def list_history(self, limit: int = 50) -> list[dict[str, Any]]:
        now_mono = time.monotonic()
        now_epoch = time.time()
        max_cap = MAX_HISTORY_JOBS if self._store is None else 500
        capped_limit = max(1, min(int(limit), max_cap))

        by_id: dict[str, tuple[float, dict[str, Any]]] = {}
        with self._lock:
            for jid in reversed(self._job_order):
                job = self._jobs.get(jid)
                if job is None:
                    continue
                by_id[jid] = (
                    job.created_epoch or now_epoch,
                    job.to_history_item(
                        now_mono=now_mono,
                        now_epoch=now_epoch,
                        freshness_window_seconds=self._freshness_window_seconds,
                    ),
                )

        if self._store is not None:
            try:
                for rec in self._store.list_scans(limit=capped_limit):
                    sid = str(rec["scan_id"])
                    if sid in by_id:
                        continue
                    item = ScanJob.from_store_record(rec).to_history_item(
                        now_epoch=now_epoch,
                        freshness_window_seconds=self._freshness_window_seconds,
                    )
                    by_id[sid] = (float(rec.get("created_epoch") or 0.0), item)
            except Exception as exc:
                logger.warning("SQLite list_history failed (%s).", exc.__class__.__name__)

        sorted_pairs = sorted(
            by_id.values(),
            key=lambda pair: (pair[0], str(pair[1].get("created_at") or "")),
            reverse=True,
        )
        return [pair[1] for pair in sorted_pairs[:capped_limit]]

    @staticmethod
    def group_history_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group filtered scan history entries by canonical URL fingerprint while preserving order."""
        groups_map: dict[str, list[dict[str, Any]]] = {}
        order: list[str] = []
        for item in items:
            key = str(item.get("url_fingerprint") or item.get("canonical_url") or item.get("scan_id") or "")
            if key not in groups_map:
                groups_map[key] = []
                order.append(key)
            groups_map[key].append(item)

        grouped: list[dict[str, Any]] = []
        for key in order:
            bucket = groups_map[key]
            latest = bucket[0]
            modes = []
            for entry in bucket:
                mode_label = "Deep Inspection" if entry.get("use_browser") else "Standard"
                if mode_label not in modes:
                    modes.append(mode_label)
            grouped.append({
                "url_fingerprint": key,
                "url": latest.get("url", ""),
                "canonical_url": latest.get("canonical_url", latest.get("url", "")),
                "registrable_domain": latest.get("registrable_domain", ""),
                "scan_count": len(bucket),
                "latest_scan": latest,
                "previous_scans": bucket[1:],
                "modes_used": modes,
                "has_active_scan": any(entry.get("status") not in TERMINAL_SCAN_STATES for entry in bucket),
            })
        return grouped

    def delete_scan(self, scan_id: str) -> bool:
        removed_mem = False
        with self._lock:
            if scan_id in self._jobs:
                self._jobs.pop(scan_id, None)
                removed_mem = True
            if scan_id in self._job_order:
                self._job_order.remove(scan_id)
        removed_db = False
        if self._store is not None:
            try:
                removed_db = self._store.delete_scan(scan_id)
            except Exception as exc:
                logger.warning("SQLite delete_scan failed (%s).", exc.__class__.__name__)
        return removed_mem or removed_db

    def clear_history(self) -> int:
        with self._lock:
            mem_count = len(self._jobs)
            self._jobs.clear()
            self._job_order.clear()
        db_count = 0
        if self._store is not None:
            try:
                db_count = self._store.clear_scans()
            except Exception as exc:
                logger.warning("SQLite clear_history failed (%s).", exc.__class__.__name__)
        return max(mem_count, db_count)
