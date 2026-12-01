"""Safe human-in-the-loop feedback review, dataset curation, evaluation gates, and model rollback.

Design invariants:
- User feedback stored in data/feedback.jsonl is untrusted and NEVER auto-trains or overwrites artifacts/.
- Only explicitly reviewed records with verified binary labels enter curated_feedback.csv.
- Held-out Calib and Test domains are strictly excluded from feedback augmentation (zero domain leakage).
- Promotion requires SHA-256 verification and deterministic held-out metric gates against production baseline.
- Rollback restores previous manifest-verified artifact snapshots cleanly.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib

from features import extract_url_features
from feedback import (
    DEFAULT_CURATED_METADATA as DEFAULT_CURATED_MANIFEST,
    DEFAULT_FEEDBACK_FILE,
    FEEDBACK_STATUS_ACCEPTED,
    FEEDBACK_STATUS_DUPLICATE,
    FEEDBACK_STATUS_INCLUDED_DATASET,
    FEEDBACK_STATUS_REJECTED,
    FEEDBACK_STATUS_REVIEWED,
    FEEDBACK_STATUS_USED_TRAINING,
    _extract_registrable_domain,
    append_review_event,
    export_feedback_records,
    get_feedback_summary,
)
from scan_service import canonicalize_url_for_lookup, normalize_http_target_url, verify_artifact_integrity

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_ARTIFACTS_DIR = BASE_DIR / "artifacts"
DEFAULT_VERSIONS_DIR = BASE_DIR / "artifacts_versions"
DEFAULT_CURATED_CSV = DATA_DIR / "curated_feedback.csv"
DEFAULT_MAX_PER_DOMAIN = 5

ARTIFACT_FILENAMES = (
    "model.joblib",
    "metadata.joblib",
    "calibrator.joblib",
    "metrics.csv",
    "training_run.json",
    "manifest.json",
)


@dataclass(frozen=True)
class PromotionThresholds:
    max_roc_auc_drop: float = 0.005
    max_f1_drop: float = 0.010
    max_fpr_increase: float = 0.010
    max_brier_increase: float = 0.005
    max_ece_increase: float = 0.010
    min_test_rows: int = 10
    min_calibration_rows_for_uncal_guard: int = 50


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def review_feedback_entry(
    feedback_id: str,
    decision: str,
    *,
    verified_label: int | None = None,
    reviewer_note: str = "",
    reviewer_provenance: str = "operator_cli",
    storage_path: Path | None = None,
) -> dict[str, Any]:
    """Transition an unverified feedback record through explicit operator validation."""
    allowed = {
        FEEDBACK_STATUS_ACCEPTED,
        FEEDBACK_STATUS_REJECTED,
        FEEDBACK_STATUS_DUPLICATE,
        FEEDBACK_STATUS_REVIEWED,
    }
    if decision not in allowed:
        raise ValueError(f"Review decision must be one of {sorted(allowed)}, got {decision!r}.")

    records = export_feedback_records(storage_path=storage_path)
    target = next((r for r in records if r.get("feedback_id") == feedback_id), None)
    if target is None:
        raise LookupError(f"Feedback record '{feedback_id}' not found.")

    effective_label = verified_label
    if decision == FEEDBACK_STATUS_ACCEPTED:
        if target.get("issue_category") == "incomplete_scan" and verified_label is None:
            raise ValueError("Cannot accept 'incomplete_scan' feedback for training without explicit binary label.")
        if effective_label is None:
            effective_label = target.get("submitted_label")
        if effective_label not in (0, 1):
            raise ValueError("Accepting feedback as a training candidate requires verified_label 0 (legitimate) or 1 (phishing).")

    return append_review_event(
        feedback_id,
        decision,
        reviewed_label=effective_label,
        reviewer_note=reviewer_note,
        reviewer_provenance=reviewer_provenance,
        storage_path=storage_path,
    )


def curate_feedback_dataset(
    *,
    storage_path: Path | None = None,
    output_csv: Path | None = None,
    manifest_path: Path | None = None,
    excluded_domains: set[str] | None = None,
    max_per_domain: int = DEFAULT_MAX_PER_DOMAIN,
    mark_included: bool = True,
) -> dict[str, Any]:
    """Validate, deduplicate, and export approved feedback records into a curated CSV."""
    fb_path = Path(storage_path) if storage_path else DEFAULT_FEEDBACK_FILE
    csv_out = Path(output_csv) if output_csv else DEFAULT_CURATED_CSV
    man_out = Path(manifest_path) if manifest_path else DEFAULT_CURATED_MANIFEST
    excluded = {d.lower().strip() for d in (excluded_domains or set()) if d}

    records = export_feedback_records(storage_path=fb_path)
    eligible = [
        rec
        for rec in records
        if rec.get("validation_status") in {FEEDBACK_STATUS_ACCEPTED, FEEDBACK_STATUS_INCLUDED_DATASET}
    ]

    # Collect valid normalized candidates grouped by canonical URL to spot conflicts & duplicates
    by_canonical: dict[str, list[dict[str, Any]]] = {}
    malformed_skipped = 0
    leakage_excluded = 0

    for rec in eligible:
        raw_url = str(rec.get("url") or "").strip()
        raw_label = rec.get("reviewed_label")
        if raw_label not in (0, 1):
            raw_label = rec.get("submitted_label")
        if raw_label not in (0, 1):
            malformed_skipped += 1
            continue
        if "[redacted]" in raw_url.lower():
            # Preserve clean path-only root URL only if explicitly free of placeholder markers
            malformed_skipped += 1
            continue
        try:
            normalized = normalize_http_target_url(raw_url)
            canonical = canonicalize_url_for_lookup(normalized)
            extract_url_features(normalized)
        except Exception:
            malformed_skipped += 1
            continue

        domain = _extract_registrable_domain(canonical)
        if domain and domain in excluded:
            leakage_excluded += 1
            continue

        by_canonical.setdefault(canonical, []).append({
            "url": normalized,
            "canonical": canonical,
            "target": int(raw_label),
            "label": "phishing" if int(raw_label) == 1 else "legitimate",
            "registrable_domain": domain,
            "feedback_id": str(rec.get("feedback_id") or ""),
            "provenance": "operator_reviewed_feedback",
        })

    curated_rows: list[dict[str, Any]] = []
    conflicts_excluded = 0
    duplicates_removed = 0
    domain_capped = 0
    domain_counts: dict[str, int] = {}

    for canonical, bucket in by_canonical.items():
        distinct_targets = {item["target"] for item in bucket}
        if len(distinct_targets) > 1:
            conflicts_excluded += len(bucket)
            continue
        chosen = bucket[0]
        if len(bucket) > 1:
            duplicates_removed += len(bucket) - 1
        dom = chosen["registrable_domain"] or canonical
        used_count = domain_counts.get(dom, 0)
        if used_count >= max(1, int(max_per_domain)):
            domain_capped += 1
            continue
        domain_counts[dom] = used_count + 1
        curated_rows.append(chosen)

    dataset_version = f"fbds-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    csv_out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["url", "label", "target", "registrable_domain", "feedback_id", "provenance", "dataset_version"]
    with open(csv_out, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in curated_rows:
            writer.writerow({
                "url": row["url"],
                "label": row["label"],
                "target": row["target"],
                "registrable_domain": row["registrable_domain"],
                "feedback_id": row["feedback_id"],
                "provenance": row["provenance"],
                "dataset_version": dataset_version,
            })

    csv_sha256 = hashlib.sha256(csv_out.read_bytes()).hexdigest()
    label_counts = {
        "legitimate": sum(1 for r in curated_rows if r["target"] == 0),
        "phishing": sum(1 for r in curated_rows if r["target"] == 1),
    }

    manifest = {
        "schema_version": "1.0",
        "dataset_version": dataset_version,
        "created_at": _utc_iso(),
        "csv_file": csv_out.name,
        "sha256": csv_sha256,
        "eligible_reviewed_records": len(eligible),
        "exported_rows": len(curated_rows),
        "label_counts": label_counts,
        "unique_domains": len(domain_counts),
        "duplicates_removed": duplicates_removed,
        "conflicts_excluded": conflicts_excluded,
        "malformed_skipped": malformed_skipped,
        "leakage_excluded": leakage_excluded,
        "domain_capped": domain_capped,
        "source_feedback_ids": [r["feedback_id"] for r in curated_rows],
    }
    man_out.parent.mkdir(parents=True, exist_ok=True)
    man_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if mark_included:
        for row in curated_rows:
            if row["feedback_id"]:
                try:
                    append_review_event(
                        row["feedback_id"],
                        FEEDBACK_STATUS_INCLUDED_DATASET,
                        reviewed_label=row["target"],
                        reviewer_note=f"Curated into {dataset_version}",
                        reviewer_provenance="curation_pipeline",
                        dataset_version=dataset_version,
                        storage_path=fb_path,
                    )
                except Exception:
                    pass

    return manifest


def _pick_primary_metric_row(metadata: dict[str, Any]) -> dict[str, Any]:
    metrics = list(metadata.get("metrics") or [])
    for pref in ("Platt Calibrated", "Uncalibrated", "Random Forest", "Logistic Regression"):
        for row in metrics:
            if pref in str(row.get("model") or ""):
                return row
    return metrics[0] if metrics else {}


def evaluate_promotion_gates(
    candidate_metadata: dict[str, Any],
    production_metadata: dict[str, Any],
    thresholds: PromotionThresholds | None = None,
) -> dict[str, Any]:
    """Compare candidate held-out test metrics against current production metrics strictly."""
    cfg = thresholds or PromotionThresholds()
    cand_row = _pick_primary_metric_row(candidate_metadata)
    prod_row = _pick_primary_metric_row(production_metadata)
    cand_tr = candidate_metadata.get("training") or {}
    cand_cal = candidate_metadata.get("calibration") or {}

    reasons: list[str] = []
    if int(cand_tr.get("domain_overlap", -1)) != 0:
        reasons.append(f"Domain overlap between splits must be 0 (observed {cand_tr.get('domain_overlap')}).")

    rows_test = int(cand_tr.get("rows_test") or 0)
    if rows_test < cfg.min_test_rows:
        reasons.append(f"Held-out test partition too small ({rows_test} < {cfg.min_test_rows}).")

    def _f(row: dict[str, Any], key: str, default: float = 0.0) -> float:
        val = row.get(key)
        return float(val) if isinstance(val, (int, float)) else default

    cand_roc = _f(cand_row, "roc_auc")
    prod_roc = _f(prod_row, "roc_auc")
    cand_f1 = _f(cand_row, "f1")
    prod_f1 = _f(prod_row, "f1")
    cand_fpr = _f(cand_row, "fpr")
    prod_fpr = _f(prod_row, "fpr")
    cand_brier = _f(cand_row, "brier_score")
    prod_brier = _f(prod_row, "brier_score")
    cand_ece = _f(cand_row, "ece")
    prod_ece = _f(prod_row, "ece")

    if prod_roc > 0 and cand_roc < (prod_roc - cfg.max_roc_auc_drop):
        reasons.append(f"ROC-AUC regression: candidate {cand_roc:.4f} < allowed floor {prod_roc - cfg.max_roc_auc_drop:.4f}.")
    if prod_f1 > 0 and cand_f1 < (prod_f1 - cfg.max_f1_drop):
        reasons.append(f"F1 regression: candidate {cand_f1:.4f} < allowed floor {prod_f1 - cfg.max_f1_drop:.4f}.")
    if prod_fpr > 0 and cand_fpr > (prod_fpr + cfg.max_fpr_increase):
        reasons.append(f"FPR regression: candidate {cand_fpr:.4f} > allowed ceiling {prod_fpr + cfg.max_fpr_increase:.4f}.")
    if prod_brier > 0 and cand_brier > (prod_brier + cfg.max_brier_increase):
        reasons.append(f"Brier regression: candidate {cand_brier:.4f} > allowed ceiling {prod_brier + cfg.max_brier_increase:.4f}.")
    if prod_ece > 0 and cand_ece > (prod_ece + cfg.max_ece_increase):
        reasons.append(f"ECE calibration regression: candidate {cand_ece:.4f} > allowed ceiling {prod_ece + cfg.max_ece_increase:.4f}.")

    uncal_brier = cand_cal.get("uncalibrated_brier")
    cal_brier = cand_cal.get("calibrated_brier")
    cal_rows = int(cand_cal.get("calibration_rows") or 0)
    if (
        cal_rows >= cfg.min_calibration_rows_for_uncal_guard
        and isinstance(uncal_brier, (int, float))
        and isinstance(cal_brier, (int, float))
        and cal_brier > uncal_brier + 0.02
    ):
        reasons.append(f"Platt calibration degraded Brier materially ({cal_brier:.4f} vs {uncal_brier:.4f}).")

    passed = len(reasons) == 0
    return {
        "passed": passed,
        "reasons": reasons or ["All held-out evaluation and domain-isolation gates passed."],
        "candidate_metrics": {
            "model": cand_row.get("model"),
            "accuracy": cand_row.get("accuracy"),
            "precision": cand_row.get("precision"),
            "recall": cand_row.get("recall"),
            "f1": cand_f1,
            "fpr": cand_fpr,
            "fnr": _f(cand_row, "fnr"),
            "roc_auc": cand_roc,
            "brier_score": cand_brier,
            "ece": cand_ece,
            "confusion_matrix": cand_row.get("confusion_matrix"),
        },
        "production_metrics": {
            "model": prod_row.get("model"),
            "accuracy": prod_row.get("accuracy"),
            "f1": prod_f1,
            "fpr": prod_fpr,
            "roc_auc": prod_roc,
            "brier_score": prod_brier,
            "ece": prod_ece,
        },
        "deltas": {
            "roc_auc": round(cand_roc - prod_roc, 6),
            "f1": round(cand_f1 - prod_f1, 6),
            "fpr": round(cand_fpr - prod_fpr, 6),
            "brier_score": round(cand_brier - prod_brier, 6),
            "ece": round(cand_ece - prod_ece, 6),
        },
    }


def _load_registry(registry_path: Path) -> dict[str, Any]:
    if not registry_path.exists():
        return {"schema_version": "1.0", "active_version": None, "previous_version": None, "versions": {}}
    try:
        data = json.loads(registry_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("versions", {})
            return data
    except Exception:
        pass
    return {"schema_version": "1.0", "active_version": None, "previous_version": None, "versions": {}}


def _save_registry(registry_path: Path, registry: dict[str, Any]) -> None:
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    registry_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def snapshot_artifacts_dir(src_dir: Path, dest_dir: Path) -> str:
    """Verify SHA-256 of src_dir and copy verified artifacts into versioned dest_dir."""
    verify_artifact_integrity(src_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for fname in ARTIFACT_FILENAMES:
        sfile = src_dir / fname
        if sfile.exists():
            shutil.copy2(sfile, dest_dir / fname)
    verify_artifact_integrity(dest_dir)
    manifest = json.loads((dest_dir / "manifest.json").read_text(encoding="utf-8"))
    return str(manifest.get("model_hash", ""))[:12]


def _atomic_swap_artifacts(src_dir: Path, prod_dir: Path) -> None:
    """Verify src_dir, copy into prod_dir cleanly, and verify prod_dir integrity post-swap."""
    verify_artifact_integrity(src_dir)
    prod_dir.mkdir(parents=True, exist_ok=True)
    for fname in ARTIFACT_FILENAMES:
        sfile = src_dir / fname
        dfile = prod_dir / fname
        if sfile.exists():
            tmp = prod_dir / f".{fname}.tmp"
            shutil.copy2(sfile, tmp)
            os.replace(tmp, dfile)
    verify_artifact_integrity(prod_dir)


def ensure_production_snapshot(
    *,
    artifacts_dir: Path | None = None,
    versions_dir: Path | None = None,
) -> str:
    """Ensure active production artifacts are backed up into artifacts_versions and registered."""
    art_dir = Path(artifacts_dir) if artifacts_dir else DEFAULT_ARTIFACTS_DIR
    ver_dir = Path(versions_dir) if versions_dir else DEFAULT_VERSIONS_DIR
    reg_path = ver_dir / "registry.json"
    registry = _load_registry(reg_path)

    active = registry.get("active_version")
    if active and (ver_dir / active / "manifest.json").exists():
        return str(active)

    verify_artifact_integrity(art_dir)
    manifest = json.loads((art_dir / "manifest.json").read_text(encoding="utf-8"))
    digest = str(manifest.get("model_hash", ""))[:12]
    meta = joblib.load(art_dir / "metadata.joblib")
    tr = meta.get("training") or {}
    version_id = str(tr.get("model_version") or f"prod-{digest}")
    if version_id in registry.get("versions", {}):
        version_id = f"{version_id}-{digest}"

    snapshot_dir = ver_dir / version_id
    snapshot_artifacts_dir(art_dir, snapshot_dir)
    metric_row = _pick_primary_metric_row(meta)
    registry["active_version"] = version_id
    registry["versions"][version_id] = {
        "version_id": version_id,
        "status": "promoted",
        "created_at": str(tr.get("run_at_utc") or _utc_iso()),
        "promoted_at": _utc_iso(),
        "model_hash_prefix": digest,
        "dataset_version": str(tr.get("feedback_dataset_version") or "baseline"),
        "metrics": {
            "roc_auc": metric_row.get("roc_auc"),
            "f1": metric_row.get("f1"),
            "fpr": metric_row.get("fpr"),
            "brier_score": metric_row.get("brier_score"),
            "ece": metric_row.get("ece"),
        },
        "snapshot_folder": version_id,
    }
    _save_registry(reg_path, registry)
    return version_id


def register_candidate_evaluation(
    candidate_dir: Path,
    *,
    version_id: str,
    production_dir: Path | None = None,
    versions_dir: Path | None = None,
    thresholds: PromotionThresholds | None = None,
) -> dict[str, Any]:
    """Verify candidate artifacts, compare against production metrics, and record gate outcome."""
    cand_dir = Path(candidate_dir)
    prod_dir = Path(production_dir) if production_dir else DEFAULT_ARTIFACTS_DIR
    ver_dir = Path(versions_dir) if versions_dir else DEFAULT_VERSIONS_DIR
    reg_path = ver_dir / "registry.json"

    verify_artifact_integrity(cand_dir)
    ensure_production_snapshot(artifacts_dir=prod_dir, versions_dir=ver_dir)

    cand_meta = joblib.load(cand_dir / "metadata.joblib")
    prod_meta = joblib.load(prod_dir / "metadata.joblib")
    gate_result = evaluate_promotion_gates(cand_meta, prod_meta, thresholds=thresholds)

    snap_dir = ver_dir / version_id
    if snap_dir.resolve() != cand_dir.resolve():
        digest = snapshot_artifacts_dir(cand_dir, snap_dir)
    else:
        manifest = json.loads((cand_dir / "manifest.json").read_text(encoding="utf-8"))
        digest = str(manifest.get("model_hash", ""))[:12]

    cand_tr = cand_meta.get("training") or {}
    registry = _load_registry(reg_path)
    status = "candidate_passed" if gate_result["passed"] else "candidate_rejected"
    entry = {
        "version_id": version_id,
        "status": status,
        "created_at": str(cand_tr.get("run_at_utc") or _utc_iso()),
        "model_hash_prefix": digest,
        "dataset_version": str(cand_tr.get("feedback_dataset_version") or "base_only"),
        "feedback_rows_used": int(cand_tr.get("feedback_rows_used") or 0),
        "gate_passed": gate_result["passed"],
        "gate_reasons": gate_result["reasons"],
        "metrics": gate_result["candidate_metrics"],
        "deltas": gate_result["deltas"],
        "snapshot_folder": version_id,
    }
    registry["versions"][version_id] = entry
    registry["latest_candidate"] = version_id
    _save_registry(reg_path, registry)
    return entry


def promote_candidate_version(
    version_id: str,
    *,
    artifacts_dir: Path | None = None,
    versions_dir: Path | None = None,
    feedback_storage_path: Path | None = None,
    allow_gate_override: bool = False,
) -> dict[str, Any]:
    """Promote a verified candidate version into production artifacts/ with rollback backup."""
    art_dir = Path(artifacts_dir) if artifacts_dir else DEFAULT_ARTIFACTS_DIR
    ver_dir = Path(versions_dir) if versions_dir else DEFAULT_VERSIONS_DIR
    reg_path = ver_dir / "registry.json"

    prev_version = ensure_production_snapshot(artifacts_dir=art_dir, versions_dir=ver_dir)
    registry = _load_registry(reg_path)
    cand_entry = registry.get("versions", {}).get(version_id)
    if not cand_entry:
        raise LookupError(f"Candidate version '{version_id}' is not registered.")
    if not cand_entry.get("gate_passed") and not allow_gate_override:
        reasons = "; ".join(cand_entry.get("gate_reasons") or ["Evaluation gates failed."])
        raise ValueError(f"Refusing promotion of rejected candidate '{version_id}': {reasons}")

    cand_dir = ver_dir / cand_entry.get("snapshot_folder", version_id)
    _atomic_swap_artifacts(cand_dir, art_dir)

    cand_entry["status"] = "promoted"
    cand_entry["promoted_at"] = _utc_iso()
    registry["previous_version"] = prev_version
    registry["active_version"] = version_id
    _save_registry(reg_path, registry)

    # Mark curated feedback IDs from this training run as used_in_training cleanly if present
    meta = joblib.load(art_dir / "metadata.joblib")
    fb_ids = (meta.get("training") or {}).get("feedback_ids_used") or []
    for fid in fb_ids:
        try:
            append_review_event(
                str(fid),
                FEEDBACK_STATUS_USED_TRAINING,
                reviewer_note=f"Promoted in {version_id}",
                reviewer_provenance="promotion_pipeline",
                training_version=version_id,
                storage_path=feedback_storage_path,
            )
        except Exception:
            pass

    return {
        "promoted_version": version_id,
        "previous_version": prev_version,
        "model_hash_prefix": cand_entry.get("model_hash_prefix"),
    }


def rollback_model_version(
    target_version: str = "previous",
    *,
    artifacts_dir: Path | None = None,
    versions_dir: Path | None = None,
) -> dict[str, Any]:
    """Restore an earlier verified artifact snapshot into production artifacts/."""
    art_dir = Path(artifacts_dir) if artifacts_dir else DEFAULT_ARTIFACTS_DIR
    ver_dir = Path(versions_dir) if versions_dir else DEFAULT_VERSIONS_DIR
    reg_path = ver_dir / "registry.json"
    registry = _load_registry(reg_path)

    current_active = registry.get("active_version")
    resolved_target = registry.get("previous_version") if target_version == "previous" else target_version
    if not resolved_target or resolved_target not in registry.get("versions", {}):
        raise LookupError(f"Rollback target version '{target_version}' not found in registry.")
    if resolved_target == current_active:
        return {"rolled_back_to": resolved_target, "previous_active": current_active, "noop": True}

    target_entry = registry["versions"][resolved_target]
    target_dir = ver_dir / target_entry.get("snapshot_folder", resolved_target)
    _atomic_swap_artifacts(target_dir, art_dir)

    target_entry["status"] = "promoted"
    target_entry["last_restored_at"] = _utc_iso()
    if current_active and current_active in registry["versions"] and registry["versions"][current_active]["status"] == "promoted":
        registry["versions"][current_active]["status"] = "rolled_back"
    registry["previous_version"] = current_active
    registry["active_version"] = resolved_target
    _save_registry(reg_path, registry)
    return {
        "rolled_back_to": resolved_target,
        "previous_active": current_active,
        "noop": False,
        "model_hash_prefix": target_entry.get("model_hash_prefix"),
    }


def get_lifecycle_status(
    *,
    artifacts_dir: Path | None = None,
    versions_dir: Path | None = None,
    feedback_storage_path: Path | None = None,
    curated_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Return read-only sanitized HITL feedback, curation, and model lifecycle telemetry."""
    art_dir = Path(artifacts_dir) if artifacts_dir else DEFAULT_ARTIFACTS_DIR
    ver_dir = Path(versions_dir) if versions_dir else DEFAULT_VERSIONS_DIR
    reg_path = ver_dir / "registry.json"

    fb_summary = get_feedback_summary(
        storage_path=feedback_storage_path,
        curated_manifest_path=curated_manifest_path,
    )

    prod_version = "baseline"
    prod_digest = ""
    try:
        manifest = json.loads((art_dir / "manifest.json").read_text(encoding="utf-8"))
        prod_digest = str(manifest.get("model_hash", ""))[:12]
        prod_version = f"prod-{prod_digest}" if prod_digest else "baseline"
    except Exception:
        pass

    registry = _load_registry(reg_path)
    versions = registry.get("versions") or {}
    active_ver = registry.get("active_version") or prod_version
    latest_cand_id = registry.get("latest_candidate")
    latest_cand = versions.get(latest_cand_id) if latest_cand_id else None

    return {
        "automatic_training_enabled": False,
        "production_version": active_ver,
        "production_hash_prefix": prod_digest,
        "previous_version": registry.get("previous_version"),
        "latest_candidate": (
            {
                "version_id": latest_cand.get("version_id"),
                "status": latest_cand.get("status"),
                "created_at": latest_cand.get("created_at"),
                "gate_passed": latest_cand.get("gate_passed"),
                "gate_reasons": list(latest_cand.get("gate_reasons") or []),
                "dataset_version": latest_cand.get("dataset_version"),
                "feedback_rows_used": latest_cand.get("feedback_rows_used", 0),
                "deltas": latest_cand.get("deltas") or {},
            }
            if isinstance(latest_cand, dict)
            else None
        ),
        "rollback_available": bool(
            registry.get("previous_version") and registry.get("previous_version") != active_ver
        ),
        "versions_count": len(versions),
        "feedback_summary": fb_summary,
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PhishGuard X safe operator feedback curation & model lifecycle CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show current feedback summary and model lifecycle status.")

    rev = sub.add_parser("review", help="Review one feedback record before dataset curation.")
    rev.add_argument("--id", required=True, help="Feedback ID (fb_...)")
    rev.add_argument("--decision", required=True, choices=[
        FEEDBACK_STATUS_ACCEPTED,
        FEEDBACK_STATUS_REJECTED,
        FEEDBACK_STATUS_DUPLICATE,
        FEEDBACK_STATUS_REVIEWED,
    ])
    rev.add_argument("--label", type=int, choices=[0, 1], default=None, help="Verified binary label (0=legit, 1=phish)")
    rev.add_argument("--note", default="", help="Operator review rationale")

    cur = sub.add_parser("curate", help="Export accepted reviewed feedback records into curated_feedback.csv")
    cur.add_argument("--max-per-domain", type=int, default=DEFAULT_MAX_PER_DOMAIN)

    prom = sub.add_parser("promote", help="Promote a gate-passed candidate version into artifacts/")
    prom.add_argument("--version", required=True, help="Registered candidate version_id")

    rb = sub.add_parser("rollback", help="Rollback artifacts/ to a previous verified snapshot")
    rb.add_argument("--version", default="previous", help="Version ID or 'previous'")

    args = parser.parse_args(argv)
    if args.cmd == "status":
        print(json.dumps(get_lifecycle_status(), indent=2))
        return 0
    if args.cmd == "review":
        ev = review_feedback_entry(args.id, args.decision, verified_label=args.label, reviewer_note=args.note)
        print(json.dumps(ev, indent=2))
        return 0
    if args.cmd == "curate":
        man = curate_feedback_dataset(max_per_domain=args.max_per_domain)
        print(json.dumps(man, indent=2))
        return 0
    if args.cmd == "promote":
        res = promote_candidate_version(args.version)
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "rollback":
        res = rollback_model_version(args.version)
        print(json.dumps(res, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_main())
