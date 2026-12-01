"""
PhishGuard X: User Feedback Module
Phase 6 & HITL Governance: Privacy-Preserving, Append-Only User Feedback Collection

Stores voluntary, unverified user feedback regarding scan predictions separately
from model weights and training corpora. Explicit Architecture Rule: No automatic
retraining loop. Feedback requires offline validation, deduplication, and
domain-disjoint curation before entering any candidate model training run.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import logging
import os
import re
import uuid
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:
    import tldextract
    _TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
except Exception:
    _TLD_EXTRACT = None

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_FEEDBACK_FILE = DATA_DIR / "feedback.jsonl"
DEFAULT_CURATED_METADATA = DATA_DIR / "curated_feedback_manifest.json"

FEEDBACK_STATUS_SUBMITTED = "submitted"
FEEDBACK_STATUS_PENDING = "pending_validation"
FEEDBACK_STATUS_ACCEPTED = "accepted_candidate"
FEEDBACK_STATUS_REJECTED = "rejected"
FEEDBACK_STATUS_DUPLICATE = "duplicate"
FEEDBACK_STATUS_REVIEWED = "reviewed"
FEEDBACK_STATUS_INCLUDED_DATASET = "included_in_dataset"
FEEDBACK_STATUS_USED_TRAINING = "used_in_training"

VALID_FEEDBACK_STATUSES = frozenset({
    FEEDBACK_STATUS_SUBMITTED,
    FEEDBACK_STATUS_PENDING,
    FEEDBACK_STATUS_ACCEPTED,
    FEEDBACK_STATUS_REJECTED,
    FEEDBACK_STATUS_DUPLICATE,
    FEEDBACK_STATUS_REVIEWED,
    FEEDBACK_STATUS_INCLUDED_DATASET,
    FEEDBACK_STATUS_USED_TRAINING,
})

SENSITIVE_PARAM_KEYWORDS = {
    "token", "key", "auth", "password", "pass", "secret",
    "session", "jwt", "api_key", "access_token", "refresh_token",
    "credential", "code", "state", "nonce", "signature", "sig",
}

VALID_RESPONSES = {
    "legitimate": "legitimate",
    "yes, legitimate": "legitimate",
    "yes": "legitimate",
    "appears_legitimate": "legitimate",
    "this website appears legitimate": "legitimate",
    "suspicious": "suspicious",
    "no, suspicious": "suspicious",
    "no": "suspicious",
    "phishing": "suspicious",
    "this website is phishing": "suspicious",
    "unsure": "unsure",
    "i'm not sure": "unsure",
    "not sure": "unsure",
    "incorrect_result": "unsure",
    "the result is incorrect": "unsure",
    "incomplete_scan": "unsure",
    "the scan was incomplete": "unsure",
    "other": "unsure",
}

ISSUE_CATEGORIES = {
    "phishing": "phishing",
    "suspicious": "phishing",
    "no, suspicious": "phishing",
    "no": "phishing",
    "this website is phishing": "phishing",
    "legitimate": "appears_legitimate",
    "yes, legitimate": "appears_legitimate",
    "yes": "appears_legitimate",
    "appears_legitimate": "appears_legitimate",
    "this website appears legitimate": "appears_legitimate",
    "incorrect_result": "incorrect_result",
    "the result is incorrect": "incorrect_result",
    "incomplete_scan": "incomplete_scan",
    "the scan was incomplete": "incomplete_scan",
    "unsure": "other",
    "i'm not sure": "other",
    "not sure": "other",
    "other": "other",
}


def review_ledger_path_for(storage_path: Path | None = None) -> Path:
    target = Path(storage_path) if storage_path else DEFAULT_FEEDBACK_FILE
    return target.with_name(f"{target.stem}_reviews.jsonl")


def _extract_registrable_domain(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    if _TLD_EXTRACT is not None:
        try:
            ext = _TLD_EXTRACT(host)
            dom = (ext.top_domain_under_public_suffix or "").lower()
            if dom:
                return dom
        except Exception:
            pass
    return host


def sanitize_url_for_feedback(raw_url: str) -> str:
    """Sanitize URL before storing in feedback records.

    Strips:
    - User credentials (username:password@)
    - Sensitive query parameters (tokens, keys, auth parameters)
    - Sensitive fragments (e.g. OAuth access token fragments)
    Preserves already-redacted '[redacted]' placeholders cleanly without percent-encoding.
    """
    if not raw_url or not isinstance(raw_url, str):
        return ""

    url = raw_url.strip()
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url):
        return "[INVALID_URL]"

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://", url)
    if scheme_match:
        if scheme_match.group(1).lower() not in {"http", "https"}:
            return "[INVALID_URL]"
    elif not (url.startswith("http://") or url.startswith("https://")):
        url = "https://" + url

    try:
        parts = urlsplit(url)
    except Exception:
        return "[INVALID_URL]"

    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        return "[INVALID_URL]"
    host_display = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    try:
        port = parts.port
    except ValueError:
        return "[INVALID_URL]"
    scheme = parts.scheme.lower()
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        clean_netloc = f"{host_display}:{port}"
    else:
        clean_netloc = host_display

    clean_query = ""
    if parts.query:
        if parts.query.strip().lower() == "[redacted]":
            clean_query = "[redacted]"
        else:
            filtered_pairs = []
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                k_lower = k.lower()
                if any(sens in k_lower for sens in SENSITIVE_PARAM_KEYWORDS):
                    filtered_pairs.append((k, "[REDACTED]"))
                else:
                    val = v[:100] if len(v) > 100 else v
                    filtered_pairs.append((k, val))
            clean_query = urlencode(filtered_pairs)

    clean_fragment = ""
    if parts.fragment:
        frag_lower = parts.fragment.lower()
        if frag_lower == "[redacted]":
            clean_fragment = "[redacted]"
        elif any(sens in frag_lower for sens in SENSITIVE_PARAM_KEYWORDS):
            clean_fragment = "[REDACTED]"
        else:
            clean_fragment = parts.fragment[:50]

    return urlunsplit((scheme, clean_netloc, parts.path or "/", clean_query, clean_fragment))


def _canonical_feedback_url_fingerprint(sanitized_url: str) -> str:
    env_key = (os.environ.get("PHISHGUARD_FINGERPRINT_KEY") or "").strip()
    secret: bytes | None = None
    if env_key:
        secret = hashlib.sha256(env_key.encode("utf-8")).digest()
    else:
        key_file = DATA_DIR / ".fingerprint.key"
        if key_file.is_file():
            try:
                file_key = key_file.read_text(encoding="utf-8").strip()
                if file_key:
                    secret = hashlib.sha256(file_key.encode("utf-8")).digest()
            except OSError:
                secret = None
    if secret is not None:
        return hmac.new(secret, sanitized_url.lower().strip().encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(sanitized_url.lower().strip().encode("utf-8")).hexdigest()


def compute_feedback_fingerprint(sanitized_url: str, user_response: str) -> str:
    """Compute SHA-256 fingerprint for deduplication."""
    payload = f"{sanitized_url.lower().strip()}|{user_response.lower().strip()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _resolve_category_and_label(user_response: str, issue_category: str | None) -> tuple[str | None, str | None, int | None]:
    resp_norm = str(user_response or "").strip().lower()
    cat_norm = str(issue_category or "").strip().lower()
    cleaned_resp = VALID_RESPONSES.get(resp_norm)
    if not cleaned_resp:
        return None, None, None

    resolved_cat = ISSUE_CATEGORIES.get(cat_norm) or ISSUE_CATEGORIES.get(resp_norm) or "other"
    if resolved_cat == "phishing":
        submitted_label: int | None = 1
    elif resolved_cat == "appears_legitimate":
        submitted_label = 0
    elif cleaned_resp == "legitimate" and resolved_cat not in {"incorrect_result", "incomplete_scan"}:
        submitted_label = 0
    elif cleaned_resp == "suspicious" and resolved_cat not in {"incorrect_result", "incomplete_scan"}:
        submitted_label = 1
    else:
        submitted_label = None
    return cleaned_resp, resolved_cat, submitted_label


def submit_feedback(
    url: str,
    user_response: str,
    scan_label: str,
    scan_score: float,
    risk_band: str = "UNKNOWN",
    model_version: str = "1.0",
    notes: str = "",
    storage_path: Path | None = None,
    *,
    scan_id: str = "",
    issue_category: str | None = None,
    scan_mode: str = "",
    browser_status: str = "",
    scan_timestamp: str = "",
    provenance: str = "anonymous_web_user",
) -> tuple[bool, str]:
    """Submit and persist unverified user feedback with full audit provenance."""
    cleaned_resp, resolved_category, submitted_label = _resolve_category_and_label(user_response, issue_category)
    if not cleaned_resp or not resolved_category:
        return False, f"Invalid feedback response: '{user_response}'. Expected legitimate, suspicious, or unsure."

    sanitized_url = sanitize_url_for_feedback(url)
    if not sanitized_url or sanitized_url == "[INVALID_URL]":
        return False, "Invalid URL provided for feedback."

    dedup_key = resolved_category if resolved_category in {"incorrect_result", "incomplete_scan"} else cleaned_resp
    fingerprint = compute_feedback_fingerprint(sanitized_url, dedup_key)
    url_fp = _canonical_feedback_url_fingerprint(sanitized_url)
    reg_domain = _extract_registrable_domain(sanitized_url)

    clean_notes = "".join(c for c in str(notes)[:300] if c.isprintable()).strip()
    clean_scan_id = "".join(c for c in str(scan_id or "")[:64] if c.isalnum()).lower()
    clean_scan_mode = "".join(c for c in str(scan_mode or "")[:40] if c.isprintable()).strip()
    clean_browser_status = "".join(c for c in str(browser_status or "")[:40] if c.isprintable()).strip()
    clean_scan_ts = "".join(c for c in str(scan_timestamp or "")[:64] if c.isprintable()).strip()
    clean_provenance = "".join(c for c in str(provenance or "anonymous_web_user")[:64] if c.isprintable()).strip() or "anonymous_web_user"

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    feedback_id = f"fb_{uuid.uuid4().hex[:20]}"

    record = {
        "feedback_id": feedback_id,
        "timestamp": now_iso,
        "feedback_timestamp": now_iso,
        "fingerprint": fingerprint,
        "url_fingerprint": url_fp,
        "registrable_domain": reg_domain,
        "scan_id": clean_scan_id,
        "url": sanitized_url,
        "user_response": cleaned_resp,
        "issue_category": resolved_category,
        "submitted_label": submitted_label,
        "scan_label": str(scan_label),
        "scan_score": round(float(scan_score), 4),
        "risk_band": str(risk_band),
        "model_version": str(model_version),
        "scan_mode": clean_scan_mode,
        "browser_status": clean_browser_status,
        "scan_timestamp": clean_scan_ts,
        "validation_status": FEEDBACK_STATUS_PENDING,
        "review_status": "unreviewed",
        "provenance": clean_provenance,
        "notes": clean_notes,
    }

    target_file = Path(storage_path) if storage_path else DEFAULT_FEEDBACK_FILE
    try:
        target_file.parent.mkdir(parents=True, exist_ok=True)

        # Deduplicate repeated identical URL/category submissions OR repeated same-scan/category submissions
        if target_file.exists():
            try:
                with open(target_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        try:
                            existing = json.loads(line)
                            ex_fp = existing.get("fingerprint")
                            ex_scan = str(existing.get("scan_id") or "")
                            ex_cat = str(existing.get("issue_category") or existing.get("user_response") or "")
                            same_scan_cat = bool(clean_scan_id and ex_scan == clean_scan_id and ex_cat == resolved_category)
                            if ex_fp == fingerprint or same_scan_cat:
                                return (
                                    True,
                                    "Feedback already recorded for this scan/URL and category — awaiting validation.",
                                )
                        except json.JSONDecodeError:
                            continue
            except OSError as read_err:
                logger.warning("Could not read feedback file for deduplication: %s", read_err)

        with open(target_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        return (
            True,
            "Thank you. Your feedback has been recorded and is awaiting validation for future model review.",
        )

    except Exception as e:
        logger.error("Failed to persist feedback: %s", e)
        return False, f"Failed to record feedback due to storage error: {e}"


def load_review_events(storage_path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Read latest review state transition per feedback_id from companion review ledger."""
    ledger = review_ledger_path_for(storage_path)
    latest: dict[str, dict[str, Any]] = {}
    if not ledger.exists():
        return latest
    try:
        with open(ledger, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                    fid = str(ev.get("feedback_id") or "")
                    if fid:
                        latest[fid] = ev
                except json.JSONDecodeError:
                    continue
    except OSError as err:
        logger.error("Error reading feedback review ledger: %s", err)
    return latest


def append_review_event(
    feedback_id: str,
    status: str,
    *,
    reviewed_label: int | None = None,
    reviewer_note: str = "",
    reviewer_provenance: str = "local_operator",
    dataset_version: str = "",
    training_version: str = "",
    storage_path: Path | None = None,
) -> dict[str, Any]:
    """Append an audited feedback lifecycle state transition to the review ledger."""
    if status not in VALID_FEEDBACK_STATUSES:
        raise ValueError(f"Unsupported feedback status: {status!r}")
    if reviewed_label is not None and reviewed_label not in (0, 1):
        raise ValueError("reviewed_label must be 0 (legitimate), 1 (phishing), or None.")

    records = export_feedback_records(storage_path=storage_path)
    if not any(r.get("feedback_id") == feedback_id for r in records):
        raise LookupError(f"Feedback record '{feedback_id}' not found.")

    ledger = review_ledger_path_for(storage_path)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    clean_note = "".join(c for c in str(reviewer_note or "")[:300] if c.isprintable()).strip()
    event = {
        "feedback_id": feedback_id,
        "status": status,
        "reviewed_label": reviewed_label,
        "reviewer_note": clean_note,
        "reviewer_provenance": str(reviewer_provenance or "local_operator")[:64],
        "dataset_version": str(dataset_version or "")[:64],
        "training_version": str(training_version or "")[:64],
        "reviewed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    with open(ledger, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


def export_feedback_records(storage_path: Path | None = None) -> list[dict[str, Any]]:
    """Export normalized feedback records merged with latest lifecycle review states."""
    target_file = Path(storage_path) if storage_path else DEFAULT_FEEDBACK_FILE
    records: list[dict[str, Any]] = []
    if not target_file.exists():
        return records

    reviews = load_review_events(target_file)
    try:
        with open(target_file, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    raw_rec = json.loads(line)
                    fid = str(raw_rec.get("feedback_id") or f"legacy_{idx}_{str(raw_rec.get('fingerprint', ''))[:10]}")
                    url_val = str(raw_rec.get("url") or "")
                    resp_val = str(raw_rec.get("user_response") or "unsure")
                    cat_val = str(raw_rec.get("issue_category") or ISSUE_CATEGORIES.get(resp_val, "other"))
                    sub_lbl = raw_rec.get("submitted_label")
                    if sub_lbl is None and resp_val == "legitimate" and cat_val == "appears_legitimate":
                        sub_lbl = 0
                    elif sub_lbl is None and resp_val == "suspicious" and cat_val == "phishing":
                        sub_lbl = 1

                    merged = {
                        **raw_rec,
                        "feedback_id": fid,
                        "url_fingerprint": raw_rec.get("url_fingerprint") or _canonical_feedback_url_fingerprint(url_val),
                        "registrable_domain": raw_rec.get("registrable_domain") or _extract_registrable_domain(url_val),
                        "issue_category": cat_val,
                        "submitted_label": sub_lbl,
                        "validation_status": raw_rec.get("validation_status") or FEEDBACK_STATUS_PENDING,
                        "review_status": raw_rec.get("review_status") or "unreviewed",
                        "provenance": raw_rec.get("provenance") or "anonymous_web_user",
                        "reviewed_label": raw_rec.get("reviewed_label"),
                        "dataset_version": raw_rec.get("dataset_version", ""),
                        "training_version": raw_rec.get("training_version", ""),
                    }
                    ev = reviews.get(fid)
                    if ev:
                        status_val = ev.get("status", merged["validation_status"])
                        merged["validation_status"] = status_val
                        merged["review_status"] = (
                            "reviewed" if status_val != FEEDBACK_STATUS_PENDING else merged["review_status"]
                        )
                        if ev.get("reviewed_label") is not None:
                            merged["reviewed_label"] = ev["reviewed_label"]
                        merged["reviewed_at"] = ev.get("reviewed_at")
                        merged["reviewer_note"] = ev.get("reviewer_note", "")
                        if ev.get("dataset_version"):
                            merged["dataset_version"] = ev["dataset_version"]
                        if ev.get("training_version"):
                            merged["training_version"] = ev["training_version"]
                    records.append(merged)
                except json.JSONDecodeError:
                    continue
    except OSError as err:
        logger.error("Error reading feedback records: %s", err)

    return records


def get_feedback_summary(
    storage_path: Path | None = None,
    *,
    curated_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Return non-fabricated summary statistics and lifecycle counts for feedback."""
    records = export_feedback_records(storage_path=storage_path)
    by_status = {status: 0 for status in sorted(VALID_FEEDBACK_STATUSES)}
    by_category = {
        "phishing": 0,
        "appears_legitimate": 0,
        "incorrect_result": 0,
        "incomplete_scan": 0,
        "other": 0,
    }
    summary: dict[str, Any] = {
        "total": 0,
        "by_response": {"legitimate": 0, "suspicious": 0, "unsure": 0},
        "by_category": by_category,
        "by_status": by_status,
        "agreements": 0,
        "disagreements": 0,
        "unsure_count": 0,
        "pending_validation": 0,
        "accepted_candidates": 0,
        "rejected": 0,
        "duplicates": 0,
        "reviewed": 0,
        "included_in_dataset": 0,
        "used_in_training": 0,
        "conflicts": 0,
        "unique_domains": 0,
        "curated_samples": 0,
        "curated_dataset_version": None,
    }

    url_sentiments: dict[str, set[str]] = {}
    unique_domains: set[str] = set()

    for rec in records:
        summary["total"] += 1
        resp = str(rec.get("user_response", "unsure"))
        if resp in summary["by_response"]:
            summary["by_response"][resp] += 1

        cat = str(rec.get("issue_category") or "other")
        if cat in by_category:
            by_category[cat] += 1
        else:
            by_category["other"] += 1

        st = str(rec.get("validation_status") or FEEDBACK_STATUS_PENDING)
        by_status[st] = by_status.get(st, 0) + 1

        reg_dom = str(rec.get("registrable_domain") or "")
        if reg_dom:
            unique_domains.add(reg_dom)

        url_fp = str(rec.get("url_fingerprint") or rec.get("url") or "")
        if url_fp and resp in {"legitimate", "suspicious"}:
            url_sentiments.setdefault(url_fp, set()).add(resp)

        scan_label = str(rec.get("scan_label", "")).lower()
        if resp == "unsure":
            summary["unsure_count"] += 1
        elif (resp == "legitimate" and "legit" in scan_label) or (
            resp == "suspicious" and "phish" in scan_label
        ):
            summary["agreements"] += 1
        else:
            summary["disagreements"] += 1

    summary["pending_validation"] = by_status.get(FEEDBACK_STATUS_PENDING, 0) + by_status.get(FEEDBACK_STATUS_SUBMITTED, 0)
    summary["accepted_candidates"] = by_status.get(FEEDBACK_STATUS_ACCEPTED, 0) + by_status.get(FEEDBACK_STATUS_INCLUDED_DATASET, 0) + by_status.get(FEEDBACK_STATUS_USED_TRAINING, 0)
    summary["rejected"] = by_status.get(FEEDBACK_STATUS_REJECTED, 0)
    summary["duplicates"] = by_status.get(FEEDBACK_STATUS_DUPLICATE, 0)
    summary["reviewed"] = (
        by_status.get(FEEDBACK_STATUS_REVIEWED, 0)
        + by_status.get(FEEDBACK_STATUS_ACCEPTED, 0)
        + by_status.get(FEEDBACK_STATUS_REJECTED, 0)
        + by_status.get(FEEDBACK_STATUS_DUPLICATE, 0)
        + by_status.get(FEEDBACK_STATUS_INCLUDED_DATASET, 0)
        + by_status.get(FEEDBACK_STATUS_USED_TRAINING, 0)
    )
    summary["included_in_dataset"] = by_status.get(FEEDBACK_STATUS_INCLUDED_DATASET, 0) + by_status.get(FEEDBACK_STATUS_USED_TRAINING, 0)
    summary["used_in_training"] = by_status.get(FEEDBACK_STATUS_USED_TRAINING, 0)
    summary["conflicts"] = sum(1 for vals in url_sentiments.values() if len(vals) > 1)
    summary["unique_domains"] = len(unique_domains)

    manifest_file = curated_manifest_path or DEFAULT_CURATED_METADATA
    if manifest_file.exists():
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            summary["curated_samples"] = int(manifest_data.get("exported_rows") or 0)
            summary["curated_dataset_version"] = manifest_data.get("dataset_version")
        except Exception:
            pass

    return summary
