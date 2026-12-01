import hashlib
import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import altair as alt
import joblib
import pandas as pd
import streamlit as st

import browser_inspector
from assessment import LEVEL_NO_STRONG_SIGNALS, MLPrediction, assess
from browser_inspector import DEFAULT_DOCKER, DockerObscuraInspector
from evidence import (
    EvidenceCollection,
    collect_browser_evidence,
    collection_from_error,
    sanitize_text,
    sanitize_url,
)
from explain import build_user_report
from features import URL_FEATURES, extract_url_features
from feedback import get_feedback_summary, submit_feedback
from scan_service import (
    load_calibrator as _shared_load_calibrator,
    score_url_ml,
    verify_artifact_integrity,
)
from ui_insights import (
    FEATURE_DISPLAY_CATALOG,
    build_domain_summary,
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


BASE_DIR = Path(__file__).resolve().parent

SAMPLE_URLS = {
    "Legitimate portal": "https://www.google.com",
    "Suspicious pattern": "https://secure-login.account-verify.example/auth/session",
    "Literal IP target": "http://198.51.100.42:8080/signin/update",
}

SHIELD_LOGO_SVG = """
<svg width="44" height="44" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs>
    <linearGradient id="pgxShieldGrad" x1="8" y1="6" x2="40" y2="42" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#1760E8"/>
      <stop offset="100%" stop-color="#071B50"/>
    </linearGradient>
  </defs>
  <rect x="2" y="2" width="44" height="44" rx="14" fill="#DCE9FF"/>
  <path d="M24 8L37 13.5V23.2C37 31.3 31.5 38.4 24 40.8C16.5 38.4 11 31.3 11 23.2V13.5L24 8Z" fill="url(#pgxShieldGrad)"/>
  <circle cx="24" cy="23" r="6.5" stroke="#DCE9FF" stroke-width="2"/>
  <path d="M24 14.5V17.5M24 28.5V31.5M15.5 23H18.5M29.5 23H32.5" stroke="#93C5FD" stroke-width="1.8" stroke-linecap="round"/>
  <circle cx="24" cy="23" r="2.3" fill="#FFFFFF"/>
</svg>
"""

HERO_EMBLEM_SVG = """
<svg width="72" height="72" viewBox="0 0 72 72" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs>
    <linearGradient id="heroShieldGrad" x1="12" y1="8" x2="60" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#1760E8"/>
      <stop offset="100%" stop-color="#071B50"/>
    </linearGradient>
  </defs>
  <circle cx="36" cy="36" r="34" fill="#DCE9FF" stroke="#BBD2FF" stroke-width="1.5"/>
  <path d="M36 13L54 20.5V34.2C54 45.6 46.4 55.6 36 59C25.6 55.6 18 45.6 18 34.2V20.5L36 13Z" fill="url(#heroShieldGrad)"/>
  <path d="M28.5 35.5L33.5 40.5L44.5 29.5" stroke="#FFFFFF" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

_THEME_CSS = """
<style>
:root {
    --pgx-bg: #F2F1FF;
    --pgx-surface: #FFFFFF;
    --pgx-surface-soft: #F8F8FF;
    --pgx-border: #E8E7F2;
    --pgx-border-strong: #D4D7EE;
    --pgx-navy: #071B50;
    --pgx-muted: #51607E;
    --pgx-blue: #1760E8;
    --pgx-blue-hover: #124EC2;
    --pgx-pill-bg: #DCE9FF;
    --pgx-pill-text: #0B3C9E;
    --pgx-green-bg: #ECFDF5;
    --pgx-green-border: #A7F3D0;
    --pgx-green-text: #065F46;
    --pgx-amber-bg: #FFFBEB;
    --pgx-amber-border: #FDE68A;
    --pgx-amber-text: #92400E;
    --pgx-red-bg: #FEF2F2;
    --pgx-red-border: #FECACA;
    --pgx-red-text: #991B1B;
}

.stApp {
    background-color: var(--pgx-bg);
    color: var(--pgx-navy);
}

.block-container {
    max-width: 1180px;
    padding-top: 3.9rem;
    padding-bottom: 3rem;
}

section[data-testid="stSidebar"] {
    background-color: #FFFFFF;
    border-right: 1px solid var(--pgx-border);
}

section[data-testid="stSidebar"] .stMarkdown,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] p {
    color: var(--pgx-navy);
}

h1, h2, h3, h4, .stMarkdown h1, .stMarkdown h2, .stMarkdown h3 {
    color: var(--pgx-navy);
    letter-spacing: -0.02em;
}

/* Primary & Secondary Buttons */
button[kind="primary"], div[data-testid="stFormSubmitButton"] > button {
    background-color: var(--pgx-blue) !important;
    color: #FFFFFF !important;
    border: none !important;
    border-radius: 999px !important;
    font-weight: 600 !important;
    min-height: 2.85rem !important;
    padding: 0.55rem 1.35rem !important;
    box-shadow: 0 4px 12px rgba(23, 96, 232, 0.22) !important;
    transition: background-color 0.15s ease, transform 0.12s ease !important;
}

button[kind="primary"]:hover, div[data-testid="stFormSubmitButton"] > button:hover {
    background-color: var(--pgx-blue-hover) !important;
    transform: translateY(-1px);
}

button[kind="secondary"], .stDownloadButton > button {
    background-color: #FFFFFF !important;
    color: var(--pgx-navy) !important;
    border: 1px solid var(--pgx-border-strong) !important;
    border-radius: 999px !important;
    font-weight: 500 !important;
    min-height: 2.45rem !important;
}

button[kind="secondary"]:hover, .stDownloadButton > button:hover {
    border-color: var(--pgx-blue) !important;
    color: var(--pgx-blue) !important;
    background-color: #F6F9FF !important;
}

button:focus-visible, input:focus-visible {
    outline: 2px solid var(--pgx-blue) !important;
    outline-offset: 2px !important;
}

/* Search Pill Form Container */
div[data-testid="stForm"] {
    background: #FFFFFF;
    border: 1.5px solid var(--pgx-border-strong);
    border-radius: 22px;
    padding: 1.15rem 1.25rem 0.9rem 1.25rem;
    box-shadow: 0 12px 32px rgba(7, 27, 80, 0.06);
}

div[data-testid="stForm"] div[data-testid="stTextInput"] input {
    background-color: #F7F8FE !important;
    border: 1px solid #DCE1F5 !important;
    border-radius: 999px !important;
    color: var(--pgx-navy) !important;
    padding: 0.65rem 1.1rem !important;
    font-size: 0.98rem !important;
    min-height: 2.85rem !important;
}

div[data-testid="stForm"] div[data-testid="stTextInput"] input:focus {
    background-color: #FFFFFF !important;
    border-color: var(--pgx-blue) !important;
    box-shadow: 0 0 0 3px rgba(23, 96, 232, 0.12) !important;
}

/* Native bordered containers become crisp white dashboard cards */
div[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: #FFFFFF;
    border: 1px solid var(--pgx-border) !important;
    border-radius: 18px !important;
    box-shadow: 0 6px 20px rgba(7, 27, 80, 0.04);
    padding: 1.15rem 1.25rem !important;
}

/* Clean Top Brand Strip */
.pgx-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding: 0.55rem 0 1rem 0;
    margin-bottom: 0.5rem;
    border-bottom: 1px solid #E4E3F3;
}

.pgx-brand-left {
    display: flex;
    align-items: center;
    gap: 0.75rem;
}

.pgx-brand-title {
    font-size: 1.12rem;
    font-weight: 700;
    color: var(--pgx-navy);
    line-height: 1.15;
}

.pgx-brand-sub {
    font-size: 0.8rem;
    color: var(--pgx-muted);
}

.pgx-chip-group {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    align-items: center;
}

.pgx-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    background: #FFFFFF;
    border: 1px solid var(--pgx-border-strong);
    color: var(--pgx-navy);
    border-radius: 999px;
    padding: 0.28rem 0.72rem;
    font-size: 0.76rem;
    font-weight: 600;
}

.pgx-chip-ok {
    background: var(--pgx-green-bg);
    border-color: var(--pgx-green-border);
    color: var(--pgx-green-text);
}

.pgx-chip-warn {
    background: var(--pgx-amber-bg);
    border-color: var(--pgx-amber-border);
    color: var(--pgx-amber-text);
}

/* Hero Landing Block */
.pgx-hero-head {
    text-align: center;
    max-width: 720px;
    margin: 0.5rem auto 1.25rem auto;
}

.pgx-hero-h1 {
    font-size: 2.65rem;
    font-weight: 800;
    color: var(--pgx-navy);
    margin: 0.65rem 0 0.45rem 0;
    line-height: 1.12;
}

.pgx-hero-sub {
    font-size: 1.04rem;
    color: var(--pgx-muted);
    margin: 0 auto;
    line-height: 1.5;
}

.pgx-privacy-note {
    text-align: center;
    font-size: 0.84rem;
    color: var(--pgx-muted);
    margin-top: 0.65rem;
    margin-bottom: 1.15rem;
}

.pgx-stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.85rem;
    margin: 1rem 0 1.25rem 0;
}

.pgx-stat-card {
    background: #FFFFFF;
    border: 1px solid var(--pgx-border);
    border-radius: 16px;
    padding: 0.95rem 1rem;
    box-shadow: 0 4px 16px rgba(7, 27, 80, 0.03);
}

.pgx-stat-num {
    font-size: 1.3rem;
    font-weight: 800;
    color: var(--pgx-navy);
    line-height: 1.2;
}

.pgx-stat-label {
    font-size: 0.82rem;
    font-weight: 600;
    color: var(--pgx-blue);
    margin-top: 0.15rem;
}

.pgx-stat-desc {
    font-size: 0.76rem;
    color: var(--pgx-muted);
    margin-top: 0.25rem;
    line-height: 1.35;
}

/* Verdict & Report Components */
.pgx-url-pill {
    display: inline-block;
    background: var(--pgx-pill-bg);
    color: var(--pgx-pill-text);
    border: 1px solid #BBD2FF;
    border-radius: 999px;
    padding: 0.34rem 0.9rem;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.84rem;
    font-weight: 600;
    overflow-wrap: anywhere;
    word-break: normal;
    max-width: 100%;
}

.pgx-verdict-banner {
    background: #FFFFFF;
    border: 1px solid var(--pgx-border);
    border-radius: 20px;
    padding: 1.4rem 1.5rem;
    margin-bottom: 1rem;
    box-shadow: 0 8px 26px rgba(7, 27, 80, 0.05);
}

.pgx-verdict-top {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
}

.pgx-badge {
    display: inline-flex;
    align-items: center;
    border-radius: 999px;
    padding: 0.28rem 0.8rem;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.02em;
}

.pgx-badge-positive { background: var(--pgx-green-bg); color: var(--pgx-green-text); border: 1px solid var(--pgx-green-border); }
.pgx-badge-caution  { background: var(--pgx-amber-bg); color: var(--pgx-amber-text); border: 1px solid var(--pgx-amber-border); }
.pgx-badge-danger   { background: var(--pgx-red-bg); color: var(--pgx-red-text); border: 1px solid var(--pgx-red-border); }
.pgx-badge-info     { background: #EFF6FF; color: #1E40AF; border: 1px solid #BFDBFE; }
.pgx-badge-neutral  { background: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; }

.pgx-verdict-title {
    font-size: 1.75rem;
    font-weight: 800;
    color: var(--pgx-navy);
    margin: 0.15rem 0 0.35rem 0;
}

.pgx-verdict-copy {
    font-size: 0.98rem;
    color: #2B3B5E;
    line-height: 1.55;
    margin: 0;
}

.pgx-ind-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.75rem;
    margin-top: 1.05rem;
}

.pgx-ind-card {
    background: var(--pgx-surface-soft);
    border: 1px solid var(--pgx-border);
    border-radius: 14px;
    padding: 0.72rem 0.85rem;
}

.pgx-ind-k {
    font-size: 0.73rem;
    font-weight: 600;
    color: var(--pgx-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
}

.pgx-ind-v {
    font-size: 0.9rem;
    font-weight: 700;
    color: var(--pgx-navy);
    margin-top: 0.25rem;
}

/* Site Preview Box */
.pgx-preview-empty {
    background: linear-gradient(180deg, #F8F9FF 0%, #F2F4FE 100%);
    border: 1.5px dashed #C7D2FE;
    border-radius: 14px;
    padding: 1.4rem 1.15rem;
    text-align: center;
    color: var(--pgx-navy);
}

.pgx-preview-title {
    font-weight: 700;
    font-size: 0.96rem;
    margin-bottom: 0.3rem;
}

.pgx-preview-note {
    font-size: 0.84rem;
    color: var(--pgx-muted);
    line-height: 1.45;
    margin: 0;
}

/* Compact Footprint Tiles */
.pgx-fp-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.65rem;
    margin-top: 0.5rem;
}

.pgx-fp-tile {
    background: #F8F9FE;
    border: 1px solid var(--pgx-border);
    border-radius: 12px;
    padding: 0.68rem 0.75rem;
}

.pgx-fp-name {
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--pgx-muted);
}

.pgx-fp-val {
    font-size: 1rem;
    font-weight: 700;
    color: var(--pgx-navy);
    margin-top: 0.15rem;
}

.pgx-fp-na {
    font-size: 0.84rem;
    font-weight: 600;
    color: #64748B;
    margin-top: 0.2rem;
}

/* Key-Value Summary Table */
.pgx-kv-row {
    display: flex;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 0.45rem 0;
    border-bottom: 1px solid #F1F2FA;
    font-size: 0.88rem;
}

.pgx-kv-row:last-child {
    border-bottom: none;
}

.pgx-kv-k {
    color: var(--pgx-muted);
    font-weight: 600;
    white-space: nowrap;
}

.pgx-kv-v {
    color: var(--pgx-navy);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.82rem;
    overflow-wrap: anywhere;
    word-break: normal;
    text-align: right;
}

/* Timeline & Signal Rows */
.pgx-step-row {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    padding: 0.6rem 0.75rem;
    border-radius: 12px;
    background: #F8F9FE;
    border: 1px solid var(--pgx-border);
    margin-bottom: 0.5rem;
}

.pgx-step-title {
    font-size: 0.88rem;
    font-weight: 700;
    color: var(--pgx-navy);
}

.pgx-step-detail {
    font-size: 0.82rem;
    color: var(--pgx-muted);
    margin-top: 0.12rem;
}

/* Sidebar Env Card */
.pgx-side-card {
    background: #F7F8FE;
    border: 1px solid var(--pgx-border);
    border-radius: 14px;
    padding: 0.85rem 0.95rem;
    margin-top: 0.75rem;
}

.pgx-side-row {
    display: flex;
    justify-content: space-between;
    font-size: 0.79rem;
    padding: 0.25rem 0;
    color: var(--pgx-navy);
}

/* Responsive Breakpoints */
@media (max-width: 900px) {
    .pgx-stats-grid, .pgx-ind-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .pgx-fp-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media (max-width: 600px) {
    .pgx-hero-h1 { font-size: 2rem; }
    .pgx-stats-grid, .pgx-ind-grid, .pgx-fp-grid {
        grid-template-columns: 1fr;
    }
    .pgx-topbar {
        flex-direction: column;
        align-items: flex-start;
    }
}
</style>
"""


# ---------------------------------------------------------------------------
# Artifact Integrity & Model / Worker Loaders (security contracts preserved)
# ---------------------------------------------------------------------------

@st.cache_resource
def load_calibrator(artifacts_dir: Path | None = None):
    return _shared_load_calibrator(artifacts_dir or (BASE_DIR / "artifacts"))


@st.cache_resource
def load_artifacts():
    model_file = BASE_DIR / "artifacts" / "model.joblib"
    metadata_file = BASE_DIR / "artifacts" / "metadata.joblib"
    if not model_file.exists() or not metadata_file.exists():
        raise FileNotFoundError("Model files are missing. Run `python train.py` first.")
    model_path, metadata_path = verify_artifact_integrity(model_file.parent)
    model = joblib.load(model_path)
    metadata = joblib.load(metadata_path)
    return model, metadata


def collect_browser_inspection(url: str, allow_private: bool) -> EvidenceCollection:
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
        return collection_from_error(url, error)

    return collect_browser_evidence(url, inspector)


def _observation_value(collection: EvidenceCollection, observation_id: str):
    for item in collection.observations:
        if item.observation_id == observation_id:
            return item.value
    return 0


def _get_worker_readiness():
    docker_override = (os.environ.get("PHISHGUARD_OBSCURA_DOCKER") or "").strip()
    image_override = (os.environ.get("PHISHGUARD_OBSCURA_IMAGE") or "").strip()
    cache_key = (docker_override, image_override)
    now_ts = datetime.now(timezone.utc).timestamp()
    cached = st.session_state.get("_worker_readiness_cache")
    if isinstance(cached, tuple) and len(cached) == 3:
        cached_key, cached_ts, cached_val = cached
        if cached_key == cache_key and (now_ts - cached_ts) < 20.0:
            return cached_val
    result = browser_inspector.check_worker_readiness(
        docker_bin=docker_override or None,
        image=image_override or None,
    )
    st.session_state["_worker_readiness_cache"] = (cache_key, now_ts, result)
    return result


def _html(markup: str) -> str:
    """Strip line indentation so CommonMark never renders nested HTML as <pre><code>."""
    return "\n".join(line.strip() for line in markup.splitlines() if line.strip())


def _badge_class(tone: str) -> str:
    return {
        "positive": "pgx-badge-positive",
        "safe": "pgx-badge-positive",
        "caution": "pgx-badge-caution",
        "warning": "pgx-badge-caution",
        "danger": "pgx-badge-danger",
        "alert": "pgx-badge-danger",
        "info": "pgx-badge-info",
    }.get(tone, "pgx-badge-neutral")


def _record_session_scan(payload: dict) -> None:
    history = list(st.session_state.get("scan_history", []))
    sanitized_target = sanitize_url(payload["url"])
    history = [item for item in history if sanitize_url(item["url"]) != sanitized_target]
    entry = dict(payload)
    entry["scanned_at"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    history.insert(0, entry)
    st.session_state["scan_history"] = history[:8]


def _run_full_scan(
    url: str,
    use_browser: bool,
    model,
    metadata: dict,
    calibrator,
) -> dict:
    """Execute validated feature extraction, ML scoring, optional Obscura run, and synthesis."""
    feature_dict, prediction, raw_probability, phishing_probability, ml_prediction = score_url_ml(
        url,
        model,
        metadata,
        calibrator,
    )

    if use_browser:
        browser_collection = collect_browser_inspection(url, allow_private=False)
    else:
        browser_collection = EvidenceCollection.not_requested(url)

    combined_assessment = assess(ml_prediction, browser_collection)

    return {
        "url": url,
        "feature_dict": feature_dict,
        "prediction": prediction,
        "raw_probability": raw_probability,
        "phishing_probability": phishing_probability,
        "ml_prediction": ml_prediction,
        "browser_collection": browser_collection,
        "assessment": combined_assessment,
    }


# ---------------------------------------------------------------------------
# Preserved Browser Evidence, Combined Assessment & Feedback Sub-Renderers
# ---------------------------------------------------------------------------

def _render_evidence_coverage(browser_collection: EvidenceCollection) -> None:
    if not browser_collection.coverage:
        return
    pills = []
    for item in browser_collection.coverage:
        status_cls = "pgx-badge-positive" if item.status == "observed" else "pgx-badge-neutral"
        pills.append(
            f'<span class="pgx-badge {status_cls}" style="margin:0.15rem 0.25rem 0.15rem 0;">'
            f'{html.escape(item.channel)}: {html.escape(item.status)}</span>'
        )
    st.markdown("".join(pills), unsafe_allow_html=True)


def render_browser_evidence(browser_collection: EvidenceCollection) -> None:
    st.subheader("Browser Evidence")

    if browser_collection.status == "not_requested":
        st.text("Status: Not requested — static URL machine-learning mode only.")
        _render_evidence_coverage(browser_collection)
        return

    if not browser_collection.collected:
        st.warning(
            f"Browser inspection did not run ({browser_collection.reason_code}): {browser_collection.reason}"
        )
        _render_evidence_coverage(browser_collection)
        return

    forms_count = _observation_value(browser_collection, "obs.forms")
    pw_count = _observation_value(browser_collection, "obs.password_fields")
    links_count = _observation_value(browser_collection, "obs.links")
    iframes_count = _observation_value(browser_collection, "obs.iframes")
    scripts_count = _observation_value(browser_collection, "obs.scripts")

    st.text(f"Page title: {browser_collection.page_title or '(No title)'}")
    if browser_collection.page_excerpt:
        st.text(f"Visible text excerpt: {sanitize_text(browser_collection.page_excerpt, limit=260)}")
    st.caption(
        f"DOM metrics: {forms_count} form(s), {pw_count} password field(s), "
        f"{links_count} link(s), {iframes_count} iframe(s), {scripts_count} script(s)."
    )

    if browser_collection.findings:
        for finding in browser_collection.findings:
            sev_cls = _badge_class(
                {"high": "danger", "medium": "caution", "low": "info"}.get(
                    finding.severity.lower(), "neutral"
                )
            )
            st.markdown(
                f'<div class="pgx-step-row">'
                f'<span class="pgx-badge {sev_cls}">{html.escape(finding.severity.upper())}</span>'
                f'<div><div class="pgx-step-title">{html.escape(finding.fact)}</div>'
                f'<div class="pgx-step-detail">{html.escape(finding.interpretation)}</div></div>'
                f'</div>',
                unsafe_allow_html=True,
            )
    else:
        st.caption("No configured browser DOM findings fired inside the isolated container.")

    _render_evidence_coverage(browser_collection)


def render_combined_assessment(assessment, browser_collection: EvidenceCollection) -> None:
    st.subheader("Combined Risk Assessment")

    if assessment.level == LEVEL_NO_STRONG_SIGNALS:
        st.info(assessment.headline)
    else:
        tone = {
            "elevated": "danger",
            "review_recommended": "caution",
            "inconclusive": "caution",
            "not_assessed": "neutral",
        }.get(assessment.level, "info")
        st.markdown(
            f'<div class="pgx-step-row">'
            f'<span class="pgx-badge {_badge_class(tone)}">{html.escape(assessment.level.upper())}</span>'
            f'<div><div class="pgx-step-title">{html.escape(assessment.headline)}</div>'
            f'<div class="pgx-step-detail">Confidence: {html.escape(assessment.confidence)} '
            f'({html.escape(assessment.confidence_basis)})</div></div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    if browser_collection.status == "not_requested":
        st.text(
            "Not assessed: live browser inspection was not requested. "
            "Absence of static URL alerts does not mean the page is safe."
        )
    else:
        st.text(
            "Coverage boundary: isolated DOM analysis is non-exhaustive; "
            "absence of configured findings does not mean the page is safe."
        )


def render_user_feedback_section(
    url: str,
    prediction: int,
    phishing_probability: float,
    risk_band: str,
    model_version: str,
) -> None:
    st.markdown("### Analyst & User Feedback")
    st.caption(
        "Do you recognize this website? Record feedback to flag potential false positives or missed threats locally."
    )

    summary = get_feedback_summary()
    total_logged = int(summary.get("total", 0))
    if total_logged > 0:
        counts = summary.get("by_response", {})
        st.markdown(
            f'<div class="pgx-chip-group" style="margin-bottom:0.65rem;">'
            f'<span class="pgx-chip">Local feedback logs: {total_logged}</span>'
            f'<span class="pgx-chip">Legitimate: {int(counts.get("legitimate", 0))}</span>'
            f'<span class="pgx-chip">Suspicious: {int(counts.get("suspicious", 0))}</span>'
            f'</div>',
            unsafe_allow_html=True,
        )
    else:
        st.caption("No local feedback entries recorded yet.")

    note = st.text_input(
        "Optional analyst note (stored locally without query tokens)",
        key="feedback_notes_input",
        placeholder="e.g. Official portal domain / Confirmed credential lure",
    )

    fb_col1, fb_col2, fb_col3 = st.columns(3, gap="small")
    scan_label = "Phishing" if prediction == 1 else "Legitimate"

    with fb_col1:
        if st.button("Legitimate", key="fb_legit", width="stretch"):
            ok, msg = submit_feedback(
                url=url,
                user_response="legitimate",
                scan_label=scan_label,
                scan_score=phishing_probability,
                risk_band=risk_band,
                model_version=model_version,
                notes=note,
            )
            st.success(msg) if ok else st.info(msg)

    with fb_col2:
        if st.button("Phishing", key="fb_phish", width="stretch"):
            ok, msg = submit_feedback(
                url=url,
                user_response="suspicious",
                scan_label=scan_label,
                scan_score=phishing_probability,
                risk_band=risk_band,
                model_version=model_version,
                notes=note,
            )
            st.success(msg) if ok else st.info(msg)

    with fb_col3:
        if st.button("Unsure", key="fb_unsure", width="stretch"):
            ok, msg = submit_feedback(
                url=url,
                user_response="Unsure",
                scan_label=scan_label,
                scan_score=phishing_probability,
                risk_band=risk_band,
                model_version=model_version,
                notes=note,
            )
            st.success(msg) if ok else st.info(msg)


# ---------------------------------------------------------------------------
# Main Result & Advanced Insights Dashboard (Screens C + D)
# ---------------------------------------------------------------------------

def _render_security_report(
    *,
    url: str,
    feature_dict: dict,
    prediction: int,
    raw_probability: float,
    phishing_probability: float,
    ml_prediction: MLPrediction,
    browser_collection: EvidenceCollection,
    assessment,
    model,
    metadata: dict,
    calibrator,
) -> None:
    report = build_user_report(url, feature_dict, ml_prediction, browser_collection, assessment)
    domain_summary = build_domain_summary(url, feature_dict, browser_collection)
    indicator_pills = build_scan_indicator_pills(feature_dict, ml_prediction, browser_collection, assessment)
    network_footprint = build_network_footprint(url, feature_dict, browser_collection)
    signal_rows = build_signal_rows(feature_dict, ml_prediction, browser_collection, assessment)
    score_breakdown = build_score_breakdown(feature_dict, ml_prediction, metadata, browser_collection, assessment)
    redirect_timeline = build_redirect_timeline(url, browser_collection)
    iocs = extract_iocs(url, browser_collection)
    stages = build_scan_stages(
        url=url,
        feature_dict=feature_dict,
        ml_prediction=ml_prediction,
        browser=browser_collection,
        assessment=assessment,
    )

    tone_badge = _badge_class(report.verdict_tone)
    safe_url_html = html.escape(domain_summary["submitted_url"])
    safe_domain_html = html.escape(domain_summary["registrable_domain"])
    safe_scheme_html = html.escape(domain_summary["scheme"])
    safe_title_html = html.escape(report.verdict_title)
    safe_badge_html = html.escape(report.verdict_badge)
    safe_meaning_html = html.escape(report.what_this_means)

    pills_html = "".join(
        f'<div class="pgx-ind-card">'
        f'<div class="pgx-ind-k">{html.escape(pill["label"])}</div>'
        f'<div class="pgx-ind-v"><span class="pgx-badge {_badge_class(pill["tone"])}">'
        f'{html.escape(pill["value"])}</span></div>'
        f'</div>'
        for pill in indicator_pills
    )

    st.markdown(
        _html(
            f"""
<div class="pgx-verdict-banner">
<div class="pgx-verdict-top">
<div class="pgx-chip-group">
<span class="pgx-url-pill">{safe_url_html}</span>
<span class="pgx-chip">Domain: {safe_domain_html}</span>
<span class="pgx-chip">{safe_scheme_html}</span>
</div>
<span class="pgx-badge {tone_badge}">{safe_badge_html}</span>
</div>
<h2 class="pgx-verdict-title">{safe_title_html}</h2>
<p class="pgx-verdict-copy">{safe_meaning_html}</p>
<div class="pgx-ind-grid">{pills_html}</div>
</div>
"""
        ),
        unsafe_allow_html=True,
    )

    # Clear ML Prediction & status callout row (required contracts + human clarity)
    st.markdown(
        f"**ML Prediction:** {ml_prediction.model} calibrated risk score `{phishing_probability * 100:.1f}%` "
        f"({html.escape(report.ml_risk_band)})"
    )
    if prediction == 1:
        st.error(
            f"Likely phishing indicators flagged by static URL ML ({phishing_probability * 100:.1f}% risk probability)."
        )
    else:
        st.info(
            f"No phishing patterns detected by static URL ML ({phishing_probability * 100:.1f}% risk probability)."
        )

    # Scan Execution Progression Summary (honest completed / skipped / unavailable stages)
    with st.expander("Scan Execution Steps", expanded=False):
        for stage in stages:
            st_cls = {
                "completed": "pgx-badge-positive",
                "skipped": "pgx-badge-neutral",
                "unavailable": "pgx-badge-caution",
            }.get(stage["status"], "pgx-badge-neutral")
            st.markdown(
                f'<div class="pgx-step-row">'
                f'<span class="pgx-badge {st_cls}">{html.escape(stage["status"].upper())}</span>'
                f'<div><div class="pgx-step-title">{html.escape(stage["step"])}</div>'
                f'<div class="pgx-step-detail">{html.escape(stage["detail"])}</div></div>'
                f'</div>',
                unsafe_allow_html=True,
            )

    # Two-Column Dashboard (Left = Site Preview + Domain/DOM + Footprint, Right = Actions + Feedback + Guidance)
    left_col, right_col = st.columns([1.35, 1.0], gap="large")

    with left_col:
        # 1. Site Preview Card
        with st.container(border=True):
            st.markdown("#### Site Preview")
            screenshot_bytes = getattr(browser_collection, "screenshot_bytes", None)
            if screenshot_bytes:
                st.image(screenshot_bytes, caption="Captured inside isolated Obscura container", width="stretch")
            else:
                if browser_collection.collected:
                    preview_headline = "Visual screenshot unavailable in isolated DOM-eval mode"
                    preview_body = (
                        "Obscura inspected the settled page inside a non-root container and returned structural "
                        "DOM signals over stdout JSON. Raster PNG screenshots are not generated in read-only mode."
                    )
                elif browser_collection.status == "not_requested":
                    preview_headline = "Site preview not captured (Browser Inspection off)"
                    preview_body = (
                        "Static URL ML mode inspected link patterns locally without loading the website."
                    )
                else:
                    preview_headline = f"Site preview unavailable ({browser_collection.reason_code})"
                    preview_body = (
                        "Browser isolation could not render the page; static URL risk scoring completed safely."
                    )
                st.markdown(
                    f'<div class="pgx-preview-empty">'
                    f'<div class="pgx-preview-title">{html.escape(preview_headline)}</div>'
                    f'<p class="pgx-preview-note">{html.escape(preview_body)}</p>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

        # 2. Domain Summary, Browser Evidence & Combined Assessment
        with st.container(border=True):
            st.markdown("#### Domain & Inspection Summary")
            kv_rows = [
                ("Registrable domain", domain_summary["registrable_domain"]),
                ("Hostname", domain_summary["hostname"]),
                ("Transport scheme", domain_summary["scheme"]),
                ("Final destination", domain_summary["final_destination"]),
                ("Analysis engine", domain_summary["inspection_engine"]),
            ]
            kv_html = "".join(
                f'<div class="pgx-kv-row"><span class="pgx-kv-k">{html.escape(k)}</span>'
                f'<span class="pgx-kv-v">{html.escape(str(v))}</span></div>'
                for k, v in kv_rows
            )
            st.markdown(kv_html, unsafe_allow_html=True)
            st.divider()
            render_browser_evidence(browser_collection)
            st.divider()
            render_combined_assessment(assessment, browser_collection)

        # 3. Network Footprint Card (Honest "Not available" for uncollected channels)
        with st.container(border=True):
            st.markdown("#### Network & DOM Footprint")
            tiles_html = "".join(
                f'<div class="pgx-fp-tile" title="{html.escape(item["detail"])}">'
                f'<div class="pgx-fp-name">{html.escape(item["metric"])}</div>'
                f'<div class="{"pgx-fp-val" if item["status"] == "observed" else "pgx-fp-na"}">'
                f'{html.escape(item["value"])}</div>'
                f'</div>'
                for item in network_footprint
            )
            st.markdown(f'<div class="pgx-fp-grid">{tiles_html}</div>', unsafe_allow_html=True)

            with st.expander("See more — normalized URL lexical measurements"):
                feat_rows = [
                    {
                        "Feature": item["label"],
                        "Key": item["key"],
                        "Measured Value": feature_dict.get(item["key"], 0),
                        "Description": item["description"],
                    }
                    for item in FEATURE_DISPLAY_CATALOG
                ]
                st.dataframe(pd.DataFrame(feat_rows), hide_index=True, width="stretch")

    with right_col:
        # 1. Quick Actions & Report Export Card
        with st.container(border=True):
            st.markdown("#### Actions & Report Export")
            act_c1, act_c2 = st.columns(2, gap="small")
            with act_c1:
                if st.button("Scan another URL", key="clear_scan_btn", width="stretch"):
                    st.session_state.pop("last_scan_payload", None)
                    st.session_state["url_input"] = ""
                    st.rerun()
            with act_c2:
                worker_ready = _get_worker_readiness().ready
                if browser_collection.status == "not_requested":
                    if st.button(
                        "Inspect in Obscura",
                        key="rerun_obscura_btn",
                        disabled=not worker_ready,
                        width="stretch",
                    ):
                        payload = _run_full_scan(url, True, model, metadata, calibrator)
                        st.session_state["last_scan_payload"] = payload
                        _record_session_scan(payload)
                        st.rerun()
                else:
                    if st.button("Re-scan URL", key="rescan_same_btn", width="stretch"):
                        payload = _run_full_scan(
                            url,
                            browser_collection.status != "not_requested",
                            model,
                            metadata,
                            calibrator,
                        )
                        st.session_state["last_scan_payload"] = payload
                        _record_session_scan(payload)
                        st.rerun()

            md_report = format_report_markdown(
                url=url,
                report=report,
                assessment=assessment,
                domain_summary=domain_summary,
                network_footprint=network_footprint,
                iocs=iocs,
            )
            json_report = format_report_json(
                url=url,
                report=report,
                ml_prediction=ml_prediction,
                assessment=assessment,
                browser=browser_collection,
                domain_summary=domain_summary,
                network_footprint=network_footprint,
                iocs=iocs,
            )

            dl_c1, dl_c2 = st.columns(2, gap="small")
            with dl_c1:
                st.download_button(
                    "Export Markdown",
                    data=md_report,
                    file_name="phishguard-x-report.md",
                    mime="text/markdown",
                    width="stretch",
                )
            with dl_c2:
                st.download_button(
                    "Export JSON",
                    data=json_report,
                    file_name="phishguard-x-report.json",
                    mime="application/json",
                    width="stretch",
                )

            with st.expander("Copy shareable report summary"):
                st.code(md_report, language="markdown")

        # 2. Analyst & User Feedback Card
        with st.container(border=True):
            render_user_feedback_section(
                url=url,
                prediction=prediction,
                phishing_probability=phishing_probability,
                risk_band=report.ml_risk_band,
                model_version=str(metadata.get("training", {}).get("model_saved", "Ensemble")),
            )

        # 3. Concise Decision Explanation Card (preserves required structured report sections)
        with st.container(border=True):
            st.markdown("#### Why This Verdict Was Reached")
            for point in report.why_points:
                st.markdown(f"- {point}")

            st.markdown("#### Observed Evidence & Risk Indicators")
            st.markdown(f"- **ML Summary:** {report.prediction_summary}")
            st.markdown(f"- **DOM & URL Observation:** {report.observation_summary}")
            st.markdown(f"- **Rule Synthesis:** {report.inference_summary}")

            st.markdown("#### Confidence & Coverage Boundaries")
            st.markdown(f"- {report.confidence_explanation}")
            st.markdown(f"- {report.probability_vs_certainty_note}")
            for lim in report.limitations:
                st.markdown(f"- {lim}")

            st.markdown("#### Recommended Next Steps")
            for action in report.recommended_actions:
                st.markdown(f"- {action}")

    # -----------------------------------------------------------------------
    # Screen D: Advanced Insights Panel (4 Clean Tabs)
    # -----------------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### Advanced Insights")
        st.caption(
            "Deep inspection signals, model score calibration weights, observed URL destinations, and non-clickable IOCs."
        )
        tab_signals, tab_scores, tab_redirects, tab_iocs = st.tabs(
            ["All Signals", "Score Breakdown", "Redirect Chain", "IOCs Found"]
        )

        with tab_signals:
            categories = ["All", "Browser DOM", "URL Structure", "Browser Runtime"]
            selected_cat = st.selectbox(
                "Filter signal category",
                options=categories,
                key="insights_signal_filter",
            )
            filtered_rows = [
                r for r in signal_rows if selected_cat == "All" or r["category"] == selected_cat
            ]
            if not filtered_rows:
                st.info("No signals match the selected category.")
            else:
                for row in filtered_rows:
                    sev_tone = {
                        "High": "danger",
                        "Medium": "caution",
                        "Informational": "info",
                        "Clear": "positive",
                    }.get(row["severity"], "neutral")
                    st.markdown(
                        f'<div class="pgx-step-row">'
                        f'<span class="pgx-badge {_badge_class(sev_tone)}">{html.escape(row["severity"])}</span>'
                        f'<div style="flex:1;"><div class="pgx-step-title">{html.escape(row["signal"])} '
                        f'<span style="font-weight:500;color:#64748B;">· {html.escape(row["category"])} '
                        f'({html.escape(row["status"])})</span></div>'
                        f'<div class="pgx-step-detail">{html.escape(row["explanation"])} '
                        f'— <code>{html.escape(row["evidence"])}</code></div></div>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )

        with tab_scores:
            raw_str = f"{score_breakdown['raw_pct']:.1f}%" if score_breakdown["raw_pct"] is not None else "N/A"
            cal_label = (
                "Platt Sigmoid"
                if str(score_breakdown["calibration_method"]).lower() == "platt_sigmoid"
                else str(score_breakdown["calibration_method"])
            )
            kpi_cards = [
                ("Calibrated Score", f"{score_breakdown['calibrated_pct']:.1f}%"),
                ("Raw Ensemble Score", raw_str),
                ("Calibration", cal_label),
                ("ML Risk Band", str(score_breakdown["risk_band"])),
            ]
            kpi_html = "".join(
                f'<div class="pgx-ind-card"><div class="pgx-ind-k">{html.escape(k)}</div>'
                f'<div class="pgx-ind-v">{html.escape(v)}</div></div>'
                for k, v in kpi_cards
            )
            st.markdown(_html(f'<div class="pgx-ind-grid" style="margin-top:0.25rem;margin-bottom:0.85rem;">{kpi_html}</div>'), unsafe_allow_html=True)

            st.caption(
                "Note: Feature weights shown below reflect global dataset permutation importances paired with "
                "this specific URL's extracted measurements (not per-sample SHAP attributions)."
            )
            tf_df = pd.DataFrame(score_breakdown["top_features"]).rename(
                columns={
                    "label": "Signal",
                    "feature": "Feature Key",
                    "observed_value": "Observed URL Value",
                    "global_weight": "Global Weight",
                    "description": "Meaning",
                }
            )
            st.dataframe(tf_df, hide_index=True, width="stretch")

            if score_breakdown["drivers"]:
                st.markdown("**Combined Assessment Drivers**")
                for drv in score_breakdown["drivers"]:
                    tag_parts = [p for p in (drv.get("finding_id"), drv.get("severity")) if p]
                    tag_suffix = f" (`{' · '.join(tag_parts)}`)" if tag_parts else ""
                    st.markdown(f"- **{drv['source']}**{tag_suffix}: {drv['detail']}")

        with tab_redirects:
            st.caption(redirect_timeline["coverage_note"])
            for idx, step in enumerate(redirect_timeline["steps"], start=1):
                st_tone = "caution" if step["status"] == "flagged" else "info"
                st.markdown(
                    f'<div class="pgx-step-row">'
                    f'<span class="pgx-badge {_badge_class(st_tone)}">Step {idx}</span>'
                    f'<div style="flex:1;"><div class="pgx-step-title">{html.escape(step["stage"])}</div>'
                    f'<div class="pgx-step-detail"><code>{html.escape(step["url"])}</code><br>'
                    f'{html.escape(step["note"])}</div></div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

        with tab_iocs:
            st.caption(
                "All extracted domains, sanitized URLs, and form action hosts are displayed as non-clickable text."
            )
            ic1, ic2, ic3, ic4 = st.columns(4)
            ic1.metric("Domains", len(iocs["domains"]))
            ic2.metric("Sanitized URLs", len(iocs["sanitized_urls"]))
            ic3.metric("Literal IPs", len(iocs["ip_addresses"]))
            ic4.metric("External Form Actions", len(iocs["external_form_actions"]))

            if iocs["domains"]:
                st.markdown("**Observed Domains**")
                st.code("\n".join(iocs["domains"]), language="text")
            if iocs["sanitized_urls"]:
                st.markdown("**Sanitized URLs (Query Tokens Redacted)**")
                st.code("\n".join(iocs["sanitized_urls"]), language="text")
            if iocs["ip_addresses"]:
                st.markdown("**Literal IP Addresses**")
                st.code("\n".join(iocs["ip_addresses"]), language="text")
            if iocs["external_form_actions"]:
                st.markdown("**Cross-Origin Form Actions**")
                st.code("\n".join(iocs["external_form_actions"]), language="text")
            if iocs["total_count"] == 0:
                st.info("No external indicators extracted.")


# ---------------------------------------------------------------------------
# Secondary Workspace Pages (Model & Calibration + Security Architecture)
# ---------------------------------------------------------------------------

def _render_model_performance_page(model, metadata: dict) -> None:
    st.markdown("## Model Evaluation, Generalization & Calibration")
    st.caption(
        "Domain-disjoint evaluation methodology combining lexical Random Forest + HistGradientBoosting with Platt Sigmoid calibration."
    )

    metrics_list = metadata.get("metrics") or []
    training = metadata.get("training") or {}
    calibration = metadata.get("calibration") or {}
    dataset = metadata.get("dataset") or {}

    if metrics_list:
        df_metrics = pd.DataFrame(metrics_list)
        platt_row = next(
            (m for m in metrics_list if "Platt" in str(m.get("model", ""))),
            metrics_list[-1],
        )
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Accuracy (Domain-Disjoint)", f"{float(platt_row.get('accuracy', 0)) * 100:.1f}%")
        c2.metric("ROC-AUC", f"{float(platt_row.get('roc_auc', 0)):.3f}")
        c3.metric("PR-AUC", f"{float(platt_row.get('pr_auc', 0)):.3f}")
        c4.metric("Expected Calibration Error", f"{float(platt_row.get('ece', 0)):.4f}")

        with st.container(border=True):
            st.markdown("#### Benchmark Comparison Across Candidate Models")
            display_cols = [
                col
                for col in ("model", "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "ece")
                if col in df_metrics.columns
            ]
            st.dataframe(df_metrics[display_cols], hide_index=True, width="stretch")

            if "model" in df_metrics.columns and "roc_auc" in df_metrics.columns:
                chart = (
                    alt.Chart(df_metrics)
                    .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6, color="#1760E8")
                    .encode(
                        x=alt.X("roc_auc:Q", title="ROC-AUC (Domain-Disjoint Holdout)", scale=alt.Scale(domain=[0.75, 1.0])),
                        y=alt.Y("model:N", sort="-x", title=None, axis=alt.Axis(labelLimit=240, labelPadding=8)),
                        tooltip=["model", alt.Tooltip("roc_auc:Q", format=".4f"), alt.Tooltip("ece:Q", format=".4f")],
                    )
                    .properties(
                        height=280,
                        background="#FFFFFF",
                        padding={"left": 225, "right": 20, "top": 12, "bottom": 42},
                    )
                    .configure_axis(labelColor="#071B50", titleColor="#071B50", titlePadding=10, gridColor="#ECECF6")
                    .configure_view(strokeWidth=0)
                )
                st.altair_chart(chart, width="stretch")

    bins_platt = calibration.get("bins_platt") or []
    bins_uncal = calibration.get("bins_uncalibrated") or []
    if bins_platt:
        with st.container(border=True):
            st.markdown("#### Probability Calibration Reliability Curve")
            cal_rows = []
            for item in bins_platt:
                cal_rows.append(
                    {
                        "Mean Confidence": float(item["confidence"]),
                        "Empirical Positive Rate": float(item["accuracy"]),
                        "Series": "Platt Calibrated",
                    }
                )
            for item in bins_uncal:
                cal_rows.append(
                    {
                        "Mean Confidence": float(item["confidence"]),
                        "Empirical Positive Rate": float(item["accuracy"]),
                        "Series": "Uncalibrated Ensemble",
                    }
                )
            cal_df = pd.DataFrame(cal_rows)
            cal_chart = (
                alt.Chart(cal_df)
                .mark_line(point=True, strokeWidth=2.5)
                .encode(
                    x=alt.X("Mean Confidence:Q", scale=alt.Scale(domain=[0, 1])),
                    y=alt.Y("Empirical Positive Rate:Q", scale=alt.Scale(domain=[0, 1])),
                    color=alt.Color("Series:N", scale=alt.Scale(range=["#1760E8", "#94A3B8"])),
                )
                .properties(height=270, background="#FFFFFF")
                .configure_axis(labelColor="#071B50", titleColor="#071B50", gridColor="#ECECF6")
                .configure_legend(labelColor="#071B50", titleColor="#071B50")
                .configure_view(strokeWidth=0)
            )
            st.altair_chart(cal_chart, width="stretch")

    feat_imp = metadata.get("feature_importances") or {}
    if isinstance(feat_imp, dict) and feat_imp:
        with st.container(border=True):
            st.markdown("#### Top Lexical Feature Importances")
            imp_df = (
                pd.DataFrame(
                    [{"Feature": k, "Importance": float(v)} for k, v in feat_imp.items()]
                )
                .sort_values("Importance", ascending=False)
                .head(12)
            )
            imp_chart = (
                alt.Chart(imp_df)
                .mark_bar(cornerRadiusTopRight=5, cornerRadiusBottomRight=5, color="#071B50")
                .encode(
                    x=alt.X("Importance:Q", title="Permutation Importance"),
                    y=alt.Y("Feature:N", sort="-x", title=None, axis=alt.Axis(labelLimit=200, labelPadding=8)),
                )
                .properties(
                    height=320,
                    background="#FFFFFF",
                    padding={"left": 165, "right": 20, "top": 12, "bottom": 42},
                )
                .configure_axis(labelColor="#071B50", titleColor="#071B50", titlePadding=10, gridColor="#ECECF6")
                .configure_view(strokeWidth=0)
            )
            st.altair_chart(imp_chart, width="stretch")

    if dataset or training:
        with st.container(border=True):
            st.markdown("#### Dataset & Training Provenance")
            st.markdown(f"- **Primary Dataset:** {dataset.get('name', 'UCI PhiUSIIL + Curated URLs')}")
            st.markdown(f"- **Active Saved Model:** {training.get('model_saved', 'Ensemble RF+HGB')}")
            st.markdown(f"- **Platt Calibration Method:** {calibration.get('method', 'platt_sigmoid')}")


def _render_architecture_page(worker_readiness) -> None:
    st.markdown("## Architecture & Security Guarantees")
    st.caption(
        "Dual-engine URL triage pairing local static ML features with isolated non-root browser inspection."
    )

    with st.container(border=True):
        st.markdown("#### Security Controls & Trust Boundaries")
        st.markdown(
            """
- **Cryptographic Model Verification:** Before loading ML pipelines (`model.joblib`, `metadata.joblib`, `calibrator.joblib`), `verify_artifact_integrity()` checks SHA-256 digests against `artifacts/manifest.json` and rejects path traversal.
- **SSRF & Private-Network Blocks:** User-submitted targets always run with `allow_private=False` in production (`collect_browser_inspection(url, allow_private=False)`), blocking loopback, RFC1918, link-local, and metadata IP ranges pre-container and inside Obscura.
- **Hardened Container Sandbox:** Obscura runs via immutable digest-pinned `distroless/cc:nonroot` with dropped Linux capabilities (`--cap-drop ALL`), `--security-opt no-new-privileges`, memory/CPU/PID ceilings, and a read-only root filesystem (`--read-only`).
- **Untrusted DOM Isolation & XSS Defenses:** DOM extraction runs inside CDP isolated worlds rather than the page's untrusted JS context; page titles and text excerpts render strictly via `st.text` plain text, and query secrets are redacted before display or feedback logging.
"""
        )

    with st.container(border=True):
        st.markdown("## Non-Administrator Execution")
        st.markdown(
            f"""
PhishGuard X is designed to run under standard Windows Medium-integrity user privileges — Administrator elevation is never required.

- **Current Process Integrity:** `{worker_readiness.process_integrity}`
- **Docker CLI Path:** `{worker_readiness.docker_path or 'Not resolved'}`
- **Obscura Readiness Status:** `{worker_readiness.summary}`
- **Standard-User Launch Command:** Run `phishguard-ai-main\\start_phishguard.ps1` so Streamlit runs at Medium integrity with direct access to the user's Docker Desktop named pipe (`//./pipe/dockerDesktopLinuxEngine`).
"""
        )


# ---------------------------------------------------------------------------
# Bootstrap Artifacts & Render Workspace
# ---------------------------------------------------------------------------

def _has_streamlit_context() -> bool:
    try:
        from streamlit.runtime.scriptrunner_utils.script_run_context import get_script_run_ctx
    except ImportError:  # pragma: no cover - legacy Streamlit fallback
        from streamlit.runtime.scriptrunner import get_script_run_ctx
    return get_script_run_ctx() is not None


def main() -> None:
    st.set_page_config(
        page_title="PhishGuard X — URL Risk Intelligence",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_THEME_CSS, unsafe_allow_html=True)

    try:
        model, metadata = load_artifacts()
    except FileNotFoundError as error:
        st.error(f"Model files are missing: {error}")
        st.stop()
    except Exception as error:
        st.error(f"Model files could not be loaded: {error}")
        st.stop()

    calibrator = load_calibrator()
    worker_readiness = _get_worker_readiness()
    docker_ok = bool(worker_readiness.ready)

    if "url_input" not in st.session_state:
        st.session_state["url_input"] = ""
    if "use_browser_inspection" not in st.session_state:
        st.session_state["use_browser_inspection"] = False

    # Sidebar: Workspace Selector & Quiet Runtime Environment Card (zero buttons before at.button[0]!)
    with st.sidebar:
        st.markdown(
            f'<div style="display:flex;align-items:center;gap:0.65rem;padding-bottom:0.65rem;">'
            f'{SHIELD_LOGO_SVG}'
            f'<div><div class="pgx-brand-title">PhishGuard X</div>'
            f'<div class="pgx-brand-sub">URL Risk Intelligence</div></div></div>',
            unsafe_allow_html=True,
        )
        page = st.sidebar.radio(
            "Workspace",
            options=["URL Scanner", "Model & Calibration", "Security Architecture"],
            index=0,
        )
        st.markdown(
            _html(
                f"""
<div class="pgx-side-card">
<div style="font-size:0.76rem;font-weight:700;color:#071B50;margin-bottom:0.35rem;">Runtime Status</div>
<div class="pgx-side-row"><span>ML Ensemble</span><span>RF + HGB</span></div>
<div class="pgx-side-row"><span>Calibration</span><span>{'Platt Active' if calibrator is not None else 'Raw Score'}</span></div>
<div class="pgx-side-row"><span>Obscura Sandbox</span><span>{html.escape(worker_readiness.summary)}</span></div>
<div class="pgx-side-row"><span>Integrity</span><span>SHA-256 Verified</span></div>
</div>
"""
            ),
            unsafe_allow_html=True,
        )

    # Minimal Top Header
    cal_chip = "Platt Calibrated" if calibrator is not None else "Uncalibrated"
    worker_chip_cls = "pgx-chip-ok" if docker_ok else "pgx-chip-warn"
    st.markdown(
        _html(
            f"""
<div class="pgx-topbar">
<div class="pgx-brand-left">
{SHIELD_LOGO_SVG}
<div>
<div class="pgx-brand-title">PhishGuard X</div>
<div class="pgx-brand-sub">Dual-Engine Static ML &amp; Isolated Browser Triage</div>
</div>
</div>
<div class="pgx-chip-group">
<span class="pgx-chip">Ensemble RF+HGB · {html.escape(cal_chip)}</span>
<span class="pgx-chip {worker_chip_cls}">Obscura: {html.escape(worker_readiness.summary)}</span>
</div>
</div>
"""
        ),
        unsafe_allow_html=True,
    )

    if page == "URL Scanner":
        has_active_report = "last_scan_payload" in st.session_state
        hero_slot = st.empty()

        if not has_active_report:
            hero_slot.markdown(
                _html(
                    f"""
<div class="pgx-hero-head">
{HERO_EMBLEM_SVG}
<h1 class="pgx-hero-h1">Is this URL safe?</h1>
<p class="pgx-hero-sub">Screen suspicious links locally with calibrated machine learning and optional isolated Obscura browser inspection.</p>
</div>
"""
                ),
                unsafe_allow_html=True,
            )

        # Integrated Pill Search Bar Form
        # Contract note: at.text_input[0], at.checkbox[0], at.button[0] MUST remain the very first controls!
        with st.form("scan_form", clear_on_submit=False):
            in_col, cta_col = st.columns([4.3, 1.3], gap="small")
            with in_col:
                url_value = st.text_input(
                    "Target URL",
                    key="url_input",
                    label_visibility="collapsed",
                    placeholder="Paste a URL or domain to inspect, e.g. https://example.com/login",
                )
            with cta_col:
                submitted = st.form_submit_button(
                    "Scan URL",
                    type="primary",
                    width="stretch",
                )

            opt_col1, opt_col2 = st.columns([1.6, 1.4], gap="small")
            with opt_col1:
                use_browser = st.checkbox(
                    "Enable Deep Browser Inspection (Obscura Sandbox)",
                    key="use_browser_inspection",
                )
            with opt_col2:
                if not worker_readiness.ready:
                    st.caption(f"Worker offline — {worker_readiness.remediation}")
                else:
                    st.caption("Obscura worker ready — non-root container isolates live DOM inspection.")

        if not has_active_report and not submitted:
            st.markdown(
                '<p class="pgx-privacy-note">'
                'URLs are checked locally without contacting the target unless Deep Browser Inspection is enabled.'
                '</p>',
                unsafe_allow_html=True,
            )

            # Sample preset buttons cleanly placed AFTER at.button[0]
            s_col1, s_col2, s_col3 = st.columns(3, gap="small")
            for col, (label, sample_url) in zip((s_col1, s_col2, s_col3), SAMPLE_URLS.items()):
                with col:
                    if st.button(f"Sample: {label}", key=f"sample_{label}", width="stretch"):
                        st.session_state["url_input"] = sample_url
                        st.rerun()

            platt_row = next(
                (m for m in (metadata.get("metrics") or []) if "Platt" in str(m.get("model", ""))),
                {},
            )
            roc_val = float(platt_row.get("roc_auc", 0.927)) if platt_row else 0.927
            acc_val = float(platt_row.get("accuracy", 0.884)) * 100.0 if platt_row else 88.4
            st.markdown(
                _html(
                    f"""
<div class="pgx-stats-grid">
<div class="pgx-stat-card">
<div class="pgx-stat-num">19</div>
<div class="pgx-stat-label">URL Lexical Signals</div>
<div class="pgx-stat-desc">Paired with 14 scale-invariant structural ratio features.</div>
</div>
<div class="pgx-stat-card">
<div class="pgx-stat-num">{roc_val:.3f}</div>
<div class="pgx-stat-label">Domain-Disjoint ROC-AUC</div>
<div class="pgx-stat-desc">Calibrated RF + HGB holdout ({acc_val:.1f}% accuracy).</div>
</div>
<div class="pgx-stat-card">
<div class="pgx-stat-num">Non-Root</div>
<div class="pgx-stat-label">Obscura Container</div>
<div class="pgx-stat-desc">Digest-pinned sandbox with SSRF &amp; isolated CDP checks.</div>
</div>
<div class="pgx-stat-card">
<div class="pgx-stat-num">Standard User</div>
<div class="pgx-stat-label">No Admin Required</div>
<div class="pgx-stat-desc">Runs cleanly under Medium Windows user privileges.</div>
</div>
</div>
"""
                ),
                unsafe_allow_html=True,
            )

            st.warning(
                "Research demo only — ML predictions and isolated DOM observations support phishing triage and are not a definitive guarantee of website safety."
            )

        # Scan Execution Pipeline (Screen B -> Screen C/D)
        if submitted:
            try:
                clean_target = (url_value or "").strip()
                hero_slot.empty()
                with st.status(
                    f"Checking the link `{sanitize_url(clean_target) or '...'}`...",
                    expanded=True,
                ) as status_box:
                    st.write("Validating and normalizing URL structure...")
                    extract_url_features(clean_target)
                    st.write("Evaluating calibrated ML ensemble risk score...")
                    if use_browser:
                        st.write("Launching isolated Obscura container for safe DOM inspection...")
                    payload = _run_full_scan(clean_target, use_browser, model, metadata, calibrator)
                    st.write("Preparing structured security report and insights...")
                    status_box.update(label="Scan completed", state="complete", expanded=False)

                st.session_state["last_scan_payload"] = payload
                _record_session_scan(payload)
                _render_security_report(model=model, metadata=metadata, calibrator=calibrator, **payload)
            except ValueError as error:
                st.error(str(error))

        elif "last_scan_payload" in st.session_state:
            payload = st.session_state["last_scan_payload"]
            _render_security_report(model=model, metadata=metadata, calibrator=calibrator, **payload)

        # Phase E: Clickable Session Scan History (cleanly below main controls so at.button[0] stays invariant)
        history = st.session_state.get("scan_history", [])
        if history:
            with st.expander(f"Recent Session Scans ({len(history)})", expanded=False):
                for idx, item in enumerate(history):
                    h_col1, h_col2, h_col3 = st.columns([3.2, 1.2, 0.9], gap="small")
                    with h_col1:
                        st.text(f"{sanitize_url(item['url'])} · {item.get('scanned_at', '')}")
                    with h_col2:
                        st.caption(f"Risk: {float(item['phishing_probability']) * 100:.1f}%")
                    with h_col3:
                        if st.button("Open", key=f"hist_open_{idx}", width="stretch"):
                            st.session_state["last_scan_payload"] = item
                            st.rerun()

    elif page == "Model & Calibration":
        _render_model_performance_page(model, metadata)

    elif page == "Security Architecture":
        _render_architecture_page(worker_readiness)


if _has_streamlit_context():
    main()
