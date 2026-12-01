"""Pure UI insight, telemetry shaping, and export builders for PhishGuard X.

All functions in this module are deterministic, Streamlit-free, and avoid
rendering clickable external links or untrusted HTML. Uncollected telemetry
channels are always reported honestly as "Not available" rather than guessed.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from assessment import CombinedAssessment, MLPrediction
from evidence import (
    EvidenceCollection,
    _registrable_domain,
    sanitize_text,
    sanitize_url,
)
from explain import UserSecurityReport, ml_risk_band_label


FEATURE_DISPLAY_CATALOG: list[dict[str, Any]] = [
    {
        "key": "url_length",
        "label": "Total URL length",
        "description": "Character count of the normalized URL.",
        "is_boolean": False,
        "flag_threshold": 75,
        "severity": "Medium",
    },
    {
        "key": "hostname_length",
        "label": "Hostname length",
        "description": "Character count of the domain or IP hostname.",
        "is_boolean": False,
        "flag_threshold": 40,
        "severity": "Informational",
    },
    {
        "key": "path_length",
        "label": "Path length",
        "description": "Character count of the URL path excluding the root slash.",
        "is_boolean": False,
        "flag_threshold": 50,
        "severity": "Informational",
    },
    {
        "key": "count_dots",
        "label": "Dot count",
        "description": "Total '.' separators across host and path.",
        "is_boolean": False,
        "flag_threshold": 4,
        "severity": "Informational",
    },
    {
        "key": "count_hyphens",
        "label": "Hyphen count",
        "description": "Total '-' characters in the normalized URL.",
        "is_boolean": False,
        "flag_threshold": 3,
        "severity": "Medium",
    },
    {
        "key": "count_at",
        "label": "Embedded '@' symbols",
        "description": "Userinfo '@' separator, often used to obscure destination hosts.",
        "is_boolean": False,
        "flag_threshold": 1,
        "severity": "High",
    },
    {
        "key": "count_question",
        "label": "Query starters ('?')",
        "description": "Count of query string delimiters.",
        "is_boolean": False,
        "flag_threshold": 2,
        "severity": "Informational",
    },
    {
        "key": "count_percent",
        "label": "Percent-encoded tokens",
        "description": "Encoded characters ('%') inside URL structure.",
        "is_boolean": False,
        "flag_threshold": 3,
        "severity": "Informational",
    },
    {
        "key": "count_equals",
        "label": "Query parameters ('=')",
        "description": "Count of key-value assignments in the URL.",
        "is_boolean": False,
        "flag_threshold": 3,
        "severity": "Informational",
    },
    {
        "key": "count_slash",
        "label": "Slash depth",
        "description": "Total '/' separators in the URL.",
        "is_boolean": False,
        "flag_threshold": 6,
        "severity": "Informational",
    },
    {
        "key": "count_digits",
        "label": "Digit count",
        "description": "Numeric characters across host, path, and query.",
        "is_boolean": False,
        "flag_threshold": 10,
        "severity": "Informational",
    },
    {
        "key": "count_subdomains",
        "label": "Subdomain depth",
        "description": "Extra domain labels beyond the apex domain.",
        "is_boolean": False,
        "flag_threshold": 2,
        "severity": "Medium",
    },
    {
        "key": "has_https",
        "label": "HTTPS transport scheme",
        "description": "Uses encrypted HTTPS transport instead of plaintext HTTP.",
        "is_boolean": True,
        "flag_when_zero": True,
        "severity": "Medium",
    },
    {
        "key": "has_ip",
        "label": "Literal IP host",
        "description": "Target uses a raw IPv4/IPv6 address instead of a domain name.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "High",
    },
    {
        "key": "has_port",
        "label": "Explicit non-default port",
        "description": "URL specifies a custom port number.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "Medium",
    },
    {
        "key": "has_punycode",
        "label": "Punycode IDN ('xn--')",
        "description": "Internationalized domain label that may indicate homograph spoofing.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "High",
    },
    {
        "key": "has_suspicious_word",
        "label": "Credential/account lure keyword",
        "description": "URL text contains tokens such as login, verify, bank, or password.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "Medium",
    },
    {
        "key": "has_shortener",
        "label": "Known URL shortener host",
        "description": "Hostname matches a public link shortening service.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "Medium",
    },
    {
        "key": "has_double_slash_path",
        "label": "Double-slash in path ('//')",
        "description": "Repeated slash inside path portion, often linked to open redirects.",
        "is_boolean": True,
        "flag_threshold": 1,
        "severity": "Medium",
    },
]

_FEATURE_CATALOG_BY_KEY = {item["key"]: item for item in FEATURE_DISPLAY_CATALOG}


def _observation_map(browser: EvidenceCollection | None) -> dict[str, Any]:
    if browser is None:
        return {}
    return {obs.observation_id: obs.value for obs in browser.observations}


def _has_meta_refresh(browser: EvidenceCollection | None) -> bool:
    if browser is None or not browser.collected:
        return False
    obs = _observation_map(browser)
    return bool(
        obs.get("obs.meta_refresh", False)
        or any(f.category == "meta_refresh" for f in browser.findings)
    )


def _parse_host(raw_url: str) -> tuple[str, str]:
    text = (raw_url or "").strip()
    if not text:
        return "", ""
    candidate = text if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text) else f"https://{text}"
    try:
        split = urlsplit(candidate)
        return split.scheme.lower(), (split.hostname or "").lower().rstrip(".")
    except ValueError:
        return "", ""


def _is_literal_ip(host: str) -> str | None:
    if not host:
        return None
    cleaned = host.strip("[]")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _defang_host_or_url(value: str) -> str:
    return sanitize_text(value, limit=240)


def _describe_browser_failure(browser: EvidenceCollection) -> tuple[str, str]:
    """Return (pill_label, summary_label) distinguishing target faults from worker unavailability."""
    code = (browser.reason_code or "").strip()
    mapping = {
        "dns_resolution_failed": (
            "Domain Unreachable (DNS)",
            "Target DNS Unresolved (dns_resolution_failed)",
        ),
        "tls_verification_failed": (
            "TLS / Certificate Failed",
            "TLS Handshake Failed (tls_verification_failed)",
        ),
        "target_navigation_failed": (
            "Target Unreachable",
            "Target Navigation Failed (target_navigation_failed)",
        ),
        "navigation_timeout": (
            "Navigation Timed Out",
            "Timed Out (navigation_timeout)",
        ),
        "worker_unavailable": (
            "Worker Unavailable (worker_unavailable)",
            "Unavailable (worker_unavailable)",
        ),
        "container_startup_failed": (
            "Container Startup Failed",
            "Unavailable (container_startup_failed)",
        ),
        "invalid_target": (
            "Blocked (Policy / SSRF)",
            "Blocked (invalid_target)",
        ),
        "browser_error": (
            "Inspection Error (browser_error)",
            "Failed (browser_error)",
        ),
        "adapter_error": (
            "Adapter Error (adapter_error)",
            "Failed (adapter_error)",
        ),
        "unexpected_error": (
            "Inspection Error (unexpected_error)",
            "Failed (unexpected_error)",
        ),
    }
    if code in mapping:
        return mapping[code]
    label = f"Unavailable ({code})" if code else "Unavailable"
    return label, label


def build_scan_stages(
    *,
    url: str,
    feature_dict: dict[str, Any],
    ml_prediction: MLPrediction,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> list[dict[str, str]]:
    """Build honest scan progression steps reflecting actual completed/skipped engines."""
    _, host = _parse_host(url)
    host_display = host or sanitize_url(url)
    prob_pct = ml_prediction.phishing_probability * 100.0
    band = ml_risk_band_label(ml_prediction.phishing_probability)

    flagged_count = sum(
        1
        for meta in FEATURE_DISPLAY_CATALOG
        if (
            (meta.get("flag_when_zero") and feature_dict.get(meta["key"], 1) == 0)
            or (
                not meta.get("flag_when_zero")
                and "flag_threshold" in meta
                and float(feature_dict.get(meta["key"], 0)) >= float(meta["flag_threshold"])
            )
        )
    )

    if browser.collected:
        browser_status = "completed"
        obs = _observation_map(browser)
        browser_detail = (
            f"Inspected in isolated Obscura container "
            f"({obs.get('obs.forms', 0)} forms, {obs.get('obs.links', 0)} links, "
            f"{len(browser.findings)} rule finding(s))."
        )
    elif browser.status == "not_requested":
        browser_status = "skipped"
        browser_detail = "Skipped — Deep Browser Inspection was not enabled for this scan."
    else:
        _, summary_label = _describe_browser_failure(browser)
        browser_status = "failed" if browser.status == "failed" else "unavailable"
        browser_detail = f"{summary_label}: {browser.reason}"

    return [
        {
            "step": "URL Submitted & Normalized",
            "status": "completed",
            "detail": f"Validated target host `{host_display}` under strict length & control-character checks.",
        },
        {
            "step": "ML URL Classification",
            "status": "completed",
            "detail": f"{ml_prediction.model} scored {prob_pct:.1f}% phishing probability ({band} band).",
        },
        {
            "step": "Domain & Lexical Signal Extraction",
            "status": "completed",
            "detail": f"Evaluated {len(feature_dict)} URL lexical features ({flagged_count} flagged indicator(s)).",
        },
        {
            "step": "Obscura Isolated Browser Inspection",
            "status": browser_status,
            "detail": browser_detail,
        },
        {
            "step": "Security Report Synthesis",
            "status": "completed",
            "detail": f"Combined assessment generated ({assessment.level.replace('_', ' ')}).",
        },
    ]


def build_scan_indicator_pills(
    feature_dict: dict[str, Any],
    ml_prediction: MLPrediction,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> list[dict[str, str]]:
    """Build 4 concise scannable status indicators for the Verdict Summary banner."""
    prob_pct = ml_prediction.phishing_probability * 100.0
    band = ml_risk_band_label(ml_prediction.phishing_probability)
    if prob_pct >= 50.0:
        ml_tone = "danger"
    elif prob_pct >= 35.0:
        ml_tone = "caution"
    else:
        ml_tone = "positive"

    obs = _observation_map(browser)

    if browser.collected:
        high_findings = [f for f in browser.findings if f.severity == "high"]
        if high_findings:
            browser_value = f"{len(high_findings)} high-severity DOM signal(s)"
            browser_tone = "danger"
        elif browser.findings:
            browser_value = f"{len(browser.findings)} DOM observation(s)"
            browser_tone = "caution"
        else:
            browser_value = "DOM inspected (no strong rules fired)"
            browser_tone = "positive"
    elif browser.status == "not_requested":
        browser_value = "Not enabled"
        browser_tone = "neutral"
    else:
        pill_label, _ = _describe_browser_failure(browser)
        browser_value = pill_label
        browser_tone = "caution"

    https_ok = bool(feature_dict.get("has_https", 0))
    high_risk_flags = (
        bool(feature_dict.get("has_ip", 0))
        or bool(feature_dict.get("has_punycode", 0))
        or bool(feature_dict.get("count_at", 0))
    )
    med_risk_flags = (
        bool(feature_dict.get("has_shortener", 0))
        or bool(feature_dict.get("has_suspicious_word", 0))
        or not https_ok
    )
    if high_risk_flags:
        domain_value = "High-risk structural token(s)"
        domain_tone = "danger"
    elif med_risk_flags:
        domain_value = "HTTP / caution lexical flag" if not https_ok else "Suspicious keyword / shortener"
        domain_tone = "caution"
    else:
        domain_value = "HTTPS & standard structure"
        domain_tone = "positive"

    if browser.collected:
        req_clean = sanitize_url(browser.requested_url)
        fin_clean = sanitize_url(browser.final_url) if browser.final_url else ""
        meta_refresh = _has_meta_refresh(browser)
        if meta_refresh:
            redir_value = "Meta-refresh detected"
            redir_tone = "caution"
        elif fin_clean and req_clean and fin_clean != req_clean:
            redir_value = "Destination URL changed"
            redir_tone = "caution"
        else:
            redir_value = "No URL change observed"
            redir_tone = "info"
    elif browser.status == "not_requested":
        redir_value = "Not inspected"
        redir_tone = "neutral"
    else:
        redir_value = "Unavailable"
        redir_tone = "caution"

    return [
        {"label": "ML Analysis", "value": f"{band} ({prob_pct:.1f}%)", "tone": ml_tone},
        {"label": "Browser Inspection", "value": browser_value, "tone": browser_tone},
        {"label": "Domain Signals", "value": domain_value, "tone": domain_tone},
        {"label": "Redirect Check", "value": redir_value, "tone": redir_tone},
    ]


def build_domain_summary(
    url: str,
    feature_dict: dict[str, Any],
    browser: EvidenceCollection,
) -> dict[str, Any]:
    """Build clean domain and runtime metadata for the left summary card."""
    raw_text = (url or "").strip()
    candidate = (
        raw_text
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_text)
        else f"https://{raw_text}"
    ) if raw_text else ""
    scheme, host = _parse_host(candidate)
    reg_domain = _registrable_domain(host) or host or "Unavailable"
    submitted_clean = sanitize_url(candidate) if candidate else ""

    normalized_path = "/"
    has_query = False
    query_param_count = 0
    if candidate:
        try:
            split = urlsplit(candidate)
            normalized_path = sanitize_text(split.path or "/", limit=300) or "/"
            has_query = bool(split.query)
            if split.query:
                query_param_count = len(parse_qsl(split.query, keep_blank_values=True))
        except ValueError:
            pass

    if browser.collected:
        final_clean = sanitize_url(browser.final_url) if browser.final_url else submitted_clean
        _, final_host = _parse_host(final_clean)
        destination_changed = bool(final_clean and submitted_clean and final_clean != submitted_clean)
        host_changed = bool(final_host and host and final_host != host)
        meta_refresh = _has_meta_refresh(browser)
        final_label = final_clean
        engine_label = browser.image or "Obscura sandbox"
    elif browser.status == "not_requested":
        final_label = "Not inspected (Deep Browser Inspection off)"
        destination_changed = False
        host_changed = False
        meta_refresh = False
        engine_label = "Static URL ML only"
    else:
        _, summary_label = _describe_browser_failure(browser)
        final_label = summary_label
        destination_changed = False
        host_changed = False
        meta_refresh = False
        engine_label = f"Static URL ML (Obscura {browser.status})"

    return {
        "submitted_url": submitted_clean,
        "scheme": (scheme or ("https" if feature_dict.get("has_https") else "http")).upper(),
        "hostname": host or "Unavailable",
        "registrable_domain": reg_domain,
        "final_destination": final_label,
        "destination_changed": destination_changed,
        "host_changed": host_changed,
        "meta_refresh": meta_refresh,
        "page_title": browser.page_title or ("Not inspected" if not browser.collected else "(Empty page title)"),
        "inspection_engine": engine_label,
        "subdomains_count": int(feature_dict.get("count_subdomains", 0)),
        "uses_https": bool(feature_dict.get("has_https", 0)),
        "normalized_path": normalized_path,
        "url_length": int(feature_dict.get("url_length", len(candidate))),
        "has_query": has_query,
        "query_param_count": query_param_count,
    }


def build_inspection_coverage(
    feature_dict: dict[str, Any],
    ml_prediction: MLPrediction,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> list[dict[str, str]]:
    """Return explicit per-subsystem inspection coverage statuses grounded in actual execution."""
    if browser.collected:
        browser_status = "Completed"
        browser_tone = "positive"
        browser_detail = "Isolated non-root Obscura container inspected top-level DOM elements safely."
        redirect_status = "Partial"
        redirect_tone = "info"
        redirect_detail = (
            "Final landed destination and HTML meta-refresh observed; intermediate HTTP 301/302 hops are not traced."
        )
    elif browser.status == "not_requested":
        browser_status = "Not requested"
        browser_tone = "neutral"
        browser_detail = "Standard URL analysis mode ran; Deep Browser Inspection was not enabled."
        redirect_status = "Not requested"
        redirect_tone = "neutral"
        redirect_detail = "Live navigation and redirect inspection require Deep Browser Inspection."
    elif browser.status == "failed":
        browser_status = "Failed"
        if browser.reason_code in {"dns_resolution_failed", "tls_verification_failed", "target_navigation_failed"}:
            browser_tone = "caution"
            browser_detail = (
                f"Isolated browser launched, but the target site could not be reached ({browser.reason_code}): {browser.reason}"
            )
            redirect_detail = "Redirect destination unavailable because target navigation did not succeed."
        else:
            browser_tone = "danger"
            browser_detail = f"Browser inspection failed ({browser.reason_code}): {browser.reason}"
            redirect_detail = "Redirect destination could not be verified because browser inspection failed."
        redirect_status = "Unavailable"
        redirect_tone = "caution"
    else:
        browser_status = "Blocked" if browser.status == "blocked" else "Unavailable"
        browser_tone = "caution"
        browser_detail = f"Browser inspection did not run ({browser.reason_code}): {browser.reason}"
        redirect_status = "Unavailable"
        redirect_tone = "caution"
        redirect_detail = "Redirect destination could not be verified without an active Obscura worker."

    synth_complete = browser.collected and assessment.level not in ("not_assessed", "inconclusive")
    return [
        {
            "category": "URL Validation & Normalization",
            "status": "Completed",
            "tone": "positive",
            "detail": "Validated HTTP/HTTPS URL structure, length bounds, and sanitized credentials/query tokens.",
        },
        {
            "category": "Machine Learning Analysis",
            "status": "Completed",
            "tone": "positive",
            "detail": f"Evaluated {len(feature_dict)} URL lexical features via {ml_prediction.model}.",
        },
        {
            "category": "Isolated Browser Inspection",
            "status": browser_status,
            "tone": browser_tone,
            "detail": browser_detail,
        },
        {
            "category": "Redirect & Meta-Refresh Check",
            "status": redirect_status,
            "tone": redirect_tone,
            "detail": redirect_detail,
        },
        {
            "category": "DNS, WHOIS, TLS & Domain Age",
            "status": "Unavailable",
            "tone": "neutral",
            "detail": "Not collected by PhishGuard X static ML or current Obscura DOM telemetry.",
        },
        {
            "category": "Evidence & Report Synthesis",
            "status": "Completed" if synth_complete else "Partial",
            "tone": "positive" if synth_complete else "caution",
            "detail": (
                "Synthesized dual-engine ML + DOM findings."
                if synth_complete
                else "Synthesized static URL evidence only; live browser confirmation missing."
            ),
        },
    ]


def build_network_footprint(
    url: str,
    feature_dict: dict[str, Any],
    browser: EvidenceCollection,
) -> list[dict[str, str]]:
    """Return observed DOM/host counts and strictly honest 'Not available' states.

    Never fabricates '0' for network channels (IPs, TLS certs, cookies, files) that
    Obscura fetch --eval does not collect.
    """
    obs = _observation_map(browser)
    _, req_host = _parse_host(url)

    if browser.collected:
        domains: set[str] = set()
        if req_host:
            domains.add(req_host)
        _, final_host = _parse_host(browser.final_url)
        if final_host:
            domains.add(final_host)
        for fa in browser.form_actions:
            if fa.host:
                domains.add(fa.host.lower())
            else:
                _, fa_host = _parse_host(fa.action)
                if fa_host:
                    domains.add(fa_host)

        links_val = str(obs.get("obs.links")) if "obs.links" in obs else "Not available"
        scripts_val = str(obs.get("obs.scripts")) if "obs.scripts" in obs else "Not available"
        forms_val = str(obs.get("obs.forms")) if "obs.forms" in obs else "Not available"
        iframes_val = str(obs.get("obs.iframes")) if "obs.iframes" in obs else "Not available"
        domains_val = str(len(domains)) if domains else "1"
        dom_status = "observed"
    else:
        domains_val = "1 parsed host" if req_host else "Not available"
        links_val = "Not available"
        scripts_val = "Not available"
        forms_val = "Not available"
        iframes_val = "Not available"
        dom_status = "unavailable"

    return [
        {
            "metric": "Domains",
            "value": domains_val,
            "status": "observed" if req_host or browser.collected else "unavailable",
            "detail": "Distinct hostnames observed across URL and DOM form actions." if browser.collected else "Parsed hostname only; live redirects/actions not fetched.",
        },
        {
            "metric": "IPs",
            "value": "Not available",
            "status": "unavailable",
            "detail": "DNS and socket-level IP telemetry is not captured by static URL or DOM-eval inspection.",
        },
        {
            "metric": "Links",
            "value": links_val,
            "status": dom_status,
            "detail": "Anchor link elements observed in settled top-level DOM." if browser.collected else "Enable Deep Browser Inspection to inspect rendered DOM links.",
        },
        {
            "metric": "Scripts",
            "value": scripts_val,
            "status": dom_status,
            "detail": "Script elements detected in top-level DOM." if browser.collected else "Enable Deep Browser Inspection to inspect rendered script tags.",
        },
        {
            "metric": "Forms",
            "value": forms_val,
            "status": dom_status,
            "detail": "HTML form elements observed on the page." if browser.collected else "Enable Deep Browser Inspection to inspect rendered forms.",
        },
        {
            "metric": "Iframes",
            "value": iframes_val,
            "status": dom_status,
            "detail": "Top-level iframe elements detected (contents not traversed)." if browser.collected else "Enable Deep Browser Inspection to inspect top-level iframes.",
        },
        {
            "metric": "TLS certs",
            "value": "Not available",
            "status": "unavailable",
            "detail": "X.509 certificate chains are not surfaced by the current Obscura adapter.",
        },
        {
            "metric": "Cookies",
            "value": "Not available",
            "status": "unavailable",
            "detail": "HTTP Set-Cookie / document cookies are outside current collection scope.",
        },
        {
            "metric": "Files",
            "value": "Not available",
            "status": "unavailable",
            "detail": "Subresource downloads and response payloads are not collected.",
        },
    ]


def build_signal_rows(
    feature_dict: dict[str, Any],
    ml_prediction: MLPrediction,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> list[dict[str, str]]:
    """Build normalized signal rows combining Browser DOM findings and URL lexical features."""
    rows: list[dict[str, str]] = []
    severity_rank = {"High": 0, "Medium": 1, "Informational": 2, "Clear": 3}
    map_sev = {"high": "High", "medium": "Medium", "low": "Informational", "info": "Informational"}

    for finding in browser.findings:
        sev = map_sev.get(finding.severity.lower(), "Informational")
        rows.append(
            {
                "signal": sanitize_text(finding.fact, limit=180),
                "category": "Browser DOM",
                "severity": sev,
                "explanation": sanitize_text(finding.interpretation, limit=240),
                "evidence": sanitize_text(f"{finding.finding_id} ({finding.category})", limit=140),
                "status": "Triggered",
                "signal_type": "Observed Browser Behavior",
                "why_it_matters": "Direct runtime DOM signals detect active credential forms, evasion hooks, or off-site form submission.",
                "limitation": "Top-level DOM inspection only; does not inspect inside nested cross-origin iframes or simulate credential entry.",
            }
        )

    if browser.collected and not browser.findings:
        rows.append(
            {
                "signal": "No configured browser phishing rules fired",
                "category": "Browser DOM",
                "severity": "Clear",
                "explanation": "Top-level DOM inspection completed without triggering cross-origin credential or suspicious script rules.",
                "evidence": f"Status: {browser.status}; top-level DOM inspected",
                "status": "Clear",
                "signal_type": "Observed Browser Behavior",
                "why_it_matters": "Indicates no immediate matching credential exfiltration or DOM tampering rule fired on initial load.",
                "limitation": "Sophisticated phishing pages may cloak content until user interaction or CAPTCHA completion.",
            }
        )
    elif not browser.collected:
        rows.append(
            {
                "signal": "Browser DOM inspection coverage missing",
                "category": "Browser Runtime",
                "severity": "Informational" if browser.status == "not_requested" else "Medium",
                "explanation": browser.reason,
                "evidence": f"status={browser.status}, reason_code={browser.reason_code}",
                "status": "Skipped" if browser.status == "not_requested" else "Unavailable",
                "signal_type": "Coverage Boundary",
                "why_it_matters": "Without live DOM verification, hidden forms, runtime scripts, and final redirects remain uninspected.",
                "limitation": "Static URL inspection alone can never confirm the live content of a webpage.",
            }
        )

    for meta in FEATURE_DISPLAY_CATALOG:
        key = meta["key"]
        raw_val = feature_dict.get(key, 0)
        is_flagged = (
            (meta.get("flag_when_zero") and raw_val == 0)
            or (not meta.get("flag_when_zero") and float(raw_val) >= float(meta["flag_threshold"]))
        )
        why_note = (
            "Feeds both transparent structural rule checks and the calibrated RF+HGB ensemble model."
        )
        limit_note = (
            "Lexical measurements describe URL syntax statistically and do not establish malicious intent by themselves."
        )
        if is_flagged:
            rows.append(
                {
                    "signal": meta["label"],
                    "category": "URL Structure",
                    "severity": meta["severity"],
                    "explanation": meta["description"],
                    "evidence": f"{key} = {raw_val}",
                    "status": "Flagged",
                    "signal_type": "Predictive + Descriptive",
                    "why_it_matters": why_note,
                    "limitation": limit_note,
                }
            )
        elif key in ("has_https", "has_ip", "has_punycode", "has_shortener"):
            rows.append(
                {
                    "signal": meta["label"],
                    "category": "URL Structure",
                    "severity": "Clear",
                    "explanation": meta["description"],
                    "evidence": f"{key} = {raw_val}",
                    "status": "Clear",
                    "signal_type": "Predictive + Descriptive",
                    "why_it_matters": why_note,
                    "limitation": limit_note,
                }
            )

    rows.sort(key=lambda r: (severity_rank.get(r["severity"], 9), r["category"], r["signal"]))
    return rows


def _extract_feature_importances(metadata: dict[str, Any]) -> dict[str, float]:
    raw_imp = metadata.get("feature_importances") if isinstance(metadata, dict) else None
    if isinstance(raw_imp, dict):
        return {str(k): float(v) for k, v in raw_imp.items()}
    if isinstance(raw_imp, (list, tuple)):
        out: dict[str, float] = {}
        for item in raw_imp:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                out[str(item[0])] = float(item[1])
            elif isinstance(item, dict) and "feature" in item and "importance" in item:
                out[str(item["feature"])] = float(item["importance"])
        return out
    return {}


def build_score_breakdown(
    feature_dict: dict[str, Any],
    ml_prediction: MLPrediction,
    metadata: dict[str, Any] | None,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> dict[str, Any]:
    """Assemble transparent ML calibration values, global weights paired with URL values, and rules."""
    importances = _extract_feature_importances(metadata or {})
    top_features: list[dict[str, Any]] = []

    if importances:
        sorted_items = sorted(importances.items(), key=lambda kv: abs(kv[1]), reverse=True)[:8]
        for fname, weight in sorted_items:
            cat = _FEATURE_CATALOG_BY_KEY.get(fname, {})
            top_features.append(
                {
                    "feature": fname,
                    "label": cat.get("label", fname.replace("_", " ").title()),
                    "observed_value": feature_dict.get(fname, "Derived"),
                    "global_weight": round(float(weight), 4),
                    "description": cat.get("description", "Derived lexical feature."),
                }
            )
    else:
        for cat in FEATURE_DISPLAY_CATALOG[:6]:
            key = cat["key"]
            top_features.append(
                {
                    "feature": key,
                    "label": cat["label"],
                    "observed_value": feature_dict.get(key, 0),
                    "global_weight": None,
                    "description": cat["description"],
                }
            )

    return {
        "model_name": ml_prediction.model,
        "calibrated_pct": round(ml_prediction.phishing_probability * 100.0, 1),
        "raw_pct": (
            round(ml_prediction.raw_probability * 100.0, 1)
            if ml_prediction.raw_probability is not None
            else None
        ),
        "calibration_method": ml_prediction.calibration_method or "Uncalibrated",
        "score_type": ml_prediction.score_type,
        "risk_band": ml_risk_band_label(ml_prediction.phishing_probability),
        "assessment_level": assessment.level,
        "confidence": assessment.confidence,
        "confidence_basis": assessment.confidence_basis,
        "top_features": top_features,
        "drivers": [
            {
                "source": d.source,
                "finding_id": d.finding_id,
                "severity": d.severity,
                "detail": d.text,
            }
            for d in assessment.drivers
        ],
    }


def build_redirect_timeline(url: str, browser: EvidenceCollection) -> dict[str, Any]:
    """Build honest redirect timeline from available Obscura evidence."""
    req_clean = sanitize_url(url)
    obs = _observation_map(browser)
    steps: list[dict[str, str]] = [
        {
            "stage": "Initial URL Submitted",
            "url": req_clean,
            "note": "Query parameters redacted from stored display if present.",
            "status": "observed",
        }
    ]

    if not browser.collected:
        return {
            "status": browser.status,
            "changed": False,
            "coverage_note": (
                "Deep Browser Inspection did not run; redirect behavior and final landing URL could not be observed."
            ),
            "steps": steps,
        }

    meta_refresh = _has_meta_refresh(browser)
    if meta_refresh:
        steps.append(
            {
                "stage": "Meta-Refresh Tag Detected",
                "url": "(Client-side HTML redirect directive)",
                "note": "Observed `<meta http-equiv=\"refresh\">` tag during DOM inspection.",
                "status": "flagged",
            }
        )

    final_clean = sanitize_url(browser.final_url) if browser.final_url else req_clean
    changed = bool(final_clean and req_clean and final_clean != req_clean)
    steps.append(
        {
            "stage": "Final Settled Destination",
            "url": final_clean,
            "note": (
                "Final URL differs from initial submitted URL."
                if changed
                else "Final settled URL matches initial submitted target."
            ),
            "status": "flagged" if changed else "observed",
        }
    )

    return {
        "status": "collected",
        "changed": changed or meta_refresh,
        "coverage_note": (
            "Intermediate HTTP 301/302 hop traces are not captured by current `obscura fetch --eval` telemetry; "
            "showing submitted target, DOM meta-refresh indicator, and final settled location."
        ),
        "steps": steps,
    }


def extract_iocs(url: str, browser: EvidenceCollection) -> dict[str, Any]:
    """Extract sanitized, non-clickable IOCs from URL and inspected DOM artifacts."""
    domains: list[str] = []
    seen_domains: set[str] = set()
    urls: list[str] = []
    seen_urls: set[str] = set()
    ips: list[str] = []
    seen_ips: set[str] = set()
    external_actions: list[str] = []
    seen_actions: set[str] = set()

    def _add_host(raw: str) -> None:
        _, host = _parse_host(raw)
        if not host:
            return
        ip_val = _is_literal_ip(host)
        if ip_val:
            if ip_val not in seen_ips:
                seen_ips.add(ip_val)
                ips.append(ip_val)
        elif host not in seen_domains:
            seen_domains.add(host)
            domains.append(host)

    def _add_url(raw: str) -> None:
        cleaned = _defang_host_or_url(sanitize_url(raw))
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            urls.append(cleaned)

    _add_host(url)
    _add_url(url)

    if browser.collected:
        if browser.final_url:
            _add_host(browser.final_url)
            _add_url(browser.final_url)

        for fa in browser.form_actions:
            if fa.host:
                _add_host(fa.host)
            if fa.action:
                _add_host(fa.action)
                _add_url(fa.action)
                if fa.cross_host:
                    cleaned_action = _defang_host_or_url(fa.action)
                    if cleaned_action not in seen_actions:
                        seen_actions.add(cleaned_action)
                        external_actions.append(cleaned_action)

    total_items = len(domains) + len(urls) + len(ips) + len(external_actions)
    return {
        "domains": domains,
        "sanitized_urls": urls,
        "ip_addresses": ips,
        "external_form_actions": external_actions,
        "total_count": total_items,
    }


def format_report_markdown(
    *,
    url: str,
    report: UserSecurityReport,
    assessment: CombinedAssessment,
    domain_summary: dict[str, Any],
    network_footprint: list[dict[str, str]],
    iocs: dict[str, Any],
) -> str:
    """Create a plain Markdown report for copying or file export without clickable external links."""
    lines = [
        "# PhishGuard X Security Report",
        "",
        f"- **Target URL:** `{domain_summary.get('submitted_url', sanitize_url(url))}`",
        f"- **Registrable Domain:** `{domain_summary.get('registrable_domain', '')}`",
        f"- **Verdict:** {report.verdict_title} ({report.verdict_badge})",
        f"- **Combined Assessment Level:** `{assessment.level}` (Confidence: `{assessment.confidence}`)",
        f"- **ML Risk Score:** `{report.ml_probability_pct:.1f}%` ({report.ml_risk_band})",
        f"- **Browser Inspection:** {report.browser_status_label}",
        "",
        "## Summary",
        report.what_this_means,
        "",
        "## Key Evidence & Drivers",
    ]
    for point in report.why_points:
        lines.append(f"- {point}")
    lines.extend(["", "## Footprint & Collection Coverage"])
    for item in network_footprint:
        lines.append(f"- **{item['metric']}:** `{item['value']}`")
    lines.extend(["", "## Sanitized IOCs Observed"])
    if iocs["domains"]:
        lines.append(f"- **Domains:** {', '.join(f'`{d}`' for d in iocs['domains'])}")
    if iocs["ip_addresses"]:
        lines.append(f"- **IP Addresses:** {', '.join(f'`{ip}`' for ip in iocs['ip_addresses'])}")
    if iocs["external_form_actions"]:
        lines.append(
            f"- **Cross-Origin Form Actions:** {', '.join(f'`{a}`' for a in iocs['external_form_actions'])}"
        )
    if not (iocs["domains"] or iocs["ip_addresses"] or iocs["external_form_actions"]):
        lines.append("- None identified beyond normalized target.")
    lines.extend(
        [
            "",
            "## Coverage & Safety Boundaries",
            report.probability_vs_certainty_note,
        ]
    )
    for lim in report.limitations:
        lines.append(f"- {lim}")
    lines.extend(["", "## Recommended Next Steps"])
    for act in report.recommended_actions:
        lines.append(f"- {act}")
    lines.extend(
        [
            "",
            "---",
            "_A scan result is an assessment based on the available analysis. Websites may change, and a result is not a guarantee of safety._",
        ]
    )
    return "\n".join(lines) + "\n"


def format_report_json(
    *,
    url: str,
    report: UserSecurityReport,
    ml_prediction: MLPrediction,
    assessment: CombinedAssessment,
    browser: EvidenceCollection,
    domain_summary: dict[str, Any],
    network_footprint: list[dict[str, str]],
    iocs: dict[str, Any],
) -> str:
    """Create a structured JSON export payload with strict sanitization."""
    payload = {
        "schema_version": "1.0",
        "target": {
            "submitted_url": domain_summary.get("submitted_url", sanitize_url(url)),
            "hostname": domain_summary.get("hostname", ""),
            "registrable_domain": domain_summary.get("registrable_domain", ""),
            "final_destination": domain_summary.get("final_destination", ""),
        },
        "verdict": {
            "title": report.verdict_title,
            "badge": report.verdict_badge,
            "tone": report.verdict_tone,
            "assessment_level": assessment.level,
            "confidence": assessment.confidence,
            "confidence_basis": assessment.confidence_basis,
            "summary": report.what_this_means,
        },
        "ml": {
            "model": ml_prediction.model,
            "label": ml_prediction.label,
            "calibrated_probability": round(ml_prediction.phishing_probability, 6),
            "raw_probability": (
                round(ml_prediction.raw_probability, 6)
                if ml_prediction.raw_probability is not None
                else None
            ),
            "calibration_method": ml_prediction.calibration_method,
            "risk_band": report.ml_risk_band,
        },
        "browser_inspection": {
            "status": browser.status,
            "reason_code": browser.reason_code,
            "reason": browser.reason,
            "collected": browser.collected,
            "findings": [
                {
                    "id": f.finding_id,
                    "category": f.category,
                    "severity": f.severity,
                    "fact": f.fact,
                }
                for f in browser.findings
            ],
        },
        "footprint": [
            {"metric": m["metric"], "value": m["value"], "status": m["status"]}
            for m in network_footprint
        ],
        "iocs": iocs,
    }
    return json.dumps(payload, indent=2)
