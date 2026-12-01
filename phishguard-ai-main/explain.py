"""Human-first, evidence-separated report builder for PhishGuard X.

Transforms an immutable MLPrediction, EvidenceCollection, and CombinedAssessment
into a structured 8-part User Security Report that cleanly separates:
1. Prediction (static ML URL screening)
2. Observation (live isolated Obscura browser DOM inspection)
3. Inference (deterministic dual-engine synthesis)

Never alters ML probabilities, never fabricates missing browser evidence,
and never declares a website definitively "safe".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from assessment import (
    LEVEL_ELEVATED,
    LEVEL_INCONCLUSIVE,
    LEVEL_NO_STRONG_SIGNALS,
    LEVEL_NOT_ASSESSED,
    LEVEL_REVIEW_RECOMMENDED,
    CombinedAssessment,
    MLPrediction,
)
from evidence import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    STATUS_BLOCKED,
    STATUS_COLLECTED,
    STATUS_FAILED,
    STATUS_NOT_REQUESTED,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    EvidenceCollection,
)


@dataclass(frozen=True)
class PlainIndicator:
    """Single URL or browser indicator explained in plain language."""

    source: str  # "URL Pattern" | "Browser DOM"
    label: str
    status: str  # "warning" | "caution" | "neutral"
    detail: str


@dataclass(frozen=True)
class UserSecurityReport:
    """Priority-ordered security briefing for both end users and SOC analysts."""

    # 1. Verdict
    verdict_title: str
    verdict_badge: str
    verdict_tone: str  # "elevated" | "review" | "low_signal" | "incomplete"
    assessment_level: str

    # 2. What this means
    what_this_means: str

    # 3. Why this verdict was reached (explicitly separated Prediction / Observation / Inference)
    prediction_summary: str
    observation_summary: str
    inference_summary: str
    why_points: tuple[str, ...]

    # 4. Observed evidence & 5. Risk indicators
    ml_risk_band: str
    ml_probability_pct: float
    ml_raw_score_pct: float | None
    ml_calibration_note: str
    browser_status_label: str
    browser_summary_metrics: dict[str, Any]
    indicators: tuple[PlainIndicator, ...]

    # 6. Confidence and limitations
    confidence_level: str
    confidence_explanation: str
    probability_vs_certainty_note: str
    limitations: tuple[str, ...]

    # 7. Recommended action
    recommended_actions: tuple[str, ...]

    # Agreement / state tag for UI badges
    engine_state: str  # "corroborated" | "browser_escalated" | "ml_conflict" | "ml_only_no_browser" | "low_signal_verified" | "incomplete_no_browser"


_VERDICT_MAP = {
    LEVEL_ELEVATED: ("High Risk — Elevated Threat Signals", "ELEVATED RISK", "elevated"),
    LEVEL_REVIEW_RECOMMENDED: ("Suspicious — Manual Review Recommended", "REVIEW RECOMMENDED", "review"),
    LEVEL_NO_STRONG_SIGNALS: ("Low Observed Risk — No Strong Indicators", "LOW OBSERVED RISK", "low_signal"),
    LEVEL_NOT_ASSESSED: ("Partial Scan — Static URL Check Only", "NOT FULLY ASSESSED", "incomplete"),
    LEVEL_INCONCLUSIVE: ("Inconclusive — Live Page Check Incomplete", "INCONCLUSIVE", "incomplete"),
}

_BROWSER_STATUS_NAMES = {
    STATUS_NOT_REQUESTED: "Not Requested",
    STATUS_COLLECTED: "Inspected Live DOM",
    STATUS_TIMEOUT: "Timed Out",
    STATUS_UNAVAILABLE: "Worker Unavailable",
    STATUS_BLOCKED: "Blocked (Policy / SSRF)",
    STATUS_FAILED: "Inspection Error",
}

_CONFIDENCE_EXPLANATIONS = {
    "dom_tampering_detected": "High confidence: the webpage actively altered browser DOM APIs or prototypes during inspection.",
    "high_severity_browser_finding": "High confidence: live browser inspection detected a high-severity indicator.",
    "multiple_independent_browser_categories": "High confidence: two or more independent suspicious behaviors were observed in the live DOM.",
    "corroborated_ml_and_browser_evidence": "Medium confidence: static ML phishing patterns and live browser evidence independently signal risk.",
    "ml_phishing_with_credential_form": "Medium confidence: the ML model flagged phishing URL patterns and live inspection confirmed a password entry form.",
    "ml_with_single_material_finding": "Medium confidence: static ML and one material browser finding both point toward review.",
    "single_material_browser_finding": "Medium confidence: live browser inspection found a material indicator despite clean-looking URL text.",
    "ml_signal_only": "Moderate confidence: URL syntax matches phishing patterns, though passive browser inspection observed no material DOM indicators.",
    "borderline_ml_uncertainty": "Low confidence: the ML probability lies near the uncertain boundary without decisive browser corroboration.",
    "ml_only_browser_unavailable": "Low confidence: based only on static URL ML screening because isolated browser inspection could not complete.",
    "borderline_ml_browser_unavailable": "Low confidence: static URL score is borderline and isolated browser inspection could not complete.",
    "browser_unavailable_no_ml_signal": "Low confidence: no lexical threats flagged, but live page verification could not run.",
    "browser_not_requested": "Low confidence: only URL text was analyzed; the live website was never visited or inspected.",
    "no_material_findings_limited_coverage": "Low confidence as a safety indicator: passive top-level DOM inspection and lexical analysis have limited visibility.",
}


def ml_risk_band_label(prob: float) -> str:
    if prob >= 0.75:
        return "High Lexical Risk"
    if prob >= 0.50:
        return "Elevated Lexical Risk"
    if prob >= 0.25:
        return "Borderline / Ambiguous"
    return "Low Lexical Risk"


def extract_plain_indicators(feature_dict: dict[str, Any], browser: EvidenceCollection) -> tuple[PlainIndicator, ...]:
    """Convert raw 19 URL features and browser findings into clear, non-jargon explanations."""
    items: list[PlainIndicator] = []

    if feature_dict.get("has_ip", 0):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Raw IP Address Host",
            status="warning",
            detail="Uses a numeric IP address instead of a domain name. Legitimate login portals rarely use raw IP hosts.",
        ))
    if feature_dict.get("has_punycode", 0):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Punycode Lookalike Encoding (xn--)",
            status="warning",
            detail="Hostname uses Punycode encoding (`xn--`), a technique sometimes abused for visual brand spoofing.",
        ))
    if feature_dict.get("count_at", 0) > 0:
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Embedded `@` Symbol",
            status="warning",
            detail="Contains `@` in the address, which can mislead readers about the actual destination host.",
        ))
    if feature_dict.get("has_shortener", 0):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Shortened Redirect Domain",
            status="caution",
            detail="Uses a known URL shortener that conceals the final destination website until visited.",
        ))
    if not feature_dict.get("has_https", 1):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Unencrypted HTTP Scheme",
            status="caution",
            detail="Uses plain `http://` instead of HTTPS encryption; modern legitimate services almost universally enforce HTTPS.",
        ))
    if feature_dict.get("has_double_slash_path", 0):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Extra `//` in Path",
            status="caution",
            detail="Contains a double slash inside the path segment, commonly seen in redirect chaining.",
        ))
    if feature_dict.get("has_suspicious_word", 0):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Account or Security Keywords",
            status="caution",
            detail="Includes sensitive terms (`login`, `verify`, `account`, `signin`, `bank`, etc.). Expected on real login pages, but heavily mimicked in phishing.",
        ))
    if feature_dict.get("count_hyphens", 0) >= 2 or feature_dict.get("hostname_length", 0) >= 28:
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Long or Multi-Hyphen Hostname",
            status="caution",
            detail=f"Hostname is {int(feature_dict.get('hostname_length', 0))} chars with {int(feature_dict.get('count_hyphens', 0))} hyphen(s), a common pattern in lookalike or temporary phishing domains.",
        ))
    if feature_dict.get("count_subdomains", 0) >= 2:
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Deep Subdomain Structure",
            status="caution",
            detail=f"Contains {int(feature_dict.get('count_subdomains', 0))} subdomain levels. Attackers sometimes place trusted brand names as subdomains under an unrelated root domain.",
        ))

    # Browser DOM indicators (strictly from verified browser findings)
    if browser.collected:
        for finding in browser.findings:
            st = "warning" if finding.severity == SEVERITY_HIGH else (
                "caution" if finding.severity == SEVERITY_MEDIUM else "neutral"
            )
            items.append(PlainIndicator(
                source="Browser DOM",
                label=finding.category.replace("_", " ").title(),
                status=st,
                detail=f"{finding.fact} {finding.interpretation}",
            ))

    # Baseline neutral observations when few URL warnings exist
    if not any(i.source == "URL Pattern" for i in items):
        items.append(PlainIndicator(
            source="URL Pattern",
            label="Clean Baseline URL Syntax",
            status="neutral",
            detail="Uses HTTPS with a standard domain structure, no raw IP, no punycode, and no URL shortener.",
        ))

    return tuple(items)


def _observation_value(collection: EvidenceCollection, observation_id: str, default: Any = 0) -> Any:
    for item in collection.observations:
        if item.observation_id == observation_id:
            return item.value
    return default


def build_user_report(
    url: str,
    feature_dict: dict[str, Any],
    ml: MLPrediction,
    browser: EvidenceCollection,
    assessment: CombinedAssessment,
) -> UserSecurityReport:
    """Build a priority-ordered, jargon-accessible Dual-Engine Security Report."""
    verdict_title, verdict_badge, verdict_tone = _VERDICT_MAP.get(
        assessment.level,
        ("Review Recommended", "REVIEW", "review"),
    )

    prob_pct = ml.phishing_probability * 100.0
    raw_pct = ml.raw_probability * 100.0 if ml.raw_probability is not None else None
    risk_band = ml_risk_band_label(ml.phishing_probability)

    # Prediction summary (ML)
    if ml.calibration_method:
        cal_note = f"Calibrated probability ({ml.calibration_method}); raw ensemble score {raw_pct:.1f}%." if raw_pct is not None else f"Calibrated ({ml.calibration_method})."
    else:
        cal_note = "Uncalibrated model score (no calibration curve applied)."

    if ml.label == 1:
        pred_summary = (
            f"PhishGuard AI estimates a {prob_pct:.1f}% phishing probability ({risk_band}) "
            "based on URL structure and lexical patterns alone."
        )
    elif ml.phishing_probability >= 0.25:
        pred_summary = (
            f"PhishGuard AI assigns a borderline {prob_pct:.1f}% phishing probability ({risk_band}) — "
            "the URL has partial structural risk signals without crossing the classification threshold."
        )
    else:
        pred_summary = (
            f"PhishGuard AI assigns a low {prob_pct:.1f}% phishing probability ({risk_band}); "
            "URL syntax resembles legitimate web addresses."
        )

    # Observation summary (Obscura)
    browser_label = _BROWSER_STATUS_NAMES.get(browser.status, browser.status)
    if not browser.collected:
        reason_label_overrides = {
            "dns_resolution_failed": "Target DNS Unresolved",
            "tls_verification_failed": "TLS Verification Failed",
            "target_navigation_failed": "Target Unreachable",
            "container_startup_failed": "Container Startup Failed",
        }
        browser_label = reason_label_overrides.get(browser.reason_code, browser_label)

    metrics: dict[str, Any] = {}
    if browser.status == STATUS_NOT_REQUESTED:
        obs_summary = "Live browser inspection was not requested; only static URL text was evaluated."
    elif not browser.collected:
        if browser.reason_code == "dns_resolution_failed":
            obs_summary = (
                "Obscura isolated browser ran, but the target domain did not resolve in DNS "
                f"({browser.reason or 'NXDOMAIN / unreachable host'}). Note: reserved domains such as .example intentionally do not resolve."
            )
        elif browser.reason_code == "tls_verification_failed":
            obs_summary = (
                f"Obscura isolated browser stopped on a target TLS/certificate failure: {browser.reason}"
            )
        elif browser.reason_code == "target_navigation_failed":
            obs_summary = (
                f"Obscura isolated browser could not reach the remote target: {browser.reason}"
            )
        elif browser.reason_code == "invalid_target":
            obs_summary = (
                f"SSRF and target-policy checks blocked isolated browser inspection before launch: {browser.reason}"
            )
        else:
            obs_summary = (
                f"Isolated browser inspection could not complete ({browser_label}: "
                f"{browser.reason or 'worker did not return evidence'})."
            )
    else:
        forms = _observation_value(browser, "obs.forms", 0)
        pws = _observation_value(browser, "obs.password_fields", 0)
        iframes = _observation_value(browser, "obs.iframes", 0)
        links = _observation_value(browser, "obs.links", 0)
        tamper = _observation_value(browser, "obs.dom_tampering", False)
        redirected = _observation_value(browser, "obs.navigation_changed", False)
        metrics = {
            "final_url": browser.final_url or url,
            "page_title": browser.page_title or "(empty)",
            "forms": forms,
            "password_fields": pws,
            "iframes": iframes,
            "links": links,
            "redirected": bool(redirected),
            "tamper_detected": bool(tamper),
            "material_findings": sum(1 for f in browser.findings if f.severity in {SEVERITY_MEDIUM, SEVERITY_HIGH}),
        }
        mat_cnt = metrics["material_findings"]
        if tamper:
            obs_summary = (
                "Obscura observed active runtime DOM tampering / prototype overrides on the live page "
                f"(forms={forms}, password inputs={pws})."
            )
        elif mat_cnt > 0:
            obs_summary = (
                f"Obscura inspected the rendered DOM and flagged {mat_cnt} material finding(s) "
                f"(forms={forms}, password inputs={pws}, iframes={iframes})."
            )
        elif pws > 0:
            obs_summary = (
                f"Obscura inspected the live DOM and observed {pws} password login input(s) across {forms} form(s), "
                "with no cross-domain form exfiltration detected."
            )
        else:
            obs_summary = (
                f"Obscura inspected the live DOM (forms={forms}, password inputs={pws}, links={links}) "
                "and observed no material phishing indicators."
            )

    # Inference & engine agreement state + "What this means" + Actions
    basis = assessment.confidence_basis
    if assessment.level == LEVEL_ELEVATED:
        if basis == "dom_tampering_detected":
            engine_state = "browser_escalated"
            what_this_means = "This page attempted to interfere with DOM inspection APIs, a strong evasion signal typical of phishing kits."
            inf_summary = "Dynamic tamper detection from Obscura overrides static heuristics and escalates risk to High."
        elif basis in {"corroborated_ml_and_browser_evidence", "ml_phishing_with_credential_form"}:
            engine_state = "corroborated"
            what_this_means = "Both the URL risk model and live page behavior independently indicate likely phishing or credential harvesting."
            inf_summary = "Prediction and Observation agree: suspicious URL patterns are corroborated by live DOM evidence."
        else:
            engine_state = "browser_escalated"
            what_this_means = "Multiple independent suspicious behaviors were found inside the live webpage, even if the URL text looked ordinary."
            inf_summary = "Live Obscura DOM findings take precedence over static URL screening."
        actions = (
            "Do not enter passwords, financial details, or personal information on this page.",
            "Close the tab and navigate independently using an official bookmark or typed root domain.",
            "If you already interacted with this site, change affected passwords immediately and enable MFA.",
        )
    elif assessment.level == LEVEL_REVIEW_RECOMMENDED:
        retry_guidance = "Consider manual review before entering any sensitive data."
        if basis == "ml_signal_only":
            engine_state = "ml_conflict"
            what_this_means = "The web address looks suspicious, but live page inspection saw no active credential theft indicators. Treat with caution."
            inf_summary = "Conflicting signals: ML predicts phishing from URL patterns, whereas passive DOM inspection found no material threats (page may be dormant, cloaked, or a lexical false positive)."
        elif basis in {"single_material_browser_finding", "ml_with_single_material_finding"}:
            engine_state = "browser_escalated"
            what_this_means = "One noteworthy behavior was found on the live page (such as submitting a form to an external domain). Verify the destination first."
            inf_summary = "Browser inspection surfaced a material indicator requiring domain ownership confirmation."
        elif basis in {"ml_only_browser_unavailable", "borderline_ml_browser_unavailable"}:
            engine_state = "ml_only_no_browser"
            if browser.reason_code == "dns_resolution_failed":
                what_this_means = (
                    "The web address triggers ML suspicion, and isolated inspection could not resolve the domain in DNS "
                    "(target may be inactive, taken down, or a non-resolving .example test host)."
                )
                inf_summary = "Static ML flagged phishing patterns; live DOM inspection failed at target DNS lookup."
                retry_guidance = "Verify the domain independently; an unresolved target host does not indicate safety."
            elif browser.reason_code == "tls_verification_failed":
                what_this_means = "The web address triggers ML suspicion, and target TLS certificate verification failed during isolated inspection."
                inf_summary = "Static ML flagged phishing patterns; target TLS handshake failed."
                retry_guidance = "Do not bypass TLS warnings or open this URL in your personal browser."
            elif browser.reason_code == "target_navigation_failed":
                what_this_means = "The web address triggers ML suspicion, and the remote target refused or dropped isolated navigation."
                inf_summary = "Static ML flagged phishing patterns; target server was unreachable."
                retry_guidance = "Verify the domain independently; offline phishing links may reactivate later."
            elif browser.reason_code == "invalid_target":
                what_this_means = "The URL triggers ML suspicion and targets an address blocked by strict SSRF policy."
                inf_summary = "Static ML ran; SSRF policy blocked container navigation to a private/local address."
                retry_guidance = "Private or loopback destinations are restricted from Deep Browser Inspection."
            else:
                what_this_means = "The web address triggers ML suspicion, and live container inspection could not run to verify page contents."
                inf_summary = "Assessment relies solely on static URL patterns because Obscura evidence was unavailable."
                retry_guidance = "If container inspection was unavailable, ensure Docker Desktop is running and re-scan with Deep Inspection."
        else:
            engine_state = "ml_conflict"
            what_this_means = "The URL falls into a borderline uncertainty zone. Verify who sent the link before trusting the page."
            inf_summary = "Borderline lexical score without decisive live threat markers warrants quick manual verification."
            if not browser.collected:
                retry_guidance = "If container inspection was unavailable, ensure Docker Desktop is running and re-scan with Deep Inspection."
        actions = (
            "Check the registered domain carefully for lookalike spelling or unfamiliar extensions.",
            "Do not sign in unless you reached this site from a trusted bookmark or verified official app.",
            retry_guidance,
        )
    elif assessment.level == LEVEL_NO_STRONG_SIGNALS:
        engine_state = "low_signal_verified"
        what_this_means = "Neither URL pattern analysis nor passive page inspection saw strong phishing signals — though subtle or brand-new scams can still evade automated checks."
        inf_summary = "Both engines agree no strong configured risk signals are present within current passive coverage."
        actions = (
            "Confirm the domain name matches the legitimate organization you expect.",
            "Watch for unexpected login prompts, urgent requests, or mismatched branding before submitting data.",
        )
    elif assessment.level == LEVEL_NOT_ASSESSED:
        engine_state = "incomplete_no_browser"
        if ml.label == 1:
            what_this_means = "URL pattern analysis flagged strong phishing signals, and the live page was not visited to inspect its contents."
            inf_summary = "Only Engine 1 (static ML) ran; enable Obscura container inspection to inspect live forms and redirects."
            actions = (
                "Avoid entering credentials based on the elevated static URL risk alone.",
                "Enable Deep Browser Isolation and re-scan if you need live DOM verification.",
            )
        elif ml.phishing_probability >= 0.25:
            what_this_means = "URL syntax shows partial risk signals, and no live page inspection was performed."
            inf_summary = "Borderline static ML signal without browser verification."
            actions = (
                "Enable Deep Browser Isolation to inspect the live page safely in a container.",
                "Verify the sender and domain spelling before visiting.",
            )
        else:
            what_this_means = "The web address looks normal lexically, but live page inspection was disabled so page behavior is unknown."
            inf_summary = "Static URL screening observed no strong indicators; no combined verdict can be issued without live inspection."
            actions = (
                "Remember that clean URL text never proves a site is authentic.",
                "Enable Deep Browser Isolation for high-stakes or unfamiliar links.",
            )
    else:  # LEVEL_INCONCLUSIVE
        engine_state = "incomplete_no_browser"
        if browser.reason_code == "dns_resolution_failed":
            what_this_means = "URL syntax did not flag strong phishing patterns, and the domain failed DNS lookup during isolated inspection."
            inf_summary = "Assessment is inconclusive because the domain did not resolve in DNS."
            inconclusive_step = "Confirm whether the hostname exists before trusting it; non-resolving domains cannot be verified."
        elif browser.reason_code == "tls_verification_failed":
            what_this_means = "URL syntax looked ordinary, but target TLS certificate verification failed inside Obscura."
            inf_summary = "Assessment is inconclusive due to remote TLS certificate failure."
            inconclusive_step = "Treat untrusted or broken HTTPS certificates with caution and verify via official channels."
        else:
            what_this_means = "URL syntax did not flag strong phishing patterns, but live browser verification failed or was blocked."
            inf_summary = "Assessment is inconclusive because live browser inspection could not return observations."
            inconclusive_step = "Check Docker Desktop / network availability and retry browser inspection, or verify the domain independently."
        actions = (
            "Do not treat an inconclusive scan as a safe signal.",
            inconclusive_step,
        )

    why_points = tuple(
        f"[{driver.source.upper()}] {driver.text}" for driver in assessment.drivers[:5]
    )

    indicators = extract_plain_indicators(feature_dict, browser)

    conf_expl = _CONFIDENCE_EXPLANATIONS.get(
        assessment.confidence_basis,
        f"Confidence basis: {assessment.confidence_basis}.",
    )
    prob_vs_cert = (
        f"ML Phishing Probability ({prob_pct:.1f}%) measures statistical similarity to known phishing URLs — "
        f"not certainty. Assessment Confidence ({assessment.confidence.title()}) reflects how complete and "
        "corroborated the combined URL and browser evidence is."
    )

    # Deduplicate concise limitations
    all_lims = list(assessment.caveats) + [
        item for item in assessment.uncertainty if item not in assessment.caveats
    ]

    return UserSecurityReport(
        verdict_title=verdict_title,
        verdict_badge=verdict_badge,
        verdict_tone=verdict_tone,
        assessment_level=assessment.level,
        what_this_means=what_this_means,
        prediction_summary=pred_summary,
        observation_summary=obs_summary,
        inference_summary=inf_summary,
        why_points=why_points,
        ml_risk_band=risk_band,
        ml_probability_pct=prob_pct,
        ml_raw_score_pct=raw_pct,
        ml_calibration_note=cal_note,
        browser_status_label=browser_label,
        browser_summary_metrics=metrics,
        indicators=indicators,
        confidence_level=assessment.confidence.upper(),
        confidence_explanation=conf_expl,
        probability_vs_certainty_note=prob_vs_cert,
        limitations=tuple(dict.fromkeys(all_lims)),
        recommended_actions=actions,
        engine_state=engine_state,
    )
