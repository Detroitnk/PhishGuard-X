"""Structured browser evidence for PhishGuard X.

This module sits between the one-shot Obscura adapter and the Streamlit UI.
It never imports Streamlit, loads the model, or runs Docker itself. The caller
supplies an inspector object; this module converts its result or exception into
an immutable, timestamped, source-attributed evidence collection.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urljoin, urlsplit

# Try to import tldextract for registrable domain (eTLD+1) comparison.
# This is already a declared dependency in requirements.txt and used in train.py.
# On some Python versions (e.g., 3.10) the filelock dependency may be incompatible,
# so we fall back to exact-host comparison if import fails.
try:
    import tldextract
    _TLDEXTRACT_AVAILABLE = True
except Exception:
    _TLDEXTRACT_AVAILABLE = False

from browser_inspector import (
    BrowserInspectionError,
    ContainerStartupError,
    DnsResolutionError,
    InspectionResult,
    InspectionTimeoutError,
    InvalidTargetError,
    TargetNavigationError,
    TlsVerificationError,
    WorkerUnavailableError,
)

EVIDENCE_SCHEMA_VERSION = "1.0"
EVIDENCE_ADAPTER_VERSION = "browser_inspector/1"
MAX_EVIDENCE_FORM_ACTIONS = 10

STATUS_NOT_REQUESTED = "not_requested"
STATUS_COLLECTED = "collected"
STATUS_TIMEOUT = "timeout"
STATUS_UNAVAILABLE = "unavailable"
STATUS_BLOCKED = "blocked"
STATUS_FAILED = "failed"

VALID_STATUSES = frozenset({
    STATUS_NOT_REQUESTED,
    STATUS_COLLECTED,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    STATUS_BLOCKED,
    STATUS_FAILED,
})

SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"

VALID_SEVERITIES = frozenset({
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
})

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"

VALID_CONFIDENCES = frozenset({
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_LOW,
})

_COVERAGE_CHANNELS = (
    "top_level_dom",
    "iframe_contents",
    "redirect_chain",
    "network",
    "console",
    "screenshot",
    "form_submission",
    "page_timing",
)

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class EvidenceSource:
    """Where one observation or finding came from."""

    system: str
    component: str
    rule_id: str | None
    image: str
    adapter_version: str = EVIDENCE_ADAPTER_VERSION

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "component": self.component,
            "rule_id": self.rule_id,
            "image": self.image,
            "adapter_version": self.adapter_version,
        }


@dataclass(frozen=True)
class Observation:
    """A direct, low-level fact collected from the page."""

    observation_id: str
    source: EvidenceSource
    observed_at: str
    fact: str
    value: str | int | bool
    value_type: str
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "observation_id": self.observation_id,
            "source": self.source.to_dict(),
            "observed_at": self.observed_at,
            "fact": self.fact,
            "value": self.value,
            "value_type": self.value_type,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class EvidenceFinding:
    """A deterministic interpretation of one or more observations."""

    finding_id: str
    category: str
    observation_ids: tuple[str, ...]
    source: EvidenceSource
    observed_at: str
    fact: str
    interpretation: str
    severity: str
    confidence: str
    confidence_basis: str
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "observation_ids": list(self.observation_ids),
            "source": self.source.to_dict(),
            "observed_at": self.observed_at,
            "fact": self.fact,
            "interpretation": self.interpretation,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class FormActionEvidence:
    """A sanitized form-action summary safe to display."""

    action: str
    method: str
    scheme: str
    host: str
    page_host: str
    cross_host: bool
    resolved: bool

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "method": self.method,
            "scheme": self.scheme,
            "host": self.host,
            "page_host": self.page_host,
            "cross_host": self.cross_host,
            "resolved": self.resolved,
        }


@dataclass(frozen=True)
class Coverage:
    channel: str
    status: str
    note: str

    def to_dict(self) -> dict:
        return {"channel": self.channel, "status": self.status, "note": self.note}


@dataclass(frozen=True)
class Truncation:
    field: str
    truncated: bool

    def to_dict(self) -> dict:
        return {"field": self.field, "truncated": self.truncated}


@dataclass(frozen=True)
class EvidenceCollection:
    """Immutable result of one attempted browser evidence collection."""

    schema_version: str
    collection_id: str
    status: str
    reason_code: str
    reason: str
    requested_url: str
    final_url: str
    started_at: str
    completed_at: str
    observations: tuple[Observation, ...]
    findings: tuple[EvidenceFinding, ...]
    form_actions: tuple[FormActionEvidence, ...]
    coverage: tuple[Coverage, ...]
    truncation: tuple[Truncation, ...]
    page_title: str
    page_excerpt: str
    image: str
    adapter_version: str
    limitations: tuple[str, ...]

    @property
    def collected(self) -> bool:
        return self.status == STATUS_COLLECTED

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "collection_id": self.collection_id,
            "status": self.status,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "observations": [item.to_dict() for item in self.observations],
            "findings": [item.to_dict() for item in self.findings],
            "form_actions": [item.to_dict() for item in self.form_actions],
            "coverage": [item.to_dict() for item in self.coverage],
            "truncation": [item.to_dict() for item in self.truncation],
            "page_title": self.page_title,
            "page_excerpt": self.page_excerpt,
            "image": self.image,
            "adapter_version": self.adapter_version,
            "limitations": list(self.limitations),
        }

    @classmethod
    def not_requested(cls, url: str, now: Callable[[], datetime] | None = None) -> "EvidenceCollection":
        clock = now or _utc_now
        timestamp = _iso(clock())
        return cls(
            schema_version=EVIDENCE_SCHEMA_VERSION,
            collection_id=uuid.uuid4().hex,
            status=STATUS_NOT_REQUESTED,
            reason_code="not_requested",
            reason="Browser inspection was not requested.",
            requested_url=sanitize_url(url),
            final_url="",
            started_at=timestamp,
            completed_at=timestamp,
            observations=(),
            findings=(),
            form_actions=(),
            coverage=(Coverage("browser", "not_requested", "No browser evidence was collected."),),
            truncation=(),
            page_title="",
            page_excerpt="",
            image="",
            adapter_version=EVIDENCE_ADAPTER_VERSION,
            limitations=(
                "No browser evidence was collected; this is not a safety finding.",
            ),
        )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def sanitize_text(value: object, limit: int = 2000) -> str:
    """Remove control characters and cap untrusted text for display/storage."""
    text = "" if value is None else str(value)
    text = _CONTROL_CHARACTERS.sub(" ", text)
    text = text.strip()
    return text[: max(0, limit)]


def sanitize_url(value: object, limit: int = 2000) -> str:
    """Return a display-safe URL with userinfo, query and fragment removed."""
    raw = sanitize_text(value, 4000)
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return "[unparseable URL]"

    if scheme not in {"http", "https"}:
        return f"{scheme}:[redacted]" if scheme else "[redacted URL]"
    if not host:
        return "[redacted URL]"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port is not None else "")
    path = parsed.path[:1000]
    suffix = ""
    if parsed.query:
        suffix += "?[redacted]"
    if parsed.fragment:
        suffix += "#[redacted]"
    return f"{scheme}://{netloc}{path}{suffix}"[:limit]


def _host(value: object) -> str:
    try:
        return (urlsplit(str(value or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _registrable_domain(host: str) -> str:
    """Extract the registrable domain (eTLD+1) from a hostname using tldextract.

    Returns the original host if extraction fails or the host is an IP address.
    Falls back to exact host if tldextract is not available.
    """
    if not host:
        return ""
    # First try tldextract if available
    if _TLDEXTRACT_AVAILABLE:
        try:
            extracted = tldextract.extract(host)
            if extracted.domain and extracted.suffix:
                return f"{extracted.domain}.{extracted.suffix}".lower()
        except Exception:
            pass
    # Fallback: exact host (IP addresses, or when tldextract unavailable)
    return host.lower().rstrip(".")


def _hosts_same_registrable_domain(host1: str, host2: str) -> bool:
    """Check if two hosts belong to the same registrable domain (eTLD+1).

    This correctly handles subdomains (e.g., portal.bank.com and auth.bank.com
    both map to bank.com) and multi-level public suffixes (e.g., example.co.uk).

    IP addresses are compared exactly since they don't have registrable domains.
    Falls back to exact host comparison if tldextract is not available.
    """
    if not host1 or not host2:
        return False
    reg1 = _registrable_domain(host1)
    reg2 = _registrable_domain(host2)
    return reg1 == reg2


def _scheme(value: object) -> str:
    try:
        return (urlsplit(str(value or "")).scheme or "").lower()
    except ValueError:
        return ""


def _display_host(host: str) -> str:
    safe = re.sub(r"[^a-z0-9.\-:\[\]]", "?", host.lower())[:200]
    return safe or "(unknown host)"


def _safe_reason(error: BaseException) -> str:
    text = sanitize_text(str(error), 500)
    text = re.sub(r"(https?://)[^/\s?#]+@", r"\1[redacted]@", text)
    text = re.sub(r"(https?://[^\s?#]+)\?[^\s#]*", r"\1?[redacted]", text)
    text = re.sub(r"(https?://[^\s#]+)#[^\s]*", r"\1#[redacted]", text)
    text = re.sub(r"\?[^\s]*", "?[redacted]", text)
    text = _WHITESPACE.sub(" ", text)
    return text[:300] or error.__class__.__name__


def _base_limitations() -> tuple[str, ...]:
    return (
        "Single top-level DOM observation; no temporal comparison.",
        "Registrable-domain (eTLD+1) comparison for form actions; no subdomain relationship analysis beyond that.",
        "No network, console, screenshot, or full redirect-chain capture.",
        "No form submission, clicking, typing, or download.",
        "Execution occurs within the page JS realm; prototype defenses are active, but engine-level isolated world is not supported upstream (BROWSER-01).",
    )


def _failure_collection(
    *,
    url: str,
    status: str,
    reason_code: str,
    reason: str,
    started_at: str,
    completed_at: str,
    image: str = "",
) -> EvidenceCollection:
    return EvidenceCollection(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        collection_id=uuid.uuid4().hex,
        status=status,
        reason_code=reason_code,
        reason=sanitize_text(reason, 300),
        requested_url=sanitize_url(url),
        final_url="",
        started_at=started_at,
        completed_at=completed_at,
        observations=(),
        findings=(),
        form_actions=(),
        coverage=tuple(
            Coverage(channel, "not_collected", "Browser evidence was not collected.")
            for channel in _COVERAGE_CHANNELS
        ),
        truncation=(),
        page_title="",
        page_excerpt="",
        image=image,
        adapter_version=EVIDENCE_ADAPTER_VERSION,
        limitations=_base_limitations(),
    )


def _observation(
    observation_id: str,
    source: EvidenceSource,
    observed_at: str,
    fact: str,
    value: str | int | bool,
    value_type: str,
    limitations: tuple[str, ...] = (),
) -> Observation:
    return Observation(
        observation_id=observation_id,
        source=source,
        observed_at=observed_at,
        fact=fact,
        value=value,
        value_type=value_type,
        limitations=limitations,
    )


def _finding(
    *,
    finding_id: str,
    category: str,
    observation_ids: tuple[str, ...],
    source: EvidenceSource,
    observed_at: str,
    fact: str,
    interpretation: str,
    severity: str,
    confidence: str,
    confidence_basis: str,
    limitations: tuple[str, ...] = (),
) -> EvidenceFinding:
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Unknown evidence severity: {severity}")
    if confidence not in VALID_CONFIDENCES:
        raise ValueError(f"Unknown evidence confidence: {confidence}")
    return EvidenceFinding(
        finding_id=finding_id,
        category=category,
        observation_ids=observation_ids,
        source=source,
        observed_at=observed_at,
        fact=fact,
        interpretation=interpretation,
        severity=severity,
        confidence=confidence,
        confidence_basis=confidence_basis,
        limitations=limitations,
    )


def _resolve_action(page_url: str, action: str) -> tuple[str, bool]:
    raw = (action or "").strip()
    if not raw:
        return page_url, True
    try:
        return urljoin(page_url, raw), True
    except ValueError:
        return "", False


def _action_evidence(page_url: str, action: str, method: str, page_host: str) -> FormActionEvidence:
    resolved, resolved_ok = _resolve_action(page_url, action)
    scheme = _scheme(resolved)
    host = _host(resolved)
    # Use registrable domain (eTLD+1) comparison instead of exact host comparison
    cross_host = bool(host and page_host and not _hosts_same_registrable_domain(host, page_host))
    if not resolved_ok:
        display = "[unparseable action]"
    elif scheme in {"http", "https"}:
        display = sanitize_url(resolved, 300)
    elif scheme:
        display = f"{scheme}:[redacted]"
    else:
        display = "[unparseable action]"
    return FormActionEvidence(
        action=display,
        method=(method or "get").upper()[:20],
        scheme=scheme,
        host=host,
        page_host=page_host,
        cross_host=cross_host,
        resolved=resolved_ok,
    )


_EXCEPTION_CLASSIFICATION: tuple[tuple[type[BaseException], str, str], ...] = (
    (InspectionTimeoutError, STATUS_TIMEOUT, "navigation_timeout"),
    (InvalidTargetError, STATUS_BLOCKED, "invalid_target"),
    (WorkerUnavailableError, STATUS_UNAVAILABLE, "worker_unavailable"),
    (ContainerStartupError, STATUS_UNAVAILABLE, "container_startup_failed"),
    (DnsResolutionError, STATUS_FAILED, "dns_resolution_failed"),
    (TlsVerificationError, STATUS_FAILED, "tls_verification_failed"),
    (TargetNavigationError, STATUS_FAILED, "target_navigation_failed"),
    (BrowserInspectionError, STATUS_FAILED, "browser_error"),
)


def _classify_browser_exception(
    error: BaseException,
    *,
    default_status: str = STATUS_FAILED,
    default_reason_code: str = "unexpected_error",
) -> tuple[str, str]:
    """Map typed browser inspector errors to deterministic status and reason_code pairs."""
    for exc_type, status, reason_code in _EXCEPTION_CLASSIFICATION:
        if isinstance(error, exc_type):
            return status, reason_code
    return default_status, default_reason_code


def collection_from_error(url: str, error: BaseException) -> EvidenceCollection:
    """Build a failed/unavailable collection for an adapter error outside inspect()."""
    timestamp = _iso(_utc_now())
    status, reason_code = _classify_browser_exception(
        error,
        default_status=STATUS_FAILED,
        default_reason_code="adapter_error",
    )
    return _failure_collection(
        url=url,
        status=status,
        reason_code=reason_code,
        reason=_safe_reason(error),
        started_at=timestamp,
        completed_at=timestamp,
    )


def collect_browser_evidence(
    url: str,
    inspector,
    *,
    now: Callable[[], datetime] | None = None,
) -> EvidenceCollection:
    """Run one inspection and convert its result or exception into evidence.

    The inspector must provide an inspect(url) method returning InspectionResult.
    This module deliberately does not construct a Docker client; that remains an
    app/adapter concern.
    """
    clock = now or _utc_now
    started = clock()
    started_at = _iso(started)

    try:
        result = inspector.inspect(url)
    except Exception as error:  # Keep the UI resilient to typed and unexpected faults.
        status, reason_code = _classify_browser_exception(error)
        return _failure_collection(
            url=url,
            status=status,
            reason_code=reason_code,
            reason=_safe_reason(error),
            started_at=started_at,
            completed_at=_iso(clock()),
        )

    completed_at = _iso(clock())
    return _collection_from_result(url, result, started_at, completed_at)


def _collection_from_result(
    url: str,
    result: InspectionResult,
    started_at: str,
    completed_at: str,
) -> EvidenceCollection:
    image = result.image
    source = EvidenceSource("obscura", "fetch/dom-eval", None, image)
    page_host = _host(result.final_url)
    observations: list[Observation] = []
    findings: list[EvidenceFinding] = []
    actions: list[FormActionEvidence] = []

    observations.append(_observation(
        "obs.page_title", source, completed_at, "document_title",
        sanitize_text(result.title, 300), "string",
        ("Untrusted page content; displayed as plain text.",),
    ))
    observations.append(_observation(
        "obs.final_url", source, completed_at, "final_url",
        sanitize_url(result.final_url), "string",
        ("Query strings and fragments are redacted.",),
    ))
    observations.append(_observation(
        "obs.forms", source, completed_at, "form_count",
        max(0, int(result.form_count)), "integer",
    ))
    observations.append(_observation(
        "obs.password_fields", source, completed_at, "password_field_count",
        max(0, int(result.password_field_count)), "integer",
        ("Top-level light DOM only; iframe contents are not inspected.",),
    ))
    observations.append(_observation(
        "obs.links", source, completed_at, "link_count",
        max(0, int(result.link_count)), "integer",
    ))
    observations.append(_observation(
        "obs.iframes", source, completed_at, "iframe_count",
        max(0, int(result.iframe_count)), "integer",
        ("Iframe count only; no iframe content or cross-origin DOM access.",),
    ))
    observations.append(_observation(
        "obs.scripts", source, completed_at, "script_count",
        max(0, int(result.script_count)), "integer",
    ))
    observations.append(_observation(
        "obs.meta_refresh", source, completed_at, "meta_refresh",
        bool(result.meta_refresh), "boolean",
        ("Presence only; the destination is not treated as proof of malicious behavior.",),
    ))
    observations.append(_observation(
        "obs.navigation_changed", source, completed_at, "navigation_changed",
        bool(result.redirected), "boolean",
        ("Only requested and final URLs are compared; the redirect chain is unknown.",),
    ))

    for index, item in enumerate(result.form_actions[:MAX_EVIDENCE_FORM_ACTIONS], start=1):
        action = _action_evidence(result.final_url, item.action, item.method, page_host)
        actions.append(action)
        observations.append(_observation(
            "obs.form_action." + str(index), source, completed_at, "form_action",
            action.method + " " + action.action, "string",
            (
                "Action target is sanitized; query strings and fragments are redacted.",
                "Registrable-domain (eTLD+1) host comparison.",
            ),
        ))

    if result.form_count > 0:
        findings.append(_finding(
            finding_id="finding.form_present",
            category="form_present",
            observation_ids=("obs.forms",),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.form_present.v1", image),
            observed_at=completed_at,
            fact="The top-level DOM contains " + str(result.form_count) + " form(s).",
            interpretation="A form is present. Forms are common on legitimate and malicious pages.",
            severity=SEVERITY_INFO,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="direct_observation",
            limitations=("A form alone does not indicate phishing.",),
        ))

    if result.password_field_count > 0:
        findings.append(_finding(
            finding_id="finding.credential_form",
            category="credential_form",
            observation_ids=("obs.password_fields",),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.credential_form.v1", image),
            observed_at=completed_at,
            fact="The top-level DOM contains " + str(result.password_field_count) + " password input(s).",
            interpretation=(
                "The page presents a credential-entry surface. This is common on "
                "legitimate login pages and is not evidence of phishing."
            ),
            severity=SEVERITY_INFO,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="direct_observation",
            limitations=(
                "Does not prove the form is malicious or that credentials are submitted.",
                "Iframe and shadow-DOM fields are not inspected.",
            ),
        ))

    if result.iframe_count > 0:
        findings.append(_finding(
            finding_id="finding.iframe_present",
            category="iframe_present",
            observation_ids=("obs.iframes",),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.iframe_present.v1", image),
            observed_at=completed_at,
            fact="The top-level DOM contains " + str(result.iframe_count) + " iframe(s).",
            interpretation=(
                "Embedded content is present. Iframes are common for video, maps, "
                "widgets and payment flows and are not by themselves evidence of phishing."
            ),
            severity=SEVERITY_INFO,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="direct_observation",
            limitations=(
                "Iframe contents and cross-origin DOM are not inspected.",
                "Presence alone is not a phishing indicator.",
            ),
        ))

    if result.redirected:
        findings.append(_finding(
            finding_id="finding.navigation_changed",
            category="navigation_changed",
            observation_ids=("obs.navigation_changed", "obs.final_url"),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.navigation_changed.v1", image),
            observed_at=completed_at,
            fact="The final URL differs from the requested URL.",
            interpretation=(
                "Navigation ended at a different URL. This can be a legitimate "
                "HTTPS, locale, www or path normalization redirect, or a different destination."
            ),
            severity=SEVERITY_LOW,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="deterministic_url_comparison",
            limitations=(
                "Only the requested and final URLs are compared; intermediate hops are unknown.",
                "A URL change is not proof of malicious redirect behavior.",
            ),
        ))

    if result.meta_refresh:
        target = sanitize_url(result.meta_refresh_target) if result.meta_refresh_target else ""
        findings.append(_finding(
            finding_id="finding.meta_refresh",
            category="meta_refresh",
            observation_ids=("obs.meta_refresh",),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.meta_refresh.v1", image),
            observed_at=completed_at,
            fact="A meta refresh element is present.",
            interpretation=(
                "The page declares a refresh or redirect mechanism. This is often "
                "legitimate, so presence alone is a low-severity observation."
                + (" Sanitized target: " + target + "." if target else "")
            ),
            severity=SEVERITY_LOW,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="direct_observation",
            limitations=(
                "The target may be relative or absent; no navigation-chain verification was performed.",
                "A meta refresh is not proof of malicious behavior.",
            ),
        ))

    for index, action in enumerate(actions, start=1):
        observation_id = "obs.form_action." + str(index)
        if action.cross_host:
            findings.append(_finding(
                finding_id="finding.cross_host_form." + str(index),
                category="cross_host_form",
                observation_ids=(observation_id,),
                source=EvidenceSource("phishguard", "evidence-rule", "browser.cross_host_form.v1", image),
                observed_at=completed_at,
                fact=(
                    "Form " + str(index) + " targets host " + _display_host(action.host)
                    + " while the final page host is " + _display_host(action.page_host) + "."
                ),
                interpretation=(
                    "A form submits to a different registrable domain (eTLD+1). This can be legitimate "
                    "SSO, payment, identity-provider or hosted-form behavior, but it "
                    "deserves review because the destination is external to the page domain."
                ),
                severity=SEVERITY_MEDIUM,
                confidence=CONFIDENCE_HIGH,
                confidence_basis="deterministic_url_comparison",
                limitations=(
                    "Compares registrable domains (eTLD+1); does not verify third-party vendor authorization.",
                    "A cross-domain destination is not proof of phishing and may be legitimate.",
                    "The form is inspected only; it is never submitted.",
                ),
            ))

        if action.scheme and action.scheme not in {"http", "https"}:
            findings.append(_finding(
                finding_id="finding.non_http_form_action." + str(index),
                category="non_http_form_action",
                observation_ids=(observation_id,),
                source=EvidenceSource("phishguard", "evidence-rule", "browser.non_http_form_action.v1", image),
                observed_at=completed_at,
                fact="Form " + str(index) + " uses a non-HTTP action scheme: " + (action.scheme or "(unknown)") + ".",
                interpretation=(
                    "The form action does not use HTTP or HTTPS. This is unusual and "
                    "deserves review, but the inspector never executes or submits the action."
                ),
                severity=SEVERITY_MEDIUM,
                confidence=CONFIDENCE_HIGH,
                confidence_basis="deterministic_url_comparison",
                limitations=(
                    "The action is not executed; its behavior is unknown.",
                    "A non-HTTP action is not proof of phishing.",
                ),
            ))

    # Check for suspicious co-occurring indicators that warrant material severity
    # This detects combinations like: password fields + iframes + meta refresh
    # which together are more indicative of phishing than individually.
    has_credential_form = any(f.category == "credential_form" for f in findings)
    has_iframe = any(f.category == "iframe_present" for f in findings)
    has_meta_refresh = any(f.category == "meta_refresh" for f in findings)
    has_navigation_changed = any(f.category == "navigation_changed" for f in findings)
    has_non_http_form = any(f.category == "non_http_form_action" for f in findings)

    # Escalate credential_form to MEDIUM when combined with other suspicious indicators
    if has_credential_form and (has_iframe or has_meta_refresh or has_navigation_changed or has_non_http_form):
        # Find the credential_form finding and create an escalated version
        for finding in findings:
            if finding.category == "credential_form":
                # Build interpretation based on what co-occurring indicators are present
                co_indicators = []
                extra_obs = []
                if has_iframe:
                    co_indicators.append("embedded iframes")
                    extra_obs.append("obs.iframes")
                if has_meta_refresh:
                    co_indicators.append("meta refresh redirect")
                    extra_obs.append("obs.meta_refresh")
                if has_navigation_changed:
                    co_indicators.append("navigation to different URL")
                    extra_obs.append("obs.navigation_changed")
                if has_non_http_form:
                    co_indicators.append("non-HTTP form action")
                    extra_obs.append("obs.non_http_form_action")

                co_text = ", ".join(co_indicators)
                escalated_finding = _finding(
                    finding_id="finding.suspicious_credential_form",
                    category="suspicious_credential_form",
                    observation_ids=finding.observation_ids + tuple(extra_obs),
                    source=EvidenceSource("phishguard", "evidence-rule", "browser.suspicious_credential_form.v1", image),
                    observed_at=completed_at,
                    fact="Credential-entry form present with additional suspicious indicators: " + co_text + ".",
                    interpretation=(
                        "A password-entry form is accompanied by " + co_text + ". "
                        "This combination is more indicative of credential harvesting than a standalone login form."
                    ),
                    severity=SEVERITY_MEDIUM,
                    confidence=CONFIDENCE_MEDIUM,
                    confidence_basis="co_occurring_suspicious_indicators",
                    limitations=(
                        "Individual indicators may be legitimate in isolation; combination increases suspicion.",
                        "Does not prove credentials are submitted or exfiltrated.",
                        "Iframe contents and network behavior were not inspected.",
                    ),
                )
                findings.append(escalated_finding)
                break

    if getattr(result, "tamper_detected", False) or getattr(result, "tamper_indicators", ()):
        observations.append(_observation(
            "obs.dom_tampering", source, completed_at, "dom_tampering",
            True, "boolean",
            ("Observed in webpage execution context; indicates anti-analysis prototype or DOM manipulation.",),
        ))
        indicators_str = (
            ": " + "; ".join(result.tamper_indicators[:5])
            if result.tamper_indicators
            else "."
        )
        findings.append(_finding(
            finding_id="finding.dom_tampering",
            category="dom_tampering",
            observation_ids=("obs.dom_tampering",),
            source=EvidenceSource("phishguard", "evidence-rule", "browser.dom_tampering.v1", image),
            observed_at=completed_at,
            fact="The webpage exhibited runtime DOM tampering or prototype manipulation" + indicators_str,
            interpretation=(
                "The page modified standard DOM APIs, prototype methods, or accessors. "
                "This is an anti-analysis evasion technique frequently employed by phishing kits "
                "to blind automated scanners."
            ),
            severity=SEVERITY_HIGH,
            confidence=CONFIDENCE_HIGH,
            confidence_basis="prototype_tamper_detection",
            limitations=(
                "Inspection executed within the page realm (BROWSER-01); in-page defenses are active but full V8 isolated world is not supported upstream in Obscura.",
                "Advanced cloaking or post-interaction evasion may conceal additional elements.",
            ),
        ))

    findings.sort(key=lambda item: item.finding_id)
    truncation = (
        Truncation("title", bool(result.title_truncated) or len(result.title) >= 300),
        Truncation("text_excerpt", bool(result.text_truncated) or len(result.text_excerpt) >= 2000),
        Truncation("form_actions", bool(result.form_actions_truncated) or len(result.form_actions) > MAX_EVIDENCE_FORM_ACTIONS),
        Truncation("iframes", bool(result.iframes_truncated) or len(result.iframes) > MAX_EVIDENCE_FORM_ACTIONS),
    )

    coverage = (
        Coverage("top_level_dom", "observed", "Rendered top-level DOM was read once."),
        Coverage("execution_realm", "in_page_hardened", "Inspection runs in page JS context with anti-tamper prototype defenses; true engine-level isolated world not supported upstream (BROWSER-01)."),
        Coverage("iframe_contents", "not_collected", "Only iframe count/attributes were observed."),
        Coverage("redirect_chain", "final_url_only", "Requested and final URLs were compared; hops are unknown."),
        Coverage("network", "not_collected", "No HAR, request, response, or DNS data was captured."),
        Coverage("console", "not_collected", "No browser console or JavaScript errors were captured."),
        Coverage("screenshot", "not_collected", "No screenshot or visual brand analysis was captured."),
        Coverage("form_submission", "not_performed", "Forms were never filled or submitted."),
        Coverage("page_timing", "single_observation", "No temporal or repeated observation was made."),
    )

    return EvidenceCollection(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        collection_id=uuid.uuid4().hex,
        status=STATUS_COLLECTED,
        reason_code="",
        reason="",
        requested_url=sanitize_url(url),
        final_url=sanitize_url(result.final_url),
        started_at=started_at,
        completed_at=completed_at,
        observations=tuple(observations),
        findings=tuple(findings),
        form_actions=tuple(actions),
        coverage=coverage,
        truncation=truncation,
        page_title=sanitize_text(result.title, 300),
        page_excerpt=sanitize_text(result.text_excerpt, 2000),
        image=image,
        adapter_version=EVIDENCE_ADAPTER_VERSION,
        limitations=_base_limitations(),
    )
