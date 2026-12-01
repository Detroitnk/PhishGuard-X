"""Deterministic, explainable combination of ML output and browser evidence.

The ML prediction is an input snapshot and is never changed here. Browser
findings can raise or lower the review level only through the explicit rule
table below. There is deliberately no combined numeric score.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from evidence import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    STATUS_NOT_REQUESTED,
    EvidenceCollection,
    EvidenceFinding,
)

ASSESSMENT_SCHEMA_VERSION = "1.0"
ASSESSMENT_RULES_VERSION = "assessment.v1"

LEVEL_NOT_ASSESSED = "not_assessed"
LEVEL_INCONCLUSIVE = "inconclusive"
LEVEL_NO_STRONG_SIGNALS = "no_strong_configured_signals"
LEVEL_REVIEW_RECOMMENDED = "review_recommended"
LEVEL_ELEVATED = "elevated"

VALID_LEVELS = frozenset({
    LEVEL_NOT_ASSESSED,
    LEVEL_INCONCLUSIVE,
    LEVEL_NO_STRONG_SIGNALS,
    LEVEL_REVIEW_RECOMMENDED,
    LEVEL_ELEVATED,
})

_MATERIAL_SEVERITIES = frozenset({SEVERITY_MEDIUM, SEVERITY_HIGH})


@dataclass(frozen=True)
class MLPrediction:
    """Immutable snapshot of the existing Random Forest output."""

    label: int
    label_name: str
    phishing_probability: float
    model: str = "Random Forest"
    score_type: str = "uncalibrated_model_score"
    raw_probability: float | None = None
    calibration_method: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.label, bool) or self.label not in (0, 1):
            raise ValueError("ML label must be 0 or 1.")
        if isinstance(self.phishing_probability, bool) or not isinstance(
            self.phishing_probability, (int, float)
        ):
            raise ValueError("ML probability must be numeric.")
        if not 0.0 <= float(self.phishing_probability) <= 1.0:
            raise ValueError("ML probability must be between 0 and 1.")
        if not self.label_name:
            raise ValueError("ML label name is required.")
        if self.raw_probability is not None:
            if isinstance(self.raw_probability, bool) or not isinstance(
                self.raw_probability, (int, float)
            ):
                raise ValueError("Raw ML probability must be numeric.")
            if not 0.0 <= float(self.raw_probability) <= 1.0:
                raise ValueError("Raw ML probability must be between 0 and 1.")

    @classmethod
    def from_model_output(
        cls,
        label: int,
        phishing_probability: float,
        model: str = "Random Forest",
        raw_probability: float | None = None,
        score_type: str = "uncalibrated_model_score",
        calibration_method: str | None = None,
    ) -> "MLPrediction":
        return cls(
            label=label,
            label_name="phishing" if label == 1 else "legitimate",
            phishing_probability=float(phishing_probability),
            model=model,
            score_type=score_type,
            raw_probability=float(raw_probability) if raw_probability is not None else None,
            calibration_method=calibration_method,
        )

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "label_name": self.label_name,
            "phishing_probability": self.phishing_probability,
            "model": self.model,
            "score_type": self.score_type,
            "raw_probability": self.raw_probability,
            "calibration_method": self.calibration_method,
        }


@dataclass(frozen=True)
class AssessmentDriver:
    source: str
    finding_id: str | None
    severity: str
    text: str

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "finding_id": self.finding_id,
            "severity": self.severity,
            "text": self.text,
        }


@dataclass(frozen=True)
class CombinedAssessment:
    schema_version: str
    assessment_id: str
    generated_at: str
    rules_version: str
    ml: MLPrediction
    browser_collection_id: str
    browser_status: str
    level: str
    headline: str
    drivers: tuple[AssessmentDriver, ...]
    caveats: tuple[str, ...]
    confidence: str
    confidence_basis: str
    uncertainty: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.level not in VALID_LEVELS:
            raise ValueError("Unknown assessment level.")
        if self.confidence not in {CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_LOW}:
            raise ValueError("Unknown assessment confidence.")

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "assessment_id": self.assessment_id,
            "generated_at": self.generated_at,
            "rules_version": self.rules_version,
            "ml": self.ml.to_dict(),
            "browser_collection_id": self.browser_collection_id,
            "browser_status": self.browser_status,
            "level": self.level,
            "headline": self.headline,
            "drivers": [item.to_dict() for item in self.drivers],
            "caveats": list(self.caveats),
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "uncertainty": list(self.uncertainty),
        }


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _ml_driver(ml: MLPrediction) -> AssessmentDriver:
    if ml.label == 1:
        if ml.calibration_method:
            text = (
                f"Random Forest classified the URL as phishing with a calibrated probability of "
                f"{ml.phishing_probability * 100.0:.1f}% ({ml.calibration_method}; raw score {ml.raw_probability * 100.0:.1f}%)."
                if ml.raw_probability is not None
                else f"Random Forest classified the URL as phishing with a calibrated probability of {ml.phishing_probability * 100.0:.1f}%."
            )
        else:
            text = (
                "Random Forest classified the URL as phishing with a model score of "
                + format(ml.phishing_probability * 100.0, ".1f")
                + "%."
            )
        severity = SEVERITY_HIGH
    else:
        if ml.calibration_method:
            text = (
                f"Random Forest did not classify the URL as phishing; calibrated probability is "
                f"{ml.phishing_probability * 100.0:.1f}% ({ml.calibration_method}; raw score {ml.raw_probability * 100.0:.1f}%)."
                if ml.raw_probability is not None
                else f"Random Forest did not classify the URL as phishing; calibrated probability is {ml.phishing_probability * 100.0:.1f}%."
            )
        else:
            text = (
                "Random Forest did not classify the URL as phishing; the model score is "
                + format(ml.phishing_probability * 100.0, ".1f")
                + "%."
            )
        severity = "info"
    return AssessmentDriver("ml", None, severity, text)


def _finding_driver(finding: EvidenceFinding) -> AssessmentDriver:
    return AssessmentDriver(
        source="browser",
        finding_id=finding.finding_id,
        severity=finding.severity,
        text=finding.fact + " " + finding.interpretation,
    )


def _base_caveats() -> tuple[str, ...]:
    return (
        "Browser findings are indicators, not proof of phishing.",
        "No configured browser finding does not mean the page is safe.",
        "Form submission, network traffic, console behavior, screenshots, and full redirect chains were not inspected.",
    )


def _coverage_uncertainty(browser: EvidenceCollection, ml: MLPrediction | None = None) -> list[str]:
    if not browser.collected:
        return [
            "Browser collection status is "
            + browser.status
            + "; no browser observations support this assessment."
        ]
    notes: list[str] = []
    for item in browser.coverage:
        if item.status not in {"observed", "not_performed"}:
            notes.append(item.channel + ": " + item.note)
        elif item.status == "not_performed":
            notes.append(item.channel + ": not performed.")
    for item in browser.truncation:
        if item.truncated:
            notes.append(item.field + ": value was truncated at the collector limit.")
    if ml is not None and ml.calibration_method:
        notes.append(
            f"The model score is a calibrated probability estimate ({ml.calibration_method}) "
            "derived from held-out domain-separated data; real-world prevalence may differ."
        )
    else:
        notes.append("The model score is an uncalibrated model output, not a probability estimate.")
    notes.append("Form target comparison uses registrable domains (eTLD+1); third-party SSO/payment trust is not verified.")
    return notes


def assess(
    ml: MLPrediction,
    browser: EvidenceCollection,
    *,
    now: Callable[[], datetime] | None = None,
) -> CombinedAssessment:
    """Apply the fixed Phase 3 rule table and return an explainable assessment."""
    if not isinstance(ml, MLPrediction):
        raise TypeError("ml must be an MLPrediction")
    if not isinstance(browser, EvidenceCollection):
        raise TypeError("browser must be an EvidenceCollection")

    material = tuple(
        finding for finding in browser.findings
        if finding.severity in _MATERIAL_SEVERITIES
    )
    categories = {finding.category for finding in material}
    drivers_list = [_ml_driver(ml)]
    for finding in material:
        drivers_list.append(_finding_driver(finding))

    caveats = list(_base_caveats())
    if browser.collected and any(item.truncated for item in browser.truncation):
        caveats.append("DOM content or form actions were truncated at collector limits; uninspected elements may exist beyond limits.")

    has_credential_surface = browser.collected and any(
        finding.category == "credential_form" for finding in browser.findings
    )
    if browser.status == STATUS_NOT_REQUESTED:
        level = LEVEL_NOT_ASSESSED
        if ml.label == 1:
            headline = (
                "Browser inspection was not requested. The ML model flagged phishing URL patterns "
                f"({ml.phishing_probability:.1%}), but no live page inspection was performed."
            )
        elif ml.phishing_probability >= 0.30:
            headline = (
                "Browser inspection was not requested. The ML score sits in an uncertain borderline band "
                f"({ml.phishing_probability:.1%}); run browser inspection before trusting this URL."
            )
        else:
            headline = (
                "Browser inspection was not requested. The ML prediction is reported "
                "separately and no combined assessment was made."
            )
        confidence = CONFIDENCE_LOW
        confidence_basis = "browser_not_requested"
        uncertainty = (
            "No browser evidence was collected; this is not a safety verdict.",
        )
    elif not browser.collected:
        if ml.label == 1:
            level = LEVEL_REVIEW_RECOMMENDED
            headline = (
                "The model predicts phishing, but browser evidence was unavailable. "
                "Review is recommended from the ML result alone."
            )
            confidence = CONFIDENCE_LOW
            confidence_basis = "ml_only_browser_unavailable"
        elif ml.phishing_probability >= 0.30:
            level = LEVEL_REVIEW_RECOMMENDED
            headline = (
                f"The ML score is borderline ({ml.phishing_probability:.1%}) and browser evidence was "
                "unavailable. Manual review is recommended before interacting."
            )
            confidence = CONFIDENCE_LOW
            confidence_basis = "borderline_ml_browser_unavailable"
        else:
            level = LEVEL_INCONCLUSIVE
            headline = (
                "The model did not predict phishing, but browser evidence was "
                "unavailable. The combined assessment is inconclusive."
            )
            confidence = CONFIDENCE_LOW
            confidence_basis = "browser_unavailable_no_ml_signal"
        uncertainty = (
            "Browser collection status is "
            + browser.status
            + " ("
            + (browser.reason_code or "no reason code")
            + "); no browser observations support this assessment.",
        )
        caveats.append("No conclusion about the page can be drawn from the missing browser observation.")
    elif (
        any(finding.severity == SEVERITY_HIGH for finding in material)
        or len(categories) >= 2
        or (ml.label == 1 and len(categories) >= 1)
        or (ml.label == 1 and has_credential_surface)
    ):
        level = LEVEL_ELEVATED
        headline = (
            "Elevated risk: the ML result and/or multiple independent browser "
            "findings warrant review before trusting the page."
        )
        confidence = (
            CONFIDENCE_HIGH
            if len(categories) >= 2 or any(f.severity == SEVERITY_HIGH for f in material)
            else CONFIDENCE_MEDIUM
        )
        if any(finding.severity == SEVERITY_HIGH for finding in material):
            if any(f.category == "dom_tampering" for f in material):
                confidence_basis = "dom_tampering_detected"
                headline = (
                    "Elevated risk: runtime DOM tampering was detected on the webpage; "
                    "page elements and scripts may be actively evading analysis."
                )
                caveats.append(
                    "The webpage attempted DOM tampering or monkey-patching of browser inspection APIs. "
                    "Unobserved phishing forms or malicious scripts may exist beyond collector view."
                )
            else:
                confidence_basis = "high_severity_browser_finding"
        elif len(categories) >= 2:
            confidence_basis = "multiple_independent_browser_categories"
        elif ml.label == 1 and len(categories) >= 1:
            confidence_basis = "corroborated_ml_and_browser_evidence"
        else:
            confidence_basis = "ml_phishing_with_credential_form"
            headline = (
                "Elevated risk: the ML model flagged phishing URL patterns and live browser "
                "inspection observed an active password credential form."
            )
        uncertainty_list = _coverage_uncertainty(browser, ml)
        uncertainty = tuple(uncertainty_list)
    elif ml.label == 1 or len(categories) >= 1 or ml.phishing_probability >= 0.30:
        level = LEVEL_REVIEW_RECOMMENDED
        uncertainty_list = _coverage_uncertainty(browser, ml)

        if ml.label == 1 and categories:
            headline = (
                "Review recommended: the model predicts phishing and one browser "
                "finding provides supporting context."
            )
            confidence = CONFIDENCE_MEDIUM
            confidence_basis = "ml_with_single_material_finding"
        elif ml.label == 1:
            headline = (
                "Review recommended: the model predicts phishing, but no material "
                "browser finding was observed."
            )
            confidence = CONFIDENCE_MEDIUM if ml.phishing_probability >= 0.70 else CONFIDENCE_LOW
            confidence_basis = "ml_signal_only"
            uncertainty_list.append(
                "Conflicting signals: the URL exhibits lexical phishing patterns, but live browser inspection observed no material indicators. The page may be dormant, benign, or employ evasion techniques against automated collectors."
            )
        elif categories:
            headline = (
                "Review recommended: one browser finding is material, while the "
                "model did not predict phishing."
            )
            confidence = CONFIDENCE_MEDIUM
            confidence_basis = "single_material_browser_finding"
            uncertainty_list.append(
                "The lexical model observed no phishing patterns, but live browser DOM inspection found material indicators; dynamic browser evidence takes precedence."
            )
        else:
            headline = (
                f"Review recommended: the ML probability ({ml.phishing_probability:.1%}) is in an "
                "uncertain borderline band even without material DOM findings."
            )
            confidence = CONFIDENCE_LOW
            confidence_basis = "borderline_ml_uncertainty"
            uncertainty_list.append(
                "Lexical ambiguity: URL syntax contains partial risk indicators near the decision boundary."
            )
        uncertainty = tuple(uncertainty_list)
    else:
        level = LEVEL_NO_STRONG_SIGNALS
        headline = (
            "No strong configured browser or ML signal was found. This is not a "
            "safety verdict; coverage is limited."
        )
        confidence = CONFIDENCE_LOW
        confidence_basis = "no_material_findings_limited_coverage"
        uncertainty = tuple(_coverage_uncertainty(browser, ml))

    clock = now or _utc_now
    return CombinedAssessment(
        schema_version=ASSESSMENT_SCHEMA_VERSION,
        assessment_id=uuid.uuid4().hex,
        generated_at=_iso(clock()),
        rules_version=ASSESSMENT_RULES_VERSION,
        ml=ml,
        browser_collection_id=browser.collection_id,
        browser_status=browser.status,
        level=level,
        headline=headline,
        drivers=tuple(drivers_list),
        caveats=tuple(caveats),
        confidence=confidence,
        confidence_basis=confidence_basis,
        uncertainty=tuple(dict.fromkeys(uncertainty)),
    )
