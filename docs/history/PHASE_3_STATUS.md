# Phase 3 Status - Browser Evidence and Combined Assessment

**Status: IMPLEMENTATION COMPLETE - VALIDATION PENDING.**

Date: 2026-11-25

Phase 1 and Phase 2 remain complete. Phase 3 is implemented and its automated
test suite passes. The required live seven-case browser acceptance was not
repeated in this session because the agent process is Low integrity and Docker
Desktop denies its named pipe. No Phase 3 live browser pass is claimed.

## Scope delivered

Three separate layers are rendered in the URL Scanner:

1. **ML Prediction** - the existing Random Forest label and phishing
   probability. Browser evidence never enters the feature matrix.
2. **Browser Evidence** - immutable observations and findings, with source
   attribution, UTC timestamps, collection status, stable reason codes,
   severity, confidence, coverage, and truncation.
3. **Combined Risk Assessment** - deterministic rules over the ML snapshot and
   browser findings, with drivers, categorical confidence, caveats, and
   uncertainty. There is no combined numeric score.

Files added:

- `phishguard-ai-main/evidence.py`
- `phishguard-ai-main/assessment.py`
- `phishguard-ai-main/tests/test_evidence.py`
- `phishguard-ai-main/tests/test_assessment.py`
- `docs/PHASE_3_STATUS.md`

Files extended:

- `phishguard-ai-main/browser_inspector.py` - pinned digest, strict payload
  validation, output and list caps, iframe and meta-refresh metadata, typed
  invalid-target error, sanitized errors.
- `phishguard-ai-main/app.py` - three separated sections and corrected About
  text.
- `phishguard-ai-main/tests/test_browser_inspector.py`
- `phishguard-ai-main/tests/test_app.py`
- `README.md`
- `phishguard-ai-main/README.md`
- `docs/OBSCURA_ARCHITECTURE.md`
- `docs/OBSCURA_INSTALLATION.md`
- `docs/INSTALLATION.md`
- `docs/PROJECT_CONTEXT.md`

Unchanged: `features.py`, the 19-feature contract, `train.py`, both model
artifacts, `model.predict()`, `model.predict_proba()`, and the existing ML
label and probability.

## ML isolation evidence

`tests/test_app.py` contains:

- `test_known_model_outputs_are_stable` - freezes three known outputs:
  `https://www.google.com` -> label `0`, probability
  `0.0030749091086516153`; `https://github.com` -> label `1`, probability
  `1.0`; a controlled private-IP login URL -> label `1`, probability `1.0`.
  The Google assertion uses four decimal places; the other two are exact at
  the recorded precision.
- `test_ml_prediction_is_exact_across_browser_outcomes` - captures the
  `MLPrediction` object passed to `assess()` in five modes: browser collected,
  browser timeout, browser failure, browser not requested, and worker
  unavailable. It asserts
  exact equality of `label` and `phishing_probability` to the model output and
  checks the label name. Statuses observed were `collected`, `timeout`,
  `failed`, `not_requested`, and `unavailable`.

No browser field is read by `features.py`, and no browser object is passed to
the model. The assessment receives a frozen `MLPrediction` value.

## Evidence contract

Schema version: `1.0`. Collection statuses:

| Status | Reason codes |
| --- | --- |
| `not_requested` | `not_requested` |
| `collected` | empty |
| `timeout` | `navigation_timeout` |
| `unavailable` | `worker_unavailable` |
| `blocked` | `invalid_target` |
| `failed` | `browser_error`, `unexpected_error`, `adapter_error` |

Every finding carries a stable `finding_id`, category, fact, interpretation,
severity, confidence, confidence basis, source module/rule, and limitations.
Direct `Observation` objects are a separate type from `EvidenceFinding`
objects, so collected facts are not conflated with their interpretation.

| Finding | Severity | Material? |
| --- | --- | --- |
| `form_present` | `info` | no |
| `credential_form` | `info` | no |
| `iframe_present` | `info` | no |
| `navigation_changed` | `low` | no |
| `meta_refresh` | `low` | no |
| `cross_host_form` | `medium` | yes |
| `non_http_form_action` | `medium` | yes |

No `high` rule is implemented yet, so a high finding can only arrive through
a future rule or an explicit test fixture; the assessment rule supports it.

Form actions are resolved with `urljoin` against the final URL. Empty actions
resolve to the page. Host comparison is exact-host only. `http` and `https`
compare by normalized hostname; credentials, query, and fragment are removed
from displayed URLs. A `javascript:` or `data:` action is medium severity.

Coverage explicitly records: top-level DOM observed; iframe contents not
collected; redirect chain final URL only; network, console, screenshot not
collected; form submission not performed; page timing is a single observation.
Title, excerpt, form-action, and iframe truncation are explicit.

## Assessment contract

Schema version `1.0`; rule set `assessment.v1`. The frozen ML snapshot requires
a label of `0` or `1`, a numeric probability in `[0, 1]`, and a non-empty label
name. The browser collection is immutable.

Approved levels:

- `not_assessed`
- `inconclusive`
- `no_strong_configured_signals`
- `review_recommended`
- `elevated`

There is no `safe` level. No combined numeric score exists; the ML phishing
probability remains a separate ML value.

Rules:

| Condition | Level | Confidence |
| --- | --- | --- |
| Browser not requested | `not_assessed` | low |
| High finding; at least two independent medium categories; or ML positive plus one medium category | `elevated` | high for high/two categories, medium for ML-plus-medium |
| ML positive, including failed/timeout browser with ML positive; or one medium category | `review_recommended` | medium |
| Collected, no material finding, ML negative | `no_strong_configured_signals` | low |
| Failed/timeout/blocked/unavailable browser, ML negative | `inconclusive` | low |

Independence is counted by distinct finding category. Two findings in the same
category do not count twice. `info` and `low` findings do not create a material
level by themselves. Every outcome includes a caveat that non-elevated does
not mean safe.

## Streamlit UI

The URL Scanner now renders:

- `### ML Prediction` with the unchanged model result and URL features.
- `Browser Evidence` with status, reason, requested/final URL, plain-text page
  title, observations, findings, sanitized form actions, an excerpt behind an
  expander, coverage, truncation, and limitations.
- `Combined Risk Assessment` with level, headline, confidence/basis, drivers,
  caveats, and uncertainty; no numeric combined score.

Page title and excerpt use `st.text` and are never interpreted as Markdown or
HTML. Form values, passwords, and credentials are not collected or displayed.
Finding and coverage tables use structured dataframes.

## Automated validation

Command:

```powershell
cd phishguard-ai-main
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Result: exit code `0`; **77 tests passed, 0 failed**. The Windows `TemporaryDirectory`
cleanup emits a post-run `PermissionError: [WinError 5]` traceback; it does not
change the exit code or test results. This is an existing host cleanup issue.

| Module | Tests | Result |
| --- | ---: | --- |
| `test_dataset` | 8 | pass |
| `test_browser_inspector` | 21 | pass |
| `test_evidence` | 18 | pass |
| `test_assessment` | 13 | pass |
| `test_app` | 11 | pass |
| `test_manual_browser_smoke` | 6 | pass |
| **Total** | **77** | **pass** |

Coverage highlights:

- All six collection statuses, provenance, UTC timestamps, coverage, truncation,
  malformed/timeout/blocked payloads, oversized stdout, wrong JSON types,
  relative/empty/malformed/cross-host actions, legitimate SSO/payment/login
  content, password/iframe findings, and privacy redaction.
- All assessment branches including exact-model preservation, no false
  `safe`, ML-only review, inconclusive failure, two-category elevation,
  one-medium review, high finding, and immutable explainability.
- Docker attack-surface regression: `--rm`, read-only root, explicit non-root
  uid `65532:65532`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  pids/memory/CPU limits, tmpfs, no socket, no host mount, no privileged mode,
  no host/container network, timeout cleanup, pinned image, and override
  preservation.

## Runner suite

Command:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
```

Result: exit code `0`; **17 passed, 0 failed**. This suite is offline and does
not render a live page.

## Live browser acceptance

Attempted from this session with the documented runner:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck -NonInteractive
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve -NonInteractive
```

Both ended `Blocked (exit 2)` before any Docker command ran:

- `DockerCheck`: `tools/devrunner/reports/20261125-092339-112-DockerCheck.json`
  - `integrityLevel`: `Low`, `resultStatus`: `Blocked`, `commands`: empty.
- `BrowserSmoke`: `tools/devrunner/reports/20261125-092413-432-BrowserSmoke.json`
  - `integrityLevel`: `Low`, `resultStatus`: `Blocked`, `commands`: empty.

Exact runner message:

> Docker actions require Medium integrity or higher. Current level: Low. Run
> this runner from an independent ordinary PowerShell window; do not change
> named-pipe permissions.

This is the same supported integrity boundary documented in Phase 2. Named-pipe
permissions, UAC, Defender, and runner policy were not weakened. The historical
Phase 2 seven-case pass remains valid for the Phase 2 adapter, but it is not
evidence for the Phase 3 adapter changes.

### Phase 3 live acceptance matrix

| # | Case | Status |
| --- | --- | --- |
| 1 | Normal page | PENDING live re-run |
| 2 | Login form | PENDING live re-run |
| 3 | Suspicious page | PENDING live re-run |
| 4 | Meta-refresh redirect | PENDING live re-run |
| 5 | Missing page | PENDING live re-run |
| 6 | Timeout and cleanup | PENDING live re-run |
| 7 | Unavailable worker | PENDING live re-run |

Do not mark these seven as passed until a Medium-integrity runner produces a
`BrowserSmoke` report with exit 0 and the controlled fixture output.

## How to finish validation

From an ordinary, non-elevated PowerShell window on the same machine:

```powershell
cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck -NonInteractive
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve -NonInteractive
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Test
```

Required evidence for completion: `BrowserSmoke` exit 0, seven controlled
cases shown as PASS, no `BLOCKED`/`FAIL` line, and a fresh report JSON under
`tools/devrunner/reports/`. Then re-run the Python and runner suites and record
the exact counts in this document. If Docker reports an image mismatch, verify
the pinned digest; do not silently switch to a mutable tag.

## Security and limitations

- The container is a process boundary, not a VM.
- Docker's default bridge is not an egress firewall; this project does not
  claim DNS-rebinding or unrestricted-egress protection.
- The literal private-IP guard is not DNS-aware; `--allow-private-network` is
  an explicit fixture-only override.
- Only one top-level DOM observation is collected. Iframe internals, full
  redirect chain, network, console, screenshots, and form submission are not
  covered.
- Host comparison is exact-host, not registrable-domain or public-suffix.
- ML probability is uncalibrated and remains a separate model output.
- No assessment result is a safety guarantee.

## Completion statement

Automated implementation and regression validation are complete. Live Phase 3
browser acceptance remains pending because the required Docker daemon is
unreachable from this Low-integrity agent session. Accordingly the honest
project status is **IMPLEMENTATION COMPLETE - VALIDATION PENDING**, not
**PHASE 3 COMPLETE**.
