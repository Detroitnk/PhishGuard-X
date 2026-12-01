# PhishGuard X - Project Context

PhishGuard X is a college project that combines URL-based machine learning with
automated webpage inspection to produce an explainable phishing risk
assessment. It is built on two upstream open-source projects, which are kept
separate in this workspace.

| Part | Upstream project | Role | Local state |
| --- | --- | --- | --- |
| Machine learning app | `KadeejaHibaPT/phishguard-ai` | Streamlit dashboard, URL features, training, saved models | Vendored in `phishguard-ai-main/` with local modifications |
| Browser engine | `h4ckf0r0day/obscura` | Rust headless browser with CDP, screenshots, DOM and network access | Source checkout in `obscura-main/`, not built; optional one-shot adapter implemented; Phase 2 live acceptance 7/7; Phase 3 live re-acceptance pending |

## Problem

Phishing sites imitate legitimate login and payment pages. A URL classifier can
catch many suspicious addresses from lexical evidence, but it cannot see what
the rendered page actually does. PhishGuard X therefore separates two evidence engines and keeps their
findings distinct in an explainable assessment:

1. **Engine A - URL machine learning.** Extract lexical features and classify
   the URL. This is the implemented engine.
2. **Engine B - browser inspection.** Render the page in a disposable browser
   container and inspect DOM observations. The current adapter returns the
   final URL, title, text excerpt, forms, password fields, links, iframe
   metadata, the meta-refresh target, and truncation flags. `evidence.py`
   turns these into immutable observations and findings. Screenshots, redirect
   chains, network logs, console capture, and iframe internals are not
   implemented. The Medium runner passed all seven controlled Phase 2 cases,
   including timeout and unavailable-worker; Phase 3 live re-acceptance is
   pending (see Phase 3 status).

The engines stay independent. Browser observations never enter the ML feature
matrix or change the ML label or probability. `assessment.py` combines the two
evidence streams with deterministic rules, categorical confidence, caveats,
and uncertainty, without a combined numeric score or a `safe` level. The
combined result is a risk assessment, not a security guarantee.

## Current implementation (verified)

- Engine A extracts 19 lexical URL features defined in
  `phishguard-ai-main/features.py`.
- Logistic Regression and Random Forest were trained locally on the PhiUSIIL
  dataset with a domain-grouped split. Exact metrics are in
  `PHASE_1_STATUS.md`; XGBoost is planned but not implemented.
- The Streamlit dashboard loads the locally trained `artifacts/model.joblib`,
  shows the saved metrics and feature importance, and has an optional
  browser-inspection checkbox (default off).
- Engine B is a one-shot Docker/Obscura adapter in
  `phishguard-ai-main/browser_inspector.py`. It returns structured DOM
  observations with a pinned image digest by default, strict payload types,
  output and list caps, and explicit truncation flags. It does not produce a
  verdict.
- `phishguard-ai-main/evidence.py` maps results and typed exceptions to
  immutable evidence with UTC timestamps, source attribution, stable status and
  reason codes, sanitized values, coverage, and truncation. Findings separate
  direct observations from heuristic interpretation.
- `phishguard-ai-main/assessment.py` preserves an immutable ML snapshot and
  applies deterministic rules. Levels are `not_assessed`, `inconclusive`,
  `no_strong_configured_signals`, `review_recommended`, and `elevated`; no
  `safe` level or combined numeric score exists.
- The Streamlit app renders three separated sections: ML Prediction, Browser
  Evidence, and Combined Risk Assessment. Page title and excerpt are plain text.
- The Phase 2 live browser path passed all seven controlled cases under the
  Medium-integrity runner: normal, login, suspicious, meta-refresh redirect,
  missing page, timeout, and unavailable-worker. The adapter maps Obscura's
  navigation deadline to `InspectionTimeoutError` and force-removes the
  container.
- A separate Medium-integrity development runner is implemented and passes
  17/17 offline acceptance tests. A human must launch it; the Low-integrity
  agent cannot.
- The automated project suite has 77 tests and passes 77/77. Phase 1 and Phase 2
  are complete. Phase 3 implementation is complete, but live browser
  re-acceptance is pending: this Low-integrity session cannot open the Docker
  daemon pipe. The attempted `DockerCheck` and `BrowserSmoke` reports are
  `Blocked (exit 2)`, not passes. Because the project tree inherits a Low label,
  the runner uses the unlabeled base Python 3.12 for the stdlib-only smoke
  harness; the venv remains in use for the app, tests, ML, pip, and training.
  Raising labels would require administrator privilege and was not done.

Implementation status is tracked in `PHASE_1_STATUS.md`,
`PHASE_2_STATUS.md`, and `PHASE_3_STATUS.md`.

## Target architecture

The diagram is the target; the DOM subset, evidence layer, and rule-based
combined assessment are implemented today. Downloadable reports remain
target-only.

```
User submits URL
      |
      v
Input validation
      |
      +------------------------------+
      v                              v
Engine A: URL features         Engine B: browser worker
  Logistic Regression            disposable browser worker (Obscura)
  Random Forest                  screenshot, DOM, forms, links, redirects
  XGBoost (planned)              network and console observations
      |                              |
      +--------------+---------------+
                     v
             Findings aggregation
                     v
          Explainable risk assessment
                     v
             Downloadable report
```

The implemented worker runs in a disposable, non-root Docker container with
no host mounts, no Docker socket, no added capabilities, a read-only root, and
a wall-clock timeout. It does not click, type, submit forms, or download
files. Private and loopback targets are rejected unless explicitly enabled for
controlled fixtures. Network egress is **not** restricted by the code; the
default Docker bridge is not an egress firewall, so a production deployment
needs an isolated network and traffic policy. A container is a process
boundary, not a virtual machine.

## Repository layout

```
PhishGuard-X/
|-- phishguard-ai-main/   upstream ML app and local changes
|   |-- app.py            Streamlit dashboard
|   |-- features.py       URL feature extraction
|   |-- dataset.py        dataset loading and validation
|   |-- download_dataset.py
|   |-- train.py          training, evaluation, artifacts
|   |-- browser_inspector.py  optional Docker/Obscura adapter
|   |-- evidence.py       immutable browser evidence and findings
|   |-- assessment.py     rule-based combined assessment
|   |-- artifacts/        saved model, metadata, metrics
|   |-- tests/            unit, evidence, assessment, adapter, and Streamlit tests
|   |-- tests/browser_pages/  harmless local browser fixtures
|-- obscura-main/         upstream Obscura source checkout
|-- tools/devrunner/      Medium-integrity development runner and tests
|-- docs/                 project documentation
|-- README.md
```

Both upstream directories are plain source copies without their own `.git`
metadata. Do not initialize one Git repository inside another without a
documented reason.

## Dataset and labels

- The dataset is the PhiUSIIL Phishing URL Dataset from the UCI Machine
  Learning Repository, dataset id 967.
- The project convention is `0 = legitimate`, `1 = phishing`.
- The raw UCI dataset uses the opposite numeric convention
  (`1 = legitimate`, `0 = phishing`). `dataset.py` detects the full raw UCI
  layout and converts it explicitly; see `DATASET_SETUP.md`.
- Duplicate URLs are removed before splitting.
- The split is `GroupShuffleSplit` keyed on the registered domain, so
  subdomains of one site cannot appear in both train and test. The overlap
  is checked and a non-empty overlap aborts training.
- Metrics are accuracy, precision, recall, F1, and a 2x2 confusion matrix.

## Attribution and licensing

- PhishGuard AI: original work by KadeejaHibaPT. See the upstream README and
  repository for attribution and dataset citation requirements. The copy in
  this workspace has no separate licence file; confirm licensing with the
  upstream repository before redistribution.
- Obscura: original work by h4ckf0r0day, Apache-2.0. See
  `obscura-main/README.md` and `obscura-main/docs/`.
- Dataset: PhiUSIIL, UCI dataset 967. Follow its citation and licence terms.

## Limitations

Dataset accuracy does not imply real-world detection performance. The system
cannot detect every phishing site and can be fooled by unseen patterns. The
default scan is lexical; the optional browser section is separate and never
changes the model score. The combined assessment is rule-based and
explicitly not a safety verdict; no level means the page is safe. Browser
coverage is one top-level DOM observation, with no iframe internals, full
redirect chain, network log, console capture, or form submission. Form actions
are compared by exact host only. A container is not a VM, and page JavaScript
can still make network requests. HTTPS alone does not prove legitimacy. A
result from this project is a risk assessment, not a guarantee.