# Phase 5C Implementation Plan: Browser Inspection Integrity & BROWSER-01 Remediation

## 1. Mission & Scope

Phase 5C addresses the unresolved security finding **BROWSER-01** in PhishGuard X:
- **Finding Description**: DOM inspection logic executed within the webpage's main JavaScript execution context via `obscura fetch --eval`, allowing hostile website scripts to tamper with, monkey-patch, clobber, or crash browser inspection routines to blind evidence collection.
- **Objective**: Conduct rigorous reconnaissance of the actual browser automation stack (Rust-based Obscura and Docker runtime), investigate engine-level isolated execution worlds, implement defensible client-side and pipeline-level anti-tamper mitigations, validate with adversarial security tests, and produce transparent engineering documentation.

---

## 2. Task Contract & Constraints

| Parameter | Specification | Compliance Status |
| :--- | :--- | :--- |
| **Trust Model** | Inspected web content must be treated as hostile and untrusted. Browser observations are indicators, not ground truth. | **COMPLIANT** |
| **Upstream Obscura Integrity** | Pinned Obscura image digest (`OBSCURA_IMAGE`) preserved. No unsupported or fabricated CDP APIs. | **COMPLIANT** |
| **Defensive Script Hardening** | Multi-path DOM extraction, DOM clobbering resistance, exception immunity, and anti-tamper telemetry. | **COMPLIANT** |
| **Evidence & Risk Synthesis** | DOM tampering mapped to `finding.dom_tampering` (`SEVERITY_HIGH`), forcing `LEVEL_ELEVATED` risk with explicit analyst caveats. | **COMPLIANT** |
| **Modular Architecture** | PhishGuard AI, Obscura Browser, Evidence Normalization, and Combined Assessment remain strictly decoupled. | **COMPLIANT** |
| **ML Preservation** | 19-feature lexical matrix, Random Forest model, and Platt calibrator preserved unmodified. | **COMPLIANT** |
| **Testing Rigor** | Dedicated security suite (`test_browser_integrity.py`) testing prototype monkey-patching, DOM clobbering, throwing getters, and schema validation. | **COMPLIANT** |
| **Truthful Reporting** | Transparently document that engine-level isolated worlds are not supported upstream in Obscura; verdict reflects true security posture. | **COMPLIANT** |

---

## 3. Threat Model for BROWSER-01

### 3.1 Trust Boundaries
1. **Webpage-Controlled Code (Untrusted)**: HTML, external scripts, inline event handlers, and dynamically injected DOM.
2. **Execution Context (Shared Realm)**: The V8 JavaScript execution environment in which both author scripts and `--eval` inspection logic run.
3. **Collector Process (Obscura)**: The headless browser binary running inside Docker.
4. **Container Isolation (Docker)**: One-shot disposable container (`--read-only`, non-root `65532:65532`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=128`, tmpfs `/tmp:noexec`).
5. **Host Application (PhishGuard X)**: Python backend and Streamlit UI executing on host.

### 3.2 Attack Vectors
- **Vector 1 (DOM API Monkey-Patching)**: Overwriting `document.querySelectorAll = () => []` or `document.getElementsByTagName` to blind form/password detection.
- **Vector 2 (Accessor / Prototype Replacement)**: Defining a getter on `document.forms` (`Object.defineProperty(document, 'forms', { get: () => [] })`) or monkey-patching `Array.prototype.slice`.
- **Vector 3 (DOM Clobbering)**: Inserting `<form><input name="action" value="fake"></form>` where `form.action` returns the input node rather than the action URL.
- **Vector 4 (Denial-of-Service / Exception Injection)**: Injecting throwing getters on `document.forms`, `document.body`, or `document.title` to crash the inspector and force worker failure.
- **Vector 5 (Post-Load Dynamic Cloaking)**: Delaying form injection until after initial DOM evaluation or demanding user interaction.

### 3.3 Defense Scope & Boundary
- **Defended**: In-page prototype overrides, getter replacement, DOM clobbering, and DoS exceptions are neutralized via multi-path extraction and safe attribute lookups. Any attempted manipulation is actively detected and flagged as `dom_tampering`.
- **Unmitigated (Architectural Limitation)**: True kernel-level or engine-level V8 isolated execution realms cannot be enforced from Python when upstream Obscura does not provide isolated worlds. A compromised V8 runtime engine cannot be defended from JavaScript.

---

## 4. Upstream Obscura Architectural Investigation

Direct inspection of Obscura source code (`obscura-main`):
1. **CLI Execution Path (`obscura-cli/src/main.rs`)**:
   - `obscura fetch url --eval <script>` executes `page.evaluate_with_timeout(expr, timeout)` in the page's V8 context.
   - The CLI exposes no `--isolated-world` or `--context` flag for `fetch`.
2. **Browser Engine (`obscura-browser/src/page.rs` & `obscura-js/src/runtime.rs`)**:
   - `page.evaluate()` executes via `deno_core::JsRuntime::execute_script("<eval>", wrapped)` in the page's main context.
3. **CDP Domain (`obscura-cdp/tests/execution_context_ownership.rs`)**:
   - Test 148 explicitly confirms: `attached_isolated_context_ids_share_the_current_page_global_for_now()`.
   - While `Page.createIsolatedWorld` exists for CDP command dispatch, evaluation inside that context ID shares `globalThis` with the main page.
4. **Container Image Integrity**:
   - Pinned image `h4ckf0r0day/obscura@sha256:e70c2abc...` is immutable. Recompiling a custom fork would break supply-chain digests and maintainability.

---

## 5. Defensive Implementation Strategy

### 5.1 Hardened In-Page Inspection Script (`browser_inspector.py`)
- **Pristine Prototype Borrowing**: Attempts to extract clean prototype functions (`querySelectorAll`, `getAttribute`, `slice`) from a clean detached/attached iframe realm.
- **Multi-Path Redundant Extraction**:
  - Forms: Primary `safeQSA("form")`, Secondary `document.forms`, Tertiary `getElementsByTagName("form")`, Quaternary recursive DOM tree walk.
  - Password Fields: Primary `safeQSA("input[type=password]")`, Secondary recursive DOM walk.
  - Form Actions: Clobber-safe attribute extraction via `safeGetAttribute.call(form, "action")` and `form.attributes["action"].value`.
- **Exception Immunity**: Isolated `try/catch` wrapping per extracted field to ensure throwing getters cannot crash the collection.
- **Tamper Detection Telemetry**: Probing instance-level property overrides on `document`, non-native functions, and discrepancies between QSA and recursive DOM counts, reporting `tamper_detected` and `tamper_indicators`.

### 5.2 Evidence & Risk Synthesis (`evidence.py` & `assessment.py`)
- `InspectionResult`: Tracks `tamper_detected: bool` and `tamper_indicators: tuple[str, ...]`.
- `EvidenceCollection`: Generates `finding.dom_tampering` (`SEVERITY_HIGH`, `CONFIDENCE_HIGH`) when tampering is detected.
- `assess()`: Escalates risk to `LEVEL_ELEVATED` with `confidence_basis="dom_tampering_detected"` and attaches explicit analyst caveats.
- `coverage`: Records `execution_realm="in_page_hardened"` documenting the BROWSER-01 boundary.

---

## 6. Verification Plan

1. **V8 Script Tests (Node.js)**: Verify hardened script against clean DOM, QSA overrides, throwing getters, DOM clobbering, and deleted methods.
2. **Payload & Evidence Tests**: Verify Python parsing, schema enforcement, observation creation, and risk escalation.
3. **Full Suite Regression**: Execute all 125 tests across PhishGuard X to ensure zero regressions.
4. **Documentation**: Deliver `PHASE_5C_PLAN.md`, `PHASE_5C_SUMMARY.md`, and `BROWSER_INSPECTION_SECURITY.md`.
