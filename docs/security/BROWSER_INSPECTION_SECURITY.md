# PhishGuard X — Browser Inspection Security & BROWSER-01 Technical Report

## 1. Executive Summary

This report documents the security audit, threat modeling, upstream engine investigation, and defensive hardening implemented for PhishGuard X's browser inspection pipeline during **Phase 5C**.

The investigation directly addressed **BROWSER-01**: the vulnerability where DOM inspection logic executes within the inspected webpage's global JavaScript realm via `obscura fetch --eval`, allowing hostile website scripts to tamper with, monkey-patch, or crash DOM inspection to evade phishing detection.

### Core Findings & Engineering Actions
1. **Upstream Obscura Reality**: Deep source audit of upstream Obscura (`obscura-main`) confirmed that `obscura fetch --eval` executes inside the page's V8 main context (`deno_core::JsRuntime::execute_script`). Obscura's CLI does not expose an isolated-world flag, and its CDP implementation explicitly documents that isolated execution context IDs share `globalThis` with the main page.
2. **Defensive Client-Side Hardening**: Implemented a defense-in-depth inspection routine in [browser_inspector.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/browser_inspector.py) featuring:
   - Pristine prototype borrowing from clean ephemeral iframe realms;
   - Multi-path redundant DOM querying (QSA, collections, tag queries, and recursive tree walking);
   - DOM clobbering immunity for form actions and methods;
   - Isolated exception handling preventing throwing DoS getters from aborting inspection;
   - Active tamper detection telemetry identifying prototype manipulation.
3. **Evidence & Assessment Escalation**: Upgraded [evidence.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/evidence.py) and [assessment.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/assessment.py) to map DOM tampering into `finding.dom_tampering` (`SEVERITY_HIGH`, `CONFIDENCE_HIGH`), automatically escalating risk to `LEVEL_ELEVATED` with `confidence_basis="dom_tampering_detected"` even when lexical ML predicts benign.
4. **Verification**: Validated with 11 new tests in [tests/test_browser_integrity.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/tests/test_browser_integrity.py) (including live V8 script execution via Node.js). Complete repository suite passed (**125/125 tests, 100% pass rate**).
5. **Security Verdict**: **PARTIALLY COMPLETE**. Client-side and pipeline mitigations are fully completed and verified; true engine-level V8 isolated worlds remain an open architectural limitation pending an upstream Obscura engine release.

---

## 2. Threat Model & BROWSER-01 Root Cause

### 2.1 Trust Boundaries & Architecture

```
+-----------------------------------------------------------------------------------+
| Host Operating System                                                             |
|   +-----------------------------------------------------------------------------+ |
|   | PhishGuard X (Python Application / Streamlit UI)                            | |
|   |   - Validates URL schema and SSRF deny-set                                  | |
|   |   - Launches disposable Docker Obscura container                            | |
|   |   - Parses and validates JSON payload                                       | |
|   |   - Synthesizes ML predictions and browser evidence                         | |
|   +---------------------------------------^-------------------------------------+ |
+-------------------------------------------| (stdout JSON / Docker boundary) ------+
| Disposable Docker Container               |                                       |
|   Image: h4ckf0r0day/obscura@sha256:e70c2abc...                                   |
|   Constraints: --read-only, non-root 65532, --cap-drop=ALL, no-new-privileges     |
|   +-----------------------------------------------------------------------------+ |
|   | Obscura Process (Rust)                                                      | |
|   |   - ObscuraHttpClient (enforces connection-time SSRF deny-set)              | |
|   |   - V8 JavaScript Engine (deno_core JsRuntime)                              | |
|   |   +-----------------------------------------------------------------------+ | |
|   |   | V8 Main Execution Realm (globalThis / window)                         | | |
|   |   |   [UNTRUSTED] Malicious Page Scripts (<script> / event handlers)      | | |
|   |   |        ↕  SHARED EXECUTION CONTEXT (BROWSER-01)                       | | |
|   |   |   [TRUSTED] INSPECTION_SCRIPT (--eval)                                | | |
|   |   +-----------------------------------------------------------------------+ | |
|   +-----------------------------------------------------------------------------+ |
+-----------------------------------------------------------------------------------+
```

### 2.2 Attack Vectors
- **Vector 1: DOM API Monkey-Patching**
  Phishing pages override core querying functions:
  ```javascript
  document.querySelectorAll = () => [];
  document.getElementsByTagName = () => [];
  ```
  *Baseline Impact*: `password_field_count` and `form_count` evaluate to 0, completely blinding the detector.
- **Vector 2: Accessor Replacement / Prototype Pollution**
  Phishing pages replace DOM getters:
  ```javascript
  Object.defineProperty(document, 'forms', { get: () => [] });
  Array.prototype.slice = () => [];
  ```
  *Baseline Impact*: Form extraction loops return empty arrays.
- **Vector 3: DOM Clobbering**
  Phishing pages insert elements whose names shadow form properties:
  ```html
  <form action="https://evil-phish.com/harvest">
    <input name="action" value="https://innocent-site.com/about">
  </form>
  ```
  *Baseline Impact*: `form.action` returns the `HTMLInputElement` or its value rather than the form's true action URL.
- **Vector 4: Denial-of-Service / Exception Injection**
  Phishing pages define throwing getters:
  ```javascript
  Object.defineProperty(document, 'forms', {
    get: () => { throw new Error('Evade Scanner'); }
  });
  ```
  *Baseline Impact*: The inspection script aborts abruptly, worker returns non-JSON, and inspection fails with `WorkerError`, falling back to ML-only assessment.

---

## 3. Upstream Obscura Architectural Investigation

To evaluate whether engine-level isolated worlds could be enabled, the source code of Obscura (`obscura-main`) was subjected to a comprehensive audit:

### 3.1 CLI Layer (`obscura-main/crates/obscura-cli/src/main.rs`)
In `run_fetch()`:
```rust
if !eval_at_capture_boundary {
    if let Some(ref expr) = eval {
        let result = page.evaluate_with_timeout(expr, Duration::from_secs(timeout_secs));
        if !dump_specified && selector.is_none() && screenshot.is_none() {
            let rendered = match result {
                serde_json::Value::String(s) => s,
                serde_json::Value::Null => "null".to_string(),
                other => other.to_string(),
            };
            write_or_print(rendered, output.as_ref()).await?;
            return Ok(());
        }
    }
}
```
**Finding**: The `fetch` subcommand exposes no flag for isolated execution realms. A bare `--eval` executes directly via `page.evaluate_with_timeout`.

### 3.2 Engine Layer (`obscura-main/crates/obscura-browser/src/page.rs` & `obscura-js/src/runtime.rs`)
In `obscura-browser`:
```rust
pub fn evaluate_with_timeout(&mut self, expression: &str, timeout: Duration) -> Value {
    if let Some(js) = &mut self.js {
        js.evaluate_with_timeout(expression, timeout).unwrap_or(Value::Null)
    }
}
```
In `obscura-js`:
```rust
pub fn evaluate(&mut self, expression: &str) -> Result<Value, String> {
    let wrapped = Self::wrap_expression(expression);
    let result = self.execute_runtime_script("<eval>", wrapped)?;
    self.v8_to_json(result)
}
```
**Finding**: `execute_runtime_script` runs inside `deno_core::JsRuntime::execute_script("<eval>", ...)` targeting the page's main V8 context.

### 3.3 CDP Protocol Layer (`obscura-main/crates/obscura-cdp/tests/execution_context_ownership.rs`)
Test 148 explicitly specifies:
```rust
#[tokio::test(flavor = "current_thread")]
async fn attached_isolated_context_ids_share_the_current_page_global_for_now() {
    let mut ctx = CdpContext::new();
    let (_, session) = create_and_attach(&mut ctx, "about:blank", 1).await;
    let isolated = cdp(&mut ctx, 4, "Page.createIsolatedWorld", json!({"worldName": "bookkeeping-only"}), Some(&session))
        .await.result.unwrap()["executionContextId"].as_i64().unwrap();
    let isolated_response = cdp(&mut ctx, 5, "Runtime.evaluate", json!({
        "expression": "(function(){ globalThis.realmProbe += '-isolated'; return globalThis.realmProbe; })()",
        "contextId": isolated,
    }), Some(&session)).await;
    // Both default and isolated evaluations share globalThis!
    assert_eq!(isolated_value["result"]["value"], "default-isolated");
    assert_eq!(default_value["result"]["value"], "default-isolated");
}
```
**Definitive Conclusion**: Upstream Obscura does **not** implement isolated execution contexts at the V8 engine level. Isolated context IDs in Obscura are currently bookkeeping identifiers that share the main page global realm.

---

## 4. Defensive Implementation Architecture

Because engine-level isolation is unavailable upstream, Phase 5C implemented a robust defense-in-depth mitigation strategy:

### 4.1 Hardened In-Page Inspection Script
The new inspection script operates under adversarial conditions:
1. **Pristine Prototype Borrowing**:
   Attempts to instantiate an ephemeral, unattached/attached iframe to borrow clean native methods (`querySelectorAll`, `getElementsByTagName`, `getAttribute`, `slice`) from a pristine V8 realm.
2. **Multi-Path Redundant Extraction**:
   If `querySelectorAll` has been monkey-patched to return empty results:
   - Forms are queried via `safeQSA("form")`, `document.forms`, `getElementsByTagName("form")`, and a recursive DOM tree walker starting from `document.documentElement`.
   - Passwords are discovered both via `safeQSA("input[type=password]")` and by walking all `INPUT` elements and inspecting their `.type` and `getAttribute("type")`.
3. **DOM Clobbering Defense**:
   Form action URLs are extracted using `safeGetAttribute.call(formEl, "action")` and direct inspection of `formEl.attributes["action"]`, preventing `<input name="action">` from corrupting the extracted URL.
4. **Exception Immunity (Per-Field Fail-Safe)**:
   Every extraction routine is wrapped in dedicated `try/catch` blocks. Throwing getters on `document.forms` or `document.title` are caught, logged as tamper indicators, and bypassed.
5. **Anti-Tamper Telemetry**:
   The script actively audits its environment:
   - Tests if `document.hasOwnProperty("querySelectorAll")` or `document.hasOwnProperty("forms")`.
   - Tests if native methods have been replaced with non-native functions (checking `[native code]` signatures).
   - Detects count discrepancies between QSA results and recursive DOM tree walks.
   - Emits `tamper_detected: bool` and `tamper_indicators: list[str]`.

---

## 5. Evidence & Assessment Integration

### 5.1 Evidence Collection ([evidence.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/evidence.py))
When `tamper_detected` is True or `tamper_indicators` is non-empty:
```python
findings.append(_finding(
    finding_id="finding.dom_tampering",
    category="dom_tampering",
    observation_ids=("obs.dom_tampering",),
    source=EvidenceSource("phishguard", "evidence-rule", "browser.dom_tampering.v1", image),
    observed_at=completed_at,
    fact=f"The webpage exhibited runtime DOM tampering or prototype manipulation: {indicators}",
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
    ),
))
```

### 5.2 Combined Assessment ([assessment.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/assessment.py))
When `dom_tampering` is present in browser evidence:
- **Risk Level**: Automatically forces `LEVEL_ELEVATED` (even if lexical ML predicts benign `0.01`).
- **Confidence**: `CONFIDENCE_HIGH` with `confidence_basis="dom_tampering_detected"`.
- **Headline**: `"Elevated risk: runtime DOM tampering was detected on the webpage; page elements and scripts may be actively evading analysis."`
- **Analyst Caveats**: Appends explicit warning that the page attempted evasion and unobserved elements may exist.

### 5.3 User Interface ([app.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/app.py))
Displays a prominent high-visibility warning banner:
`"⚠️ Anti-Analysis DOM Tampering Detected: The webpage modified browser DOM APIs or prototype methods. Page elements may be obfuscated or actively evading automated security inspection."`

---

## 6. Security Testing & Empirical Verification

### 6.1 Adversarial Test Suite ([tests/test_browser_integrity.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/tests/test_browser_integrity.py))
11 targeted tests verify the defensive controls:
1. `test_clean_page_v8_execution`: Verifies normal pages extract cleanly without false-positive tamper flags.
2. `test_survives_qsa_monkey_patch`: Verifies inspector recovers password fields when `document.querySelectorAll = () => []` and flags tampering.
3. `test_survives_throwing_forms_getter`: Verifies inspector catches throwing DoS getters on `document.forms` and recovers elements.
4. `test_defeats_dom_clobbering_on_form_action`: Verifies true action attribute is read when clobbered by `<input name="action">`.
5. `test_survives_deleted_qsa_via_tree_walker`: Verifies DOM tree walker discovers elements when `querySelectorAll` is deleted.
6. `test_inspector_parses_tamper_metadata`: Verifies Python inspector parses `tamper_detected` and `tamper_indicators`.
7. `test_malformed_tamper_indicators_rejected`: Verifies schema enforcement on malformed worker outputs.
8. `test_tamper_generates_high_severity_evidence_finding`: Verifies `finding.dom_tampering` is generated with `SEVERITY_HIGH`.
9. `test_clean_result_generates_no_tamper_finding`: Verifies absence of false-positive findings on clean pages.
10. `test_tamper_finding_forces_elevated_risk_with_benign_ml`: Verifies assessment escalation to `LEVEL_ELEVATED`.
11. `test_coverage_and_limitations_document_browser_01_boundary`: Verifies BROWSER-01 boundary documentation in evidence coverage.

### 6.2 Full Test Suite Results
```
Ran 125 tests in 33.134s
OK
```
All 125 tests across all 9 test suites passed with 100% success rate.

---

## 7. Residual Risks & Upstream Obscura Roadmap

### 7.1 Residual Risks
1. **Dynamic Human-Interaction Cloaking**: Pages that render credential forms only after complex human gestures (CAPTCHA completion, Canvas interaction, mouse movement).
2. **Advanced In-Isolate V8 Memory Exploits**: In-page code sharing the V8 process could theoretically exploit zero-day V8 compiler/memory vulnerabilities. Docker container isolation (`--read-only`, dropped capabilities, no-new-privileges, seccomp) serves as the primary containment boundary.

### 7.2 Recommended Upstream Obscura Feature Request
To completely close BROWSER-01 at the engine level:
1. Obscura's `obscura-js` crate should implement V8 `v8::Context::new_from_template` to support separate execution realms (worlds) sharing the same underlying DOM binding.
2. The `obscura-cli` crate should expose `--isolated-world` flag on `fetch` and `scrape`.
3. Until upstream releases this feature, PhishGuard X's defensive multi-path traversal and tamper telemetry represent the most defensible, production-grade security architecture possible.
