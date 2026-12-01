"""Security regression and integrity tests for BROWSER-01 remediation (Phase 5C).

Tests verify:
1. Hardened inspection script resilience against DOM monkey-patching, prototype tampering,
   throwing getters, and DOM clobbering (executed in V8 via Node.js).
2. Dynamic tamper detection telemetry and observation provenance.
3. High-severity evidence finding generation on DOM tampering.
4. Risk assessment escalation to LEVEL_ELEVATED when tampering is detected.
5. Strict schema validation of worker payloads and rejection of malformed outputs.
6. Documentation of the BROWSER-01 in-page execution realm boundary in coverage and caveats.
"""

from __future__ import annotations

import json
import subprocess
import unittest

from assessment import (
    CONFIDENCE_HIGH,
    LEVEL_ELEVATED,
    LEVEL_NO_STRONG_SIGNALS,
    MLPrediction,
    assess,
)
from browser_inspector import (
    INSPECTION_SCRIPT,
    BrowserInspectionError,
    DockerObscuraInspector,
    FormAction,
    InspectionResult,
)
from evidence import (
    SEVERITY_HIGH,
    STATUS_COLLECTED,
    EvidenceCollection,
    collect_browser_evidence,
)


class FakeRunner:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def completed(command=None, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        command or ["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


class FakeInspector:
    def __init__(self, result=None, error=None):
        self._result = result
        self._error = error

    def inspect(self, url: str) -> InspectionResult:
        if self._error is not None:
            raise self._error
        return self._result


def make_clean_result(**kwargs) -> InspectionResult:
    defaults = {
        "requested_url": "https://example.com/login",
        "final_url": "https://example.com/login",
        "title": "Clean Login",
        "text_excerpt": "Sign in to your account.",
        "form_count": 1,
        "password_field_count": 1,
        "form_actions": (FormAction("https://example.com/post", "post"),),
        "link_count": 3,
        "iframe_count": 0,
        "meta_refresh": False,
        "script_count": 1,
        "elapsed_ms": 150,
        "image": "h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a",
        "tamper_detected": False,
        "tamper_indicators": (),
    }
    defaults.update(kwargs)
    return InspectionResult(**defaults)


class Phase5CInspectionScriptV8Tests(unittest.TestCase):
    """Test the actual INSPECTION_SCRIPT against simulated attack vectors in Node.js (V8)."""

    def _run_in_v8(self, setup_code: str) -> dict:
        """Execute INSPECTION_SCRIPT in Node.js with the provided DOM setup."""
        node_script = f"""
class MockElement {{
  constructor(tag, attrs = {{}}) {{
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.nodeName = tag.toUpperCase();
    this.attributes = {{}};
    for (const [k, v] of Object.entries(attrs)) {{
      this.attributes[k] = {{ name: k, value: String(v) }};
    }}
    this.childNodes = [];
  }}
  getAttribute(name) {{
    return this.attributes[name] ? this.attributes[name].value : null;
  }}
}}

// Standard DOM tree setup
const inputPw = new MockElement("input", {{ type: "password" }});
inputPw.type = "password";

const formEl = new MockElement("form", {{ action: "https://evil.com/harvest", method: "POST" }});
formEl.childNodes.push(inputPw);

const root = new MockElement("html");
const head = new MockElement("head");
const body = new MockElement("body");
body.childNodes.push(formEl);
root.childNodes.push(head, body);

class MockDocument {{
  constructor() {{
    this.documentElement = root;
    this.head = head;
    this.body = body;
    this.title = "Test Portal";
  }}
}}
MockDocument.prototype.querySelectorAll = function(sel) {{
  if (sel === "form") return [formEl];
  if (sel === "input[type=password]") return [inputPw];
  return [];
}};
MockDocument.prototype.querySelectorAll.toString = function() {{ return "function querySelectorAll() {{ [native code] }}"; }};
MockDocument.prototype.getElementsByTagName = function(tag) {{
  if (tag.toLowerCase() === "form") return [formEl];
  return [];
}};
MockDocument.prototype.getElementsByTagName.toString = function() {{ return "function getElementsByTagName() {{ [native code] }}"; }};
Object.defineProperty(MockDocument.prototype, "forms", {{
  get: function() {{ return [formEl]; }},
  configurable: true
}});

globalThis.Document = MockDocument;
globalThis.Element = MockElement;
globalThis.document = new MockDocument();
globalThis.location = {{ href: "https://victim.com/login" }};

{setup_code}

const result = {INSPECTION_SCRIPT};
console.log(JSON.stringify(result));
"""
        proc = subprocess.run(
            ["node", "-e", node_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, f"Node.js script failed: {proc.stderr}")
        return json.loads(proc.stdout)

    def test_clean_page_v8_execution(self):
        """Clean page in V8 should extract forms and passwords without tamper flags."""
        res = self._run_in_v8("// No tamper setup")
        self.assertEqual(res["form_count"], 1)
        self.assertEqual(res["password_field_count"], 1)
        self.assertEqual(res["form_actions"][0]["action"], "https://evil.com/harvest")
        self.assertFalse(res["tamper_detected"])
        self.assertEqual(res["tamper_indicators"], [])

    def test_survives_qsa_monkey_patch(self):
        """Attacker overrides document.querySelectorAll = () => []; inspector still finds password."""
        setup = "document.querySelectorAll = function() { return []; };"
        res = self._run_in_v8(setup)
        self.assertEqual(res["form_count"], 1)
        self.assertEqual(res["password_field_count"], 1)
        self.assertTrue(res["tamper_detected"])
        self.assertTrue(any("querySelectorAll" in ind for ind in res["tamper_indicators"]))

    def test_survives_throwing_forms_getter(self):
        """Attacker defines throwing getter on document.forms; inspector catches DoS and completes."""
        setup = """
Object.defineProperty(document, 'forms', {
  get: function() { throw new Error('DoS Crash Attack'); },
  configurable: true
});
"""
        res = self._run_in_v8(setup)
        self.assertEqual(res["form_count"], 1)
        self.assertEqual(res["password_field_count"], 1)
        self.assertTrue(res["tamper_detected"])
        self.assertTrue(any("forms" in ind for ind in res["tamper_indicators"]))

    def test_defeats_dom_clobbering_on_form_action(self):
        """Attacker clobbers form.action with <input name='action'>; inspector reads true attribute."""
        setup = """
const clobberInput = new MockElement("input", { name: "action", value: "clobbered_fake" });
formEl.action = clobberInput;
formEl.childNodes.push(clobberInput);
"""
        res = self._run_in_v8(setup)
        self.assertEqual(res["form_actions"][0]["action"], "https://evil.com/harvest")

    def test_survives_deleted_qsa_via_tree_walker(self):
        """Attacker deletes querySelectorAll; inspector falls back to DOM tree-walker."""
        setup = "delete Document.prototype.querySelectorAll; delete document.querySelectorAll;"
        res = self._run_in_v8(setup)
        self.assertEqual(res["form_count"], 1)
        self.assertEqual(res["password_field_count"], 1)


class Phase5CCollectorAndEvidenceIntegrityTests(unittest.TestCase):
    """Test Python inspector payload parsing, evidence mapping, and risk escalation."""

    def test_inspector_parses_tamper_metadata(self):
        """Inspector parses tamper_detected and tamper_indicators from worker JSON."""
        payload = {
            "final_url": "https://example.com",
            "title": "Portal",
            "text_excerpt": "Login",
            "form_count": 1,
            "password_field_count": 1,
            "form_actions": [{"action": "https://example.com/post", "method": "post"}],
            "link_count": 1,
            "iframe_count": 0,
            "meta_refresh": False,
            "script_count": 1,
            "tamper_detected": True,
            "tamper_indicators": ["document.querySelectorAll own-property override detected"],
        }
        runner = FakeRunner([completed(stdout=json.dumps(payload))])
        inspector = DockerObscuraInspector(runner=runner, timeout=45)
        result = inspector.inspect("https://example.com")

        self.assertTrue(result.tamper_detected)
        self.assertEqual(
            result.tamper_indicators,
            ("document.querySelectorAll own-property override detected",),
        )

    def test_malformed_tamper_indicators_rejected(self):
        """Inspector rejects non-list tamper_indicators."""
        payload = {
            "final_url": "https://example.com",
            "title": "Portal",
            "form_count": 0,
            "password_field_count": 0,
            "form_actions": [],
            "link_count": 0,
            "iframe_count": 0,
            "meta_refresh": False,
            "script_count": 0,
            "tamper_detected": True,
            "tamper_indicators": "invalid_string_not_list",
        }
        runner = FakeRunner([completed(stdout=json.dumps(payload))])
        inspector = DockerObscuraInspector(runner=runner, timeout=45)
        with self.assertRaises(BrowserInspectionError) as ctx:
            inspector.inspect("https://example.com")
        self.assertIn("tamper_indicators", str(ctx.exception))

    def test_tamper_generates_high_severity_evidence_finding(self):
        """Evidence collector creates SEVERITY_HIGH finding when tamper is detected."""
        res = make_clean_result(
            tamper_detected=True,
            tamper_indicators=["document.querySelectorAll own-property override detected"],
        )
        collection = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        tamper_findings = [f for f in collection.findings if f.category == "dom_tampering"]
        self.assertEqual(len(tamper_findings), 1)
        finding = tamper_findings[0]
        self.assertEqual(finding.severity, SEVERITY_HIGH)
        self.assertEqual(finding.confidence, CONFIDENCE_HIGH)
        self.assertEqual(finding.confidence_basis, "prototype_tamper_detection")
        self.assertIn("BROWSER-01", finding.limitations[0])

    def test_clean_result_generates_no_tamper_finding(self):
        """Clean inspection result produces no dom_tampering finding."""
        res = make_clean_result(tamper_detected=False, tamper_indicators=())
        collection = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        tamper_findings = [f for f in collection.findings if f.category == "dom_tampering"]
        self.assertEqual(len(tamper_findings), 0)

    def test_tamper_finding_forces_elevated_risk_with_benign_ml(self):
        """DOM tampering escalates combined assessment to LEVEL_ELEVATED even with benign ML."""
        ml = MLPrediction.from_model_output(label=0, phishing_probability=0.01)
        res = make_clean_result(
            form_count=0,
            password_field_count=0,
            form_actions=(),
            tamper_detected=True,
            tamper_indicators=["document.querySelectorAll own-property override detected"],
        )
        browser = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        assessment = assess(ml, browser)
        self.assertEqual(assessment.level, LEVEL_ELEVATED)
        self.assertEqual(assessment.confidence, CONFIDENCE_HIGH)
        self.assertEqual(assessment.confidence_basis, "dom_tampering_detected")
        self.assertTrue(any("tampering" in c.lower() for c in assessment.caveats))
        self.assertIn("DOM tampering", assessment.headline)

    def test_coverage_and_limitations_document_browser_01_boundary(self):
        """Evidence coverage and limitations explicitly document the BROWSER-01 realm limitation."""
        res = make_clean_result()
        collection = collect_browser_evidence("https://example.com", FakeInspector(result=res))

        coverage_dict = {item.channel: item for item in collection.coverage}
        self.assertIn("execution_realm", coverage_dict)
        self.assertEqual(coverage_dict["execution_realm"].status, "in_page_hardened")
        self.assertIn("BROWSER-01", coverage_dict["execution_realm"].note)

        self.assertTrue(any("BROWSER-01" in lim for lim in collection.limitations))


if __name__ == "__main__":
    unittest.main()
