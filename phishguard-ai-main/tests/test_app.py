"""End-to-end smoke tests for the Streamlit dashboard (no server needed)."""

import os
import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

import joblib
import pandas as pd
from streamlit.testing.v1 import AppTest

import assessment as assessment_module
import browser_inspector
from browser_inspector import (
    BrowserInspectionError,
    FormAction,
    InspectionResult,
    InspectionTimeoutError,
    WorkerReadiness,
)
from features import extract_url_features

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp"
APP_PATH = BASE_DIR / "app.py"


def load_app(path=APP_PATH):
    return AppTest.from_file(str(path), default_timeout=60).run()


def scan(at, url, browser=False):
    at.text_input[0].set_value(url)
    if browser:
        at.checkbox[0].set_value(True)
    at.button[0].click()
    return at.run()


class AppSmokeTests(unittest.TestCase):
    def setUp(self):
        TMP_ROOT.mkdir(exist_ok=True)
        self.root = TMP_ROOT / f"app-{uuid.uuid4().hex[:8]}"
        self.root.mkdir()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_app_loads_artifacts_without_error(self):
        at = load_app()
        self.assertEqual(list(at.exception), [])
        self.assertEqual([error.value for error in at.error], [])
        self.assertTrue(any("Research demo only" in item.value for item in at.warning))

    def test_legitimate_url_prediction(self):
        at = scan(load_app(), "https://www.google.com")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No phishing patterns detected" in item.value for item in at.info))

    def test_phishing_url_prediction(self):
        at = scan(load_app(), "http://192.168.10.5/secure-login/verify?acc=1")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("Likely phishing" in item.value for item in at.error))

    def test_invalid_url_shows_error(self):
        at = scan(load_app(), "not a url")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("without spaces" in item.value for item in at.error))

    def test_browser_worker_failure_keeps_ml_result(self):
        previous = os.environ.get("PHISHGUARD_OBSCURA_DOCKER")
        os.environ["PHISHGUARD_OBSCURA_DOCKER"] = str(self.root / "missing-docker")
        try:
            at = load_app()
            at.text_input[0].set_value("https://www.google.com")
            at.checkbox[0].set_value(True)
            at.button[0].click()
            at = at.run()
        finally:
            if previous is None:
                os.environ.pop("PHISHGUARD_OBSCURA_DOCKER", None)
            else:
                os.environ["PHISHGUARD_OBSCURA_DOCKER"] = previous

        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No phishing patterns detected" in item.value for item in at.info))
        self.assertTrue(any("Browser inspection did not run" in item.value for item in at.warning))

    def test_successful_browser_result_renders_separately(self):
        class FakeInspector:
            def __init__(self, **kwargs):
                pass

            def inspect(self, url):
                return InspectionResult(
                    requested_url=url,
                    final_url=url + "/login",
                    title="Fake Login",
                    text_excerpt="Controlled test page.",
                    form_count=1,
                    password_field_count=1,
                    form_actions=(FormAction("/collect", "post"),),
                    link_count=2,
                    iframe_count=0,
                    meta_refresh=False,
                    script_count=1,
                    elapsed_ms=12,
                    image="test-image",
                )

        original = browser_inspector.DockerObscuraInspector
        browser_inspector.DockerObscuraInspector = FakeInspector
        try:
            at = load_app()
            at.text_input[0].set_value("https://www.google.com")
            at.checkbox[0].set_value(True)
            at.button[0].click()
            at = at.run()
        finally:
            browser_inspector.DockerObscuraInspector = original

        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No phishing patterns detected" in item.value for item in at.info))
        self.assertTrue(any("Fake Login" in item.value for item in at.text))

    def _expected_ml(self, url):
        model, metadata = joblib.load(BASE_DIR / "artifacts" / "model.joblib"), joblib.load(
            BASE_DIR / "artifacts" / "metadata.joblib"
        )
        feature_dict = extract_url_features(url)
        row = pd.DataFrame(
            [[feature_dict[name] for name in metadata["feature_names"]]],
            columns=metadata["feature_names"],
        )
        label = int(model.predict(row)[0])
        probabilities = model.predict_proba(row)[0]
        raw_probability = float(probabilities[list(model.classes_).index(1)])
        calibrator_file = BASE_DIR / "artifacts" / "calibrator.joblib"
        if calibrator_file.exists():
            calibrator = joblib.load(calibrator_file)
            probability = float(calibrator.predict_proba([[raw_probability]])[0][1])
        else:
            probability = raw_probability
        return label, probability

    def test_known_model_outputs_are_stable(self):
        cases = [
            ("https://www.google.com", 0, 0.0465),
            ("https://github.com", 0, 0.0521),
            ("http://192.168.10.5/secure-login/verify?acc=1", 1, 0.9564),
        ]
        for url, expected_label, expected_probability in cases:
            with self.subTest(url=url):
                label, probability = self._expected_ml(url)
                label_repeat, probability_repeat = self._expected_ml(url)
                self.assertEqual(label, expected_label)
                self.assertAlmostEqual(probability, expected_probability, places=4)
                self.assertEqual(label, label_repeat)
                self.assertEqual(probability, probability_repeat)

    def test_ml_prediction_is_exact_across_browser_outcomes(self):
        url = "https://www.google.com"
        expected_label, expected_probability = self._expected_ml(url)

        class SuccessInspector:
            def __init__(self, **kwargs):
                pass

            def inspect(self, target):
                return InspectionResult(
                    requested_url=target,
                    final_url=target,
                    title="Preserved ML page",
                    text_excerpt="No configured findings.",
                    form_count=0,
                    password_field_count=0,
                    form_actions=(),
                    link_count=0,
                    iframe_count=0,
                    meta_refresh=False,
                    script_count=0,
                    elapsed_ms=5,
                    image="test-image",
                )

        class TimeoutInspector:
            def __init__(self, **kwargs):
                pass

            def inspect(self, target):
                raise InspectionTimeoutError("controlled timeout")

        class FailureInspector:
            def __init__(self, **kwargs):
                pass

            def inspect(self, target):
                raise BrowserInspectionError("controlled malformed payload")

        real_assess = assessment_module.assess
        captured = []

        def recording_assess(ml, browser):
            captured.append((ml, browser.status))
            return real_assess(ml, browser)

        with mock.patch.object(assessment_module, "assess", side_effect=recording_assess):
            with mock.patch.object(browser_inspector, "DockerObscuraInspector", SuccessInspector):
                at = scan(load_app(), url, browser=True)
                self.assertEqual(list(at.exception), [])

            with mock.patch.object(browser_inspector, "DockerObscuraInspector", TimeoutInspector):
                at = scan(load_app(), url, browser=True)
                self.assertEqual(list(at.exception), [])

            with mock.patch.object(browser_inspector, "DockerObscuraInspector", FailureInspector):
                at = scan(load_app(), url, browser=True)
                self.assertEqual(list(at.exception), [])

            at = scan(load_app(), url, browser=False)
            self.assertEqual(list(at.exception), [])

            missing = str(self.root / "missing-docker")
            with mock.patch.dict(os.environ, {"PHISHGUARD_OBSCURA_DOCKER": missing}):
                at = scan(load_app(), url, browser=True)
                self.assertEqual(list(at.exception), [])

        self.assertEqual(len(captured), 5)
        statuses = [status for _, status in captured]
        self.assertEqual(
            statuses,
            ["collected", "timeout", "failed", "not_requested", "unavailable"],
        )
        for ml, _ in captured:
            self.assertEqual(ml.label, expected_label)
            self.assertAlmostEqual(ml.phishing_probability, expected_probability, places=6)
            self.assertEqual(ml.label_name, "legitimate")

    def test_three_sections_are_separated_and_title_is_plain_text(self):
        class TitleInspector:
            def __init__(self, **kwargs):
                pass

            def inspect(self, target):
                return InspectionResult(
                    requested_url=target,
                    final_url=target,
                    title="[click](https://evil.test)",
                    text_excerpt="Controlled content.",
                    form_count=0,
                    password_field_count=0,
                    form_actions=(),
                    link_count=0,
                    iframe_count=0,
                    meta_refresh=False,
                    script_count=0,
                    elapsed_ms=5,
                    image="test-image",
                )

        with mock.patch.object(browser_inspector, "DockerObscuraInspector", TitleInspector):
            at = scan(load_app(), "https://www.google.com", browser=True)

        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("ML Prediction" in item.value for item in at.markdown))
        subheaders = [item.value for item in at.subheader]
        self.assertIn("Browser Evidence", subheaders)
        self.assertIn("Combined Risk Assessment", subheaders)
        self.assertTrue(any("Page title: [click]" in item.value for item in at.text))
        self.assertFalse(any("[click](https://evil.test)" in item.value for item in at.markdown))
        self.assertTrue(any("No strong configured browser or ML signal" in item.value for item in at.info))
        self.assertTrue(any("does not mean the page is safe" in item.value for item in at.text))

    def test_browser_not_requested_is_not_assessed(self):
        at = scan(load_app(), "https://www.google.com", browser=False)
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("Not requested" in item.value for item in at.text))
        self.assertTrue(any("Not assessed" in item.value for item in at.text))
        self.assertFalse(any("Browser inspection did not run" in item.value for item in at.warning))

    def test_missing_model_shows_error_instead_of_crashing(self):
        temp_dir = self.root
        shutil.copy2(APP_PATH, temp_dir / "app.py")
        shutil.copy2(BASE_DIR / "features.py", temp_dir / "features.py")
        shutil.copy2(BASE_DIR / "feedback.py", temp_dir / "feedback.py")

        source = (temp_dir / "app.py").read_text(encoding="utf-8")
        source = source.replace('"artifacts" / "model.joblib"', '"missing_artifacts" / "model.joblib"')
        source = source.replace('"artifacts" / "metadata.joblib"', '"missing_artifacts" / "metadata.joblib"')
        (temp_dir / "app.py").write_text(source, encoding="utf-8")

        sys.path.insert(0, str(temp_dir))
        try:
            at = load_app(temp_dir / "app.py")
        finally:
            sys.path.remove(str(temp_dir))

        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("Model files are missing" in item.value for item in at.error))

    def test_user_feedback_section_renders(self):
        """Verify user feedback section and buttons render after scan."""
        at = scan(load_app(), "https://www.google.com")
        self.assertEqual(list(at.exception), [])
        subheaders = [item.value for item in at.subheader]
        self.assertIn("Browser Evidence", subheaders)
        self.assertTrue(any("Analyst & User Feedback" in item.value for item in at.markdown))
        self.assertTrue(any("Do you recognize this website?" in item.value for item in at.caption))

    def test_priority_report_sections_and_secondary_pages_render(self):
        """Verify 8-part user report sections and Model/Architecture views render cleanly."""
        at = scan(load_app(), "https://github.com")
        self.assertEqual(list(at.exception), [])
        md = "\n".join(item.value for item in at.markdown)
        self.assertIn("Why This Verdict Was Reached", md)
        self.assertIn("Observed Evidence & Risk Indicators", md)
        self.assertIn("Confidence & Coverage Boundaries", md)
        self.assertIn("Recommended Next Steps", md)
        self.assertNotIn("definitively safe", md.lower())

        # Navigate to Model & Calibration view
        at.sidebar.radio[0].set_value("Model & Calibration").run()
        self.assertEqual(list(at.exception), [])
        md_model = "\n".join(item.value for item in at.markdown)
        self.assertIn("Model Evaluation, Generalization & Calibration", md_model)

        # Navigate to Security Architecture view
        at.sidebar.radio[0].set_value("Security Architecture").run()
        self.assertEqual(list(at.exception), [])
        md_arch = "\n".join(item.value for item in at.markdown)
        self.assertIn("Architecture & Security Guarantees", md_arch)
        self.assertIn("Non-Administrator Execution", md_arch)

    def test_low_integrity_readiness_preserves_ml_and_reports_diagnostic(self):
        """Low-integrity process warning displays actionable standard-user guidance without blocking ML scans."""
        fake_readiness = WorkerReadiness(
            ready=False,
            status="low_integrity",
            process_integrity="Low",
            docker_available=True,
            docker_path="docker",
            daemon_reachable=False,
            image_present=False,
            image="h4ckf0r0day/obscura@sha256:test",
            summary="Blocked: Low Integrity",
            remediation="Launch PhishGuard X via start_phishguard.ps1 as standard user.",
        )
        with mock.patch.object(browser_inspector, "check_worker_readiness", return_value=fake_readiness):
            at = scan(load_app(), "https://www.google.com", browser=False)
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No phishing patterns detected" in item.value for item in at.info))
        captions = "\n".join(item.value for item in at.caption)
        self.assertIn("start_phishguard.ps1", captions)

    def test_landing_hero_shows_minimal_copy_and_truthful_stats(self):
        at = load_app()
        all_markdown = "\n".join(m.value for m in at.markdown)
        self.assertIn("Is this URL safe?", all_markdown)
        self.assertIn("URL Lexical Signals", all_markdown)
        self.assertIn("Domain-Disjoint ROC-AUC", all_markdown)
        self.assertNotIn("definitively safe", all_markdown.lower())

    def test_redesigned_dashboard_renders_preview_footprint_tabs_and_redacts_secrets(self):
        secret_url = "https://portal.example.test/login?token=supersecret123"
        fake_result = InspectionResult(
            requested_url=secret_url,
            final_url="https://verify.attacker.example/auth?token=supersecret123",
            title="Account Verify",
            text_excerpt="Please verify credentials.",
            form_count=1,
            password_field_count=1,
            form_actions=(
                FormAction(action="https://collect.attacker.example/post?token=supersecret123", method="POST"),
            ),
            link_count=5,
            iframe_count=1,
            meta_refresh=True,
            script_count=2,
            elapsed_ms=80,
            image="h4ckf0r0day/obscura@sha256:test",
        )
        with mock.patch.object(browser_inspector, "DockerObscuraInspector") as inspector_cls:
            inspector_cls.return_value.inspect.return_value = fake_result
            at = scan(load_app(), secret_url, browser=True)

        self.assertEqual(list(at.exception), [])
        markdown_blob = "\n".join(m.value for m in at.markdown)
        code_blob = "\n".join(c.value for c in at.code)

        # Two-column dashboard cards & honest uncollected metrics
        self.assertIn("Site Preview", markdown_blob)
        self.assertIn("Network & DOM Footprint", markdown_blob)
        self.assertIn("Not available", markdown_blob)
        self.assertIn("Actions & Report Export", markdown_blob)

        # Advanced Insights tabs & IOC code blocks without secret tokens or clickable markdown links
        self.assertIn("Advanced Insights", markdown_blob)
        self.assertIn("portal.example.test", code_blob)
        self.assertIn("collect.attacker.example", code_blob)
        self.assertNotIn("supersecret123", markdown_blob)
        self.assertNotIn("supersecret123", code_blob)


if __name__ == "__main__":
    unittest.main()