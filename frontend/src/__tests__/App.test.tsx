import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { apiClient, ApiClientError } from "../services/apiClient";
import type {
  HealthResponse,
  ModelMetadataResponse,
  ScanHistoryResponse,
  ScanInsightsResponse,
  ScanReportResponse,
  ScanStatusResponse,
} from "../types/api";

vi.mock("../services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../services/apiClient")>(
    "../services/apiClient"
  );
  return {
    ...actual,
    apiClient: {
      getHealth: vi.fn(),
      getModelMetadata: vi.fn(),
      getFeedbackLifecycle: vi.fn(),
      lookupUrl: vi.fn(),
      submitScan: vi.fn(),
      getScanStatus: vi.fn(),
      cancelScan: vi.fn(),
      getScanReport: vi.fn(),
      getScanInsights: vi.fn(),
      listScans: vi.fn(),
      deleteScan: vi.fn(),
      clearHistory: vi.fn(),
      submitFeedback: vi.fn(),
    },
  };
});

const mockedApi = vi.mocked(apiClient);

const HEALTH_OK: HealthResponse = {
  status: "ok",
  api_version: "1.0",
  model_loaded: true,
  calibration_active: true,
  integrity_verified: true,
  worker_readiness: {
    ready: true,
    status: "ready",
    process_integrity: "Medium",
    docker_available: true,
    daemon_reachable: true,
    image_present: true,
    summary: "Sandbox Ready",
    remediation: "",
  },
};

const MODEL_META: ModelMetadataResponse = {
  metrics: [
    {
      model: "Ensemble RF+HGB (Platt Calibrated)",
      accuracy: 0.8844,
      precision: 0.817,
      recall: 0.7854,
      f1: 0.8009,
      fpr: 0.0739,
      fnr: 0.2146,
      roc_auc: 0.927,
      pr_auc: 0.8929,
      brier_score: 0.0877,
      ece: 0.0316,
      confusion_matrix: [
        [90164, 7198],
        [8781, 32130],
      ],
    },
  ],
  calibration: {
    method: "platt_sigmoid",
    uncalibrated_ece: 0.0397,
    calibrated_ece: 0.0316,
    uncalibrated_brier: 0.0894,
    calibrated_brier: 0.0877,
    calibration_domains: 50927,
    bins_platt: [{ range: "[0.0, 0.1]", confidence: 0.055, accuracy: 0.049, count: 100 }],
    bins_uncalibrated: [],
  },
  feature_importances: [{ feature: "has_https", importance: 0.2572 }],
  dataset: { name: "PhiUSIIL + Curated URLs", source: "UCI Dataset 967" },
  training: {
    model_saved: "Ensemble RF+HGB",
    calibrator_saved: "Platt Sigmoid",
    split_strategy: "GroupShuffleSplit 3-way",
    rows_test: 138273,
    domains_test: 63659,
    domain_overlap: 0,
  },
};

const SAMPLE_REPORT: ScanReportResponse = {
  scan_id: "0123456789abcdef0123456789abcdef",
  status: "PARTIAL",
  partial: true,
  created_at: "2026-11-30T12:00:00.000Z",
  completed_at: "2026-11-30T12:00:02.000Z",
  target: {
    submitted_url: "https://login.example.test/auth?[redacted]",
    scheme: "HTTPS",
    hostname: "login.example.test",
    registrable_domain: "example.test",
    final_destination: "Unavailable (worker_unavailable)",
    destination_changed: false,
    host_changed: false,
    meta_refresh: false,
    page_title: "<script>alert(1)</script> [click](https://evil.test)",
    inspection_engine: "Static URL ML (Obscura unavailable)",
    subdomains_count: 1,
    uses_https: true,
    normalized_path: "/auth",
    url_length: 44,
    has_query: true,
    query_param_count: 1,
  },
  coverage_checks: [
    {
      category: "URL Validation & Normalization",
      status: "Completed",
      tone: "positive",
      detail: "Validated syntax.",
    },
    {
      category: "Isolated Browser Inspection",
      status: "Unavailable",
      tone: "caution",
      detail: "Daemon offline.",
    },
  ],
  verdict: {
    title: "Suspicious — Manual Review Recommended",
    badge: "REVIEW RECOMMENDED",
    tone: "review",
    assessment_level: "review_recommended",
    confidence: "LOW",
    confidence_explanation: "Low confidence: static ML ran while browser inspection failed.",
    confidence_basis: "ml_only_browser_unavailable",
    headline: "The model predicts phishing, but browser evidence was unavailable.",
    what_this_means: "The web address triggers ML suspicion, and live container inspection could not run.",
    engine_state: "ml_only_no_browser",
    non_safety_note: "Coverage boundary: isolated DOM analysis is non-exhaustive; absence of configured findings does not mean the page is safe.",
  },
  indicators: [
    { label: "ML Analysis", value: "Elevated Lexical Risk (64.0%)", tone: "danger" },
    { label: "Browser Inspection", value: "Unavailable (worker_unavailable)", tone: "caution" },
    { label: "Domain Signals", value: "Suspicious keyword / shortener", tone: "caution" },
    { label: "Redirect Check", value: "Unavailable", tone: "caution" },
  ],
  ml: {
    model: "Ensemble RF+HGB",
    label: 1,
    label_name: "phishing",
    phishing_probability: 0.64,
    phishing_probability_pct: 64.0,
    raw_probability: 0.59,
    raw_probability_pct: 59.0,
    score_type: "calibrated_probability",
    calibration_method: "platt_sigmoid",
    risk_band: "Elevated Lexical Risk",
    prediction_summary: "PhishGuard AI estimates 64.0% risk.",
    calibration_note: "Platt calibrated.",
  },
  browser: {
    requested: true,
    collected: false,
    status: "unavailable",
    status_label: "Worker Unavailable",
    reason_code: "worker_unavailable",
    reason: "Daemon offline",
    image: "",
    page_title: "<script>alert(1)</script>",
    page_excerpt: "",
    observation_summary: "Isolated browser inspection could not complete.",
    summary_metrics: {},
    findings: [],
    form_actions: [],
    coverage: [{ channel: "top_level_dom", status: "not_collected", note: "Unavailable" }],
    truncation: [],
    limitations: [],
  },
  narrative: {
    prediction_summary: "PhishGuard AI estimates 64.0% phishing probability.",
    observation_summary: "Browser inspection unavailable.",
    inference_summary: "Based on URL patterns only.",
    why_points: ["[ML] Ensemble flagged URL patterns."],
    probability_vs_certainty_note: "Probability measures pattern similarity.",
    limitations: ["Browser inspection did not run."],
    recommended_actions: ["Verify domain spelling carefully."],
  },
  preview: {
    available: false,
    reason: "Site preview unavailable (worker_unavailable): Daemon offline",
  },
  footprint: [
    { metric: "Domains", value: "1 parsed host", status: "observed", detail: "Parsed host" },
    { metric: "IPs", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Links", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Scripts", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Forms", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Iframes", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "TLS certs", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Cookies", value: "Not available", status: "unavailable", detail: "Not collected" },
    { metric: "Files", value: "Not available", status: "unavailable", detail: "Not collected" },
  ],
  stages: [],
  feedback_summary: {
    total: 0,
    by_response: { legitimate: 0, suspicious: 0, unsure: 0 },
    agreements: 0,
    disagreements: 0,
    unsure_count: 0,
  },
  exports: {
    markdown: "# PhishGuard X Security Report\n- Target: `https://login.example.test/auth?[redacted]`\n",
    json_text: '{"status":"PARTIAL"}',
  },
};

const SAMPLE_INSIGHTS: ScanInsightsResponse = {
  scan_id: SAMPLE_REPORT.scan_id,
  status: "PARTIAL",
  signals: [
    {
      signal: "Credential/account lure keyword",
      category: "URL Structure",
      severity: "Medium",
      explanation: "Contains login keyword.",
      evidence: "has_suspicious_word = 1",
      status: "Flagged",
      signal_type: "Predictive + Descriptive",
      why_it_matters: "Feeds structural checks and ensemble ML.",
      limitation: "Not deterministic proof on its own.",
    },
  ],
  plain_indicators: [],
  score_breakdown: {
    model_name: "Ensemble RF+HGB",
    calibrated_pct: 64.0,
    raw_pct: 59.0,
    calibration_method: "platt_sigmoid",
    score_type: "calibrated_probability",
    risk_band: "Elevated Lexical Risk",
    assessment_level: "review_recommended",
    confidence: "low",
    confidence_basis: "ml_only_browser_unavailable",
    top_features: [
      {
        feature: "has_https",
        label: "HTTPS transport scheme",
        observed_value: 1,
        global_weight: 0.2572,
        description: "Uses encrypted HTTPS transport.",
      },
    ],
    drivers: [{ source: "ml", finding_id: null, severity: "high", detail: "ML scored 64.0%." }],
  },
  feature_measurements: [
    {
      key: "has_https",
      label: "HTTPS transport scheme",
      value: 1,
      description: "Uses HTTPS",
      severity: "Medium",
    },
  ],
  redirect_timeline: {
    status: "unavailable",
    changed: false,
    coverage_note: "Browser inspection did not run.",
    steps: [
      {
        stage: "Initial URL Submitted",
        url: "https://login.example.test/auth?[redacted]",
        note: "Query stripped.",
        status: "observed",
      },
    ],
  },
  iocs: {
    domains: ["login.example.test"],
    sanitized_urls: ["https://login.example.test/auth?[redacted]"],
    ip_addresses: [],
    external_form_actions: [],
    total_count: 2,
  },
};

describe("PhishGuard X React Application", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockedApi.getHealth.mockResolvedValue(HEALTH_OK);
    mockedApi.getModelMetadata.mockResolvedValue(MODEL_META);
    mockedApi.getFeedbackLifecycle.mockResolvedValue({
      automatic_training_enabled: false,
      production_version: "prod-b3fd96c2b4a0",
      production_hash_prefix: "b3fd96c2b4a0",
      previous_version: null,
      latest_candidate: null,
      rollback_available: false,
      versions_count: 1,
      feedback_summary: {
        total: 0,
        by_response: { legitimate: 0, suspicious: 0, unsure: 0 },
        agreements: 0,
        disagreements: 0,
        unsure_count: 0,
        pending_validation: 0,
        accepted_candidates: 0,
        rejected: 0,
        duplicates: 0,
        conflicts: 0,
        curated_samples: 0,
      },
    });
    mockedApi.lookupUrl.mockResolvedValue({
      found: false,
      canonical_sanitized_url: "",
      url_fingerprint: "",
      total_scans: 0,
      freshness_window_seconds: 1800,
      active_scan: null,
      latest_scan: null,
      latest_same_mode_scan: null,
      latest_standard_scan: null,
      latest_deep_scan: null,
      previous_scans: [],
    });
    mockedApi.listScans.mockResolvedValue({ items: [], total: 0 });
  });

  it("renders landing hero, validates invalid and non-HTTP URLs cleanly, and clears input", { timeout: 15000 }, async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(
      await screen.findByText("Check suspicious links before you trust them.")
    ).toBeInTheDocument();
    expect(screen.getByText("ML Ready")).toBeInTheDocument();

    const input = screen.getByLabelText("Target URL");
    await user.type(input, "http://bad url with spaces.com");
    await user.click(screen.getByRole("button", { name: "Scan URL" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Enter a URL without spaces or control characters."
    );
    expect(mockedApi.submitScan).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Clear URL input" }));
    await user.type(input, "ftp://files.example.org");
    await user.click(screen.getByRole("button", { name: "Scan URL" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Only http:// and https:// URLs are supported."
    );
    expect(mockedApi.submitScan).not.toHaveBeenCalled();
  });

  it("runs scan progression polling, shows coverage/PDF print/partial results cleanly, renders plain-text IOCs and records feedback", async () => {
    const user = userEvent.setup();
    const scanId = SAMPLE_REPORT.scan_id;
    const printSpy = vi.spyOn(window, "print").mockImplementation(() => {});

    const runningStatus: ScanStatusResponse = {
      scan_id: scanId,
      url: "https://login.example.test/auth?[redacted]",
      use_browser: true,
      status: "BROWSER_INSPECTION",
      is_terminal: false,
      partial: false,
      current_stage: "browser_inspection",
      stages: [
        { key: "validation", label: "URL Validation", status: "completed", detail: "Valid", updated_at: "" },
        { key: "browser_inspection", label: "Obscura Inspection", status: "in_progress", detail: "Running", updated_at: "" },
      ],
      created_at: "2026-11-30T12:00:00Z",
      updated_at: "2026-11-30T12:00:01Z",
      completed_at: null,
      error: null,
    };

    const doneStatus: ScanStatusResponse = {
      ...runningStatus,
      status: "PARTIAL",
      is_terminal: true,
      partial: true,
      completed_at: "2026-11-30T12:00:02Z",
    };

    mockedApi.submitScan.mockResolvedValue(runningStatus);
    mockedApi.getScanStatus.mockResolvedValue(doneStatus);
    mockedApi.getScanReport.mockResolvedValue(SAMPLE_REPORT);
    mockedApi.getScanInsights.mockResolvedValue(SAMPLE_INSIGHTS);
    mockedApi.submitFeedback.mockResolvedValue({
      ok: true,
      message: "Thank you. Your feedback has been recorded and is awaiting validation for future model review.",
      validation_status: "pending_validation",
      summary: {
        total: 1,
        by_response: { legitimate: 0, suspicious: 1, unsure: 0 },
        agreements: 1,
        disagreements: 0,
        unsure_count: 0,
        pending_validation: 1,
      },
    });

    render(<App />);
    await screen.findByText("Check suspicious links before you trust them.");

    const input = screen.getByLabelText("Target URL");
    await user.type(input, "https://login.example.test/auth?token=secret");
    await user.click(screen.getByLabelText(/Enable Deep Browser Inspection/i));
    await user.click(screen.getByRole("button", { name: "Scan URL" }));

    await waitFor(() => {
      expect(screen.getAllByText("Suspicious — Manual Review Recommended").length).toBeGreaterThanOrEqual(1);
    });

    // Partial result, Inspection Coverage, honest Not available footprint tiles, and Print PDF trigger
    expect(screen.getByText(/Partial Scan Result:/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Inspection Coverage" })).toBeInTheDocument();
    expect(screen.getAllByText("Not available").length).toBeGreaterThanOrEqual(8);
    expect(screen.getByText("Preview not captured in this version")).toBeInTheDocument();
    expect(screen.getByLabelText("Printable Security Report")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Print \/ Save PDF/i }));
    expect(printSpy).toHaveBeenCalledTimes(1);
    printSpy.mockRestore();

    // Signal explanation progressive disclosure
    expect(screen.getByText(/Signal explanation & limitations/i)).toBeInTheDocument();

    // Advanced Insights tabs: IOCs must be non-clickable plain text, zero <a> tags for targets
    await user.click(screen.getByRole("tab", { name: /IOCs Found/i }));
    const iocPanel = screen.getByRole("tabpanel");
    expect(await within(iocPanel).findByText("login.example.test")).toBeInTheDocument();
    expect(document.querySelectorAll('a[href*="example.test"]').length).toBe(0);

    // Feedback submission uses clear assessment question & awaiting-validation state without altering ML score
    expect(screen.getByText("Was this assessment helpful?")).toBeInTheDocument();
    await user.click(screen.getByLabelText("This website is phishing"));
    await user.type(
      screen.getByLabelText(/Optional explanation/i),
      "Confirmed credential harvester"
    );
    await user.click(screen.getByRole("button", { name: "Submit feedback" }));
    expect(await screen.findByText(/Thank you\. Your feedback has been recorded/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Feedback received — awaiting validation/i).length).toBeGreaterThanOrEqual(1);
    expect(mockedApi.submitFeedback).toHaveBeenCalledTimes(1);
  }, 15000);

  it("navigates across History, Detection Engine, Security Center, and About & Docs safely", async () => {
    const user = userEvent.setup();
    const historyResp: ScanHistoryResponse = {
      total: 1,
      items: [
        {
          scan_id: SAMPLE_REPORT.scan_id,
          url: SAMPLE_REPORT.target.submitted_url,
          registrable_domain: "example.test",
          use_browser: true,
          status: "PARTIAL",
          partial: true,
          verdict_title: SAMPLE_REPORT.verdict.title,
          verdict_badge: "REVIEW RECOMMENDED",
          verdict_tone: "review",
          assessment_level: "review_recommended",
          ml_probability_pct: 64.0,
          risk_band: "Elevated Lexical Risk",
          browser_status: "unavailable",
          created_at: "2026-11-30T12:00:00Z",
          completed_at: "2026-11-30T12:00:02Z",
        },
      ],
    };
    mockedApi.listScans.mockResolvedValue(historyResp);
    mockedApi.getScanStatus.mockResolvedValue({
      scan_id: SAMPLE_REPORT.scan_id,
      url: SAMPLE_REPORT.target.submitted_url,
      use_browser: true,
      status: "PARTIAL",
      is_terminal: true,
      partial: true,
      current_stage: "report_generation",
      stages: [],
      created_at: "",
      updated_at: "",
      completed_at: "",
      error: null,
    });
    mockedApi.getScanReport.mockResolvedValue(SAMPLE_REPORT);
    mockedApi.getScanInsights.mockResolvedValue(SAMPLE_INSIGHTS);

    render(<App />);

    await user.click(await screen.findByRole("button", { name: /^Detection Engine$/i }));
    expect(
      await screen.findByText("Detection Engine: Evaluation, Generalization & Calibration")
    ).toBeInTheDocument();
    expect(screen.getByText("True Legitimate (TN)")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Security Center$/i }));
    expect(
      await screen.findByText("Security Center & Obscura Sandbox Diagnostics")
    ).toBeInTheDocument();
    expect(screen.getByText("Implemented Request & Isolation Flow")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^About & Docs$/i }));
    expect(
      await screen.findByText("About PhishGuard X & Methodology")
    ).toBeInTheDocument();
    expect(screen.getByText(/KadeejaHibaPT/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /History/i }));
    expect(await screen.findByText("Scan History")).toBeInTheDocument();
    expect(screen.getByText(/Persistent SQLite redacted scan log/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export History JSON/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open Report" }));
    expect(
      (await screen.findAllByText("Suspicious — Manual Review Recommended")).length
    ).toBeGreaterThanOrEqual(1);
  }, 15000);

  it("shows Previously scanned banner for repeated URLs, supports deliberate Scan Again, and groups History entries", async () => {
    const user = userEvent.setup();
    const priorItem = {
      scan_id: SAMPLE_REPORT.scan_id,
      url: "https://example.org/",
      canonical_url: "https://example.org/",
      url_fingerprint: "fp_org_1",
      registrable_domain: "example.org",
      use_browser: false,
      scan_mode: "standard" as const,
      status: "COMPLETED" as const,
      partial: false,
      verdict_title: "No Strong Configured Signals Observed",
      verdict_badge: "LOW OBSERVED RISK",
      verdict_tone: "low_signal" as const,
      assessment_level: "no_strong_configured_signals",
      ml_probability_pct: 4.7,
      risk_band: "Low Lexical Risk",
      browser_status: "not_requested",
      created_at: "2026-12-01T08:00:00Z",
      completed_at: "2026-12-01T08:00:01Z",
      age_seconds: 120,
      is_stale: false,
    };
    const olderItem = {
      ...priorItem,
      scan_id: "fedcba9876543210fedcba9876543210",
      use_browser: true,
      scan_mode: "deep_inspection" as const,
      created_at: "2026-12-01T07:50:00Z",
      age_seconds: 720,
    };

    mockedApi.lookupUrl.mockResolvedValueOnce({
      found: true,
      canonical_sanitized_url: "https://example.org/",
      url_fingerprint: "fp_org_1",
      total_scans: 2,
      freshness_window_seconds: 1800,
      active_scan: null,
      latest_scan: priorItem,
      latest_same_mode_scan: priorItem,
      latest_standard_scan: priorItem,
      latest_deep_scan: olderItem,
      previous_scans: [priorItem, olderItem],
    });

    const rescanDone: ScanStatusResponse = {
      scan_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      url: "https://example.org/",
      use_browser: false,
      status: "COMPLETED",
      is_terminal: true,
      partial: false,
      is_rescan: true,
      previous_scan_id: priorItem.scan_id,
      current_stage: "report_generation",
      stages: [],
      created_at: "2026-12-01T08:05:00Z",
      updated_at: "2026-12-01T08:05:01Z",
      completed_at: "2026-12-01T08:05:01Z",
      error: null,
    };
    mockedApi.submitScan.mockResolvedValue(rescanDone);
    mockedApi.getScanReport.mockResolvedValue({ ...SAMPLE_REPORT, scan_id: rescanDone.scan_id });
    mockedApi.getScanInsights.mockResolvedValue({ ...SAMPLE_INSIGHTS, scan_id: rescanDone.scan_id });
    mockedApi.listScans.mockResolvedValue({
      total: 2,
      items: [priorItem, olderItem],
      groups: [
        {
          url_fingerprint: "fp_org_1",
          url: "https://example.org/",
          canonical_url: "https://example.org/",
          registrable_domain: "example.org",
          scan_count: 2,
          latest_scan: priorItem,
          previous_scans: [olderItem],
          modes_used: ["Standard", "Deep Inspection"],
          has_active_scan: false,
        },
      ],
    });

    render(<App />);
    const input = await screen.findByLabelText("Target URL");
    await user.type(input, "example.org");
    await user.click(screen.getByRole("button", { name: "Scan URL" }));

    expect(await screen.findByText("Previously scanned URL")).toBeInTheDocument();
    expect(screen.getByText(/2 minutes ago/i)).toBeInTheDocument();
    expect(mockedApi.submitScan).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Scan Again" }));
    await waitFor(() => {
      expect(mockedApi.submitScan).toHaveBeenCalledWith(
        "example.org",
        false,
        expect.objectContaining({ forceRescan: true })
      );
    });

    await user.click(screen.getByRole("button", { name: /History/i }));
    expect(await screen.findByText(/Previously scanned \(1 earlier run/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Previously scanned \(1 earlier run/i }));
    expect(await screen.findByText("Previous scan")).toBeInTheDocument();
  }, 15000);

  it("handles API disconnection cleanly without crashing", async () => {
    mockedApi.getHealth.mockRejectedValue(new ApiClientError(0, "network_error", "Offline"));
    render(<App />);
    expect(await screen.findByText("API Offline")).toBeInTheDocument();
  });
});
