import type { CoverageCheckItem, ScanReportResponse } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";

function deriveFallbackCoverage(report: ScanReportResponse): CoverageCheckItem[] {
  const bStatus = report.browser.status;
  const collected = report.browser.collected;
  return [
    {
      category: "URL Validation & Normalization",
      status: "Completed",
      tone: "positive",
      detail: "Validated HTTP/HTTPS structure, length bounds, and sanitized credentials/query tokens.",
    },
    {
      category: "Machine Learning Analysis",
      status: "Completed",
      tone: "positive",
      detail: `Evaluated URL lexical signals via ${report.ml.model}.`,
    },
    {
      category: "Isolated Browser Inspection",
      status: collected ? "Completed" : bStatus === "not_requested" ? "Not requested" : bStatus === "failed" ? "Failed" : "Unavailable",
      tone: collected ? "positive" : bStatus === "not_requested" ? "neutral" : bStatus === "failed" ? "danger" : "caution",
      detail: collected
        ? "Isolated non-root Obscura container inspected top-level DOM elements."
        : bStatus === "not_requested"
        ? "Standard URL analysis mode ran; Deep Browser Inspection was not enabled."
        : `Browser inspection did not run (${report.browser.reason_code || bStatus}).`,
    },
    {
      category: "Redirect & Meta-Refresh Check",
      status: collected ? "Partial" : bStatus === "not_requested" ? "Not requested" : "Unavailable",
      tone: collected ? "info" : bStatus === "not_requested" ? "neutral" : "caution",
      detail: collected
        ? "Final landed destination and HTML meta-refresh inspected; intermediate HTTP hops are not traced."
        : "Redirect destination requires Deep Browser Inspection.",
    },
    {
      category: "DNS, WHOIS, TLS & Domain Age",
      status: "Unavailable",
      tone: "neutral",
      detail: "Not collected by PhishGuard X static ML or current Obscura DOM telemetry.",
    },
    {
      category: "Evidence & Report Synthesis",
      status: report.partial || bStatus === "not_requested" ? "Partial" : "Completed",
      tone: report.partial || bStatus === "not_requested" ? "caution" : "positive",
      detail: "Reflects strictly completed and available subsystem findings.",
    },
  ];
}

export function InspectionCoverageCard({ report }: { report: ScanReportResponse }) {
  const items =
    report.coverage_checks && report.coverage_checks.length > 0
      ? report.coverage_checks
      : deriveFallbackCoverage(report);

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-base font-bold text-[#071B50]">Inspection Coverage</h3>
          <p className="mt-0.5 text-xs text-[#51607E]">
            Exact subsystem status for this scan — unavailable checks are never counted as safe passes.
          </p>
        </div>
        <Badge tone={report.partial ? "caution" : report.browser.collected ? "positive" : "neutral"}>
          {report.partial
            ? "Partial Coverage"
            : report.browser.collected
            ? "Dual-Engine Complete"
            : "Static ML Only"}
        </Badge>
      </div>

      <div className="mt-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
        {items.map((item) => (
          <div
            key={item.category}
            className="flex flex-col justify-between rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3"
          >
            <div className="flex items-start justify-between gap-2">
              <span className="text-xs font-bold text-[#071B50]">{item.category}</span>
              <Badge tone={item.tone} className="shrink-0">
                {item.status}
              </Badge>
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-[#51607E]">{item.detail}</p>
          </div>
        ))}
      </div>
    </Card>
  );
}
