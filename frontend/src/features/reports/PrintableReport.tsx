import type { ScanInsightsResponse, ScanReportResponse } from "../../types/api";
import { formatUtcTimestamp } from "../../utils/format";

interface PrintableReportProps {
  report: ScanReportResponse;
  insights: ScanInsightsResponse;
}

export function PrintableReport({ report, insights }: PrintableReportProps) {
  const coverage = report.coverage_checks || [];

  return (
    <article
      aria-label="Printable Security Report"
      className="pgx-print-only mx-auto max-w-4xl space-y-5 bg-white p-2 text-[#071B50]"
    >
      <header className="border-b-2 border-[#071B50] pb-4">
        <div className="flex items-baseline justify-between gap-4">
          <div>
            <div className="text-xs font-bold uppercase tracking-widest text-[#1760E8]">
              PhishGuard X Security Report
            </div>
            <h1 className="mt-1 text-2xl font-extrabold text-[#071B50]">
              {report.verdict.title}
            </h1>
          </div>
          <div className="text-right text-xs text-[#51607E]">
            <div>
              <strong>Scan ID:</strong> {report.scan_id.slice(0, 12)}
            </div>
            <div>
              <strong>Completed:</strong> {formatUtcTimestamp(report.completed_at)}
            </div>
            <div>
              <strong>Status:</strong> {report.status}
              {report.partial ? " (Partial)" : ""}
            </div>
          </div>
        </div>
        <p className="mt-2 font-mono text-xs text-[#0B3C9E] break-all">
          Target (Sanitized): {report.target.submitted_url}
        </p>
        <p className="mt-1.5 text-sm text-[#2B3B5E]">{report.verdict.what_this_means}</p>
      </header>

      <section className="pgx-print-section rounded-lg border border-[#D4D7EE] p-3 text-xs">
        <h2 className="text-sm font-bold text-[#071B50]">
          1. Verdict &amp; Model Semantics
        </h2>
        <div className="mt-2 grid grid-cols-2 gap-2">
          <div>
            <strong>Combined Verdict Badge:</strong> {report.verdict.badge}
          </div>
          <div>
            <strong>Assessment Confidence:</strong> {report.verdict.confidence}
          </div>
          <div>
            <strong>ML Classification:</strong> {report.ml.label_name} ({report.ml.risk_band})
          </div>
          <div>
            <strong>ML Calibrated Probability:</strong>{" "}
            {report.ml.phishing_probability_pct.toFixed(1)}% (raw{" "}
            {report.ml.raw_probability_pct.toFixed(1)}%)
          </div>
        </div>
        <p className="mt-2 text-[#51607E]">{report.narrative.probability_vs_certainty_note}</p>
      </section>

      {coverage.length > 0 && (
        <section className="pgx-print-section">
          <h2 className="text-sm font-bold text-[#071B50]">2. Inspection Coverage</h2>
          <table className="mt-2 w-full border-collapse border border-[#D4D7EE] text-left text-xs">
            <thead>
              <tr className="bg-[#F8F8FF]">
                <th className="border border-[#D4D7EE] px-2.5 py-1.5">Category</th>
                <th className="border border-[#D4D7EE] px-2.5 py-1.5">Status</th>
                <th className="border border-[#D4D7EE] px-2.5 py-1.5">Details</th>
              </tr>
            </thead>
            <tbody>
              {coverage.map((c) => (
                <tr key={c.category}>
                  <td className="border border-[#D4D7EE] px-2.5 py-1.5 font-semibold">
                    {c.category}
                  </td>
                  <td className="border border-[#D4D7EE] px-2.5 py-1.5">{c.status}</td>
                  <td className="border border-[#D4D7EE] px-2.5 py-1.5 text-[#51607E]">
                    {c.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section className="pgx-print-section">
        <h2 className="text-sm font-bold text-[#071B50]">
          3. URL Decomposition &amp; Browser Summary
        </h2>
        <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 border border-[#D4D7EE] p-3 text-xs">
          <div>
            <strong>Registrable Domain:</strong> {report.target.registrable_domain}
          </div>
          <div>
            <strong>Hostname:</strong> {report.target.hostname}
          </div>
          <div>
            <strong>Scheme:</strong> {report.target.scheme}
          </div>
          <div>
            <strong>Normalized Path:</strong> {report.target.normalized_path || "/"}
          </div>
          <div>
            <strong>Final Destination:</strong> {report.target.final_destination}
          </div>
          <div>
            <strong>Browser Engine:</strong> {report.browser.status_label}
          </div>
        </div>
      </section>

      <section className="pgx-print-section">
        <h2 className="text-sm font-bold text-[#071B50]">
          4. Observed Findings &amp; Network Footprint
        </h2>
        <ul className="mt-1.5 list-disc space-y-1 pl-5 text-xs text-[#2B3B5E]">
          {report.narrative.why_points.map((pt, i) => (
            <li key={i}>{pt}</li>
          ))}
        </ul>
        <div className="mt-2 grid grid-cols-3 gap-2 text-xs">
          {report.footprint.map((f) => (
            <div key={f.metric} className="border border-[#D4D7EE] px-2 py-1">
              <strong>{f.metric}:</strong> {f.value}
            </div>
          ))}
        </div>
      </section>

      <section className="pgx-print-section">
        <h2 className="text-sm font-bold text-[#071B50]">5. Sanitized IOCs (Non-Clickable)</h2>
        <div className="mt-1.5 space-y-1 font-mono text-[11px] text-[#071B50]">
          <div>Domains: {insights.iocs.domains.join(", ") || "None"}</div>
          <div>Literal IPs: {insights.iocs.ip_addresses.join(", ") || "None"}</div>
          <div>
            Cross-Origin Form Actions: {insights.iocs.external_form_actions.join(", ") || "None"}
          </div>
        </div>
      </section>

      <section className="pgx-print-section">
        <h2 className="text-sm font-bold text-[#071B50]">
          6. Recommended Actions &amp; Limitations
        </h2>
        <ul className="mt-1.5 list-disc space-y-1 pl-5 text-xs text-[#2B3B5E]">
          {report.narrative.recommended_actions.map((act, i) => (
            <li key={i}>{act}</li>
          ))}
        </ul>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-[#51607E]">
          {report.narrative.limitations.map((lim, i) => (
            <li key={i}>{lim}</li>
          ))}
        </ul>
      </section>

      <footer className="border-t border-[#D4D7EE] pt-3 text-[11px] text-[#51607E]">
        <strong>Assessment Notice:</strong> A scan result is an assessment based on the available
        analysis. Websites may change, and a result is not a guarantee of safety.
      </footer>
    </article>
  );
}
