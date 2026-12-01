import { AlertTriangle, Shield } from "lucide-react";
import type { ScanReportResponse } from "../../types/api";
import { formatUtcTimestamp } from "../../utils/format";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";

export function DomainSummaryCard({ report }: { report: ScanReportResponse }) {
  const { target, browser, verdict } = report;

  const queryDisplay =
    typeof target.has_query === "boolean"
      ? target.has_query
        ? `${target.query_param_count ?? 0} query parameter(s) — values redacted`
        : "None present"
      : "Redacted if present";

  const urlAndDomainRows = [
    { k: "Registrable domain", v: target.registrable_domain, tag: "Normalized" },
    { k: "Hostname", v: target.hostname, tag: "Collected" },
    { k: "Scheme", v: target.scheme, tag: "Collected" },
    { k: "Normalized path", v: target.normalized_path || "/", tag: "Collected" },
    {
      k: "Query components",
      v: queryDisplay,
      tag: "Redacted",
    },
    {
      k: "URL length & subdomains",
      v: `${target.url_length ?? target.submitted_url.length} chars · ${target.subdomains_count} subdomain label(s)`,
      tag: "Measured",
    },
    { k: "Final destination", v: target.final_destination, tag: browser.collected ? "Observed" : "Unavailable" },
    { k: "Analysis engine", v: target.inspection_engine, tag: "Runtime" },
    { k: "Completed at", v: formatUtcTimestamp(report.completed_at), tag: "Timestamp" },
  ];

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-base font-bold text-[#071B50]">Website, URL &amp; Browser Summary</h3>
        <span className="text-[11px] font-medium text-[#51607E]">
          Distinguishes collected structure, observed DOM, and unavailable channels
        </span>
      </div>

      <dl className="mt-3 divide-y divide-[#F1F2FA]">
        {urlAndDomainRows.map((row) => (
          <div
            key={row.k}
            className="flex flex-col justify-between gap-1 py-2.5 sm:flex-row sm:items-center sm:gap-4"
          >
            <dt className="flex items-center gap-1.5 text-xs font-semibold text-[#51607E] shrink-0">
              <span>{row.k}</span>
              <span className="rounded bg-[#F1F2FA] px-1.5 py-0.5 text-[10px] font-medium text-[#64748B]">
                {row.tag}
              </span>
            </dt>
            <dd className="font-mono text-xs text-[#071B50] break-words sm:text-right">{row.v}</dd>
          </div>
        ))}
      </dl>

      <div className="mt-3 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] px-3 py-2 text-[11px] text-[#51607E]">
        <strong>External Data Unavailable:</strong> WHOIS ownership, domain registration age, DNS record history, and X.509 TLS certificate chains are not queried or fabricated by PhishGuard X.
      </div>

      <div className="mt-5 border-t border-[#F1F2FA] pt-4">
        <div className="flex items-center justify-between gap-2">
          <h4 className="text-sm font-bold text-[#071B50]">Browser &amp; DOM Evidence</h4>
          <Badge
            tone={
              browser.collected
                ? "positive"
                : browser.status === "not_requested"
                ? "neutral"
                : "caution"
            }
          >
            {browser.status_label}
          </Badge>
        </div>

        {browser.status === "not_requested" ? (
          <p className="mt-2 font-mono text-xs text-[#51607E]">
            Status: Not requested — Standard static URL machine-learning mode only.
          </p>
        ) : !browser.collected ? (
          <div className="mt-2.5 flex items-start gap-2 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3 py-2.5 text-xs text-[#92400E]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Browser inspection did not run ({browser.reason_code}): {browser.reason}
            </span>
          </div>
        ) : (
          <div className="mt-2.5 space-y-2.5">
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                Untrusted Page Title (Plain Text — Escaped)
              </div>
              <pre className="mt-1 whitespace-pre-wrap break-words font-mono text-xs text-[#071B50]">
                {browser.page_title || "(No title)"}
              </pre>
              {browser.page_excerpt && (
                <>
                  <div className="mt-2.5 text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                    Visible Excerpt (Truncated Plain Text)
                  </div>
                  <pre className="mt-1 max-h-28 overflow-auto whitespace-pre-wrap break-words font-mono text-xs text-[#51607E]">
                    {browser.page_excerpt}
                  </pre>
                </>
              )}
            </div>

            {browser.findings.length > 0 ? (
              <div className="space-y-2">
                {browser.findings.map((finding) => (
                  <div
                    key={finding.finding_id}
                    className="flex items-start gap-2.5 rounded-xl border border-[#E8E7F2] bg-white p-3"
                  >
                    <Badge
                      tone={
                        finding.severity === "high"
                          ? "danger"
                          : finding.severity === "medium"
                          ? "caution"
                          : "info"
                      }
                    >
                      {finding.severity.toUpperCase()}
                    </Badge>
                    <div className="min-w-0 text-xs">
                      <div className="font-bold text-[#071B50]">{finding.fact}</div>
                      <p className="mt-0.5 text-[#51607E]">{finding.interpretation}</p>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[#51607E]">
                No configured browser phishing findings fired inside the isolated container.
              </p>
            )}
          </div>
        )}

        <div className="mt-3 flex flex-wrap gap-1.5">
          {browser.coverage.map((cov) => (
            <Badge
              key={cov.channel}
              tone={cov.status === "observed" ? "positive" : "neutral"}
            >
              {cov.channel}: {cov.status}
            </Badge>
          ))}
        </div>
      </div>

      <div className="mt-5 border-t border-[#F1F2FA] pt-4">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
          <h4 className="text-sm font-bold text-[#071B50]">Combined Risk Assessment</h4>
        </div>
        <p className="mt-1.5 text-sm font-semibold text-[#071B50]">{verdict.headline}</p>
        <p className="mt-1 text-xs text-[#51607E]">{verdict.confidence_explanation}</p>
      </div>
    </Card>
  );
}
