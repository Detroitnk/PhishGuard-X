import { useState } from "react";
import { AlertTriangle, Check, Copy, Info } from "lucide-react";
import type { ScanReportResponse } from "../../types/api";
import { formatUtcTimestamp } from "../../utils/format";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";

interface VerdictBannerProps {
  report: ScanReportResponse;
}

export function VerdictBanner({ report }: VerdictBannerProps) {
  const [copiedUrl, setCopiedUrl] = useState(false);

  const handleCopyUrl = async () => {
    try {
      await navigator.clipboard.writeText(report.target.submitted_url);
      setCopiedUrl(true);
      setTimeout(() => setCopiedUrl(false), 1800);
    } catch {
      setCopiedUrl(false);
    }
  };

  return (
    <Card className="mb-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-block max-w-full break-all rounded-full border border-[#BBD2FF] bg-[#DCE9FF] px-3.5 py-1 font-mono text-xs font-semibold text-[#0B3C9E]">
            {report.target.submitted_url}
          </span>
          <button
            type="button"
            onClick={handleCopyUrl}
            aria-label="Copy sanitized URL"
            className="inline-flex items-center gap-1 rounded-full border border-[#D4D7EE] bg-white px-2.5 py-1 text-xs font-medium text-[#51607E] hover:border-[#1760E8] hover:text-[#1760E8] cursor-pointer"
          >
            {copiedUrl ? (
              <Check className="h-3.5 w-3.5 text-[#059669]" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{copiedUrl ? "Copied" : "Copy URL"}</span>
          </button>
          <Badge tone="neutral">Domain: {report.target.registrable_domain}</Badge>
          <Badge tone="neutral">{report.target.scheme}</Badge>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={report.partial ? "caution" : "neutral"}>{report.status}</Badge>
          <Badge tone={report.verdict.tone}>{report.verdict.badge}</Badge>
        </div>
      </div>

      {report.partial && (
        <div
          role="status"
          className="mt-3.5 flex items-start gap-2.5 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2.5 text-xs text-[#92400E]"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            <strong>Partial Scan Result:</strong> Static ML URL screening completed, while isolated Obscura browser inspection ended as{" "}
            <code className="font-mono font-semibold">{report.browser.status}</code> ({report.browser.reason_code || "unavailable"}). Uncollected subsystems never count as safe passes.
          </span>
        </div>
      )}

      <div className="mt-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-medium text-[#51607E]">
          <span>
            Mode:{" "}
            <strong className="text-[#071B50]">
              {report.browser.requested ? "Deep Inspection (ML + Obscura)" : "Standard Analysis (Static ML)"}
            </strong>
          </span>
          <span>
            Completed:{" "}
            <strong className="text-[#071B50]">{formatUtcTimestamp(report.completed_at)}</strong>
          </span>
          <span>
            Verdict Confidence:{" "}
            <strong className="text-[#071B50]">{report.verdict.confidence}</strong>
          </span>
        </div>

        <h2 className="mt-1.5 text-2xl font-extrabold tracking-tight text-[#071B50] sm:text-[1.75rem]">
          {report.verdict.title}
        </h2>
        <p className="mt-1.5 text-sm leading-relaxed text-[#2B3B5E] sm:text-base">
          {report.verdict.what_this_means}
        </p>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {report.indicators.map((ind) => (
          <div
            key={ind.label}
            className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3"
          >
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#51607E]">
              {ind.label}
            </div>
            <div className="mt-1.5">
              <Badge tone={ind.tone}>{ind.value}</Badge>
            </div>
          </div>
        ))}
      </div>

      <div className="mt-4 space-y-2 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] px-3.5 py-2.5 text-xs text-[#51607E]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#1760E8]" aria-hidden="true" />
            <span>
              <strong>Model Estimate vs Verdict:</strong> Calibrated ML score is{" "}
              <code className="font-mono font-semibold text-[#071B50]">
                {report.ml.phishing_probability_pct.toFixed(1)}%
              </code>{" "}
              ({report.ml.risk_band}, statistically derived similarity — not certainty).{" "}
              {report.verdict.non_safety_note}
            </span>
          </div>
        </div>
        <div className="border-t border-[#E8E7F2] pt-2 text-[11px] font-medium text-[#92400E]">
          A scan result is an assessment based on the available analysis. Websites may change, and a result is not a guarantee of safety.
        </div>
      </div>
    </Card>
  );
}
