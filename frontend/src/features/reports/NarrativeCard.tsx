import type { ScanReportResponse } from "../../types/api";
import { Card } from "../../components/ui/Card";

export function NarrativeCard({ report }: { report: ScanReportResponse }) {
  const { narrative } = report;

  return (
    <Card className="space-y-4 text-xs leading-relaxed text-[#2B3B5E]">
      <div>
        <h3 className="text-sm font-bold text-[#071B50]">Why This Verdict Was Reached</h3>
        <ul className="mt-1.5 list-disc space-y-1 pl-4">
          {narrative.why_points.map((point, idx) => (
            <li key={idx}>{point}</li>
          ))}
        </ul>
      </div>

      <div className="border-t border-[#F1F2FA] pt-3">
        <h3 className="text-sm font-bold text-[#071B50]">Observed Evidence &amp; Risk Indicators</h3>
        <ul className="mt-1.5 list-disc space-y-1 pl-4">
          <li>
            <strong>ML Summary:</strong> {narrative.prediction_summary}
          </li>
          <li>
            <strong>DOM &amp; URL Observation:</strong> {narrative.observation_summary}
          </li>
          <li>
            <strong>Rule Synthesis:</strong> {narrative.inference_summary}
          </li>
        </ul>
      </div>

      <div className="border-t border-[#F1F2FA] pt-3">
        <h3 className="text-sm font-bold text-[#071B50]">Confidence &amp; Coverage Boundaries</h3>
        <ul className="mt-1.5 list-disc space-y-1 pl-4">
          <li>{narrative.probability_vs_certainty_note}</li>
          {narrative.limitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </div>

      <div className="border-t border-[#F1F2FA] pt-3">
        <h3 className="text-sm font-bold text-[#071B50]">Recommended Next Steps</h3>
        <ul className="mt-1.5 list-disc space-y-1 pl-4">
          {narrative.recommended_actions.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </div>
    </Card>
  );
}
