import { useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import type { FootprintMetric, ScanInsightsResponse } from "../../types/api";
import { Card } from "../../components/ui/Card";
import { Tooltip } from "../../components/ui/Tooltip";

interface FootprintCardProps {
  footprint: FootprintMetric[];
  features?: ScanInsightsResponse["feature_measurements"];
}

export function FootprintCard({ footprint, features }: FootprintCardProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <Card>
      <h3 className="text-base font-bold text-[#071B50]">Network &amp; DOM Footprint</h3>
      <p className="mt-0.5 text-xs text-[#51607E]">
        Uncollected network telemetry channels are explicitly labeled as Not available.
      </p>

      <div className="mt-3.5 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        {footprint.map((tile) => (
          <div
            key={tile.metric}
            className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3"
          >
            <div className="flex items-center justify-between gap-1 text-xs font-semibold text-[#51607E]">
              <span>{tile.metric}</span>
              <Tooltip text={tile.detail} />
            </div>
            <div
              className={
                tile.status === "observed"
                  ? "mt-1 text-base font-extrabold text-[#071B50]"
                  : "mt-1 text-xs font-semibold text-[#64748B]"
              }
            >
              {tile.value}
            </div>
          </div>
        ))}
      </div>

      {features && features.length > 0 && (
        <div className="mt-4 border-t border-[#F1F2FA] pt-3">
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1760E8] hover:text-[#124EC2] cursor-pointer"
          >
            {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            <span>
              {expanded
                ? "Hide normalized URL lexical measurements"
                : `See more — ${features.length} URL lexical measurements`}
            </span>
          </button>

          {expanded && (
            <div className="mt-3 overflow-x-auto rounded-xl border border-[#E8E7F2]">
              <table className="min-w-full divide-y divide-[#E8E7F2] text-left text-xs">
                <thead className="bg-[#F8F8FF] text-[#51607E]">
                  <tr>
                    <th className="px-3 py-2 font-semibold">Signal</th>
                    <th className="px-3 py-2 font-semibold">Key</th>
                    <th className="px-3 py-2 font-semibold">Measured</th>
                    <th className="px-3 py-2 font-semibold">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F2FA] bg-white">
                  {features.map((item) => (
                    <tr key={item.key}>
                      <td className="px-3 py-2 font-medium text-[#071B50]">{item.label}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-[#51607E]">{item.key}</td>
                      <td className="px-3 py-2 font-mono font-bold text-[#071B50]">{item.value}</td>
                      <td className="px-3 py-2 text-[#51607E]">{item.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
