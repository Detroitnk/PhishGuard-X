import { useState } from "react";
import { Check, Copy, Link2, ShieldAlert } from "lucide-react";
import type { ScanInsightsResponse } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { Tabs, type TabDefinition } from "../../components/ui/Tabs";
import { EmptyState } from "../../components/BrandHeader";

function IocCodeBlock({ title, items }: { title: string; items: string[] }) {
  const [copied, setCopied] = useState(false);
  if (items.length === 0) return null;

  const text = items.join("\n");
  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="mt-3">
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-xs font-bold text-[#071B50]">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded-full border border-[#D4D7EE] bg-white px-2.5 py-0.5 text-[11px] font-medium text-[#51607E] hover:border-[#1760E8] hover:text-[#1760E8] cursor-pointer"
        >
          {copied ? <Check className="h-3 w-3 text-[#059669]" /> : <Copy className="h-3 w-3" />}
          <span>{copied ? "Copied" : "Copy"}</span>
        </button>
      </div>
      <pre className="overflow-x-auto rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3 font-mono text-xs text-[#071B50]">
        {text}
      </pre>
    </div>
  );
}

export function AdvancedInsightsPanel({ insights }: { insights: ScanInsightsResponse }) {
  const [activeTab, setActiveTab] = useState("signals");
  const [categoryFilter, setCategoryFilter] = useState("All");

  const categories = ["All", "Browser DOM", "URL Structure", "Browser Runtime"];
  const filteredSignals = insights.signals.filter(
    (s) => categoryFilter === "All" || s.category === categoryFilter
  );

  const tabs: TabDefinition[] = [
    {
      id: "signals",
      label: "All Signals",
      badge: insights.signals.length,
      content: (
        <div>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="pgx-signal-filter" className="text-xs font-semibold text-[#51607E]">
              Filter by engine category
            </label>
            <select
              id="pgx-signal-filter"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="h-9 rounded-full border border-[#D4D7EE] bg-white px-3.5 text-xs font-semibold text-[#071B50] focus:border-[#1760E8] focus:outline-none"
            >
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>

          {filteredSignals.length === 0 ? (
            <EmptyState
              title="No signals in this category"
              description="Try selecting All to view every URL lexical check and browser observation."
            />
          ) : (
            <div className="space-y-2">
              {filteredSignals.map((sig, idx) => {
                const tone =
                  sig.severity === "High"
                    ? "danger"
                    : sig.severity === "Medium"
                    ? "caution"
                    : sig.severity === "Clear"
                    ? "positive"
                    : "info";
                return (
                  <div
                    key={`${sig.signal}-${idx}`}
                    className="flex flex-col gap-2 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3 sm:flex-row sm:items-start"
                  >
                    <Badge tone={tone} className="w-fit shrink-0">
                      {sig.severity}
                    </Badge>
                    <div className="min-w-0 flex-1 text-xs">
                      <div className="font-bold text-[#071B50]">
                        {sig.signal}{" "}
                        <span className="font-medium text-[#64748B]">
                          · {sig.category} ({sig.status})
                        </span>
                      </div>
                      <p className="mt-0.5 text-[#51607E]">
                        {sig.explanation} —{" "}
                        <code className="rounded bg-white px-1.5 py-0.5 font-mono text-[11px] text-[#071B50]">
                          {sig.evidence}
                        </code>
                      </p>
                      {(sig.signal_type || sig.why_it_matters || sig.limitation) && (
                        <details className="mt-1.5 text-[11px] text-[#51607E]">
                          <summary className="cursor-pointer font-semibold text-[#1760E8] hover:underline">
                            Signal explanation &amp; limitations
                          </summary>
                          <div className="mt-1.5 space-y-1 rounded-lg border border-[#E8E7F2] bg-white p-2.5">
                            {sig.signal_type && (
                              <div>
                                <strong>Classification:</strong> {sig.signal_type}
                              </div>
                            )}
                            {sig.why_it_matters && (
                              <div>
                                <strong>Why it matters:</strong> {sig.why_it_matters}
                              </div>
                            )}
                            {sig.limitation && (
                              <div>
                                <strong>Limitation:</strong> {sig.limitation}
                              </div>
                            )}
                          </div>
                        </details>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ),
    },
    {
      id: "scores",
      label: "Score Breakdown",
      content: (
        <div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                Calibrated Score
              </div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.score_breakdown.calibrated_pct.toFixed(1)}%
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                Raw Ensemble Score
              </div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.score_breakdown.raw_pct !== null
                  ? `${insights.score_breakdown.raw_pct.toFixed(1)}%`
                  : "N/A"}
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                Calibration Method
              </div>
              <div className="mt-1 text-sm font-bold text-[#071B50]">
                {insights.score_breakdown.calibration_method === "platt_sigmoid"
                  ? "Platt Sigmoid"
                  : insights.score_breakdown.calibration_method}
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                ML Risk Band
              </div>
              <div className="mt-1 text-sm font-bold text-[#071B50]">
                {insights.score_breakdown.risk_band}
              </div>
            </div>
          </div>

          <p className="mt-3 text-xs text-[#51607E]">
            Global dataset permutation weights paired with this URL&apos;s observed measurements (not per-sample SHAP attributions).
          </p>

          <div className="mt-3 overflow-x-auto rounded-xl border border-[#E8E7F2]">
            <table className="min-w-full divide-y divide-[#E8E7F2] text-left text-xs">
              <thead className="bg-[#F8F8FF] text-[#51607E]">
                <tr>
                  <th className="px-3 py-2 font-semibold">Feature Key</th>
                  <th className="px-3 py-2 font-semibold">Signal</th>
                  <th className="px-3 py-2 font-semibold">Observed Value</th>
                  <th className="px-3 py-2 font-semibold">Global Weight</th>
                  <th className="px-3 py-2 font-semibold">Meaning</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F2FA] bg-white">
                {insights.score_breakdown.top_features.map((feat) => (
                  <tr key={feat.feature}>
                    <td className="px-3 py-2 font-mono text-[11px] text-[#071B50]">{feat.feature}</td>
                    <td className="px-3 py-2 font-medium text-[#071B50]">{feat.label}</td>
                    <td className="px-3 py-2 font-mono font-bold text-[#071B50]">
                      {feat.observed_value}
                    </td>
                    <td className="px-3 py-2 font-mono text-[#51607E]">
                      {feat.global_weight !== null ? feat.global_weight.toFixed(4) : "—"}
                    </td>
                    <td className="px-3 py-2 text-[#51607E]">{feat.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {insights.score_breakdown.drivers.length > 0 && (
            <div className="mt-4">
              <h4 className="text-xs font-bold uppercase tracking-wide text-[#51607E]">
                Combined Assessment Drivers
              </h4>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-[#2B3B5E]">
                {insights.score_breakdown.drivers.map((drv, idx) => (
                  <li key={idx}>
                    <strong>{drv.source}</strong>{" "}
                    <span className="font-mono text-[11px] text-[#51607E]">
                      ({[drv.finding_id, drv.severity].filter(Boolean).join(" · ")})
                    </span>
                    : {drv.detail}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ),
    },
    {
      id: "redirects",
      label: "Redirect Chain",
      badge: insights.redirect_timeline.steps.length,
      content: (
        <div>
          <p className="mb-3 text-xs text-[#51607E]">
            {insights.redirect_timeline.coverage_note}
          </p>
          <ol className="space-y-2.5">
            {insights.redirect_timeline.steps.map((step, idx) => (
              <li
                key={`${step.stage}-${idx}`}
                className="flex items-start gap-3 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3"
              >
                <Badge tone={step.status === "flagged" ? "caution" : "info"}>
                  Step {idx + 1}
                </Badge>
                <div className="min-w-0 text-xs">
                  <div className="flex items-center gap-1.5 font-bold text-[#071B50]">
                    <Link2 className="h-3.5 w-3.5 text-[#1760E8]" aria-hidden="true" />
                    <span>{step.stage}</span>
                  </div>
                  <code className="mt-1 block break-all font-mono text-[11px] text-[#0B3C9E]">
                    {step.url}
                  </code>
                  <p className="mt-0.5 text-[#51607E]">{step.note}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      ),
    },
    {
      id: "iocs",
      label: "IOCs Found",
      badge: insights.iocs.total_count,
      content: (
        <div>
          <p className="text-xs text-[#51607E]">
            All observed domains, sanitized URLs, literal IPs, and cross-origin form actions are non-clickable plain text with query tokens redacted.
          </p>

          <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold text-[#51607E]">Domains</div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.iocs.domains.length}
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold text-[#51607E]">Sanitized URLs</div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.iocs.sanitized_urls.length}
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold text-[#51607E]">Literal IPs</div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.iocs.ip_addresses.length}
              </div>
            </div>
            <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F8FF] p-3">
              <div className="text-[11px] font-semibold text-[#51607E]">Cross-Origin Actions</div>
              <div className="mt-1 text-lg font-extrabold text-[#071B50]">
                {insights.iocs.external_form_actions.length}
              </div>
            </div>
          </div>

          {insights.iocs.total_count === 0 ? (
            <div className="mt-4">
              <EmptyState
                icon={<ShieldAlert className="h-6 w-6" />}
                title="No external indicators extracted"
                description="No additional domains, IPs, or cross-origin form targets were observed."
              />
            </div>
          ) : (
            <div className="mt-2">
              <IocCodeBlock title="Observed Domains" items={insights.iocs.domains} />
              <IocCodeBlock
                title="Sanitized URLs (Query Tokens Redacted)"
                items={insights.iocs.sanitized_urls}
              />
              <IocCodeBlock title="Literal IP Addresses" items={insights.iocs.ip_addresses} />
              <IocCodeBlock
                title="Cross-Origin Form Actions"
                items={insights.iocs.external_form_actions}
              />
            </div>
          )}
        </div>
      ),
    },
  ];

  return (
    <Card className="mt-5">
      <div className="mb-3">
        <h3 className="text-lg font-extrabold text-[#071B50]">Advanced Insights</h3>
        <p className="text-xs text-[#51607E]">
          Structured telemetry signals, calibration weights, observed URL destinations, and copy-safe IOCs.
        </p>
      </div>
      <Tabs
        tabs={tabs}
        activeTab={activeTab}
        onChange={setActiveTab}
        ariaLabel="Advanced Insights sections"
      />
    </Card>
  );
}
