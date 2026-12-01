import { useState, type FormEvent } from "react";
import { Check, Copy, Download, Printer, RefreshCw, RotateCcw, Share2, Shield } from "lucide-react";
import { apiClient, ApiClientError } from "../../services/apiClient";
import type { FeedbackSummary, IssueCategory, ScanReportResponse } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";

interface ActionsAndFeedbackProps {
  report: ScanReportResponse;
  workerReady: boolean;
  onResetScan: () => void;
  onRescan: (url: string, useBrowser: boolean) => void;
}

const FEEDBACK_OPTIONS: Array<{
  id: IssueCategory;
  response: "legitimate" | "suspicious" | "unsure";
  label: string;
}> = [
  { id: "phishing", response: "suspicious", label: "This website is phishing" },
  { id: "appears_legitimate", response: "legitimate", label: "This website appears legitimate" },
  { id: "incorrect_result", response: "unsure", label: "The result is incorrect" },
  { id: "incomplete_scan", response: "unsure", label: "The scan was incomplete" },
  { id: "other", response: "unsure", label: "Other / Additional information" },
];

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(objectUrl);
}

export function ActionsAndFeedback({
  report,
  workerReady,
  onResetScan,
  onRescan,
}: ActionsAndFeedbackProps) {
  const [shareOpen, setShareOpen] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [selectedCategory, setSelectedCategory] = useState<IssueCategory | null>(null);
  const [note, setNote] = useState("");
  const [submittingFeedback, setSubmittingFeedback] = useState(false);
  const [submittedCategories, setSubmittedCategories] = useState<Record<string, boolean>>({});
  const [feedbackNotice, setFeedbackNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [summary, setSummary] = useState<FeedbackSummary>(report.feedback_summary);

  const handleCopySummary = async () => {
    try {
      await navigator.clipboard.writeText(report.exports.markdown);
      setCopiedSummary(true);
      setTimeout(() => setCopiedSummary(false), 1800);
    } catch {
      setCopiedSummary(false);
    }
  };

  const handleSubmitFeedback = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedCategory || submittingFeedback || submittedCategories[selectedCategory]) {
      return;
    }
    const chosen = FEEDBACK_OPTIONS.find((o) => o.id === selectedCategory);
    if (!chosen) return;

    setSubmittingFeedback(true);
    setFeedbackNotice(null);
    try {
      const result = await apiClient.submitFeedback({
        url: report.target.submitted_url,
        user_response: chosen.response,
        issue_category: chosen.id,
        scan_id: report.scan_id,
        scan_label: report.ml.label === 1 ? "Phishing" : "Legitimate",
        scan_score: report.ml.phishing_probability,
        risk_band: report.ml.risk_band,
        model_version: report.ml.model_version || report.ml.model,
        scan_mode: report.scan_mode || (report.browser.requested ? "deep_inspection" : "standard"),
        browser_status: report.browser.status,
        scan_timestamp: report.completed_at,
        notes: note.trim(),
      });
      setSummary(result.summary);
      if (result.ok) {
        setSubmittedCategories((prev) => ({ ...prev, [selectedCategory]: true }));
      }
      setFeedbackNotice({ ok: result.ok, text: result.message });
    } catch (err) {
      const msg =
        err instanceof ApiClientError ? err.message : "Could not record feedback right now.";
      setFeedbackNotice({ ok: false, text: msg });
    } finally {
      setSubmittingFeedback(false);
    }
  };

  const alreadySubmittedSelected = Boolean(
    selectedCategory && submittedCategories[selectedCategory]
  );

  return (
    <div className="space-y-5">
      <Card>
        <h3 className="text-base font-bold text-[#071B50]">Actions &amp; Report Export</h3>
        <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<RotateCcw className="h-3.5 w-3.5" />}
            onClick={onResetScan}
          >
            Scan another URL
          </Button>

          {report.browser.status === "not_requested" ? (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!workerReady}
              icon={<Shield className="h-3.5 w-3.5" />}
              onClick={() => onRescan(report.target.submitted_url, true)}
            >
              Inspect in Obscura
            </Button>
          ) : (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => onRescan(report.target.submitted_url, report.browser.requested)}
            >
              Re-scan URL
            </Button>
          )}

          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<Download className="h-3.5 w-3.5" />}
            onClick={() =>
              triggerDownload(
                `phishguard-x-${report.scan_id.slice(0, 8)}.md`,
                report.exports.markdown,
                "text/markdown;charset=utf-8"
              )
            }
          >
            Export Markdown
          </Button>

          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<Download className="h-3.5 w-3.5" />}
            onClick={() =>
              triggerDownload(
                `phishguard-x-${report.scan_id.slice(0, 8)}.json`,
                report.exports.json_text,
                "application/json;charset=utf-8"
              )
            }
          >
            Export JSON
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<Printer className="h-3.5 w-3.5" />}
            onClick={() => window.print()}
          >
            Print / Save PDF
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="sm"
            icon={<Share2 className="h-3.5 w-3.5" />}
            onClick={() => setShareOpen(true)}
          >
            Copy Summary
          </Button>
        </div>
      </Card>

      <Card>
        <h3 className="text-base font-bold text-[#071B50]">Was this assessment helpful?</h3>
        <p className="mt-1 text-xs text-[#51607E]">
          Submissions are saved separately for offline operator validation and never alter the current
          scan verdict ({report.ml.phishing_probability_pct.toFixed(1)}% ML risk) or retrain the
          live model automatically.
        </p>

        {summary.total > 0 ? (
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Badge tone="neutral">Feedback received: {summary.total}</Badge>
            {(summary.pending_validation ?? 0) > 0 && (
              <Badge tone="caution">Awaiting validation: {summary.pending_validation}</Badge>
            )}
            {(summary.accepted_candidates ?? 0) > 0 && (
              <Badge tone="positive">Accepted candidates: {summary.accepted_candidates}</Badge>
            )}
          </div>
        ) : (
          <p className="mt-2.5 text-xs text-[#64748B]">No local feedback entries recorded yet.</p>
        )}

        <form onSubmit={handleSubmitFeedback} className="mt-3 space-y-3">
          <div className="space-y-1.5" role="radiogroup" aria-label="Assessment feedback options">
            {FEEDBACK_OPTIONS.map((opt) => {
              const checked = selectedCategory === opt.id;
              return (
                <label
                  key={opt.id}
                  className={
                    checked
                      ? "flex items-center gap-2.5 rounded-xl border border-[#1760E8] bg-[#EFF6FF] px-3 py-2 text-xs font-semibold text-[#071B50] cursor-pointer"
                      : "flex items-center gap-2.5 rounded-xl border border-[#DCE1F5] bg-[#F8F9FE] px-3 py-2 text-xs font-medium text-[#2B3B5E] hover:border-[#B6C5F8] cursor-pointer"
                  }
                >
                  <input
                    type="radio"
                    name="pgx-feedback-category"
                    value={opt.id}
                    checked={checked}
                    onChange={() => {
                      setSelectedCategory(opt.id);
                      if (feedbackNotice && !feedbackNotice.ok) setFeedbackNotice(null);
                    }}
                    className="h-3.5 w-3.5 text-[#1760E8]"
                  />
                  <span>{opt.label}</span>
                </label>
              );
            })}
          </div>

          <div>
            <label
              htmlFor="pgx-feedback-note"
              className="block text-xs font-semibold text-[#51607E]"
            >
              Optional explanation (no sensitive credentials or personal info)
            </label>
            <input
              id="pgx-feedback-note"
              type="text"
              maxLength={300}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="e.g. Official portal domain / Confirmed credential lure"
              className="mt-1.5 h-10 w-full rounded-xl border border-[#DCE1F5] bg-[#F7F8FE] px-3 text-xs text-[#071B50] placeholder:text-[#64748B] focus:border-[#1760E8] focus:bg-white focus:outline-none"
            />
          </div>

          <Button
            type="submit"
            size="sm"
            loading={submittingFeedback}
            disabled={!selectedCategory || submittingFeedback || alreadySubmittedSelected}
            className="w-full"
          >
            {alreadySubmittedSelected ? "Feedback received — awaiting validation" : "Submit feedback"}
          </Button>
        </form>

        {feedbackNotice && (
          <div
            role="status"
            className={
              feedbackNotice.ok
                ? "mt-3 space-y-1 rounded-xl border border-[#A7F3D0] bg-[#ECFDF5] px-3 py-2.5 text-xs text-[#065F46]"
                : "mt-3 rounded-xl border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-xs text-[#991B1B]"
            }
          >
            <div className="font-semibold">{feedbackNotice.text}</div>
            {feedbackNotice.ok && (
              <div className="text-[11px] text-[#047857]">
                Status: <strong>Feedback received — awaiting validation</strong>. Original scan
                output ({report.ml.phishing_probability_pct.toFixed(1)}% ML probability) remains
                unchanged.
              </div>
            )}
          </div>
        )}
      </Card>

      <Dialog
        open={shareOpen}
        onClose={() => setShareOpen(false)}
        title="Shareable Sanitized Summary"
        description="URLs are wrapped as non-clickable text and query secrets remain redacted."
      >
        <pre className="max-h-72 overflow-auto rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3 font-mono text-xs text-[#071B50] whitespace-pre-wrap">
          {report.exports.markdown}
        </pre>
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="secondary" size="sm" onClick={() => setShareOpen(false)}>
            Close
          </Button>
          <Button
            type="button"
            size="sm"
            icon={copiedSummary ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            onClick={handleCopySummary}
          >
            {copiedSummary ? "Copied to clipboard" : "Copy summary"}
          </Button>
        </div>
      </Dialog>
    </div>
  );
}
