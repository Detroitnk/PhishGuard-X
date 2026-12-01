import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, Loader2, SkipForward, XCircle } from "lucide-react";
import type { ScanStatusResponse, StageStatus } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";

interface ScanProgressProps {
  status: ScanStatusResponse;
  onCancel?: () => void;
  cancelling?: boolean;
}

function StageIcon({ status }: { status: StageStatus }) {
  switch (status) {
    case "completed":
      return <CheckCircle2 className="h-5 w-5 text-[#059669]" aria-hidden="true" />;
    case "in_progress":
      return <Loader2 className="h-5 w-5 animate-spin text-[#1760E8]" aria-hidden="true" />;
    case "skipped":
      return <SkipForward className="h-5 w-5 text-[#64748B]" aria-hidden="true" />;
    case "unavailable":
      return <AlertTriangle className="h-5 w-5 text-[#D97706]" aria-hidden="true" />;
    case "failed":
    case "cancelled":
      return <XCircle className="h-5 w-5 text-[#DC2626]" aria-hidden="true" />;
    default:
      return <Clock className="h-5 w-5 text-[#94A3B8]" aria-hidden="true" />;
  }
}

export function ScanProgress({ status, onCancel, cancelling = false }: ScanProgressProps) {
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  useEffect(() => {
    const startMs = Date.parse(status.created_at) || Date.now();
    const updateElapsed = () => {
      setElapsedSeconds(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    };
    updateElapsed();
    if (status.is_terminal) return undefined;
    const handle = setInterval(updateElapsed, 1000);
    return () => clearInterval(handle);
  }, [status.created_at, status.is_terminal]);

  return (
    <Card className="pgx-no-print mx-auto max-w-3xl" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#F1F2FA] pb-4">
        <div>
          <span className="inline-block rounded-full border border-[#BBD2FF] bg-[#DCE9FF] px-3 py-1 font-mono text-xs font-semibold text-[#0B3C9E] break-all">
            {status.url}
          </span>
          <h2 className="mt-2.5 text-xl font-extrabold text-[#071B50]">
            Checking the link…
          </h2>
          <p className="mt-0.5 text-sm text-[#51607E]">
            Live execution stages from the scan orchestrator (mode:{" "}
            <strong>{status.use_browser ? "Deep Inspection" : "Standard Analysis"}</strong> · elapsed {elapsedSeconds}s).
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Badge tone="info">{status.status.replace(/_/g, " ")}</Badge>
          {!status.is_terminal && onCancel && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              loading={cancelling}
              onClick={onCancel}
            >
              Cancel Scan
            </Button>
          )}
        </div>
      </div>

      <ol className="mt-4 space-y-2.5">
        {status.stages.map((stage) => (
          <li
            key={stage.key}
            className="flex items-start gap-3 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] px-4 py-3"
          >
            <div className="mt-0.5 shrink-0">
              <StageIcon status={stage.status} />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-bold text-[#071B50]">{stage.label}</span>
                <span className="text-[11px] font-semibold uppercase tracking-wide text-[#51607E]">
                  {stage.status.replace(/_/g, " ")}
                </span>
              </div>
              {stage.detail && (
                <p className="mt-0.5 text-xs text-[#51607E] break-words">{stage.detail}</p>
              )}
            </div>
          </li>
        ))}
      </ol>
    </Card>
  );
}
