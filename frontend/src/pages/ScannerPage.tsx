import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Clock, ExternalLink, RefreshCw } from "lucide-react";
import { apiClient, ApiClientError } from "../services/apiClient";
import type {
  HealthResponse,
  ScanHistoryItem,
  ScanInsightsResponse,
  ScanReportResponse,
  ScanStatusResponse,
  UrlLookupResponse,
} from "../types/api";
import { createIdempotencyKey, formatRelativeAge, formatUtcTimestamp } from "../utils/format";
import { ActionsAndFeedback } from "../features/reports/ActionsAndFeedback";
import { AdvancedInsightsPanel } from "../features/reports/AdvancedInsightsPanel";
import { DomainSummaryCard } from "../features/reports/DomainSummaryCard";
import { FootprintCard } from "../features/reports/FootprintCard";
import { InspectionCoverageCard } from "../features/reports/InspectionCoverageCard";
import { NarrativeCard } from "../features/reports/NarrativeCard";
import { PrintableReport } from "../features/reports/PrintableReport";
import { SitePreviewCard } from "../features/reports/SitePreviewCard";
import { VerdictBanner } from "../features/reports/VerdictBanner";
import { ScanHero } from "../features/scan/ScanHero";
import { ScanProgress } from "../features/scan/ScanProgress";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";

interface ScannerPageProps {
  health: HealthResponse | null;
  requestedScanId: string | null;
  requestedRescan?: { url: string; useBrowser: boolean } | null;
  onScanFinished: () => void;
  onClearRequestedScan: () => void;
  onClearRequestedRescan?: () => void;
  onOpenSecurity: () => void;
}

interface DuplicatePromptState {
  submittedRawUrl: string;
  requestedBrowser: boolean;
  lookup: UrlLookupResponse;
}

export function ScannerPage({
  health,
  requestedScanId,
  requestedRescan,
  onScanFinished,
  onClearRequestedScan,
  onClearRequestedRescan,
  onOpenSecurity,
}: ScannerPageProps) {
  const [urlInput, setUrlInput] = useState("");
  const [useBrowser, setUseBrowser] = useState(false);
  const [activeStatus, setActiveStatus] = useState<ScanStatusResponse | null>(null);
  const [report, setReport] = useState<ScanReportResponse | null>(null);
  const [insights, setInsights] = useState<ScanInsightsResponse | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [duplicateNotice, setDuplicateNotice] = useState<DuplicatePromptState | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);
  const submitLockRef = useRef(false);

  const loadCompletedResults = async (scanId: string) => {
    const [rep, ins] = await Promise.all([
      apiClient.getScanReport(scanId),
      apiClient.getScanInsights(scanId),
    ]);
    setReport(rep);
    setInsights(ins);
    onScanFinished();
  };

  const openExistingScanReport = async (scanId: string) => {
    pollAbortRef.current?.abort();
    setDuplicateNotice(null);
    setErrorBanner(null);
    setStatusNotice("Opened previous scan report from this session.");
    setActiveStatus(null);
    setSubmitting(true);
    try {
      const [st, rep, ins] = await Promise.all([
        apiClient.getScanStatus(scanId),
        apiClient.getScanReport(scanId),
        apiClient.getScanInsights(scanId),
      ]);
      setActiveStatus(st);
      setReport(rep);
      setInsights(ins);
      setUrlInput(rep.target.submitted_url);
      setUseBrowser(rep.browser.requested);
    } catch (err) {
      setErrorBanner(
        err instanceof ApiClientError ? err.message : "Could not open historical scan report."
      );
    } finally {
      setSubmitting(false);
    }
  };

  useEffect(() => {
    if (!requestedScanId) return;
    let active = true;
    setErrorBanner(null);
    setDuplicateNotice(null);
    setActiveStatus(null);
    setSubmitting(true);
    Promise.all([
      apiClient.getScanStatus(requestedScanId),
      apiClient.getScanReport(requestedScanId),
      apiClient.getScanInsights(requestedScanId),
    ])
      .then(([st, rep, ins]) => {
        if (!active) return;
        setActiveStatus(st);
        setReport(rep);
        setInsights(ins);
        setUrlInput(rep.target.submitted_url);
        setUseBrowser(rep.browser.requested);
      })
      .catch((err) => {
        if (!active) return;
        setErrorBanner(
          err instanceof ApiClientError ? err.message : "Could not open historical scan report."
        );
      })
      .finally(() => {
        if (active) {
          setSubmitting(false);
          onClearRequestedScan();
        }
      });
    return () => {
      active = false;
    };
  }, [requestedScanId]);

  useEffect(() => {
    if (!requestedRescan) return;
    setUrlInput(requestedRescan.url);
    setUseBrowser(requestedRescan.useBrowser);
    onClearRequestedRescan?.();
    void handleSubmitScan(requestedRescan.url, requestedRescan.useBrowser, { forceRescan: true });
  }, [requestedRescan]);

  useEffect(() => {
    return () => {
      pollAbortRef.current?.abort();
    };
  }, []);

  const pollScanUntilDone = async (initial: ScanStatusResponse, abortCtrl: AbortController) => {
    let latest = initial;
    while (!latest.is_terminal && !abortCtrl.signal.aborted) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      if (abortCtrl.signal.aborted) return;
      latest = await apiClient.getScanStatus(latest.scan_id, abortCtrl.signal);
      setActiveStatus(latest);
    }

    if (abortCtrl.signal.aborted) return;

    if (latest.status === "COMPLETED" || latest.status === "PARTIAL") {
      await loadCompletedResults(latest.scan_id);
    } else if (latest.status === "CANCELLED") {
      setErrorBanner("Scan was cancelled before completion.");
      onScanFinished();
    } else {
      setErrorBanner(latest.error?.message || "Scan failed during analysis.");
      onScanFinished();
    }
  };

  const handleSubmitScan = async (
    targetUrl: string,
    inspectBrowser: boolean,
    options?: { forceRescan?: boolean }
  ) => {
    if (submitLockRef.current) return;
    submitLockRef.current = true;

    const forceRescan = Boolean(options?.forceRescan);
    const previousScanId = activeStatus && !activeStatus.is_terminal ? activeStatus.scan_id : null;
    pollAbortRef.current?.abort();
    const abortCtrl = new AbortController();
    pollAbortRef.current = abortCtrl;

    setSubmitting(true);
    setCancelling(false);
    setErrorBanner(null);
    setStatusNotice(null);
    setDuplicateNotice(null);

    try {
      if (!forceRescan && typeof apiClient.lookupUrl === "function") {
        try {
          const lookup = await apiClient.lookupUrl(targetUrl, inspectBrowser);
          if (lookup && lookup.active_scan && lookup.active_scan.use_browser === inspectBrowser) {
            const existingStatus = await apiClient.getScanStatus(
              lookup.active_scan.scan_id,
              abortCtrl.signal
            );
            setActiveStatus(existingStatus);
            setReport(null);
            setInsights(null);
            setStatusNotice("Attached to an identical scan already in progress.");
            await pollScanUntilDone(existingStatus, abortCtrl);
            return;
          }
          if (lookup && lookup.found && lookup.latest_scan) {
            setDuplicateNotice({
              submittedRawUrl: targetUrl,
              requestedBrowser: inspectBrowser,
              lookup,
            });
            setSubmitting(false);
            submitLockRef.current = false;
            return;
          }
        } catch {
          // Proceed normally if lookup endpoint is offline or mocked out in older tests
        }
      }

      setReport(null);
      setInsights(null);

      const initial = await apiClient.submitScan(targetUrl, inspectBrowser, {
        forceRescan,
        idempotencyKey: createIdempotencyKey(),
      });
      setActiveStatus(initial);
      if (previousScanId && initial.scan_id === previousScanId) {
        setStatusNotice("Joined an identical scan already in progress.");
      } else if (initial.is_rescan) {
        setStatusNotice("Running fresh rescan — previous session history remains preserved.");
      }

      await pollScanUntilDone(initial, abortCtrl);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === "request_aborted") {
        return;
      }
      setErrorBanner(
        err instanceof ApiClientError ? err.message : "Unexpected error while contacting backend."
      );
    } finally {
      setSubmitting(false);
      submitLockRef.current = false;
    }
  };

  const handleCancel = async () => {
    if (!activeStatus || activeStatus.is_terminal) return;
    setCancelling(true);
    try {
      const updated = await apiClient.cancelScan(activeStatus.scan_id);
      setActiveStatus(updated);
    } catch {
      // Next poll catches terminal status cleanly
    } finally {
      setCancelling(false);
    }
  };

  const handleReset = () => {
    pollAbortRef.current?.abort();
    submitLockRef.current = false;
    setUrlInput("");
    setActiveStatus(null);
    setReport(null);
    setInsights(null);
    setErrorBanner(null);
    setStatusNotice(null);
    setDuplicateNotice(null);
  };

  const isInFlight = Boolean(activeStatus && !activeStatus.is_terminal);
  const hasReport = Boolean(report && insights);
  const dupLatest: ScanHistoryItem | null = duplicateNotice?.lookup.latest_scan ?? null;
  const dupSameMode =
    duplicateNotice && dupLatest
      ? dupLatest.use_browser === duplicateNotice.requestedBrowser
      : true;

  return (
    <div>
      <ScanHero
        url={urlInput}
        useBrowser={useBrowser}
        isScanning={submitting || isInFlight}
        compact={isInFlight || hasReport || Boolean(duplicateNotice)}
        workerReadiness={health?.worker_readiness}
        backendError={errorBanner}
        statusNotice={statusNotice}
        onUrlChange={(next) => {
          setUrlInput(next);
          if (duplicateNotice) setDuplicateNotice(null);
        }}
        onToggleBrowser={setUseBrowser}
        onSubmitScan={(u, b) => void handleSubmitScan(u, b, { forceRescan: false })}
        onOpenSecurity={onOpenSecurity}
      />

      {duplicateNotice && dupLatest && (
        <Card
          className="pgx-no-print mx-auto mb-6 max-w-3xl border-[#BFDBFE] bg-[#F8FAFF]"
          aria-live="polite"
        >
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 text-sm font-extrabold text-[#071B50]">
                  <Clock className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
                  Previously scanned URL
                </span>
                <Badge tone="info">
                  {duplicateNotice.lookup.total_scans} session scan
                  {duplicateNotice.lookup.total_scans === 1 ? "" : "s"}
                </Badge>
                <Badge tone={dupLatest.verdict_tone}>{dupLatest.verdict_badge}</Badge>
                {dupLatest.is_stale && <Badge tone="caution">Older scan</Badge>}
              </div>

              <div className="rounded-lg border border-[#DCE1F5] bg-white px-2.5 py-1.5 font-mono text-xs text-[#0B3C9E] break-all">
                {duplicateNotice.lookup.canonical_sanitized_url}
              </div>

              <div className="text-xs text-[#2B3B5E]">
                Last scanned{" "}
                <strong>{formatRelativeAge(dupLatest.age_seconds, dupLatest.created_at)}</strong>{" "}
                ({formatUtcTimestamp(dupLatest.created_at)}) ·{" "}
                <strong>{dupLatest.verdict_title}</strong>
                {dupLatest.ml_probability_pct !== null
                  ? ` (${dupLatest.ml_probability_pct.toFixed(1)}% ML)`
                  : ""}{" "}
                · Mode: <strong>{dupLatest.use_browser ? "Deep Inspection" : "Standard"}</strong> ·
                Status: <strong>{dupLatest.status}</strong> · ID:{" "}
                <code className="font-mono">{dupLatest.scan_id.slice(0, 8)}</code>
              </div>

              {!dupSameMode && (
                <div className="flex items-start gap-1.5 rounded-lg border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-1.5 text-xs text-[#92400E]">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    Analysis mode differs: the previous scan ran{" "}
                    <strong>
                      {dupLatest.use_browser ? "Deep Inspection" : "Standard Analysis"}
                    </strong>
                    , whereas you selected{" "}
                    <strong>
                      {duplicateNotice.requestedBrowser
                        ? "Deep Inspection"
                        : "Standard Analysis"}
                    </strong>
                    .
                  </span>
                </div>
              )}

              <p className="text-[11px] text-[#51607E]">
                A previous scan reflects that moment in time and never proves a website is currently
                safe or unchanged.
              </p>
            </div>

            <div className="flex shrink-0 flex-wrap gap-2 sm:flex-col">
              {(dupLatest.status === "COMPLETED" || dupLatest.status === "PARTIAL") && (
                <Button
                  type="button"
                  size="sm"
                  icon={<ExternalLink className="h-3.5 w-3.5" />}
                  onClick={() => void openExistingScanReport(dupLatest.scan_id)}
                >
                  View Previous Report
                </Button>
              )}
              <Button
                type="button"
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() =>
                  void handleSubmitScan(
                    duplicateNotice.submittedRawUrl,
                    duplicateNotice.requestedBrowser,
                    { forceRescan: true }
                  )
                }
              >
                {dupSameMode ? "Scan Again" : "Run Selected Mode"}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setDuplicateNotice(null)}
              >
                Dismiss
              </Button>
            </div>
          </div>
        </Card>
      )}

      {isInFlight && activeStatus && (
        <ScanProgress status={activeStatus} onCancel={handleCancel} cancelling={cancelling} />
      )}

      {!isInFlight && activeStatus && (activeStatus.status === "FAILED" || activeStatus.status === "CANCELLED") && !hasReport && (
        <Card className="pgx-no-print mx-auto max-w-3xl border-[#FECACA] bg-[#FEF2F2]">
          <h2 className="text-base font-bold text-[#991B1B]">
            {activeStatus.status === "CANCELLED" ? "Scan Cancelled Before Completion" : "Scan Could Not Complete"}
          </h2>
          <p className="mt-1 text-sm text-[#991B1B]">
            {activeStatus.error?.message ||
              (activeStatus.status === "CANCELLED"
                ? "The scan was stopped before generating a security report."
                : "Analysis encountered an unexpected error.")}
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            {urlInput.trim() && (
              <Button
                type="button"
                size="sm"
                onClick={() => void handleSubmitScan(urlInput.trim(), useBrowser, { forceRescan: true })}
              >
                Retry Scan
              </Button>
            )}
            <Button type="button" variant="secondary" size="sm" onClick={handleReset}>
              Try another URL
            </Button>
          </div>
        </Card>
      )}

      {hasReport && report && insights && (
        <>
          <div className="pgx-no-print space-y-5">
            <VerdictBanner report={report} />
            <InspectionCoverageCard report={report} />

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <div className="space-y-5 lg:col-span-7">
                <SitePreviewCard preview={report.preview} />
                <DomainSummaryCard report={report} />
                <FootprintCard
                  footprint={report.footprint}
                  features={insights.feature_measurements}
                />
              </div>

              <div className="space-y-5 lg:col-span-5">
                <ActionsAndFeedback
                  key={report.scan_id}
                  report={report}
                  workerReady={Boolean(health?.worker_readiness?.ready)}
                  onResetScan={handleReset}
                  onRescan={(nextUrl, nextBrowser) => {
                    setUrlInput(nextUrl);
                    setUseBrowser(nextBrowser);
                    void handleSubmitScan(nextUrl, nextBrowser, { forceRescan: true });
                  }}
                />
                <NarrativeCard report={report} />
              </div>
            </div>

            <AdvancedInsightsPanel insights={insights} />
          </div>

          <PrintableReport report={report} insights={insights} />
        </>
      )}
    </div>
  );
}
