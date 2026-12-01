import { useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  ExternalLink,
  Layers,
  RefreshCw,
  Search,
  Trash2,
} from "lucide-react";
import { apiClient, ApiClientError } from "../../services/apiClient";
import type { ScanHistoryGroup, ScanHistoryItem } from "../../types/api";
import { formatRelativeAge, formatUtcTimestamp } from "../../utils/format";
import { EmptyState } from "../../components/BrandHeader";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";

interface HistoryPageProps {
  onOpenReport: (scanId: string) => void;
  onRescanUrl?: (url: string, useBrowser: boolean) => void;
  onHistoryMutated: () => void;
}

function buildFallbackGroups(items: ScanHistoryItem[]): ScanHistoryGroup[] {
  const buckets = new Map<string, ScanHistoryItem[]>();
  for (const item of items) {
    const key = item.url_fingerprint || item.canonical_url || item.url || item.scan_id;
    const list = buckets.get(key) || [];
    list.push(item);
    buckets.set(key, list);
  }
  const groups: ScanHistoryGroup[] = [];
  for (const [key, list] of buckets.entries()) {
    const latest = list[0];
    const modesUsed: string[] = [];
    for (const entry of list) {
      const m = entry.use_browser ? "Deep Inspection" : "Standard";
      if (!modesUsed.includes(m)) modesUsed.push(m);
    }
    groups.push({
      url_fingerprint: key,
      url: latest.url,
      canonical_url: latest.canonical_url || latest.url,
      registrable_domain: latest.registrable_domain,
      scan_count: list.length,
      latest_scan: latest,
      previous_scans: list.slice(1),
      modes_used: modesUsed,
      has_active_scan: list.some(
        (it) =>
          it.status !== "COMPLETED" &&
          it.status !== "PARTIAL" &&
          it.status !== "FAILED" &&
          it.status !== "CANCELLED"
      ),
    });
  }
  return groups;
}

export function HistoryPage({ onOpenReport, onRescanUrl, onHistoryMutated }: HistoryPageProps) {
  const [items, setItems] = useState<ScanHistoryItem[]>([]);
  const [serverGroups, setServerGroups] = useState<ScanHistoryGroup[] | null>(null);
  const [storageMode, setStorageMode] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [toneFilter, setToneFilter] = useState("all");
  const [modeFilter, setModeFilter] = useState("all");
  const [dateWindow, setDateWindow] = useState("all");
  const [sortBy, setSortBy] = useState("newest");
  const [groupByUrl, setGroupByUrl] = useState(true);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  const loadHistory = async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiClient.listScans({
        q: q.trim() || undefined,
        status: statusFilter,
        tone: toneFilter,
        mode: modeFilter,
        sort: sortBy,
        grouped: true,
      });
      setItems(resp.items);
      setServerGroups(resp.groups ?? null);
      setStorageMode(resp.storage_mode ?? null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not load scan history.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory();
  }, [statusFilter, toneFilter, modeFilter, sortBy]);

  const handleDelete = async (scanId: string) => {
    try {
      await apiClient.deleteScan(scanId);
      setItems((prev) => prev.filter((it) => it.scan_id !== scanId));
      setServerGroups(null);
      onHistoryMutated();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not delete entry.");
    }
  };

  const handleClearAll = async () => {
    try {
      await apiClient.clearHistory();
      setItems([]);
      setServerGroups([]);
      onHistoryMutated();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not clear scan history.");
    }
  };

  const filteredItems = useMemo(
    () =>
      items.filter((item) => {
        if (dateWindow === "all") return true;
        const createdMs = Date.parse(item.created_at);
        if (Number.isNaN(createdMs)) return true;
        const ageMs = Date.now() - createdMs;
        if (dateWindow === "1h") return ageMs <= 3600_000;
        if (dateWindow === "24h") return ageMs <= 86400_000;
        return true;
      }),
    [items, dateWindow]
  );

  const groupedEntries = useMemo(() => {
    if (dateWindow === "all" && serverGroups !== null) {
      return serverGroups;
    }
    return buildFallbackGroups(filteredItems);
  }, [dateWindow, serverGroups, filteredItems]);

  const toggleExpanded = (key: string) => {
    setExpandedGroups((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleExportHistory = () => {
    const payload = JSON.stringify(
      {
        exported_at: new Date().toISOString(),
        storage_mode: storageMode ?? "sqlite",
        note: "Redacted scan history log (query tokens and user credentials stripped).",
        count: filteredItems.length,
        grouped_count: groupedEntries.length,
        items: filteredItems,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "phishguard-x-scan-history.json";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  const renderScanRow = (
    item: ScanHistoryItem,
    labelTag?: string
  ) => {
    const canOpenReport = item.status === "COMPLETED" || item.status === "PARTIAL";
    const isInProgress =
      item.status !== "COMPLETED" &&
      item.status !== "PARTIAL" &&
      item.status !== "FAILED" &&
      item.status !== "CANCELLED";
    return (
      <div
        key={item.scan_id}
        className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center"
      >
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            {labelTag && <Badge tone="info">{labelTag}</Badge>}
            {isInProgress && <Badge tone="caution">Scan in progress</Badge>}
            {item.is_rescan && !labelTag && <Badge tone="neutral">Rescan</Badge>}
            <code className="break-all font-mono text-xs font-semibold text-[#0B3C9E]">
              {item.url}
            </code>
            <Badge tone={item.verdict_tone}>{item.verdict_badge}</Badge>
            <Badge
              tone={
                item.partial
                  ? "caution"
                  : item.status === "FAILED"
                  ? "danger"
                  : "neutral"
              }
            >
              {item.status}
            </Badge>
          </div>
          <div className="text-xs text-[#51607E]">
            Domain: <strong>{item.registrable_domain || "—"}</strong> · ML Score:{" "}
            <strong>
              {item.ml_probability_pct !== null
                ? `${item.ml_probability_pct.toFixed(1)}%`
                : "—"}
            </strong>{" "}
            · Mode: <strong>{item.use_browser ? "Deep Inspection" : "Standard"}</strong> (
            {item.browser_status}) · {formatRelativeAge(item.age_seconds, item.created_at)} (
            {formatUtcTimestamp(item.created_at)}) · ID:{" "}
            <code className="font-mono">{item.scan_id.slice(0, 8)}</code>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {canOpenReport && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={<ExternalLink className="h-3.5 w-3.5" />}
              onClick={() => onOpenReport(item.scan_id)}
            >
              Open Report
            </Button>
          )}
          {onRescanUrl && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => onRescanUrl(item.url, item.use_browser)}
            >
              Rescan
            </Button>
          )}
          <button
            type="button"
            aria-label={`Delete scan ${item.scan_id}`}
            onClick={() => handleDelete(item.scan_id)}
            className="rounded-full p-2 text-[#64748B] hover:bg-[#FEF2F2] hover:text-[#991B1B] cursor-pointer"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-[#071B50]">Scan History</h1>
          <p className="text-sm text-[#51607E]">
            {storageMode === "memory" || storageMode === "memory_fallback"
              ? "In-memory redacted scan log"
              : "Persistent SQLite redacted scan log"}{" "}
            grouping repeated canonical URLs cleanly across sessions while preserving every scan ID and timestamp.
          </p>
        </div>
        {filteredItems.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant={groupByUrl ? "primary" : "secondary"}
              size="sm"
              icon={<Layers className="h-3.5 w-3.5" />}
              onClick={() => setGroupByUrl((v) => !v)}
            >
              {groupByUrl ? "Grouped by URL" : "Flat Timeline"}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={<Download className="h-3.5 w-3.5" />}
              onClick={handleExportHistory}
            >
              Export History JSON
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              icon={<Trash2 className="h-3.5 w-3.5" />}
              onClick={handleClearAll}
            >
              Clear scan history
            </Button>
          </div>
        )}
      </div>

      <Card>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <form
            className="relative lg:col-span-2"
            onSubmit={(e) => {
              e.preventDefault();
              void loadHistory();
            }}
          >
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]"
              aria-hidden="true"
            />
            <input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search sanitized URL, domain, or verdict…"
              aria-label="Search scan history"
              className="h-10 w-full rounded-full border border-[#DCE1F5] bg-[#F7F8FE] pl-10 pr-4 text-sm text-[#071B50] focus:border-[#1760E8] focus:bg-white focus:outline-none"
            />
          </form>

          <select
            aria-label="Filter by scan mode"
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value)}
            className="h-10 rounded-full border border-[#D4D7EE] bg-white px-3.5 text-xs font-semibold text-[#071B50]"
          >
            <option value="all">All Modes</option>
            <option value="standard">Standard Analysis</option>
            <option value="deep">Deep Inspection</option>
          </select>

          <select
            aria-label="Filter by scan status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-10 rounded-full border border-[#D4D7EE] bg-white px-3.5 text-xs font-semibold text-[#071B50]"
          >
            <option value="ALL">All Statuses</option>
            <option value="COMPLETED">Completed</option>
            <option value="PARTIAL">Partial</option>
            <option value="FAILED">Failed</option>
            <option value="CANCELLED">Cancelled</option>
          </select>

          <select
            aria-label="Filter by date range"
            value={dateWindow}
            onChange={(e) => setDateWindow(e.target.value)}
            className="h-10 rounded-full border border-[#D4D7EE] bg-white px-3.5 text-xs font-semibold text-[#071B50]"
          >
            <option value="all">All session times</option>
            <option value="1h">Last 1 hour</option>
            <option value="24h">Last 24 hours</option>
          </select>

          <select
            aria-label="Sort scan history"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="h-10 rounded-full border border-[#D4D7EE] bg-white px-3.5 text-xs font-semibold text-[#071B50]"
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="risk_desc">Highest ML risk</option>
            <option value="risk_asc">Lowest ML risk</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5">
          {[
            { id: "all", label: "All verdicts" },
            { id: "elevated", label: "Elevated risk" },
            { id: "review", label: "Review recommended" },
            { id: "low_signal", label: "Low observed risk" },
            { id: "incomplete", label: "Partial / Incomplete" },
          ].map((chip) => (
            <button
              key={chip.id}
              type="button"
              onClick={() => setToneFilter(chip.id)}
              className={
                toneFilter === chip.id
                  ? "rounded-full bg-[#DCE9FF] px-3 py-1 text-xs font-semibold text-[#0B3C9E] cursor-pointer"
                  : "rounded-full bg-[#F8F8FF] px-3 py-1 text-xs font-medium text-[#51607E] hover:text-[#071B50] cursor-pointer"
              }
            >
              {chip.label}
            </button>
          ))}
        </div>
      </Card>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-sm text-[#991B1B]"
        >
          {error}
        </div>
      )}

      {loading ? (
        <Card>
          <p className="text-sm text-[#51607E]">Loading session history…</p>
        </Card>
      ) : filteredItems.length === 0 ? (
        <EmptyState
          icon={<Clock className="h-7 w-7" />}
          title="No matching scans in this session"
          description="Submit a URL on the Scanner tab to inspect results, or adjust filters to show earlier scans from this session."
        />
      ) : groupByUrl ? (
        <div className="space-y-3">
          {groupedEntries.map((group) => {
            const expanded = Boolean(expandedGroups[group.url_fingerprint]);
            const prevCount = group.previous_scans.length;
            return (
              <Card key={group.url_fingerprint} padded={false} className="p-4">
                {renderScanRow(
                  group.latest_scan,
                  group.scan_count > 1 ? "Latest result" : "New scan"
                )}

                {prevCount > 0 && (
                  <div className="mt-3 border-t border-[#E8E7F2] pt-2.5">
                    <button
                      type="button"
                      onClick={() => toggleExpanded(group.url_fingerprint)}
                      aria-expanded={expanded}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1760E8] hover:underline cursor-pointer"
                    >
                      {expanded ? (
                        <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      <span>
                        Previously scanned ({prevCount} earlier run{prevCount === 1 ? "" : "s"} ·
                        Modes: {group.modes_used.join(", ")})
                      </span>
                    </button>

                    {expanded && (
                      <div className="mt-2.5 space-y-2.5 border-l-2 border-[#DCE1F5] pl-3">
                        {group.previous_scans.map((prev, idx) =>
                          renderScanRow(prev, idx === 0 ? "Previous scan" : "Earlier scan")
                        )}
                      </div>
                    )}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      ) : (
        <div className="space-y-3">
          {filteredItems.map((item) => (
            <Card key={item.scan_id} padded={false} className="p-4">
              {renderScanRow(item)}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
