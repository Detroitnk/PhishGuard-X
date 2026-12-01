import type {
  FeedbackLifecycleResponse,
  FeedbackSummary,
  HealthResponse,
  IssueCategory,
  ModelMetadataResponse,
  ScanHistoryResponse,
  ScanInsightsResponse,
  ScanReportResponse,
  ScanStatusResponse,
  UrlLookupResponse,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") || "";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 15000
): Promise<T> {
  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);
  const externalSignal = init.signal;
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener("abort", () => controller.abort(), { once: true });
  }

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...init,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...(init.headers || {}),
      },
    });

    const text = await response.text();
    let parsed: unknown = {};
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new ApiClientError(response.status, "invalid_response", "Backend returned unreadable JSON.");
      }
    }

    if (!response.ok) {
      const errObj =
        typeof parsed === "object" && parsed !== null && "error" in parsed
          ? (parsed as { error?: { code?: string; message?: string } }).error
          : undefined;
      throw new ApiClientError(
        response.status,
        errObj?.code || "request_failed",
        errObj?.message || `Request failed with HTTP ${response.status}.`
      );
    }

    return parsed as T;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError(0, "request_aborted", "Request timed out or was cancelled.");
    }
    throw new ApiClientError(0, "network_error", "Could not reach PhishGuard X API backend.");
  } finally {
    clearTimeout(timeoutHandle);
  }
}

export const apiClient = {
  getHealth: () => requestJson<HealthResponse>("/api/health"),

  getModelMetadata: () => requestJson<ModelMetadataResponse>("/api/model"),

  submitScan: (
    url: string,
    useBrowser: boolean,
    options?: { forceRescan?: boolean; idempotencyKey?: string }
  ) =>
    requestJson<ScanStatusResponse>("/api/scan", {
      method: "POST",
      body: JSON.stringify({
        url,
        use_browser: useBrowser,
        ...(options?.forceRescan ? { force_rescan: true } : {}),
        ...(options?.idempotencyKey ? { idempotency_key: options.idempotencyKey } : {}),
      }),
    }),

  lookupUrl: (url: string, useBrowser?: boolean) => {
    const query = new URLSearchParams({ url });
    if (typeof useBrowser === "boolean") {
      query.set("use_browser", String(useBrowser));
    }
    return requestJson<UrlLookupResponse>(`/api/scans/lookup?${query.toString()}`);
  },

  getScanStatus: (scanId: string, signal?: AbortSignal) =>
    requestJson<ScanStatusResponse>(`/api/scan/${encodeURIComponent(scanId)}`, { signal }),

  cancelScan: (scanId: string) =>
    requestJson<ScanStatusResponse>(`/api/scan/${encodeURIComponent(scanId)}/cancel`, {
      method: "POST",
    }),

  getScanReport: (scanId: string) =>
    requestJson<ScanReportResponse>(`/api/scan/${encodeURIComponent(scanId)}/report`),

  getScanInsights: (scanId: string) =>
    requestJson<ScanInsightsResponse>(`/api/scan/${encodeURIComponent(scanId)}/insights`),

  listScans: (params?: {
    q?: string;
    status?: string;
    tone?: string;
    mode?: string;
    sort?: string;
    grouped?: boolean;
  }) => {
    const query = new URLSearchParams();
    if (params?.q) query.set("q", params.q);
    if (params?.status) query.set("status", params.status);
    if (params?.tone) query.set("tone", params.tone);
    if (params?.mode) query.set("mode", params.mode);
    if (params?.sort) query.set("sort", params.sort);
    if (params?.grouped) query.set("grouped", "true");
    const suffix = query.toString() ? `?${query.toString()}` : "";
    return requestJson<ScanHistoryResponse>(`/api/scans${suffix}`);
  },

  deleteScan: (scanId: string) =>
    requestJson<{ deleted: boolean; scan_id: string }>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    }),

  clearHistory: () =>
    requestJson<{ cleared: number }>("/api/scans", { method: "DELETE" }),

  getFeedbackLifecycle: () =>
    requestJson<FeedbackLifecycleResponse>("/api/feedback/summary"),

  submitFeedback: (payload: {
    url: string;
    user_response: "legitimate" | "suspicious" | "unsure" | IssueCategory;
    issue_category?: IssueCategory;
    scan_id?: string;
    scan_label: string;
    scan_score: number;
    risk_band: string;
    model_version: string;
    scan_mode?: string;
    browser_status?: string;
    scan_timestamp?: string;
    notes: string;
  }) =>
    requestJson<{
      ok: boolean;
      message: string;
      validation_status?: string;
      summary: FeedbackSummary;
    }>("/api/feedback", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
