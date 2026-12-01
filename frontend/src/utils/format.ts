import type { VerdictTone } from "../types/api";

export interface ClientUrlCheckResult {
  valid: boolean;
  error?: string;
}

const URL_LENGTH_LIMIT = 2048;

export function validateUrlInput(raw: string): ClientUrlCheckResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: "Enter a website URL or domain to inspect." };
  }
  if (trimmed.length > URL_LENGTH_LIMIT) {
    return {
      valid: false,
      error: `URL length (${trimmed.length}) exceeds maximum allowed length (${URL_LENGTH_LIMIT}).`,
    };
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (/\s/.test(trimmed[i]) || code < 32 || code === 127) {
      return { valid: false, error: "Enter a URL without spaces or control characters." };
    }
  }
  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  if (hasExplicitScheme && !/^https?:\/\//i.test(trimmed)) {
    return { valid: false, error: "Only http:// and https:// URLs are supported." };
  }
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, error: "Only http:// and https:// URLs are supported." };
    }
    if (!parsed.hostname || (!parsed.hostname.includes(".") && parsed.hostname !== "localhost")) {
      return { valid: false, error: "Enter a valid-looking hostname, such as example.com." };
    }
    return { valid: true };
  } catch {
    return { valid: false, error: "Enter a valid URL without spaces or malformed host syntax." };
  }
}

export function previewNormalizedUrl(raw: string): {
  schemeAdded: boolean;
  hasQuery: boolean;
  normalizedPreview: string | null;
} {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return { schemeAdded: false, hasQuery: false, normalizedPreview: null };
  }
  const schemeAdded = !/^https?:\/\//i.test(trimmed) && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const candidate = schemeAdded ? `https://${trimmed}` : trimmed;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { schemeAdded: false, hasQuery: false, normalizedPreview: null };
    }
    return {
      schemeAdded,
      hasQuery: Boolean(parsed.search),
      normalizedPreview: parsed.origin + parsed.pathname,
    };
  } catch {
    return { schemeAdded: false, hasQuery: false, normalizedPreview: null };
  }
}

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function formatRelativeAge(
  ageSeconds: number | null | undefined,
  isoFallback?: string | null
): string {
  let seconds = typeof ageSeconds === "number" && Number.isFinite(ageSeconds) ? ageSeconds : null;
  if (seconds === null && isoFallback) {
    const parsed = Date.parse(isoFallback);
    if (!Number.isNaN(parsed)) {
      seconds = Math.max(0, Math.round((Date.now() - parsed) / 1000));
    }
  }
  if (seconds === null) return "Earlier in session";
  if (seconds < 45) return "Just now";
  const mins = Math.round(seconds / 60);
  if (mins < 60) return `${mins} minute${mins === 1 ? "" : "s"} ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs} hour${hrs === 1 ? "" : "s"} ago`;
  return `${Math.round(hrs / 24)} day(s) ago`;
}

export function createIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `pgx-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

export function mapToneBadgeClasses(tone: VerdictTone | string): string {
  switch (tone) {
    case "low_signal":
    case "positive":
      return "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]";
    case "review":
    case "caution":
      return "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]";
    case "elevated":
    case "danger":
      return "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]";
    case "info":
      return "bg-[#EFF6FF] text-[#1E40AF] border-[#BFDBFE]";
    default:
      return "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]";
  }
}
