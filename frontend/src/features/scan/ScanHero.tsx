import { useState, type FormEvent } from "react";
import {
  AlertCircle,
  ClipboardPaste,
  FileSearch,
  Lock,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import type { WorkerReadiness } from "../../types/api";
import { previewNormalizedUrl, validateUrlInput } from "../../utils/format";
import { HeroShieldEmblem } from "../../components/BrandHeader";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";

interface ScanHeroProps {
  url: string;
  useBrowser: boolean;
  isScanning: boolean;
  compact?: boolean;
  workerReadiness?: WorkerReadiness | null;
  backendError?: string | null;
  statusNotice?: string | null;
  onUrlChange: (value: string) => void;
  onToggleBrowser: (checked: boolean) => void;
  onSubmitScan: (url: string, useBrowser: boolean) => void;
  onOpenSecurity?: () => void;
}

const SAMPLE_PRESETS = [
  { label: "Legitimate portal", url: "https://www.google.com" },
  {
    label: "Suspicious pattern",
    url: "https://secure-login.account-verify.example/auth/session",
  },
  { label: "Literal IP target", url: "http://198.51.100.42:8080/signin/update" },
];

const HOW_IT_WORKS_STEPS = [
  {
    step: "1",
    title: "Submit a URL",
    body: "Paste a suspicious domain or full link. Credentials and query tokens are stripped before storage.",
  },
  {
    step: "2",
    title: "Analyze",
    body: "PhishGuard AI inspects 19 structural patterns locally; Obscura can optionally render the page in isolation.",
  },
  {
    step: "3",
    title: "Review findings",
    body: "Inspect evidence separation, coverage boundaries, plain-language indicators, and recommended precautions.",
  },
];

export function ScanHero({
  url,
  useBrowser,
  isScanning,
  compact = false,
  workerReadiness,
  backendError,
  statusNotice,
  onUrlChange,
  onToggleBrowser,
  onSubmitScan,
  onOpenSecurity,
}: ScanHeroProps) {
  const [validationError, setValidationError] = useState<string | null>(null);
  const [pasteNotice, setPasteNotice] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    const check = validateUrlInput(url);
    if (!check.valid) {
      setValidationError(check.error ?? "Invalid URL");
      return;
    }
    setValidationError(null);
    setPasteNotice(null);
    onSubmitScan(url.trim(), useBrowser);
  };

  const handlePaste = async () => {
    setPasteNotice(null);
    try {
      if (!navigator.clipboard?.readText) {
        setPasteNotice("Clipboard paste unavailable in this browser; press Ctrl+V directly.");
        return;
      }
      const clipText = await navigator.clipboard.readText();
      if (clipText.trim()) {
        onUrlChange(clipText.trim());
        setValidationError(null);
      } else {
        setPasteNotice("Clipboard is empty.");
      }
    } catch {
      setPasteNotice("Clipboard permission denied; press Ctrl+V directly inside the input box.");
    }
  };

  const activeError = validationError || backendError || null;
  const formatHint = previewNormalizedUrl(url);
  const obscuraReady = Boolean(workerReadiness?.ready);

  return (
    <section
      aria-label="URL Scanner"
      className={compact ? "pgx-no-print mb-6" : "pgx-no-print mx-auto max-w-3xl py-2 sm:py-4"}
    >
      {!compact && (
        <div className="mb-6 text-center">
          <HeroShieldEmblem />
          <h1 className="mt-4 text-3xl font-extrabold tracking-tight text-[#071B50] sm:text-[2.65rem] sm:leading-[1.12]">
            Check suspicious links before you trust them.
          </h1>
          <p className="mx-auto mt-3 max-w-2xl text-sm leading-relaxed text-[#51607E] sm:text-base">
            Analyze URLs using machine-learning-based lexical screening and optional isolated browser inspection to help spot potential phishing indicators.
          </p>
        </div>
      )}

      <Card className="border-[1.5px] border-[#D4D7EE] p-4 sm:p-6 shadow-[0_14px_34px_rgba(7,27,80,0.06)]">
        <form onSubmit={handleSubmit} noValidate>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search
                className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]"
                aria-hidden="true"
              />
              <label htmlFor="pgx-url-input" className="sr-only">
                Target URL
              </label>
              <input
                id="pgx-url-input"
                type="url"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                value={url}
                disabled={isScanning}
                onChange={(e) => {
                  onUrlChange(e.target.value);
                  if (validationError) setValidationError(null);
                  if (pasteNotice) setPasteNotice(null);
                }}
                placeholder="Paste a URL or domain, e.g. https://example.com/login"
                aria-invalid={Boolean(activeError)}
                aria-describedby="pgx-url-format-hint"
                className="h-12 w-full rounded-full border border-[#DCE1F5] bg-[#F7F8FE] pl-11 pr-24 text-sm text-[#071B50] placeholder:text-[#64748B] focus:border-[#1760E8] focus:bg-white focus:outline-none sm:text-base"
              />
              <div className="absolute right-2.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
                {url.length > 0 && !isScanning && (
                  <button
                    type="button"
                    onClick={() => {
                      onUrlChange("");
                      setValidationError(null);
                    }}
                    aria-label="Clear URL input"
                    className="inline-flex h-7 w-7 items-center justify-center rounded-full text-[#64748B] hover:bg-[#E8E7F2] hover:text-[#071B50] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
                {!isScanning && (
                  <button
                    type="button"
                    onClick={handlePaste}
                    aria-label="Paste URL from clipboard"
                    className="inline-flex items-center gap-1 rounded-full border border-[#D4D7EE] bg-white px-2.5 py-1 text-[11px] font-semibold text-[#51607E] hover:border-[#1760E8] hover:text-[#1760E8] cursor-pointer"
                  >
                    <ClipboardPaste className="h-3 w-3" aria-hidden="true" />
                    <span>Paste</span>
                  </button>
                )}
              </div>
            </div>

            <Button
              type="submit"
              size="lg"
              loading={isScanning}
              className="w-full sm:w-auto sm:min-w-[144px]"
            >
              {isScanning ? "Scanning…" : "Scan URL"}
            </Button>
          </div>

          <div
            id="pgx-url-format-hint"
            className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1 text-xs text-[#51607E]"
          >
            <span>
              {formatHint.normalizedPreview ? (
                formatHint.schemeAdded ? (
                  <>
                    Will normalize to{" "}
                    <code className="rounded bg-[#F1F2FA] px-1.5 py-0.5 font-mono text-[11px] text-[#071B50]">
                      {formatHint.normalizedPreview}
                    </code>
                  </>
                ) : formatHint.hasQuery ? (
                  "Query string parameters are scored statically and redacted in stored logs/exports."
                ) : (
                  "Press Enter or click Scan URL to inspect safely without opening the site."
                )
              ) : (
                "Accepts http:// and https:// URLs or bare hostnames."
              )}
            </span>
          </div>

          {/* Analysis Mode Selector (only modes genuinely supported by backend) */}
          <div className="mt-4 grid grid-cols-1 gap-2.5 border-t border-[#F1F2FA] pt-4 sm:grid-cols-2">
            <button
              type="button"
              disabled={isScanning}
              aria-pressed={!useBrowser}
              onClick={() => onToggleBrowser(false)}
              className={`rounded-xl border p-3 text-left transition-colors cursor-pointer disabled:opacity-60 ${
                !useBrowser
                  ? "border-[#1760E8] bg-[#F4F8FF]"
                  : "border-[#E8E7F2] bg-[#F8F9FE] hover:border-[#C7D2FE]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-sm font-bold text-[#071B50]">
                  <FileSearch className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
                  <span>Standard Analysis</span>
                </span>
                <Badge tone={!useBrowser ? "info" : "neutral"}>ML Only</Badge>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-[#51607E]">
                Fast local screening using 19 URL lexical features and the calibrated classifier without contacting the target website.
              </p>
            </button>

            <div
              className={`rounded-xl border p-3 text-left transition-colors ${
                useBrowser
                  ? "border-[#1760E8] bg-[#F4F8FF]"
                  : "border-[#E8E7F2] bg-[#F8F9FE] hover:border-[#C7D2FE]"
              }`}
            >
              <label className="flex cursor-pointer items-start justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-bold text-[#071B50]">
                  <input
                    type="checkbox"
                    checked={useBrowser}
                    disabled={isScanning}
                    onChange={(e) => onToggleBrowser(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-[#CBD5E1] text-[#1760E8] focus:ring-[#1760E8]"
                  />
                  <span className="inline-flex items-center gap-1.5">
                    <Shield className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
                    <span>Enable Deep Browser Inspection (Obscura Sandbox)</span>
                  </span>
                </span>
                {workerReadiness && (
                  <Badge tone={obscuraReady ? "positive" : "caution"} className="shrink-0">
                    {obscuraReady ? "Ready" : "Unavailable"}
                  </Badge>
                )}
              </label>
              <p className="mt-1 pl-6 text-xs leading-relaxed text-[#51607E]">
                Adds isolated top-level DOM inspection inside a non-root container when Docker Obscura is available.{" "}
                {workerReadiness && !obscuraReady && onOpenSecurity && (
                  <button
                    type="button"
                    onClick={onOpenSecurity}
                    className="font-semibold text-[#1760E8] underline-offset-2 hover:underline cursor-pointer"
                  >
                    See Security Center status
                  </button>
                )}
              </p>
            </div>
          </div>

          {pasteNotice && (
            <div className="mt-3 rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] px-3.5 py-2 text-xs text-[#51607E]">
              {pasteNotice}
            </div>
          )}

          {statusNotice && !activeError && (
            <div
              role="status"
              className="mt-3 rounded-xl border border-[#BFDBFE] bg-[#EFF6FF] px-3.5 py-2 text-xs text-[#1E40AF]"
            >
              {statusNotice}
            </div>
          )}

          {activeError && (
            <div
              role="alert"
              className="mt-3 flex items-start gap-2 rounded-xl border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 text-sm text-[#991B1B]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{activeError}</span>
            </div>
          )}
        </form>
      </Card>

      {!compact && (
        <>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
            <span className="inline-flex items-center gap-1 text-xs font-medium text-[#51607E]">
              <Sparkles className="h-3.5 w-3.5 text-[#1760E8]" aria-hidden="true" />
              Try sample:
            </span>
            {SAMPLE_PRESETS.map((sample) => (
              <Button
                key={sample.label}
                type="button"
                variant="secondary"
                size="sm"
                disabled={isScanning}
                onClick={() => {
                  onUrlChange(sample.url);
                  setValidationError(null);
                  setPasteNotice(null);
                }}
              >
                {sample.label}
              </Button>
            ))}
          </div>

          <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3">
            {HOW_IT_WORKS_STEPS.map((item) => (
              <Card key={item.step} padded={false} className="p-4">
                <div className="inline-flex h-6 w-6 items-center justify-center rounded-full bg-[#DCE9FF] text-xs font-extrabold text-[#0B3C9E]">
                  {item.step}
                </div>
                <h2 className="mt-2 text-sm font-bold text-[#071B50]">{item.title}</h2>
                <p className="mt-1 text-xs leading-relaxed text-[#51607E]">{item.body}</p>
              </Card>
            ))}
          </div>

          <div className="mt-5 space-y-2 rounded-2xl border border-[#E8E7F2] bg-white/80 px-4 py-3.5 text-xs leading-relaxed text-[#51607E]">
            <p className="flex items-start gap-2">
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#1760E8]" aria-hidden="true" />
              <span>
                <strong>Privacy &amp; Safety Model:</strong> Standard Analysis never contacts the submitted URL. When Deep Inspection is enabled, Obscura blocks private/internal IPs and strips query secrets from stored reports. Never open suspicious links directly in your primary browser.
              </span>
            </p>
            <p className="flex items-start gap-2 text-[#92400E]">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                A scan result is an assessment based on the available analysis. Websites may change, and a result is not a guarantee of safety.
              </span>
            </p>
          </div>
        </>
      )}
    </section>
  );
}
