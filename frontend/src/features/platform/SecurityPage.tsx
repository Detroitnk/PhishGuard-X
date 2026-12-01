import { ArrowRight } from "lucide-react";
import type { HealthResponse } from "../../types/api";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";

const PIPELINE_STEPS = [
  { title: "React UI", sub: "Escaped text & PDF print" },
  { title: "Starlette API", sub: "Loopback & schema checks" },
  { title: "Scan Orchestrator", sub: "Bounded async lifecycle" },
  { title: "PhishGuard AI", sub: "19-feature calibrated ML" },
  { title: "Optional Obscura", sub: "Non-root Docker sandbox" },
  { title: "Report & Evidence", sub: "Verified partial/complete" },
];

export function SecurityPage({ health }: { health: HealthResponse | null }) {
  const wr = health?.worker_readiness;
  const apiReady = health?.status === "ok";
  const integrityReady = Boolean(health?.integrity_verified);
  const obscuraReady = Boolean(wr?.ready);

  const obscuraStateLabel = !health
    ? "Unavailable"
    : obscuraReady
    ? "Available"
    : wr?.status === "docker_missing" || wr?.status === "image_missing"
    ? "Not configured"
    : "Unavailable";

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-extrabold text-[#071B50]">
          Security Center &amp; Obscura Sandbox Diagnostics
        </h1>
        <p className="mt-1 text-sm text-[#51607E]">
          Live operational readiness, SSRF/isolation boundaries, cryptographic artifact verification, and architectural flow.
        </p>
      </div>

      {/* A. Operational State Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#51607E]">API Service</span>
            <Badge tone={apiReady ? "positive" : "danger"}>
              {apiReady ? "Available" : health ? "Partial" : "Unavailable"}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-[#2B3B5E]">
            Loopback Starlette ASGI service with strict JSON schema validation and per-IP rate limiting.
          </p>
        </Card>

        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#51607E]">Artifact Integrity</span>
            <Badge tone={integrityReady ? "positive" : "danger"}>
              {integrityReady ? "Verified" : "Failed"}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-[#2B3B5E]">
            SHA-256 checksums for model, metadata, and calibrator validated against manifest before deserialization.
          </p>
        </Card>

        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#51607E]">Obscura Browser Worker</span>
            <Badge tone={obscuraReady ? "positive" : "caution"}>{obscuraStateLabel}</Badge>
          </div>
          <p className="mt-2 text-xs text-[#2B3B5E]">
            Status: <strong>{wr ? wr.summary : "Backend unreachable"}</strong>. Static ML continues uninterrupted if offline.
          </p>
        </Card>

        <Card padded={false} className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#51607E]">Execution Privilege</span>
            <Badge tone={wr?.process_integrity === "Medium" ? "positive" : "neutral"}>
              {wr ? wr.process_integrity : "Unknown"}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-[#2B3B5E]">
            Standard-user Windows execution without Administrator elevation (`start_api.ps1` auto-resolves base Python).
          </p>
        </Card>
      </div>

      {/* B. Live Runtime & Remediation */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold text-[#071B50]">Runtime &amp; Obscura Worker Readiness</h2>
          {wr && <Badge tone={wr.ready ? "positive" : "caution"}>{wr.summary}</Badge>}
        </div>
        {wr ? (
          <div className="mt-3 space-y-3 text-xs text-[#2B3B5E]">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="text-[#51607E]">Windows Process Integrity</div>
                <div className="mt-1 font-mono font-bold text-[#071B50]">{wr.process_integrity}</div>
              </div>
              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="text-[#51607E]">Docker Daemon Reachable</div>
                <div className="mt-1 font-mono font-bold text-[#071B50]">
                  {wr.daemon_reachable ? "Yes" : "No"}
                </div>
              </div>
              <div className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3">
                <div className="text-[#51607E]">Pinned Image Present</div>
                <div className="mt-1 font-mono font-bold text-[#071B50]">
                  {wr.image_present ? "Yes" : "No"}
                </div>
              </div>
            </div>
            {wr.remediation && (
              <div className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2.5 text-[#92400E]">
                <strong>Standard-user remediation:</strong> {wr.remediation}
              </div>
            )}
          </div>
        ) : (
          <p className="mt-2 text-xs text-[#51607E]">
            Start the Python API backend to read live Docker/Obscura diagnostics.
          </p>
        )}
      </Card>

      {/* C. System Security Architecture Diagram */}
      <Card>
        <h2 className="text-base font-bold text-[#071B50]">Implemented Request &amp; Isolation Flow</h2>
        <p className="mt-0.5 text-xs text-[#51607E]">
          Every URL travels through schema sanitization, static ML scoring, optional SSRF-gated container isolation, and deterministic report synthesis.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {PIPELINE_STEPS.map((node, idx) => (
            <div key={node.title} className="flex items-center gap-2">
              <div className="rounded-xl border border-[#D4D7EE] bg-[#F8F9FE] px-3 py-2 text-xs">
                <div className="font-bold text-[#071B50]">{node.title}</div>
                <div className="text-[11px] text-[#51607E]">{node.sub}</div>
              </div>
              {idx < PIPELINE_STEPS.length - 1 && (
                <ArrowRight className="h-4 w-4 shrink-0 text-[#1760E8]" aria-hidden="true" />
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* D. Plain-Language Obscura Explanation & Defense Controls */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <h2 className="text-base font-bold text-[#071B50]">What Obscura Is &amp; Coverage Boundaries</h2>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>
              <strong>Purpose:</strong> Obscura is a headless browser fetch container pinned to an immutable digest (<code className="font-mono">h4ckf0r0day/obscura@sha256:...</code>) that inspects top-level DOM behavior safely without exposing the user&apos;s personal browser.
            </li>
            <li>
              <strong>What it observes:</strong> Settled final URL, HTML meta-refresh redirects, page title, truncated visible text, form actions, password fields, top-level iframe counts, and runtime DOM prototype tampering.
            </li>
            <li>
              <strong>Graceful fallback:</strong> When Docker Desktop is stopped or unreachable, scans finish cleanly as <code className="font-mono">PARTIAL</code> with static ML findings rather than failing silently or faking pass verdicts.
            </li>
            <li>
              <strong>Important boundary:</strong> Container isolation reduces host exposure (a process boundary, not a hardware VM), in-page target scripts still execute inside the headless JS realm, and screenshots/DNS/TLS chains/nested iframe internals are not collected.
            </li>
          </ul>
        </Card>

        <Card>
          <h2 className="text-base font-bold text-[#071B50]">Defense-in-Depth Safeguards</h2>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>
              <strong>Two-Layer SSRF &amp; Rebinding Guard:</strong> Browser inspection enforces <code className="font-mono">allow_private=False</code>, canonicalizes octal/hex/dword IPv4 forms, blocks loopback/RFC-1918/metadata IPs pre-flight, and relies on Obscura&apos;s connection-time <code className="font-mono">SsrfGuardResolver</code>.
            </li>
            <li>
              <strong>Immutable Container Constraints:</strong> Runs non-root (<code className="font-mono">65532:65532</code>), <code className="font-mono">--read-only</code> rootfs, <code className="font-mono">--cap-drop=ALL</code>, <code className="font-mono">no-new-privileges</code>, <code className="font-mono">--pids-limit=128</code>, ephemeral tmpfs, and bounded concurrency.
            </li>
            <li>
              <strong>API &amp; XSS Hardening:</strong> Wildcard CORS origins are rejected, query secrets/credentials are redacted from stored payloads, optional bearer token auth (<code className="font-mono">PHISHGUARD_API_TOKEN</code>) is supported, and untrusted DOM/IOC text renders only in escaped text/code nodes with zero clickable external links.
            </li>
          </ul>
        </Card>
      </div>
    </div>
  );
}
