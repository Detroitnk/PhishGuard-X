import { ArrowRight, BookOpen, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { Card } from "../../components/ui/Card";

const WORKFLOW_STAGES = [
  "URL Submission",
  "HTTP/HTTPS Validation",
  "19 Lexical Features & ML",
  "Optional Obscura Container",
  "Evidence Collection",
  "Deterministic Report",
];

const PHISHING_INDICATORS = [
  {
    title: "Deceptive Domain Structure & Impersonation",
    detail:
      "Lookalike domains often add trusted brand words in subdomains (e.g., paypal.com.verify-domain.example), insert excessive hyphens, use Punycode (`xn--`), or rely on raw IP hosts.",
  },
  {
    title: "Urgency, Account Lockouts & Pressure",
    detail:
      "Phishing campaigns frequently threaten immediate suspension or billing cutoff to rush users past checking the registered domain.",
  },
  {
    title: "Unexpected Credential or Recovery Prompts",
    detail:
      "Unexpected login dialogs or forms posting credentials to an unrelated third-party domain are strong warning signs.",
  },
  {
    title: "Obfuscated Redirects & URL Shorteners",
    detail:
      "Public link shorteners or nested redirect paths obscure the landing destination until an isolated inspector or cautious verification checks it.",
  },
];

export function AboutPage() {
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-extrabold text-[#071B50]">
          About PhishGuard X &amp; Methodology
        </h1>
        <p className="mt-1 max-w-3xl text-sm leading-relaxed text-[#51607E]">
          PhishGuard X is a phishing URL risk-triage platform pairing locally trained machine learning with optional isolated browser inspection to produce evidence-separated findings and transparent explanations.
        </p>
      </div>

      {/* Methodology Workflow Diagram */}
      <Card>
        <h2 className="text-base font-bold text-[#071B50]">End-to-End Triage Methodology</h2>
        <p className="mt-0.5 text-xs text-[#51607E]">
          Static URL prediction, live isolated DOM observation, and deterministic rules remain strictly separated — without merging into an opaque numerical score.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {WORKFLOW_STAGES.map((stage, idx) => (
            <div key={stage} className="flex items-center gap-2">
              <span className="rounded-xl border border-[#D4D7EE] bg-[#F8F9FE] px-3 py-2 text-xs font-bold text-[#071B50]">
                {idx + 1}. {stage}
              </span>
              {idx < WORKFLOW_STAGES.length - 1 && (
                <ArrowRight className="h-4 w-4 shrink-0 text-[#1760E8]" aria-hidden="true" />
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* Two Pillars */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <div className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
            <h2 className="text-base font-bold text-[#071B50]">Engine 1 — PhishGuard AI (ML)</h2>
          </div>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>
              <strong>Feature Scope:</strong> Extracts 19 deterministic lexical features directly from normalized URLs (character lengths, token counts, scheme, literal IP detection, Punycode, shorteners, credential lure terms).
            </li>
            <li>
              <strong>Classifier &amp; Calibration:</strong> Combines regularized Random Forest + HistGradientBoosting scores calibrated with Platt Sigmoid regression across domain-disjoint partitions.
            </li>
            <li>
              <strong>Offline Privacy:</strong> Standard Analysis performs zero outbound connections to submitted URLs.
            </li>
          </ul>
        </Card>

        <Card>
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-[#059669]" aria-hidden="true" />
            <h2 className="text-base font-bold text-[#071B50]">Engine 2 — Obscura Sandbox</h2>
          </div>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>
              <strong>Containerized Fetch:</strong> Optional Deep Inspection invokes a disposable non-root <code className="font-mono">h4ckf0r0day/obscura</code> container with dropped capabilities and a read-only filesystem.
            </li>
            <li>
              <strong>DOM Signals:</strong> Inspects settled landing destination, meta-refresh directives, form targets vs page registrable domain, password inputs, top-level iframes, and DOM prototype tampering.
            </li>
            <li>
              <strong>Fail-Safe Partial Reporting:</strong> If Obscura is offline or blocked, reports degrade honestly to <code className="font-mono">PARTIAL</code> without disguising missing checks as safe.
            </li>
          </ul>
        </Card>
      </div>

      {/* Compact Phishing Education */}
      <Card>
        <h2 className="text-base font-bold text-[#071B50]">
          Practical Phishing Education: Common Indicators
        </h2>
        <p className="mt-0.5 text-xs text-[#51607E]">
          Expandable reference notes for users and reviewers inspecting unfamiliar links.
        </p>
        <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {PHISHING_INDICATORS.map((item) => (
            <details
              key={item.title}
              className="rounded-xl border border-[#E8E7F2] bg-[#F8F9FE] p-3 text-xs"
            >
              <summary className="cursor-pointer font-bold text-[#071B50] hover:text-[#1760E8]">
                {item.title}
              </summary>
              <p className="mt-2 leading-relaxed text-[#51607E]">{item.detail}</p>
            </details>
          ))}
        </div>
      </Card>

      {/* Honest Limitations + Credits & Documentation */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <h2 className="text-base font-bold text-[#071B50]">Responsible Use &amp; Limitations</h2>
          </div>
          <ul className="mt-3 list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>A clean scan result or HTTPS indicator never proves a website is safe or legitimate.</li>
            <li>Obscura containerization is a process/namespace boundary, not a hardware VM firewall.</li>
            <li>Inspection covers settled top-level DOM elements; WHOIS, passive DNS age, TLS chains, nested iframes, screenshots, and full multi-hop HTTP traces are outside current scope.</li>
            <li>Voluntary analyst feedback is stored locally for audit review and never retrains production weights automatically.</li>
          </ul>
        </Card>

        <Card>
          <div className="flex items-center gap-2">
            <Info className="h-4 w-4 text-[#1760E8]" aria-hidden="true" />
            <h2 className="text-base font-bold text-[#071B50]">Attribution &amp; Repository Docs</h2>
          </div>
          <ul className="mt-3 list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-[#2B3B5E]">
            <li>
              <strong>PhishGuard AI:</strong> Originally created by{" "}
              <code className="font-mono">KadeejaHibaPT</code>.
            </li>
            <li>
              <strong>Obscura Container Worker (Apache-2.0):</strong> Created by{" "}
              <code className="font-mono">h4ckf0r0day</code>.
            </li>
            <li>
              <strong>Training Corpus:</strong> PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository (Dataset ID <code className="font-mono">967</code>).
            </li>
            <li>
              <strong>Project Documentation:</strong> See repository files{" "}
              <code className="font-mono">docs/FULLSTACK_MIGRATION.md</code>,{" "}
              <code className="font-mono">docs/ARCHITECTURE.md</code>,{" "}
              <code className="font-mono">docs/SECURITY.md</code>, and{" "}
              <code className="font-mono">docs/MODEL_EVALUATION.md</code>.
            </li>
          </ul>
        </Card>
      </div>
    </div>
  );
}
