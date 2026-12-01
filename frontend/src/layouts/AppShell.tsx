import { useState, type ReactNode } from "react";
import { BarChart3, BookOpen, Clock, Menu, Search, ShieldCheck, X } from "lucide-react";
import type { HealthResponse } from "../types/api";
import { cn } from "../utils/cn";
import { PhishGuardShieldLogo } from "../components/BrandHeader";
import { Badge } from "../components/ui/Badge";

export type ActiveNavTab = "scanner" | "history" | "model" | "security" | "about";

interface AppShellProps {
  activeTab: ActiveNavTab;
  onSelectTab: (tab: ActiveNavTab) => void;
  health: HealthResponse | null;
  healthLoading: boolean;
  historyCount: number;
  children: ReactNode;
}

const NAV_ITEMS: Array<{ id: ActiveNavTab; label: string; icon: typeof Search }> = [
  { id: "scanner", label: "Scanner", icon: Search },
  { id: "history", label: "History", icon: Clock },
  { id: "model", label: "Detection Engine", icon: BarChart3 },
  { id: "security", label: "Security Center", icon: ShieldCheck },
  { id: "about", label: "About & Docs", icon: BookOpen },
];

export function AppShell({
  activeTab,
  onSelectTab,
  health,
  healthLoading,
  historyCount,
  children,
}: AppShellProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const apiReady = health?.status === "ok";
  const obscuraReady = Boolean(health?.worker_readiness?.ready);

  const handleSelect = (tab: ActiveNavTab) => {
    onSelectTab(tab);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#F2F1FF] text-[#071B50]">
      <a
        href="#pgx-main-content"
        className="pgx-no-print sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-full focus:bg-[#071B50] focus:px-4 focus:py-2 focus:text-xs focus:font-semibold focus:text-white"
      >
        Skip to main content
      </a>

      <header className="pgx-no-print z-30 border-b border-[#E4E3F3] bg-white/95 backdrop-blur-sm lg:sticky lg:top-0">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => handleSelect("scanner")}
              className="flex items-center gap-2.5 text-left cursor-pointer"
            >
              <PhishGuardShieldLogo size={36} />
              <div>
                <div className="text-base font-extrabold leading-tight tracking-tight text-[#071B50]">
                  PhishGuard X
                </div>
                <div className="text-[11px] font-medium text-[#51607E]">
                  URL Risk Intelligence
                </div>
              </div>
            </button>
          </div>

          <nav aria-label="Primary navigation" className="hidden lg:flex items-center gap-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={isActive ? "page" : undefined}
                  onClick={() => handleSelect(item.id)}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-sm transition-colors cursor-pointer",
                    isActive
                      ? "bg-[#DCE9FF] font-semibold text-[#0B3C9E]"
                      : "font-medium text-[#51607E] hover:bg-[#F5F6FC] hover:text-[#071B50]"
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                  {item.id === "history" && historyCount > 0 && (
                    <span className="rounded-full bg-white px-1.5 py-0.5 text-[11px] font-bold text-[#071B50]">
                      {historyCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2">
            <div className="hidden sm:flex items-center gap-2">
              {healthLoading ? (
                <Badge tone="neutral">Checking backend…</Badge>
              ) : health ? (
                <>
                  <Badge tone={apiReady ? "positive" : "caution"}>
                    {apiReady ? "ML Ready" : "Engine Degraded"}
                  </Badge>
                  <Badge tone={obscuraReady ? "positive" : "neutral"}>
                    Obscura: {obscuraReady ? "Ready" : "Unavailable"}
                  </Badge>
                </>
              ) : (
                <Badge tone="danger">API Offline</Badge>
              )}
            </div>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-expanded={mobileMenuOpen}
              aria-label={mobileMenuOpen ? "Close navigation menu" : "Open navigation menu"}
              className="inline-flex h-9 w-9 items-center justify-center rounded-full border border-[#D4D7EE] bg-white text-[#071B50] hover:bg-[#F5F6FC] lg:hidden cursor-pointer"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile / tablet collapsible navigation menu */}
        {mobileMenuOpen && (
          <div className="border-t border-[#E4E3F3] bg-white px-4 py-3 lg:hidden">
            <nav aria-label="Mobile navigation" className="grid grid-cols-1 gap-1 sm:grid-cols-2">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={isActive ? "page" : undefined}
                    onClick={() => handleSelect(item.id)}
                    className={cn(
                      "flex items-center justify-between rounded-xl px-3.5 py-2.5 text-sm transition-colors cursor-pointer",
                      isActive
                        ? "bg-[#DCE9FF] font-semibold text-[#0B3C9E]"
                        : "font-medium text-[#51607E] hover:bg-[#F5F6FC] hover:text-[#071B50]"
                    )}
                  >
                    <span className="inline-flex items-center gap-2">
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    {item.id === "history" && historyCount > 0 && (
                      <span className="rounded-full bg-white px-2 py-0.5 text-xs font-bold text-[#071B50]">
                        {historyCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[#F1F2FA] pt-2.5 sm:hidden">
              {healthLoading ? (
                <Badge tone="neutral">Checking backend…</Badge>
              ) : health ? (
                <>
                  <Badge tone={apiReady ? "positive" : "caution"}>
                    {apiReady ? "ML Ready" : "Engine Degraded"}
                  </Badge>
                  <Badge tone={obscuraReady ? "positive" : "neutral"}>
                    Obscura: {obscuraReady ? "Ready" : "Unavailable"}
                  </Badge>
                </>
              ) : (
                <Badge tone="danger">API Offline</Badge>
              )}
            </div>
          </div>
        )}
      </header>

      <main id="pgx-main-content" className="mx-auto max-w-6xl px-4 py-7 sm:px-6 sm:py-9">
        {children}
      </main>
    </div>
  );
}
