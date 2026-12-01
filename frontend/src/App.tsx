import { useCallback, useEffect, useState } from "react";
import { HistoryPage } from "./features/history/HistoryPage";
import { AboutPage } from "./features/platform/AboutPage";
import { ModelPerformancePage } from "./features/platform/ModelPerformancePage";
import { SecurityPage } from "./features/platform/SecurityPage";
import { AppShell, type ActiveNavTab } from "./layouts/AppShell";
import { ScannerPage } from "./pages/ScannerPage";
import { apiClient } from "./services/apiClient";
import type { HealthResponse } from "./types/api";

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveNavTab>("scanner");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [historyCount, setHistoryCount] = useState(0);
  const [requestedScanId, setRequestedScanId] = useState<string | null>(null);
  const [requestedRescan, setRequestedRescan] = useState<{
    url: string;
    useBrowser: boolean;
  } | null>(null);

  const refreshMetadataAndCounts = useCallback(async () => {
    try {
      const [h, hist] = await Promise.all([apiClient.getHealth(), apiClient.listScans()]);
      setHealth(h);
      setHistoryCount(hist.total);
    } catch {
      setHealth(null);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshMetadataAndCounts();
  }, [refreshMetadataAndCounts]);

  const handleOpenHistoricalScan = (scanId: string) => {
    setRequestedScanId(scanId);
    setActiveTab("scanner");
  };

  const handleTriggerRescan = (url: string, useBrowser: boolean) => {
    setRequestedRescan({ url, useBrowser });
    setActiveTab("scanner");
  };

  return (
    <AppShell
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      health={health}
      healthLoading={healthLoading}
      historyCount={historyCount}
    >
      <div hidden={activeTab !== "scanner"} className={activeTab === "scanner" ? "block" : "hidden"}>
        <ScannerPage
          health={health}
          requestedScanId={requestedScanId}
          requestedRescan={requestedRescan}
          onScanFinished={() => void refreshMetadataAndCounts()}
          onClearRequestedScan={() => setRequestedScanId(null)}
          onClearRequestedRescan={() => setRequestedRescan(null)}
          onOpenSecurity={() => setActiveTab("security")}
        />
      </div>
      {activeTab === "history" && (
        <HistoryPage
          onOpenReport={handleOpenHistoricalScan}
          onRescanUrl={handleTriggerRescan}
          onHistoryMutated={() => void refreshMetadataAndCounts()}
        />
      )}
      {activeTab === "model" && <ModelPerformancePage />}
      {activeTab === "security" && <SecurityPage health={health} />}
      {activeTab === "about" && <AboutPage />}
    </AppShell>
  );
}

export default App;
