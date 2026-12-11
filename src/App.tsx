import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, FlaskConical, Loader2 } from "lucide-react";
import { Sidebar, type PageId } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { useI18n } from "./i18n";
import { CleanerPage } from "./pages/CleanerPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DebloatPage } from "./pages/DebloatPage";
import { MalwarePage } from "./pages/MalwarePage";
import { QuarantinePage } from "./pages/QuarantinePage";
import { QuickScanPage } from "./pages/QuickScanPage";
import { RollbackLogsPage } from "./pages/RollbackLogsPage";
import { SettingsPage } from "./pages/SettingsPage";
import {
  getSettings,
  getSystemMetrics,
  isTauriRuntime,
  listQuarantine,
  saveSettings,
} from "./services/tauriApi";
import type { AppSettings, SystemMetrics } from "./types/api";

const DEFAULT_SETTINGS: AppSettings = {
  language: "pt-BR",
  theme: "dark",
  dryRun: false,
  virusTotalApiKey: null,
  autoRestorePoint: true,
  quarantineDir: null,
};

export const App: React.FC = () => {
  const { t, setLanguage } = useI18n();
  const [activePage, setActivePage] = useState<PageId>("dashboard");
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [isElevated, setIsElevated] = useState<boolean>(false);
  const [isSimulation, setIsSimulation] = useState<boolean>(!isTauriRuntime());
  const [quarantineCount, setQuarantineCount] = useState<number>(0);

  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      try {
        const [loadedSettings, metrics, quarantine] = await Promise.all([
          getSettings(),
          getSystemMetrics().catch(() => null),
          listQuarantine().catch(() => []),
        ]);
        if (!active) return;
        setSettings(loadedSettings);
        if (metrics) {
          setIsElevated(metrics.systemInfo.isElevated);
          setIsSimulation(metrics.systemInfo.isSimulation);
        }
        setQuarantineCount(quarantine.length);
      } finally {
        if (active) setSettingsLoaded(true);
      }
    };
    void bootstrap();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", settings.theme);
    document.documentElement.setAttribute("lang", settings.language);
    setLanguage(settings.language);
  }, [settings.theme, settings.language, setLanguage]);

  useEffect(() => {
    if (activePage !== "quarantine" && activePage !== "malware" && activePage !== "quickScan") {
      return;
    }
    let active = true;
    void listQuarantine()
      .then((items) => {
        if (active) setQuarantineCount(items.length);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activePage]);

  const handleUpdateSettings = useCallback(async (next: AppSettings) => {
    setSettings(next);
    try {
      const saved = await saveSettings(next);
      setSettings(saved);
    } catch {
      // Keep optimistic UI state if persistence fails temporarily
    }
  }, []);

  const handleMetricsUpdate = useCallback((metrics: SystemMetrics) => {
    setIsElevated(metrics.systemInfo.isElevated);
    setIsSimulation(metrics.systemInfo.isSimulation);
  }, []);

  const renderPage = () => {
    switch (activePage) {
      case "dashboard":
        return (
          <DashboardPage
            settings={settings}
            onNavigate={setActivePage}
            onMetricsUpdate={handleMetricsUpdate}
          />
        );
      case "quickScan":
        return <QuickScanPage settings={settings} />;
      case "malware":
        return <MalwarePage settings={settings} />;
      case "quarantine":
        return <QuarantinePage settings={settings} />;
      case "cleaner":
        return <CleanerPage settings={settings} />;
      case "debloat":
      case "startupServices":
        return (
          <DebloatPage
            settings={settings}
            initialTab={activePage === "startupServices" ? "startup" : "uwp"}
          />
        );
      case "rollbackLogs":
        return <RollbackLogsPage settings={settings} />;
      case "settings":
        return <SettingsPage settings={settings} onSettingsSaved={setSettings} />;
    }
  };

  if (!settingsLoaded) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--bg-primary)] text-[var(--text-primary)]">
        <div className="flex items-center gap-3 text-sm font-medium text-[var(--text-secondary)]">
          <Loader2 className="w-5 h-5 animate-spin text-[var(--accent-primary)]" />
          <span>{t.common.loading}</span>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-[var(--bg-primary)] text-[var(--text-primary)]">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        dryRun={settings.dryRun}
        isSimulation={isSimulation}
        quarantineCount={quarantineCount}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          activePage={activePage}
          settings={settings}
          isElevated={isElevated}
          isSimulation={isSimulation}
          onUpdateSettings={handleUpdateSettings}
        />

        <main className="flex-1 p-6 space-y-5 overflow-y-auto">
          {/* Global Simulation / Dry-Run Banners */}
          {(settings.dryRun || isSimulation) && (
            <div className="space-y-2">
              {settings.dryRun && (
                <div
                  className="px-4 py-2.5 rounded-xl text-xs font-semibold flex flex-wrap items-center justify-between gap-2 border"
                  style={{
                    backgroundColor: "var(--accent-amber-soft)",
                    color: "var(--accent-amber)",
                    borderColor: "rgba(245, 158, 11, 0.4)",
                  }}
                >
                  <span className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>{t.common.dryRunActive}</span>
                  </span>
                </div>
              )}

              {isSimulation && (
                <div
                  className="px-4 py-2.5 rounded-xl text-xs font-medium flex items-center gap-2 border"
                  style={{
                    backgroundColor: "var(--accent-indigo-soft)",
                    color: "var(--accent-indigo)",
                    borderColor: "rgba(99, 102, 241, 0.35)",
                  }}
                >
                  <FlaskConical className="w-4 h-4 shrink-0" />
                  <span>{t.common.simulationBanner}</span>
                </div>
              )}
            </div>
          )}

          {renderPage()}
        </main>
      </div>
    </div>
  );
};

export default App;
