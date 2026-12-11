import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  History,
  Languages,
  Loader2,
  Moon,
  ShieldCheck,
  Sun,
  User,
} from "lucide-react";
import { useI18n } from "../i18n";
import { createRestorePoint } from "../services/tauriApi";
import type { AppSettings, RestorePointResult } from "../types/api";
import type { PageId } from "./Sidebar";

export interface TopBarProps {
  activePage: PageId;
  settings: AppSettings;
  isElevated: boolean;
  isSimulation: boolean;
  onUpdateSettings: (next: AppSettings) => Promise<void> | void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activePage,
  settings,
  isElevated,
  isSimulation,
  onUpdateSettings,
}) => {
  const { t, language } = useI18n();
  const [creatingRestore, setCreatingRestore] = useState(false);
  const [restoreFeedback, setRestoreFeedback] = useState<RestorePointResult | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);

  const pageMeta: Record<PageId, { title: string; subtitle: string }> = {
    dashboard: { title: t.dashboard.title, subtitle: t.dashboard.subtitle },
    quickScan: { title: t.quickScan.title, subtitle: t.quickScan.subtitle },
    malware: { title: t.malware.title, subtitle: t.malware.subtitle },
    quarantine: { title: t.quarantine.title, subtitle: t.quarantine.subtitle },
    cleaner: { title: t.cleaner.title, subtitle: t.cleaner.subtitle },
    debloat: { title: t.debloat.title, subtitle: t.debloat.subtitle },
    startupServices: {
      title: t.startupServices.title,
      subtitle: t.startupServices.subtitle,
    },
    rollbackLogs: { title: t.rollback.title, subtitle: t.rollback.subtitle },
    settings: { title: t.settings.title, subtitle: t.settings.subtitle },
  };

  const currentMeta = pageMeta[activePage];

  const handleToggleDryRun = () => {
    void onUpdateSettings({ ...settings, dryRun: !settings.dryRun });
  };

  const handleToggleLanguage = () => {
    const nextLang = settings.language === "pt-BR" ? "en" : "pt-BR";
    void onUpdateSettings({ ...settings, language: nextLang });
  };

  const handleToggleTheme = () => {
    const nextTheme = settings.theme === "dark" ? "light" : "dark";
    void onUpdateSettings({ ...settings, theme: nextTheme });
  };

  const handleQuickRestorePoint = async () => {
    setCreatingRestore(true);
    setRestoreError(null);
    try {
      const result = await createRestorePoint(
        language === "pt-BR"
          ? "CleanShield Checkpoint Rápido"
          : "CleanShield Quick Checkpoint"
      );
      setRestoreFeedback(result);
      window.setTimeout(() => setRestoreFeedback(null), 5000);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : String(err));
      window.setTimeout(() => setRestoreError(null), 5000);
    } finally {
      setCreatingRestore(false);
    }
  };

  return (
    <header className="sticky top-0 z-20 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)]/90 backdrop-blur-md px-6 py-3.5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        {/* Page Header */}
        <div className="min-w-0">
          <h1 className="text-lg font-bold tracking-tight text-[var(--text-primary)] truncate">
            {currentMeta.title}
          </h1>
          <p className="text-xs text-[var(--text-secondary)] truncate max-w-xl">
            {currentMeta.subtitle}
          </p>
        </div>

        {/* Status Pills & Quick Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Elevation Badge */}
          <span
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold border"
            style={
              isElevated
                ? {
                    backgroundColor: "var(--accent-emerald-soft)",
                    color: "var(--accent-emerald)",
                    borderColor: "rgba(16, 185, 129, 0.3)",
                  }
                : {
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    borderColor: "var(--border-subtle)",
                  }
            }
          >
            {isElevated ? (
              <ShieldCheck className="w-3.5 h-3.5" />
            ) : (
              <User className="w-3.5 h-3.5" />
            )}
            <span>{isElevated ? t.common.adminBadge : t.common.nonAdminBadge}</span>
          </span>

          {/* Simulation Badge */}
          {isSimulation && (
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold border"
              style={{
                backgroundColor: "var(--accent-indigo-soft)",
                color: "var(--accent-indigo)",
                borderColor: "rgba(99, 102, 241, 0.35)",
              }}
            >
              <FlaskConical className="w-3.5 h-3.5" />
              <span>{t.common.simulationBadge}</span>
            </span>
          )}

          {/* Interactive Dry-Run Toggle Pill */}
          <button
            type="button"
            onClick={handleToggleDryRun}
            aria-pressed={settings.dryRun}
            title={t.settings.dryRunDesc}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border transition-all cursor-pointer"
            style={
              settings.dryRun
                ? {
                    backgroundColor: "var(--accent-amber-soft)",
                    color: "var(--accent-amber)",
                    borderColor: "rgba(245, 158, 11, 0.55)",
                    boxShadow: "0 0 0 1px rgba(245, 158, 11, 0.25)",
                  }
                : {
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    borderColor: "var(--border-subtle)",
                  }
            }
          >
            {settings.dryRun ? (
              <AlertTriangle className="w-3.5 h-3.5" />
            ) : (
              <span className="w-2 h-2 rounded-full bg-[var(--text-muted)]" />
            )}
            <span>
              {settings.dryRun
                ? `${t.common.dryRunBadge}: ON`
                : language === "pt-BR"
                ? "Dry-Run: OFF"
                : "Dry-Run: OFF"}
            </span>
          </button>

          {/* Quick Create Restore Point Button */}
          <button
            type="button"
            onClick={() => void handleQuickRestorePoint()}
            disabled={creatingRestore}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] transition-colors disabled:opacity-60 cursor-pointer"
          >
            {creatingRestore ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent-primary)]" />
            ) : (
              <History className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
            )}
            <span>
              {language === "pt-BR" ? "Criar Ponto de Restauração" : "Create Restore Point"}
            </span>
          </button>

          {/* Language Toggle */}
          <button
            type="button"
            onClick={handleToggleLanguage}
            aria-label={t.settings.languageLabel}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
          >
            <Languages className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
            <span>{settings.language === "pt-BR" ? "PT-BR" : "EN"}</span>
          </button>

          {/* Theme Toggle */}
          <button
            type="button"
            onClick={handleToggleTheme}
            aria-label={t.settings.themeLabel}
            title={settings.theme === "dark" ? t.settings.themeLight : t.settings.themeDark}
            className="inline-flex items-center justify-center p-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
          >
            {settings.theme === "dark" ? (
              <Sun className="w-4 h-4 text-amber-400" />
            ) : (
              <Moon className="w-4 h-4 text-indigo-600" />
            )}
          </button>
        </div>
      </div>

      {/* Inline Restore Point Feedback Toast */}
      {restoreFeedback && (
        <div
          className="mt-2.5 px-3 py-2 rounded-xl text-xs font-medium flex items-center gap-2 border"
          style={{
            backgroundColor: restoreFeedback.success
              ? "var(--accent-emerald-soft)"
              : "var(--accent-rose-soft)",
            color: restoreFeedback.success
              ? "var(--accent-emerald)"
              : "var(--accent-rose)",
            borderColor: restoreFeedback.success
              ? "rgba(16, 185, 129, 0.3)"
              : "rgba(244, 63, 94, 0.3)",
          }}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>
            {restoreFeedback.message}
            {restoreFeedback.sequenceNumber !== null
              ? ` (#${restoreFeedback.sequenceNumber})`
              : ""}
          </span>
        </div>
      )}
      {restoreError && (
        <div
          className="mt-2.5 px-3 py-2 rounded-xl text-xs font-medium flex items-center gap-2 border"
          style={{
            backgroundColor: "var(--accent-rose-soft)",
            color: "var(--accent-rose)",
            borderColor: "rgba(244, 63, 94, 0.3)",
          }}
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{restoreError}</span>
        </div>
      )}
    </header>
  );
};

export default TopBar;
