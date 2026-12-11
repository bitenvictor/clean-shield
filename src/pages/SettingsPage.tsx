import React, { useEffect, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  FolderOpen,
  History,
  KeyRound,
  Languages,
  Loader2,
  Moon,
  Save,
  Sun,
} from "lucide-react";
import { useI18n } from "../i18n";
import { isTauriRuntime, saveSettings } from "../services/tauriApi";
import type { AppSettings, LanguageCode, ThemeMode } from "../types/api";

export interface SettingsPageProps {
  settings: AppSettings;
  onSettingsSaved: (updated: AppSettings) => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  settings,
  onSettingsSaved,
}) => {
  const { t, language } = useI18n();
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [showApiKey, setShowApiKey] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pickerHint, setPickerHint] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const handleBrowseQuarantineDir = async () => {
    setPickerHint(null);
    if (!isTauriRuntime()) {
      setPickerHint(
        language === "pt-BR"
          ? "Seletor nativo disponível no aplicativo desktop Tauri; digite o caminho manualmente se desejar."
          : "Native folder picker is available in the Tauri desktop app; you can type a path manually."
      );
      return;
    }

    try {
      const selected = await openDialog({
        directory: true,
        multiple: false,
        defaultPath: draft.quarantineDir ?? undefined,
      });
      if (typeof selected === "string" && selected.length > 0) {
        setDraft((prev) => ({ ...prev, quarantineDir: selected }));
        setSavedNotice(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSavedNotice(false);

    try {
      const normalized: AppSettings = {
        ...draft,
        virusTotalApiKey: draft.virusTotalApiKey?.trim() || null,
        quarantineDir: draft.quarantineDir?.trim() || null,
      };
      const saved = await saveSettings(normalized);
      setDraft(saved);
      onSettingsSaved(saved);
      setSavedNotice(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const setLang = (lang: LanguageCode) => {
    setDraft((prev) => ({ ...prev, language: lang }));
    setSavedNotice(false);
  };

  const setTheme = (theme: ThemeMode) => {
    setDraft((prev) => ({ ...prev, theme }));
    setSavedNotice(false);
  };

  return (
    <form onSubmit={(e) => void handleSave(e)} className="max-w-3xl space-y-6">
      {/* Language & Theme */}
      <section className="cs-card rounded-2xl p-6 space-y-5">
        <div className="space-y-2">
          <label className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <Languages className="w-4 h-4 text-[var(--accent-primary)]" />
            <span>{t.settings.languageLabel}</span>
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {(
              [
                { value: "pt-BR", label: t.settings.languagePtBr },
                { value: "en", label: t.settings.languageEn },
              ] as const
            ).map((opt) => {
              const active = draft.language === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setLang(opt.value)}
                  className={`px-4 py-3 rounded-xl text-sm font-medium text-left border transition-all cursor-pointer ${
                    active
                      ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] border-[var(--border-strong)]"
                      : "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
          <label className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            {draft.theme === "dark" ? (
              <Moon className="w-4 h-4 text-[var(--accent-primary)]" />
            ) : (
              <Sun className="w-4 h-4 text-[var(--accent-amber)]" />
            )}
            <span>{t.settings.themeLabel}</span>
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {(
              [
                {
                  value: "dark",
                  label: t.settings.themeDark,
                  icon: <Moon className="w-4 h-4" />,
                },
                {
                  value: "light",
                  label: t.settings.themeLight,
                  icon: <Sun className="w-4 h-4" />,
                },
              ] as const
            ).map((opt) => {
              const active = draft.theme === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setTheme(opt.value)}
                  className={`px-4 py-3 rounded-xl text-sm font-medium text-left border flex items-center gap-2.5 transition-all cursor-pointer ${
                    active
                      ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] border-[var(--border-strong)]"
                      : "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {opt.icon}
                  <span>{opt.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Safety Modes */}
      <section className="cs-card rounded-2xl p-6 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-[var(--accent-amber)]" />
              <span>{t.settings.dryRunLabel}</span>
            </h3>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              {t.settings.dryRunDesc}
            </p>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={draft.dryRun}
            aria-label={t.settings.dryRunLabel}
            onClick={() => {
              setDraft((prev) => ({ ...prev, dryRun: !prev.dryRun }));
              setSavedNotice(false);
            }}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
              draft.dryRun ? "bg-amber-500" : "bg-slate-600/60"
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                draft.dryRun ? "translate-x-6" : "translate-x-1"
              }`}
            />
          </button>
        </div>

        <div className="flex items-start justify-between gap-4 pt-4 border-t border-[var(--border-subtle)]">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <History className="w-4 h-4 text-[var(--accent-emerald)]" />
              <span>{t.settings.autoRestoreLabel}</span>
            </h3>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              {t.settings.autoRestoreDesc}
            </p>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={draft.autoRestorePoint}
            aria-label={t.settings.autoRestoreLabel}
            onClick={() => {
              setDraft((prev) => ({
                ...prev,
                autoRestorePoint: !prev.autoRestorePoint,
              }));
              setSavedNotice(false);
            }}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
              draft.autoRestorePoint ? "bg-emerald-500" : "bg-slate-600/60"
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                draft.autoRestorePoint ? "translate-x-6" : "translate-x-1"
              }`}
            />
          </button>
        </div>
      </section>

      {/* VirusTotal API Key & Quarantine Dir */}
      <section className="cs-card rounded-2xl p-6 space-y-5">
        <div className="space-y-2">
          <label
            htmlFor="vt-api-key"
            className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2"
          >
            <KeyRound className="w-4 h-4 text-[var(--accent-primary)]" />
            <span>{t.settings.vtApiKeyLabel}</span>
          </label>
          <div className="relative flex items-center">
            <input
              id="vt-api-key"
              type={showApiKey ? "text" : "password"}
              value={draft.virusTotalApiKey ?? ""}
              onChange={(e) => {
                setDraft((prev) => ({
                  ...prev,
                  virusTotalApiKey: e.target.value,
                }));
                setSavedNotice(false);
              }}
              placeholder={t.settings.vtApiKeyPlaceholder}
              className="w-full pl-3.5 pr-11 py-2.5 rounded-xl text-sm font-mono bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
            />
            <button
              type="button"
              onClick={() => setShowApiKey((v) => !v)}
              aria-label={
                showApiKey
                  ? language === "pt-BR"
                    ? "Ocultar chave API"
                    : "Hide API key"
                  : language === "pt-BR"
                  ? "Mostrar chave API"
                  : "Show API key"
              }
              className="absolute right-2.5 p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
            >
              {showApiKey ? (
                <EyeOff className="w-4 h-4" />
              ) : (
                <Eye className="w-4 h-4" />
              )}
            </button>
          </div>
        </div>

        <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
          <label
            htmlFor="quarantine-dir"
            className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2"
          >
            <FolderOpen className="w-4 h-4 text-[var(--accent-primary)]" />
            <span>{t.settings.quarantineDirLabel}</span>
          </label>
          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              id="quarantine-dir"
              type="text"
              value={draft.quarantineDir ?? ""}
              onChange={(e) => {
                setDraft((prev) => ({
                  ...prev,
                  quarantineDir: e.target.value,
                }));
                setSavedNotice(false);
              }}
              placeholder={t.settings.quarantineDirPlaceholder}
              className="flex-1 px-3.5 py-2.5 rounded-xl text-sm font-mono bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
            />
            <button
              type="button"
              onClick={() => void handleBrowseQuarantineDir()}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl text-sm font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] transition-colors shrink-0 cursor-pointer"
            >
              <FolderOpen className="w-4 h-4 text-[var(--accent-primary)]" />
              <span>{t.common.browseFolder}</span>
            </button>
          </div>
          {pickerHint && (
            <p className="text-xs text-[var(--text-muted)]">{pickerHint}</p>
          )}
        </div>
      </section>

      {/* Feedback & Save CTA */}
      {error && (
        <div
          className="px-4 py-3 rounded-xl text-sm font-medium flex items-center gap-2 border"
          style={{
            backgroundColor: "var(--accent-rose-soft)",
            color: "var(--accent-rose)",
            borderColor: "rgba(244, 63, 94, 0.35)",
          }}
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {savedNotice && (
        <div
          className="px-4 py-3 rounded-xl text-sm font-medium flex items-center gap-2 border"
          style={{
            backgroundColor: "var(--accent-emerald-soft)",
            color: "var(--accent-emerald)",
            borderColor: "rgba(16, 185, 129, 0.35)",
          }}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{t.settings.savedToast}</span>
        </div>
      )}

      <div className="flex items-center justify-end">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-all hover:opacity-95 disabled:opacity-60 cursor-pointer"
          style={{ background: "linear-gradient(135deg, #06b6d4, #0284c7)" }}
        >
          {saving ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Save className="w-4 h-4" />
          )}
          <span>{t.settings.saveBtn}</span>
        </button>
      </div>
    </form>
  );
};

export default SettingsPage;
