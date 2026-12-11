import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileWarning,
  FlaskConical,
  FolderOpen,
  HardDrive,
  Layers,
  Loader2,
  Lock,
  RotateCcw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
} from "lucide-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { RiskBadge } from "../components/RiskBadge";
import { ScanProgressBanner } from "../components/ScanProgressBanner";
import { useI18n } from "../i18n";
import { analyzeJunk, cleanJunk } from "../services/tauriApi";
import type {
  AppSettings,
  CleanerAnalysisReport,
  CleanerCleanResult,
  CleanerScanItem,
} from "../types/api";

export interface CleanerPageProps {
  settings: AppSettings;
}

type CleanerSectionTab = "all" | "default" | "advanced";

export const CleanerPage: React.FC<CleanerPageProps> = ({ settings }) => {
  const { t, language, formatBytes } = useI18n();
  const isPt = language === "pt-BR";

  const [report, setReport] = useState<CleanerAnalysisReport | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [activeTab, setActiveTab] = useState<CleanerSectionTab>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [createRestorePoint, setCreateRestorePoint] = useState<boolean>(
    settings.autoRestorePoint
  );

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cleanResult, setCleanResult] = useState<CleanerCleanResult | null>(null);
  const [showSkippedFiles, setShowSkippedFiles] = useState(false);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    setCreateRestorePoint(settings.autoRestorePoint);
  }, [settings.autoRestorePoint]);

  const handleAnalyze = useCallback(async () => {
    setAnalyzing(true);
    setError(null);
    setCleanResult(null);
    setShowSkippedFiles(false);
    try {
      const nextReport = await analyzeJunk();
      setReport(nextReport);
      const defaults = new Set<string>();
      for (const item of nextReport.items) {
        if (item.tier === "default" && item.selectedByDefault) {
          defaults.add(item.id);
        }
      }
      setSelectedIds(defaults);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAnalyzing(false);
    }
  }, []);

  const defaultItems = useMemo(
    () => report?.items.filter((item) => item.tier === "default") ?? [],
    [report]
  );

  const advancedItems = useMemo(
    () => report?.items.filter((item) => item.tier === "advanced") ?? [],
    [report]
  );

  const matchesSearch = useCallback(
    (item: CleanerScanItem): boolean => {
      const q = searchQuery.trim().toLowerCase();
      if (!q) return true;
      return (
        item.namePt.toLowerCase().includes(q) ||
        item.nameEn.toLowerCase().includes(q) ||
        item.descriptionPt.toLowerCase().includes(q) ||
        item.descriptionEn.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.preservesNotePt.toLowerCase().includes(q) ||
        item.preservesNoteEn.toLowerCase().includes(q) ||
        item.resolvedPaths.some((p) => p.toLowerCase().includes(q))
      );
    },
    [searchQuery]
  );

  const filteredDefaultItems = useMemo(
    () => defaultItems.filter(matchesSearch),
    [defaultItems, matchesSearch]
  );

  const filteredAdvancedItems = useMemo(
    () => advancedItems.filter(matchesSearch),
    [advancedItems, matchesSearch]
  );

  const selectedMetrics = useMemo(() => {
    if (!report) {
      return {
        bytes: 0,
        files: 0,
        defaultCount: 0,
        advancedCount: 0,
      };
    }
    let bytes = 0;
    let files = 0;
    let defaultCount = 0;
    let advancedCount = 0;
    for (const item of report.items) {
      if (selectedIds.has(item.id)) {
        bytes += item.totalBytes;
        files += item.fileCount;
        if (item.tier === "default") {
          defaultCount += 1;
        } else {
          advancedCount += 1;
        }
      }
    }
    return { bytes, files, defaultCount, advancedCount };
  }, [report, selectedIds]);

  const allDefaultSelected = useMemo(
    () =>
      defaultItems.length > 0 &&
      defaultItems.every((item) => selectedIds.has(item.id)),
    [defaultItems, selectedIds]
  );

  const toggleItemSelection = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleDefaultSelection = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allDefaultSelected) {
        for (const item of defaultItems) {
          next.delete(item.id);
        }
      } else {
        for (const item of defaultItems) {
          next.add(item.id);
        }
      }
      return next;
    });
  };

  const handleDeselectAll = () => {
    setSelectedIds(new Set());
  };

  const togglePathExpand = (id: string) => {
    setExpandedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const executeClean = async () => {
    if (selectedIds.size === 0) return;
    setCleaning(true);
    setError(null);
    try {
      const result = await cleanJunk({
        targetIds: Array.from(selectedIds),
        dryRun: settings.dryRun,
        createRestorePoint,
      });
      setCleanResult(result);
      setShowSkippedFiles(result.skippedFiles.length > 0 && result.skippedFiles.length <= 10);
      setConfirmOpen(false);

      if (!result.dryRun) {
        try {
          const refreshed = await analyzeJunk();
          setReport(refreshed);
        } catch {
          // Keep cleanResult visible even if post-clean refresh fails
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setConfirmOpen(false);
    } finally {
      setCleaning(false);
    }
  };

  const handleCleanButtonClick = () => {
    if (selectedIds.size === 0 || cleaning || analyzing) return;
    if (settings.dryRun) {
      void executeClean();
    } else {
      setConfirmOpen(true);
    }
  };

  const specialActionLabel = (action: string): string | null => {
    switch (action) {
      case "windows_update":
        return isPt ? "Reinicio seguro do wuauserv" : "Safe wuauserv restart";
      case "recycle_bin":
        return isPt ? "API da Lixeira" : "Recycle Bin API";
      case "dism":
        return "DISM /StartComponentCleanup";
      default:
        return null;
    }
  };

  const renderTargetCard = (item: CleanerScanItem) => {
    const checked = selectedIds.has(item.id);
    const title = isPt ? item.namePt : item.nameEn;
    const description = isPt ? item.descriptionPt : item.descriptionEn;
    const preservesNote = isPt ? item.preservesNotePt : item.preservesNoteEn;
    const specialBadge = specialActionLabel(item.specialAction);
    const pathsExpanded = expandedPaths.has(item.id);
    const visiblePaths = pathsExpanded
      ? item.resolvedPaths
      : item.resolvedPaths.slice(0, 2);
    const remainingPathsCount = Math.max(0, item.resolvedPaths.length - 2);

    return (
      <div
        key={item.id}
        className="cs-surface rounded-xl p-4 transition-all border"
        style={{
          borderColor: checked
            ? item.tier === "advanced"
              ? "rgba(245, 158, 11, 0.55)"
              : "var(--border-strong)"
            : "var(--border-subtle)",
          backgroundColor: checked
            ? item.tier === "advanced"
              ? "rgba(245, 158, 11, 0.05)"
              : "rgba(6, 182, 212, 0.05)"
            : "var(--bg-elevated)",
        }}
      >
        <div className="flex items-start gap-3.5">
          <input
            id={`cleaner-target-${item.id}`}
            type="checkbox"
            checked={checked}
            onChange={() => toggleItemSelection(item.id)}
            aria-label={title}
            className="mt-1 h-4 w-4 rounded accent-cyan-500 cursor-pointer shrink-0"
          />

          <div className="flex-1 min-w-0 space-y-2.5">
            {/* Title row + Size */}
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor={`cleaner-target-${item.id}`}
                    className="text-sm font-semibold text-[var(--text-primary)] cursor-pointer"
                  >
                    {title}
                  </label>
                  <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                    {item.category}
                  </span>
                  {specialBadge && (
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium border"
                      style={{
                        backgroundColor: "var(--accent-indigo-soft)",
                        color: "var(--accent-indigo)",
                        borderColor: "rgba(99, 102, 241, 0.3)",
                      }}
                    >
                      <Wrench className="w-3 h-3" />
                      {specialBadge}
                    </span>
                  )}
                  {item.requiresElevation && (
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium border"
                      style={{
                        backgroundColor: "var(--accent-amber-soft)",
                        color: "var(--accent-amber)",
                        borderColor: "rgba(245, 158, 11, 0.3)",
                      }}
                    >
                      <Lock className="w-3 h-3" />
                      {isPt ? "Requer Admin" : "Requires Admin"}
                    </span>
                  )}
                  {!item.accessible && (
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium border"
                      style={{
                        backgroundColor: "var(--accent-rose-soft)",
                        color: "var(--accent-rose)",
                        borderColor: "rgba(244, 63, 94, 0.3)",
                      }}
                    >
                      {isPt ? "Acesso Restrito" : "Restricted Access"}
                    </span>
                  )}
                </div>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                  {description}
                </p>
              </div>

              {/* Size & File Count */}
              <div className="text-right shrink-0">
                <div
                  className="text-base font-bold tabular-nums"
                  style={{
                    color:
                      item.totalBytes > 0
                        ? item.tier === "advanced"
                          ? "var(--accent-amber)"
                          : "var(--accent-primary)"
                        : "var(--text-muted)",
                  }}
                >
                  {formatBytes(item.totalBytes)}
                </div>
                <div className="text-xs text-[var(--text-muted)] tabular-nums">
                  {item.fileCount.toLocaleString()} {t.common.files}
                </div>
              </div>
            </div>

            {/* Resolved Paths Preview */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--text-muted)]">
                <FolderOpen className="w-3.5 h-3.5" />
                {isPt ? "Caminhos:" : "Paths:"}
              </span>
              {item.resolvedPaths.length === 0 ? (
                <code className="px-2 py-0.5 rounded text-[11px] font-mono bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                  {item.specialAction === "recycle_bin"
                    ? "$Recycle.Bin"
                    : isPt
                    ? "Gerenciado pelo sistema"
                    : "System managed"}
                </code>
              ) : (
                <>
                  {visiblePaths.map((p) => (
                    <code
                      key={p}
                      className="px-2 py-0.5 rounded text-[11px] font-mono bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)] break-all"
                    >
                      {p}
                    </code>
                  ))}
                  {remainingPathsCount > 0 && (
                    <button
                      type="button"
                      onClick={() => togglePathExpand(item.id)}
                      className="text-[11px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
                    >
                      {pathsExpanded
                        ? isPt
                          ? "Mostrar menos"
                          : "Show less"
                        : isPt
                        ? `+${remainingPathsCount} mais`
                        : `+${remainingPathsCount} more`}
                    </button>
                  )}
                </>
              )}
            </div>

            {/* Green Preserves Note Badge */}
            {preservesNote && (
              <div
                className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium border"
                style={{
                  backgroundColor: "var(--accent-emerald-soft)",
                  color: "var(--accent-emerald)",
                  borderColor: "rgba(16, 185, 129, 0.28)",
                }}
              >
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>
                  <strong className="font-semibold">
                    {t.cleaner.preservesLabel}:
                  </strong>{" "}
                  {preservesNote}
                </span>
              </div>
            )}

            {/* Item Warnings */}
            {item.warnings.length > 0 && (
              <div className="space-y-1">
                {item.warnings.map((w, idx) => (
                  <p
                    key={idx}
                    className="text-xs flex items-center gap-1.5 text-[var(--accent-amber)]"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{w}</span>
                  </p>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  };

  const confirmMessage = useMemo(() => {
    const lines: string[] = [];
    if (isPt) {
      lines.push(
        `Você está prestes a limpar ${selectedIds.size} alvo(s) selecionado(s), liberando até ${formatBytes(selectedMetrics.bytes)} (${selectedMetrics.files.toLocaleString()} arquivos).`
      );
      if (selectedMetrics.advancedCount > 0) {
        lines.push(
          `Atenção: ${selectedMetrics.advancedCount} alvo(s) avançado(s) (opt-in) também serão limpos.`
        );
      }
      lines.push(
        createRestorePoint
          ? "Um Ponto de Restauração do Windows será criado antes da limpeza."
          : "Nenhum Ponto de Restauração será criado (opção desmarcada)."
      );
      lines.push(
        "Senhas, cookies, sessões de login e documentos pessoais permanecem intactos."
      );
    } else {
      lines.push(
        `You are about to clean ${selectedIds.size} selected target(s), reclaiming up to ${formatBytes(selectedMetrics.bytes)} (${selectedMetrics.files.toLocaleString()} files).`
      );
      if (selectedMetrics.advancedCount > 0) {
        lines.push(
          `Notice: ${selectedMetrics.advancedCount} advanced opt-in target(s) are also selected.`
        );
      }
      lines.push(
        createRestorePoint
          ? "A Windows System Restore Point will be created prior to cleanup."
          : "No System Restore Point will be created (checkbox unchecked)."
      );
      lines.push(
        "Saved passwords, cookies, active sessions, and personal files remain untouched."
      );
    }
    return lines.join("\n\n");
  }, [isPt, selectedIds.size, selectedMetrics, createRestorePoint, formatBytes]);

  return (
    <div className="space-y-6">
      {/* Phase 1 Header & Analyze Action */}
      <section className="cs-card rounded-2xl p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border"
                style={{
                  backgroundColor: "var(--accent-primary-soft)",
                  color: "var(--accent-primary)",
                  borderColor: "var(--border-strong)",
                }}
              >
                <Sparkles className="w-3.5 h-3.5" />
                {isPt ? "Fase 1: Análise" : "Phase 1: Analyze"}
              </span>
              <span
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border"
                style={
                  report
                    ? {
                        backgroundColor: "var(--accent-emerald-soft)",
                        color: "var(--accent-emerald)",
                        borderColor: "rgba(16, 185, 129, 0.3)",
                      }
                    : {
                        backgroundColor: "var(--bg-elevated)",
                        color: "var(--text-muted)",
                        borderColor: "var(--border-subtle)",
                      }
                }
              >
                <Layers className="w-3.5 h-3.5" />
                {isPt ? "Fase 2: Revisar & Limpar" : "Phase 2: Review & Clean"}
              </span>
              {settings.dryRun && (
                <span
                  className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border"
                  style={{
                    backgroundColor: "var(--accent-amber-soft)",
                    color: "var(--accent-amber)",
                    borderColor: "rgba(245, 158, 11, 0.35)",
                  }}
                >
                  <FlaskConical className="w-3.5 h-3.5" />
                  {t.common.dryRunBadge}
                </span>
              )}
            </div>
            <h2 className="text-lg font-bold text-[var(--text-primary)]">
              {t.cleaner.title}
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              {t.cleaner.subtitle}
            </p>
          </div>

          <button
            type="button"
            onClick={() => void handleAnalyze()}
            disabled={analyzing || cleaning}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-all hover:opacity-95 disabled:opacity-60 cursor-pointer shrink-0"
            style={{ backgroundColor: "var(--accent-primary)" }}
          >
            {analyzing ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : report ? (
              <RotateCcw className="w-4 h-4" />
            ) : (
              <Search className="w-4 h-4" />
            )}
            <span>
              {analyzing ? t.cleaner.analyzing : t.cleaner.analyzeBtn}
            </span>
          </button>
        </div>

        {/* Dry-Run Info Strip */}
        {settings.dryRun && (
          <div
            className="px-4 py-2.5 rounded-xl text-xs font-medium flex items-center gap-2 border"
            style={{
              backgroundColor: "var(--accent-amber-soft)",
              color: "var(--accent-amber)",
              borderColor: "rgba(245, 158, 11, 0.35)",
            }}
          >
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{t.common.dryRunActive}</span>
          </div>
        )}

        {/* Error Banner */}
        {error && (
          <div
            className="px-4 py-3 rounded-xl text-xs font-medium flex items-center gap-2 border"
            style={{
              backgroundColor: "var(--accent-rose-soft)",
              color: "var(--accent-rose)",
              borderColor: "rgba(244, 63, 94, 0.35)",
            }}
          >
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              <strong>{t.common.errorTitle}:</strong> {error}
            </span>
          </div>
        )}

        {/* Pre-analysis Onboarding OR Summary KPIs */}
        {!report && !analyzing && (
          <div className="cs-surface rounded-xl p-5 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <div
                className="w-11 h-11 rounded-xl flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: "var(--accent-primary-soft)",
                  color: "var(--accent-primary)",
                }}
              >
                <HardDrive className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <p className="text-sm font-semibold text-[var(--text-primary)]">
                  {isPt
                    ? "Nenhum diretório foi limpo ainda — execute a análise somente leitura"
                    : "Nothing deleted yet — run a read-only space analysis first"}
                </p>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed max-w-2xl">
                  {isPt
                    ? "A Fase 1 mede arquivos temporários, cache do Windows Update, WER, miniaturas, Lixeira e caches de navegadores (preservando cookies, senhas e sessões). Alvos avançados como DISM WinSxS e caches de apps/dev ficam desmarcados por padrão."
                    : "Phase 1 measures Temp folders, Windows Update cache, WER, thumbnails, Recycle Bin, and browser caches (preserving cookies, passwords, and sessions). Advanced targets like DISM WinSxS and app/dev caches remain unchecked by default."}
                </p>
              </div>
            </div>
          </div>
        )}

        <ScanProgressBanner
          active={analyzing}
          scanKey="cleanerAnalyze"
          title={t.cleaner.analyzing}
          phases={
            isPt
              ? [
                  "Verificando pastas temporárias do Windows",
                  "Calculando caches de navegadores (preservando cookies)",
                  "Inspecionando alvos avançados e Lixeira",
                ]
              : [
                  "Scanning Windows temporary directories",
                  "Measuring browser caches (preserving cookies)",
                  "Inspecting advanced targets & Recycle Bin",
                ]
          }
          defaultEstimateSeconds={8}
          estimateRangeLabel="~3s – 15s"
          lastDurationMs={report?.durationMs ?? null}
        />

        {report && !analyzing && (
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              {/* Total Reclaimable */}
              <div className="cs-surface rounded-xl p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {t.cleaner.totalReclaimable}
                </p>
                <p className="mt-1 text-xl font-bold text-[var(--text-primary)] tabular-nums">
                  {formatBytes(report.totalReclaimableBytes)}
                </p>
                <p className="text-xs text-[var(--text-muted)] tabular-nums">
                  {report.items.length} {isPt ? "alvos" : "targets"}
                </p>
              </div>

              {/* Default Reclaimable */}
              <div className="cs-surface rounded-xl p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {t.cleaner.defaultTab}
                </p>
                <p
                  className="mt-1 text-xl font-bold tabular-nums"
                  style={{ color: "var(--accent-emerald)" }}
                >
                  {formatBytes(report.defaultReclaimableBytes)}
                </p>
                <p className="text-xs text-[var(--text-muted)] tabular-nums">
                  {defaultItems.length} {isPt ? "alvos seguros" : "safe targets"}
                </p>
              </div>

              {/* Advanced Reclaimable */}
              <div className="cs-surface rounded-xl p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {t.cleaner.advancedTab}
                </p>
                <p
                  className="mt-1 text-xl font-bold tabular-nums"
                  style={{ color: "var(--accent-amber)" }}
                >
                  {formatBytes(report.advancedReclaimableBytes)}
                </p>
                <p className="text-xs text-[var(--text-muted)] tabular-nums">
                  {advancedItems.length} {isPt ? "alvos opt-in" : "opt-in targets"}
                </p>
              </div>

              {/* Total Files */}
              <div className="cs-surface rounded-xl p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {isPt ? "Total de Arquivos" : "Total Files"}
                </p>
                <p className="mt-1 text-xl font-bold text-[var(--text-primary)] tabular-nums">
                  {report.totalFileCount.toLocaleString()}
                </p>
                <p className="text-xs text-[var(--text-muted)] tabular-nums">
                  {report.durationMs} ms
                </p>
              </div>

              {/* Selected Bytes */}
              <div
                className="rounded-xl p-3.5 border"
                style={{
                  backgroundColor: "var(--accent-primary-soft)",
                  borderColor: "var(--border-strong)",
                }}
              >
                <p
                  className="text-[11px] font-semibold uppercase tracking-wider"
                  style={{ color: "var(--accent-primary)" }}
                >
                  {t.cleaner.selectedReclaimable}
                </p>
                <p
                  className="mt-1 text-xl font-bold tabular-nums"
                  style={{ color: "var(--accent-primary)" }}
                >
                  {formatBytes(selectedMetrics.bytes)}
                </p>
                <p className="text-xs text-[var(--text-secondary)] tabular-nums">
                  {selectedIds.size}/{report.items.length}{" "}
                  {isPt ? "selecionados" : "selected"}
                </p>
              </div>
            </div>

            {report.simulated && (
              <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <FlaskConical className="w-3.5 h-3.5 text-[var(--accent-indigo)]" />
                <span>
                  {isPt
                    ? "Análise executada com dados simulados (fora do Windows)."
                    : "Analysis ran using simulated preview metrics (non-Windows runtime)."}
                </span>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Clean Result Banner */}
      {cleanResult && (
        <section
          className="cs-card rounded-2xl p-5 space-y-4 border"
          style={{
            borderColor: cleanResult.dryRun
              ? "rgba(245, 158, 11, 0.45)"
              : "rgba(16, 185, 129, 0.45)",
          }}
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div
                className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: cleanResult.dryRun
                    ? "var(--accent-amber-soft)"
                    : "var(--accent-emerald-soft)",
                  color: cleanResult.dryRun
                    ? "var(--accent-amber)"
                    : "var(--accent-emerald)",
                }}
              >
                {cleanResult.dryRun ? (
                  <FlaskConical className="w-5 h-5" />
                ) : (
                  <CheckCircle2 className="w-5 h-5" />
                )}
              </div>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-base font-bold text-[var(--text-primary)]">
                    {cleanResult.dryRun
                      ? t.cleaner.dryRunResult
                      : t.cleaner.reclaimedResult}
                  </h3>
                  {cleanResult.dryRun && (
                    <span
                      className="px-2 py-0.5 rounded-full text-xs font-semibold border"
                      style={{
                        backgroundColor: "var(--accent-amber-soft)",
                        color: "var(--accent-amber)",
                        borderColor: "rgba(245, 158, 11, 0.35)",
                      }}
                    >
                      {t.common.dryRunBadge}
                    </span>
                  )}
                  {cleanResult.simulated && (
                    <span
                      className="px-2 py-0.5 rounded-full text-xs font-semibold border"
                      style={{
                        backgroundColor: "var(--accent-indigo-soft)",
                        color: "var(--accent-indigo)",
                        borderColor: "rgba(99, 102, 241, 0.35)",
                      }}
                    >
                      {t.common.simulationBadge}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-4 text-sm text-[var(--text-secondary)] tabular-nums">
                  <span>
                    <strong className="text-[var(--text-primary)]">
                      {formatBytes(cleanResult.reclaimedBytes)}
                    </strong>{" "}
                    {cleanResult.dryRun
                      ? isPt
                        ? "seriam liberados"
                        : "would be freed"
                      : isPt
                      ? "liberados"
                      : "reclaimed"}
                  </span>
                  <span>
                    <strong className="text-[var(--text-primary)]">
                      {cleanResult.deletedFilesCount.toLocaleString()}
                    </strong>{" "}
                    {t.common.files}
                  </span>
                  <span>
                    <strong className="text-[var(--text-primary)]">
                      {cleanResult.cleanedTargetIds.length}
                    </strong>{" "}
                    {isPt ? "alvos processados" : "targets processed"}
                  </span>
                  <span>{cleanResult.durationMs} ms</span>
                </div>

                {cleanResult.restorePointResult && (
                  <p className="text-xs text-[var(--accent-emerald)] flex items-center gap-1.5 pt-1">
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      {cleanResult.restorePointResult.message}
                      {cleanResult.restorePointResult.sequenceNumber !== null
                        ? ` (#${cleanResult.restorePointResult.sequenceNumber})`
                        : ""}
                    </span>
                  </p>
                )}
              </div>
            </div>

            {cleanResult.skippedFiles.length > 0 ? (
              <button
                type="button"
                onClick={() => setShowSkippedFiles((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
              >
                <FileWarning className="w-3.5 h-3.5 text-[var(--accent-amber)]" />
                <span>
                  {t.cleaner.skippedFiles}: {cleanResult.skippedFiles.length}
                </span>
                {showSkippedFiles ? (
                  <ChevronUp className="w-3.5 h-3.5" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5" />
                )}
              </button>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                <ShieldCheck className="w-3.5 h-3.5 text-[var(--accent-emerald)]" />
                {t.cleaner.skippedFiles}: 0
              </span>
            )}
          </div>

          {cleanResult.errors.length > 0 && (
            <div
              className="rounded-xl p-3 text-xs space-y-1 border"
              style={{
                backgroundColor: "var(--accent-rose-soft)",
                color: "var(--accent-rose)",
                borderColor: "rgba(244, 63, 94, 0.3)",
              }}
            >
              {cleanResult.errors.map((errMsg, i) => (
                <p key={i}>{errMsg}</p>
              ))}
            </div>
          )}

          {showSkippedFiles && cleanResult.skippedFiles.length > 0 && (
            <div className="cs-surface rounded-xl p-3.5 space-y-2">
              <p className="text-xs font-semibold text-[var(--text-secondary)]">
                {isPt
                  ? "Arquivos em uso ou bloqueados ignorados com segurança (nenhuma operação falhou):"
                  : "Locked or in-use files safely skipped without aborting cleanup:"}
              </p>
              <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
                {cleanResult.skippedFiles.map((sf, idx) => (
                  <div
                    key={`${sf.targetId}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs"
                  >
                    <code className="font-mono text-[var(--text-primary)] break-all">
                      {sf.path}
                    </code>
                    <span className="text-[var(--accent-amber)] shrink-0">
                      [{sf.targetId}] {sf.reason}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* Phase 2: Targets Review & Action Bar */}
      {report && !analyzing && (
        <>
          {/* Section Switcher + Search + Action Bar */}
          <section className="cs-card rounded-2xl p-5 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              {/* Tabs */}
              <div
                role="tablist"
                aria-label={isPt ? "Níveis de limpeza" : "Cleanup tiers"}
                className="inline-flex flex-wrap items-center gap-1.5 p-1 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
              >
                {(
                  [
                    {
                      id: "all" as const,
                      label: isPt
                        ? `Todos (${report.items.length})`
                        : `All (${report.items.length})`,
                    },
                    {
                      id: "default" as const,
                      label: `${t.cleaner.defaultTab} (${defaultItems.length})`,
                    },
                    {
                      id: "advanced" as const,
                      label: `${t.cleaner.advancedTab} (${advancedItems.length})`,
                    },
                  ] as const
                ).map((tab) => {
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveTab(tab.id)}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer"
                      style={
                        active
                          ? {
                              backgroundColor: "var(--accent-primary)",
                              color: "#ffffff",
                            }
                          : {
                              color: "var(--text-secondary)",
                            }
                      }
                    >
                      {tab.label}
                    </button>
                  );
                })}
              </div>

              {/* Search Input */}
              <div className="relative w-full sm:w-64">
                <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t.common.search}
                  aria-label={t.common.search}
                  className="w-full pl-9 pr-3 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
                />
              </div>
            </div>

            {/* Section 1: Safe Cleanup (Default) */}
            {(activeTab === "all" || activeTab === "default") && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-1 border-b border-[var(--border-subtle)]">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h3 className="text-base font-bold text-[var(--text-primary)]">
                      {t.cleaner.defaultTab}
                    </h3>
                    <RiskBadge level="safe" />
                  </div>
                  <span className="text-xs text-[var(--text-muted)] tabular-nums">
                    {selectedMetrics.defaultCount}/{defaultItems.length}{" "}
                    {isPt ? "selecionados" : "selected"} •{" "}
                    {formatBytes(report.defaultReclaimableBytes)}
                  </span>
                </div>

                {filteredDefaultItems.length === 0 ? (
                  <p className="text-sm text-[var(--text-muted)] py-4 text-center">
                    {t.common.emptyState}
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {filteredDefaultItems.map(renderTargetCard)}
                  </div>
                )}
              </div>
            )}

            {/* Section 2: Advanced (Opt-in) */}
            {(activeTab === "all" || activeTab === "advanced") && (
              <div className="space-y-3 pt-2">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-1 border-b border-[var(--border-subtle)]">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h3 className="text-base font-bold text-[var(--text-primary)]">
                      {t.cleaner.advancedTab}
                    </h3>
                    <RiskBadge level="advanced" />
                  </div>
                  <span className="text-xs text-[var(--text-muted)] tabular-nums">
                    {selectedMetrics.advancedCount}/{advancedItems.length}{" "}
                    {isPt ? "selecionados" : "selected"} •{" "}
                    {formatBytes(report.advancedReclaimableBytes)}
                  </span>
                </div>

                {/* Clear Amber Warning Banner */}
                <div
                  className="rounded-xl p-3.5 flex items-start gap-2.5 text-xs border"
                  style={{
                    backgroundColor: "var(--accent-amber-soft)",
                    color: "var(--accent-amber)",
                    borderColor: "rgba(245, 158, 11, 0.35)",
                  }}
                >
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <p className="font-semibold">
                      {isPt
                        ? "Aviso de Limpeza Avançada (Opt-in)"
                        : "Advanced Cleanup Warning (Opt-in)"}
                    </p>
                    <p className="leading-relaxed opacity-95">
                      {t.cleaner.advancedWarning}
                    </p>
                  </div>
                </div>

                {filteredAdvancedItems.length === 0 ? (
                  <p className="text-sm text-[var(--text-muted)] py-4 text-center">
                    {t.common.emptyState}
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {filteredAdvancedItems.map(renderTargetCard)}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Action Bar */}
          <section className="cs-card rounded-2xl p-4 sticky bottom-4 z-10 border border-[var(--border-strong)]">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handleToggleDefaultSelection}
                  className="px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
                >
                  {allDefaultSelected
                    ? isPt
                      ? "Desmarcar Padrão"
                      : "Deselect Default"
                    : isPt
                    ? "Selecionar Padrão"
                    : "Select Default"}
                </button>

                <button
                  type="button"
                  onClick={handleDeselectAll}
                  disabled={selectedIds.size === 0}
                  className="px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors disabled:opacity-50 cursor-pointer"
                >
                  {t.common.deselectAll}
                </button>

                <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)] cursor-pointer select-none pl-1">
                  <input
                    type="checkbox"
                    checked={createRestorePoint}
                    onChange={(e) => setCreateRestorePoint(e.target.checked)}
                    className="h-4 w-4 rounded accent-cyan-500 cursor-pointer"
                  />
                  <span>{t.common.createRestorePoint}</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between lg:justify-end gap-4">
                <div className="text-xs text-[var(--text-secondary)] tabular-nums">
                  <span>{t.cleaner.selectedReclaimable}: </span>
                  <strong className="text-sm text-[var(--text-primary)]">
                    {formatBytes(selectedMetrics.bytes)}
                  </strong>{" "}
                  <span className="text-[var(--text-muted)]">
                    ({selectedIds.size}{" "}
                    {isPt ? "alvos" : "targets"})
                  </span>
                </div>

                <button
                  type="button"
                  onClick={handleCleanButtonClick}
                  disabled={selectedIds.size === 0 || cleaning || analyzing}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-opacity hover:opacity-95 disabled:opacity-50 cursor-pointer"
                  style={{
                    backgroundColor: settings.dryRun
                      ? "#d97706"
                      : "var(--accent-emerald)",
                  }}
                >
                  {cleaning ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : settings.dryRun ? (
                    <FlaskConical className="w-4 h-4" />
                  ) : (
                    <Trash2 className="w-4 h-4" />
                  )}
                  <span>
                    {cleaning
                      ? t.cleaner.cleaning
                      : settings.dryRun
                      ? `${t.cleaner.cleanSelected} (${isPt ? "Simular" : "Simulate"})`
                      : t.cleaner.cleanSelected}
                  </span>
                </button>
              </div>
            </div>
          </section>
        </>
      )}

      {/* Confirm Modal when !settings.dryRun */}
      <ConfirmModal
        open={confirmOpen}
        title={
          isPt
            ? "Confirmar limpeza de disco?"
            : "Confirm disk cleanup?"
        }
        message={confirmMessage}
        confirmLabel={t.cleaner.cleanSelected}
        cancelLabel={t.common.cancel}
        variant={selectedMetrics.advancedCount > 0 ? "warning" : "primary"}
        loading={cleaning}
        onConfirm={executeClean}
        onCancel={() => {
          if (!cleaning) setConfirmOpen(false);
        }}
      />
    </div>
  );
};

export default CleanerPage;
