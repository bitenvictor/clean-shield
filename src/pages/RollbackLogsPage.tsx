import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  FileCode2,
  FileJson,
  FileText,
  History,
  Info,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { useI18n } from "../i18n";
import {
  createRestorePoint,
  exportReport,
  getAuditLogs,
  listSnapshots,
  restoreSnapshot,
} from "../services/tauriApi";
import type {
  AppSettings,
  AuditLevel,
  AuditLogEntry,
  ExportReportFormat,
  RollbackChangeKind,
  RollbackSnapshot,
} from "../types/api";

interface RollbackLogsPageProps {
  settings: AppSettings;
}

type RollbackSubTab = "snapshots" | "logs";

export const RollbackLogsPage: React.FC<RollbackLogsPageProps> = ({ settings }) => {
  const { t, language, formatBytes, formatDate } = useI18n();
  const tr = (pt: string, en: string) => (language === "pt-BR" ? pt : en);

  const [activeTab, setActiveTab] = useState<RollbackSubTab>("snapshots");
  const [snapshots, setSnapshots] = useState<RollbackSnapshot[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Top action states
  const [restorePointDesc, setRestorePointDesc] = useState("");
  const [creatingPoint, setCreatingPoint] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<ExportReportFormat | null>(null);

  // Snapshot expand / revert modal states
  const [expandedSnapshots, setExpandedSnapshots] = useState<Record<string, boolean>>({});
  const [pendingSnapshot, setPendingSnapshot] = useState<RollbackSnapshot | null>(null);
  const [reverting, setReverting] = useState(false);

  // Audit logs filter states
  const [levelFilter, setLevelFilter] = useState<"all" | AuditLevel>("all");
  const [logSearchQuery, setLogSearchQuery] = useState("");

  // Clipboard & feedback banner
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [banner, setBanner] = useState<{
    type: "success" | "error" | "warning";
    text: string;
    extraPath?: string;
  } | null>(null);

  const loadData = useCallback(async (isInitial = false) => {
    if (isInitial) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
    try {
      const [snaps, logs] = await Promise.all([listSnapshots(), getAuditLogs(200)]);
      setSnapshots(snaps);
      setAuditLogs(logs);
      if (isInitial && snaps.length > 0) {
        setExpandedSnapshots({ [snaps[0].id]: true });
      }
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadData(true);
  }, [loadData]);

  const handleCreateRestorePoint = async () => {
    setCreatingPoint(true);
    setBanner(null);
    try {
      const desc = restorePointDesc.trim() || "CleanShield Manual Checkpoint";
      const res = await createRestorePoint(desc);
      if (res.success) {
        setBanner({
          type: "success",
          text: res.sequenceNumber
            ? `${res.message} (#${res.sequenceNumber})`
            : res.message,
        });
        setRestorePointDesc("");
      } else {
        setBanner({
          type: "error",
          text: res.message,
        });
      }
      await loadData(false);
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setCreatingPoint(false);
    }
  };

  const handleExport = async (format: ExportReportFormat) => {
    setExportingFormat(format);
    setBanner(null);
    try {
      const res = await exportReport({
        format,
        outputPath: null,
        language: settings.language,
        includeMalware: true,
        includeCleaner: true,
        includeDebloat: true,
        includeAuditLogs: true,
        malwareReport: null,
        cleanerReport: null,
        debloatInventory: null,
      });
      if (res.success) {
        setBanner({
          type: "success",
          text: `${t.rollback.exportSuccess} (${formatBytes(res.sizeBytes)})`,
          extraPath: res.filePath,
        });
      } else {
        setBanner({
          type: "error",
          text: res.message,
        });
      }
      await loadData(false);
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setExportingFormat(null);
    }
  };

  const handleConfirmRestoreSnapshot = async () => {
    if (!pendingSnapshot) return;
    setReverting(true);
    setBanner(null);
    try {
      const res = await restoreSnapshot(pendingSnapshot.id);
      if (res.success) {
        setBanner({
          type: res.failedChanges.length > 0 ? "warning" : "success",
          text:
            res.failedChanges.length > 0
              ? `${res.message} (${tr("Falhas", "Failed")}: ${res.failedChanges.join(", ")})`
              : res.message,
        });
      } else {
        setBanner({
          type: "error",
          text: res.message,
        });
      }
      await loadData(false);
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setReverting(false);
      setPendingSnapshot(null);
    }
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const toggleExpand = (snapshotId: string) => {
    setExpandedSnapshots((prev) => ({
      ...prev,
      [snapshotId]: !prev[snapshotId],
    }));
  };

  const filteredLogs = useMemo(() => {
    const q = logSearchQuery.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (levelFilter !== "all" && entry.level !== levelFilter) return false;
      if (!q) return true;
      return (
        entry.module.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q) ||
        entry.level.toLowerCase().includes(q)
      );
    });
  }, [auditLogs, levelFilter, logSearchQuery]);

  const renderChangeKindLabel = (kind: RollbackChangeKind): string => {
    const labels: Record<RollbackChangeKind, string> = {
      serviceStartup: tr("Serviço", "Service"),
      scheduledTask: tr("Tarefa Agendada", "Scheduled Task"),
      registryValue: tr("Registro", "Registry"),
      startupItem: tr("Inicialização", "Startup"),
      uwpApp: tr("App UWP", "UWP App"),
      other: tr("Outro", "Other"),
    };
    return labels[kind];
  };

  const renderAuditLevelBadge = (level: AuditLevel) => {
    const config: Record<
      AuditLevel,
      { label: string; color: string; bg: string; icon: React.ReactNode }
    > = {
      info: {
        label: "INFO",
        color: "var(--accent-primary)",
        bg: "var(--accent-primary-soft)",
        icon: <Info className="w-3 h-3 shrink-0" />,
      },
      success: {
        label: "SUCCESS",
        color: "var(--accent-emerald)",
        bg: "var(--accent-emerald-soft)",
        icon: <CheckCircle2 className="w-3 h-3 shrink-0" />,
      },
      warning: {
        label: "WARNING",
        color: "var(--accent-amber)",
        bg: "var(--accent-amber-soft)",
        icon: <AlertTriangle className="w-3 h-3 shrink-0" />,
      },
      error: {
        label: "ERROR",
        color: "var(--accent-rose)",
        bg: "var(--accent-rose-soft)",
        icon: <XCircle className="w-3 h-3 shrink-0" />,
      },
    };
    const cfg = config[level];
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-bold tracking-wide border"
        style={{
          color: cfg.color,
          backgroundColor: cfg.bg,
          borderColor: "var(--border-subtle)",
        }}
      >
        {cfg.icon}
        <span>{cfg.label}</span>
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)] flex items-center gap-2.5">
            <History className="w-6 h-6 text-[var(--accent-primary)] shrink-0" />
            <span>{t.rollback.title}</span>
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-1">{t.rollback.subtitle}</p>
        </div>

        <button
          type="button"
          onClick={() => void loadData(false)}
          disabled={refreshing || loading}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold border border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer shrink-0"
        >
          <RefreshCw className={`w-4 h-4 ${refreshing ? "animate-spin" : ""}`} />
          <span>{t.common.refresh}</span>
        </button>
      </div>

      {/* Top Actions: Restore Point + Export Reports */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Create Windows Restore Point */}
        <div className="cs-card rounded-2xl p-5 xl:col-span-7 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[var(--accent-emerald)]" />
              <span>{tr("Ponto de Restauração do Windows", "Windows System Restore Point")}</span>
            </h2>
            {settings.dryRun && (
              <span
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{
                  backgroundColor: "var(--accent-amber-soft)",
                  color: "var(--accent-amber)",
                }}
              >
                {t.common.dryRunBadge}
              </span>
            )}
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={restorePointDesc}
              onChange={(e) => setRestorePointDesc(e.target.value)}
              placeholder={tr(
                "Descrição opcional (ex.: Antes da otimização)...",
                "Optional description (e.g., Pre-optimization checkpoint)..."
              )}
              className="flex-1 px-3.5 py-2 rounded-xl text-sm bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
            />
            <button
              type="button"
              onClick={() => void handleCreateRestorePoint()}
              disabled={creatingPoint}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed shrink-0"
              style={{
                backgroundColor: "var(--accent-emerald)",
                color: "#051912",
              }}
            >
              <ShieldCheck className={`w-4 h-4 ${creatingPoint ? "animate-pulse" : ""}`} />
              <span>
                {creatingPoint
                  ? t.rollback.restoringPoint
                  : t.rollback.createRestorePointBtn}
              </span>
            </button>
          </div>
        </div>

        {/* Export Technical Report */}
        <div className="cs-card rounded-2xl p-5 xl:col-span-5 space-y-3">
          <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <FileText className="w-4 h-4 text-[var(--accent-primary)]" />
            <span>{t.rollback.exportReportTitle}</span>
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            {tr(
              "Gera relatório completo em HTML responsivo ou JSON estruturado com trilha de auditoria.",
              "Generates a self-contained responsive HTML or structured JSON report including audit history."
            )}
          </p>
          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => void handleExport("html")}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold border border-[var(--border-strong)] bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              <FileCode2 className="w-4 h-4" />
              <span>
                {exportingFormat === "html" ? t.common.loading : t.common.exportHtml}
              </span>
            </button>

            <button
              type="button"
              onClick={() => void handleExport("json")}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
            >
              <FileJson className="w-4 h-4" />
              <span>
                {exportingFormat === "json" ? t.common.loading : t.common.exportJson}
              </span>
            </button>
          </div>
        </div>
      </section>

      {/* Feedback Banner */}
      {banner && (
        <div
          className="rounded-xl p-3.5 border flex items-start justify-between gap-3 text-sm"
          style={{
            backgroundColor:
              banner.type === "success"
                ? "var(--accent-emerald-soft)"
                : banner.type === "warning"
                ? "var(--accent-amber-soft)"
                : "var(--accent-rose-soft)",
            borderColor:
              banner.type === "success"
                ? "rgba(16, 185, 129, 0.35)"
                : banner.type === "warning"
                ? "rgba(245, 158, 11, 0.35)"
                : "rgba(244, 63, 94, 0.35)",
            color:
              banner.type === "success"
                ? "var(--accent-emerald)"
                : banner.type === "warning"
                ? "var(--accent-amber)"
                : "var(--accent-rose)",
          }}
        >
          <div className="space-y-1 flex-1 min-w-0">
            <div className="flex items-center gap-2 font-medium">
              {banner.type === "success" ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : banner.type === "warning" ? (
                <AlertTriangle className="w-4 h-4 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" />
              )}
              <span>{banner.text}</span>
            </div>
            {banner.extraPath && (
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono opacity-90 pl-6">
                <span className="break-all">{banner.extraPath}</span>
                <button
                  type="button"
                  onClick={() => void handleCopy("export-path", banner.extraPath!)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] cursor-pointer"
                >
                  {copiedKey === "export-path" ? (
                    <Check className="w-3 h-3 text-[var(--accent-emerald)]" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{tr("Copiar caminho", "Copy path")}</span>
                </button>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="opacity-75 hover:opacity-100 cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="inline-flex p-1 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] self-start">
          <button
            type="button"
            onClick={() => setActiveTab("snapshots")}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold transition-colors cursor-pointer ${
              activeTab === "snapshots"
                ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <RotateCcw className="w-4 h-4" />
            <span>{t.rollback.snapshotsTab}</span>
            <span className="px-2 py-0.5 rounded-full text-xs tabular-nums bg-[var(--bg-elevated)]">
              {snapshots.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("logs")}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold transition-colors cursor-pointer ${
              activeTab === "logs"
                ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <Clock className="w-4 h-4" />
            <span>{t.rollback.auditLogsTab}</span>
            <span className="px-2 py-0.5 rounded-full text-xs tabular-nums bg-[var(--bg-elevated)]">
              {auditLogs.length}
            </span>
          </button>
        </div>

        {/* Audit Logs Filters */}
        {activeTab === "logs" && (
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: "all", label: t.rollback.levelAll },
                  { id: "info", label: "Info" },
                  { id: "success", label: "Success" },
                  { id: "warning", label: "Warning" },
                  { id: "error", label: "Error" },
                ] as const
              ).map((lvl) => (
                <button
                  key={lvl.id}
                  type="button"
                  onClick={() => setLevelFilter(lvl.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                    levelFilter === lvl.id
                      ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] border-[var(--border-strong)]"
                      : "bg-[var(--bg-card)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {lvl.label}
                </button>
              ))}
            </div>

            <div className="relative min-w-[220px] flex-1 sm:flex-initial">
              <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={logSearchQuery}
                onChange={(e) => setLogSearchQuery(e.target.value)}
                placeholder={t.common.search}
                className="w-full pl-9 pr-3 py-1.5 rounded-xl text-sm bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
              />
            </div>
          </div>
        )}
      </div>

      {/* Content */}
      {loading ? (
        <div className="cs-card rounded-2xl p-10 text-center text-sm text-[var(--text-secondary)]">
          {t.common.loading}
        </div>
      ) : activeTab === "snapshots" ? (
        snapshots.length === 0 ? (
          <div className="cs-card rounded-2xl p-10 text-center">
            <p className="text-sm text-[var(--text-secondary)]">{t.rollback.noSnapshots}</p>
          </div>
        ) : (
          <div className="space-y-4">
            {snapshots.map((snap) => {
              const isExpanded = Boolean(expandedSnapshots[snap.id]);
              return (
                <article
                  key={snap.id}
                  className="cs-card rounded-2xl p-5 space-y-3.5 transition-colors hover:border-[var(--border-strong)]"
                >
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border"
                          style={{
                            backgroundColor: snap.restored
                              ? "var(--accent-emerald-soft)"
                              : "var(--accent-primary-soft)",
                            color: snap.restored
                              ? "var(--accent-emerald)"
                              : "var(--accent-primary)",
                            borderColor: snap.restored
                              ? "rgba(16, 185, 129, 0.35)"
                              : "var(--border-strong)",
                          }}
                        >
                          {snap.restored ? (
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          ) : (
                            <Clock className="w-3.5 h-3.5" />
                          )}
                          <span>
                            {snap.restored
                              ? t.rollback.restoredBadge
                              : t.rollback.pendingBadge}
                          </span>
                        </span>

                        <span className="px-2 py-0.5 rounded-md text-xs font-mono bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
                          {snap.operationType}
                        </span>

                        <span className="text-xs text-[var(--text-muted)] tabular-nums">
                          {formatDate(snap.createdAt)}
                        </span>

                        {snap.simulated && (
                          <span className="px-2 py-0.5 rounded-full text-[11px] bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-muted)]">
                            {t.common.simulationBadge}
                          </span>
                        )}
                      </div>

                      <h3 className="text-base font-semibold text-[var(--text-primary)]">
                        {snap.label}
                      </h3>

                      {snap.restored && snap.restoredAt && (
                        <p className="text-xs text-[var(--accent-emerald)]">
                          {tr("Revertido em", "Restored at")}: {formatDate(snap.restoredAt)}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => toggleExpand(snap.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronDown className="w-4 h-4" />
                        ) : (
                          <ChevronRight className="w-4 h-4" />
                        )}
                        <span>
                          {snap.changes.length} {t.rollback.revertCount}
                        </span>
                      </button>

                      <button
                        type="button"
                        onClick={() => setPendingSnapshot(snap)}
                        disabled={snap.restored || reverting}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                        style={{
                          backgroundColor: snap.restored
                            ? "var(--bg-elevated)"
                            : "var(--accent-amber-soft)",
                          color: snap.restored
                            ? "var(--text-muted)"
                            : "var(--accent-amber)",
                          borderColor: snap.restored
                            ? "var(--border-subtle)"
                            : "rgba(245, 158, 11, 0.35)",
                        }}
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>{t.rollback.restoreSnapshot}</span>
                      </button>
                    </div>
                  </div>

                  {/* Expandable Changes List */}
                  {isExpanded && (
                    <div className="cs-surface rounded-xl p-3 space-y-2.5">
                      {snap.changes.length === 0 ? (
                        <p className="text-xs text-[var(--text-muted)]">
                          {tr("Nenhuma alteração detalhada neste snapshot.", "No granular changes recorded in this snapshot.")}
                        </p>
                      ) : (
                        snap.changes.map((chg) => (
                          <div
                            key={chg.id}
                            className="p-3 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)] font-semibold text-[var(--text-secondary)]">
                                  {renderChangeKindLabel(chg.kind)}
                                </span>
                                <span className="font-semibold text-[var(--text-primary)]">
                                  {chg.displayName}
                                </span>
                                <span className="font-mono text-[var(--text-muted)]">
                                  ({chg.target})
                                </span>
                              </div>

                              <span
                                className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                                style={{
                                  backgroundColor: chg.reversible
                                    ? "var(--accent-emerald-soft)"
                                    : "var(--accent-amber-soft)",
                                  color: chg.reversible
                                    ? "var(--accent-emerald)"
                                    : "var(--accent-amber)",
                                }}
                              >
                                {chg.reversible
                                  ? tr("Reversível", "Reversible")
                                  : tr("Reinstalação manual", "Manual reinstall")}
                              </span>
                            </div>

                            <div className="flex flex-wrap items-center gap-2 font-mono">
                              <span className="px-2 py-0.5 rounded bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]">
                                {chg.previousState}
                              </span>
                              <ArrowRight className="w-3.5 h-3.5 text-[var(--text-muted)]" />
                              <span className="px-2 py-0.5 rounded bg-[var(--accent-amber-soft)] text-[var(--accent-amber)]">
                                {chg.newState}
                              </span>
                            </div>

                            {chg.revertCommandHint && (
                              <div className="flex flex-wrap items-center justify-between gap-2 p-2 rounded bg-[var(--bg-primary)] border border-[var(--border-subtle)]">
                                <code className="font-mono text-[var(--text-secondary)] break-all">
                                  {chg.revertCommandHint}
                                </code>
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleCopy(`hint-${chg.id}`, chg.revertCommandHint!)
                                  }
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                                >
                                  {copiedKey === `hint-${chg.id}` ? (
                                    <Check className="w-3 h-3 text-[var(--accent-emerald)]" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                  <span>{tr("Copiar", "Copy")}</span>
                                </button>
                              </div>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )
      ) : filteredLogs.length === 0 ? (
        <div className="cs-card rounded-2xl p-10 text-center">
          <p className="text-sm text-[var(--text-secondary)]">
            {auditLogs.length === 0 ? t.rollback.noLogs : t.common.emptyState}
          </p>
        </div>
      ) : (
        <div className="cs-card rounded-2xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-xs uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="py-3 px-4 font-semibold">
                    {tr("Data / Hora", "Timestamp")}
                  </th>
                  <th className="py-3 px-4 font-semibold">
                    {tr("Nível", "Level")}
                  </th>
                  <th className="py-3 px-4 font-semibold">
                    {tr("Módulo", "Module")}
                  </th>
                  <th className="py-3 px-4 font-semibold">
                    {tr("Ação", "Action")}
                  </th>
                  <th className="py-3 px-4 font-semibold">
                    {tr("Modo", "Mode")}
                  </th>
                  <th className="py-3 px-4 font-semibold">
                    {tr("Detalhes", "Details")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredLogs.map((entry) => (
                  <tr
                    key={entry.id}
                    className="hover:bg-[var(--bg-elevated)] transition-colors align-top"
                  >
                    <td className="py-3 px-4 text-xs text-[var(--text-secondary)] tabular-nums whitespace-nowrap">
                      {formatDate(entry.timestamp)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {renderAuditLevelBadge(entry.level)}
                    </td>
                    <td className="py-3 px-4 text-xs font-mono text-[var(--text-primary)] whitespace-nowrap">
                      {entry.module}
                    </td>
                    <td className="py-3 px-4 text-xs font-mono text-[var(--accent-primary)] whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex flex-wrap gap-1">
                        {entry.dryRun && (
                          <span
                            className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                            style={{
                              backgroundColor: "var(--accent-amber-soft)",
                              color: "var(--accent-amber)",
                            }}
                          >
                            Dry-Run
                          </span>
                        )}
                        {entry.simulated && (
                          <span className="px-2 py-0.5 rounded-full text-[11px] bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-muted)]">
                            {tr("Simulado", "Simulated")}
                          </span>
                        )}
                        {!entry.dryRun && !entry.simulated && (
                          <span className="text-xs text-[var(--text-muted)]">—</span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-xs text-[var(--text-secondary)] min-w-[260px]">
                      {entry.details}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <ConfirmModal
        open={pendingSnapshot !== null}
        title={tr("Reverter snapshot de configuração?", "Revert configuration snapshot?")}
        message={
          pendingSnapshot
            ? `${tr(
                `Deseja reverter "${pendingSnapshot.label}" (${pendingSnapshot.changes.length} alterações)?`,
                `Do you want to revert "${pendingSnapshot.label}" (${pendingSnapshot.changes.length} changes)?`
              )}${settings.dryRun ? `\n\n${t.common.dryRunActive}` : ""}`
            : ""
        }
        confirmLabel={t.rollback.restoreSnapshot}
        cancelLabel={t.common.cancel}
        variant="warning"
        loading={reverting}
        onConfirm={() => void handleConfirmRestoreSnapshot()}
        onCancel={() => {
          if (!reverting) setPendingSnapshot(null);
        }}
      />
    </div>
  );
};

export default RollbackLogsPage;
