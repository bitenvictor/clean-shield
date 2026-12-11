import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  FileCode2,
  FileJson,
  HardDrive,
  Loader2,
  MemoryStick,
  RefreshCw,
  Server,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { MetricCard } from "../components/MetricCard";
import type { PageId } from "../components/Sidebar";
import { useI18n } from "../i18n";
import { exportReport, getSystemMetrics } from "../services/tauriApi";
import type { AppSettings, ExportReportFormat, ExportReportResult, SystemMetrics } from "../types/api";

export interface DashboardPageProps {
  settings: AppSettings;
  onNavigate: (page: PageId) => void;
  onMetricsUpdate?: (metrics: SystemMetrics) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  settings,
  onNavigate,
  onMetricsUpdate,
}) => {
  const { t, language, formatBytes, formatDuration, formatDate } = useI18n();
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] = useState<ExportReportFormat | null>(null);
  const [exportResult, setExportResult] = useState<ExportReportResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const onMetricsUpdateRef = useRef(onMetricsUpdate);
  useEffect(() => {
    onMetricsUpdateRef.current = onMetricsUpdate;
  }, [onMetricsUpdate]);

  const fetchMetrics = useCallback(async () => {
    try {
      const data = await getSystemMetrics();
      setMetrics(data);
      setError(null);
      onMetricsUpdateRef.current?.(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    const load = async () => {
      try {
        const data = await getSystemMetrics();
        if (!active) return;
        setMetrics(data);
        setError(null);
        onMetricsUpdateRef.current?.(data);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (active) setLoading(false);
      }
    };

    void load();
    const timer = window.setInterval(() => {
      void load();
    }, 2500);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  const handleExport = async (format: ExportReportFormat) => {
    setExportingFormat(format);
    setExportError(null);
    setExportResult(null);
    try {
      const result = await exportReport({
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
      setExportResult(result);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    } finally {
      setExportingFormat(null);
    }
  };

  if (loading && !metrics) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="flex items-center gap-3 text-[var(--text-secondary)]">
          <Loader2 className="w-5 h-5 animate-spin text-[var(--accent-primary)]" />
          <span className="text-sm font-medium">{t.common.loading}</span>
        </div>
      </div>
    );
  }

  if (error && !metrics) {
    return (
      <div className="cs-card rounded-2xl p-6 border border-rose-500/30">
        <div className="flex items-center gap-3 text-[var(--accent-rose)]">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <div>
            <h2 className="font-semibold">{t.common.errorTitle}</h2>
            <p className="text-sm text-[var(--text-secondary)] mt-1">{error}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void fetchMetrics()}
          className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold bg-[var(--accent-primary)] text-white cursor-pointer"
        >
          <RefreshCw className="w-4 h-4" />
          <span>{t.common.refresh}</span>
        </button>
      </div>
    );
  }

  if (!metrics) return null;

  const primaryDisk = metrics.disks[0];
  const ramAccent =
    metrics.memoryUsagePercent > 85
      ? "rose"
      : metrics.memoryUsagePercent > 70
      ? "amber"
      : "cyan";
  const cpuAccent =
    metrics.cpuUsagePercent > 85
      ? "rose"
      : metrics.cpuUsagePercent > 65
      ? "amber"
      : "emerald";
  const diskAccent =
    primaryDisk && primaryDisk.usagePercent > 90
      ? "rose"
      : primaryDisk && primaryDisk.usagePercent > 75
      ? "amber"
      : "cyan";

  return (
    <div className="space-y-6">
      {/* Unified Diagnostics CTA Hero */}
      <section className="cs-card rounded-2xl p-6 relative overflow-hidden">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
          <div className="space-y-2 max-w-2xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] border border-[var(--border-strong)]">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{t.dashboard.quickHealthTitle}</span>
            </div>
            <h2 className="text-xl font-bold text-[var(--text-primary)]">
              {t.dashboard.healthyStatus}
            </h2>
            <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
              {t.dashboard.attentionStatus}
            </p>
            <div className="flex flex-wrap items-center gap-4 pt-1 text-xs text-[var(--text-muted)] tabular-nums">
              <span className="inline-flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
                {language === "pt-BR" ? "Atualizado:" : "Updated:"}{" "}
                {formatDate(metrics.collectedAt)}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-[var(--accent-emerald)]" />
                {metrics.processCount} {t.dashboard.processCount}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate("quickScan")}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-all hover:opacity-95 cursor-pointer"
              style={{
                background: "linear-gradient(135deg, #06b6d4, #0284c7)",
              }}
            >
              <Zap className="w-4 h-4" />
              <span>{t.dashboard.goToQuickScan}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleExport("html")}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] transition-colors disabled:opacity-60 cursor-pointer"
            >
              {exportingFormat === "html" ? (
                <Loader2 className="w-4 h-4 animate-spin text-[var(--accent-primary)]" />
              ) : (
                <FileCode2 className="w-4 h-4 text-[var(--accent-primary)]" />
              )}
              <span>{t.common.exportHtml}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleExport("json")}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] transition-colors disabled:opacity-60 cursor-pointer"
            >
              {exportingFormat === "json" ? (
                <Loader2 className="w-4 h-4 animate-spin text-[var(--accent-emerald)]" />
              ) : (
                <FileJson className="w-4 h-4 text-[var(--accent-emerald)]" />
              )}
              <span>{t.common.exportJson}</span>
            </button>
          </div>
        </div>

        {/* Export Result / Error Banner */}
        {exportResult && (
          <div
            className="mt-4 px-4 py-2.5 rounded-xl text-xs font-medium flex flex-wrap items-center justify-between gap-2 border"
            style={{
              backgroundColor: "var(--accent-emerald-soft)",
              color: "var(--accent-emerald)",
              borderColor: "rgba(16, 185, 129, 0.3)",
            }}
          >
            <span className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>
                {t.rollback.exportSuccess}: <code className="font-mono">{exportResult.filePath}</code>{" "}
                ({formatBytes(exportResult.sizeBytes)})
              </span>
            </span>
          </div>
        )}
        {exportError && (
          <div
            className="mt-4 px-4 py-2.5 rounded-xl text-xs font-medium flex items-center gap-2 border"
            style={{
              backgroundColor: "var(--accent-rose-soft)",
              color: "var(--accent-rose)",
              borderColor: "rgba(244, 63, 94, 0.3)",
            }}
          >
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{exportError}</span>
          </div>
        )}
      </section>

      {/* Primary KPI Metric Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          title={t.dashboard.ramUsage}
          value={`${formatBytes(metrics.usedMemoryBytes)} / ${formatBytes(metrics.totalMemoryBytes)}`}
          subtitle={`${language === "pt-BR" ? "Livre:" : "Free:"} ${formatBytes(
            metrics.freeMemoryBytes
          )}`}
          percent={metrics.memoryUsagePercent}
          accent={ramAccent}
          icon={<MemoryStick className="w-5 h-5" />}
        />

        <MetricCard
          title={t.dashboard.cpuUsage}
          value={`${metrics.cpuUsagePercent.toFixed(1)}%`}
          subtitle={`${metrics.systemInfo.cpuCores} cores · ${metrics.systemInfo.cpuBrand}`}
          percent={metrics.cpuUsagePercent}
          accent={cpuAccent}
          icon={<Cpu className="w-5 h-5" />}
        />

        <MetricCard
          title={t.dashboard.diskUsage}
          value={
            primaryDisk
              ? `${formatBytes(primaryDisk.usedBytes)} / ${formatBytes(primaryDisk.totalBytes)}`
              : "N/A"
          }
          subtitle={
            primaryDisk
              ? `${primaryDisk.mountPoint} · ${formatBytes(primaryDisk.availableBytes)} ${
                  language === "pt-BR" ? "livres" : "free"
                }`
              : undefined
          }
          percent={primaryDisk?.usagePercent}
          accent={diskAccent}
          icon={<HardDrive className="w-5 h-5" />}
        />

        <MetricCard
          title={t.dashboard.uptime}
          value={formatDuration(metrics.uptimeSeconds)}
          subtitle={`${metrics.processCount} ${t.dashboard.processCount} · Swap ${formatBytes(
            metrics.swapUsedBytes
          )}`}
          accent="cyan"
          icon={<Clock className="w-5 h-5" />}
        />
      </section>

      {/* Main Content Split: Top Processes + OS / Hardware Info */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Top Memory Processes Table */}
        <section className="cs-card rounded-2xl p-5 xl:col-span-2 flex flex-col">
          <div className="flex items-center justify-between gap-3 mb-4">
            <div>
              <h3 className="text-base font-semibold text-[var(--text-primary)]">
                {t.dashboard.topProcesses}
              </h3>
              <p className="text-xs text-[var(--text-muted)]">
                {language === "pt-BR"
                  ? "Atualização automática a cada 2,5 segundos"
                  : "Auto-refreshed every 2.5 seconds"}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void fetchMetrics()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{t.common.refresh}</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full table-fixed text-left border-collapse">
              <colgroup>
                <col className="w-[68px]" />
                <col />
                <col className="w-[116px]" />
                <col className="w-[68px]" />
              </colgroup>
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="py-2.5 px-3 font-semibold whitespace-nowrap">{t.dashboard.pid}</th>
                  <th className="py-2.5 px-3 font-semibold">{t.dashboard.processName}</th>
                  <th className="py-2.5 px-3 font-semibold text-right whitespace-nowrap">
                    {t.dashboard.memory}
                  </th>
                  <th className="py-2.5 px-3 font-semibold text-right whitespace-nowrap">
                    {t.dashboard.cpu}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)] text-sm">
                {metrics.topMemoryProcesses.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-[var(--text-muted)]">
                      {t.common.emptyState}
                    </td>
                  </tr>
                ) : (
                  metrics.topMemoryProcesses.map((proc) => {
                    const ramShare =
                      metrics.totalMemoryBytes > 0
                        ? Math.min(100, (proc.memoryBytes / metrics.totalMemoryBytes) * 100)
                        : 0;
                    return (
                      <tr
                        key={proc.pid}
                        className="hover:bg-[var(--bg-hover)]/45 transition-colors"
                      >
                        <td className="py-3 px-3 font-mono text-xs text-[var(--text-muted)] tabular-nums whitespace-nowrap">
                          {proc.pid}
                        </td>
                        <td className="py-3 px-3 min-w-0">
                          <div
                            className="font-medium text-[var(--text-primary)] truncate"
                            title={proc.name}
                          >
                            {proc.name}
                          </div>
                          {proc.exePath && (
                            <div
                              className="text-[11px] font-mono text-[var(--text-muted)] truncate"
                              title={proc.exePath}
                            >
                              {proc.exePath}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-3 text-right tabular-nums whitespace-nowrap">
                          <div className="font-semibold text-[var(--text-primary)]">
                            {formatBytes(proc.memoryBytes)}
                          </div>
                          <div className="mt-1 h-1.5 w-20 ml-auto rounded-full bg-[var(--bg-elevated)] overflow-hidden">
                            <div
                              className="h-full rounded-full bg-[var(--accent-primary)]"
                              style={{ width: `${Math.max(4, ramShare)}%` }}
                            />
                          </div>
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-xs font-semibold text-[var(--text-secondary)] tabular-nums whitespace-nowrap">
                          {proc.cpuUsagePercent.toFixed(1)}%
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* System Information & Storage Volumes Card */}
        <div className="space-y-6">
          <section className="cs-card rounded-2xl p-5">
            <div className="flex items-center gap-2.5 mb-4">
              <div
                className="w-9 h-9 rounded-xl flex items-center justify-center"
                style={{
                  backgroundColor: "var(--accent-primary-soft)",
                  color: "var(--accent-primary)",
                }}
              >
                <Server className="w-4 h-4" />
              </div>
              <h3 className="text-base font-semibold text-[var(--text-primary)]">
                {t.dashboard.osInfo}
              </h3>
            </div>

            <dl className="space-y-3 text-sm">
              <div className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--border-subtle)]">
                <dt className="text-[var(--text-muted)]">{t.dashboard.host}</dt>
                <dd className="font-mono text-xs font-semibold text-[var(--text-primary)] truncate">
                  {metrics.systemInfo.hostname}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--border-subtle)]">
                <dt className="text-[var(--text-muted)]">OS</dt>
                <dd className="text-right font-medium text-[var(--text-primary)] truncate">
                  {metrics.systemInfo.osName} ({metrics.systemInfo.osVersion})
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--border-subtle)]">
                <dt className="text-[var(--text-muted)]">Kernel</dt>
                <dd className="font-mono text-xs text-[var(--text-secondary)]">
                  {metrics.systemInfo.kernelVersion}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--border-subtle)]">
                <dt className="text-[var(--text-muted)]">{t.dashboard.architecture}</dt>
                <dd className="font-mono text-xs text-[var(--text-secondary)]">
                  {metrics.systemInfo.architecture}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--border-subtle)]">
                <dt className="text-[var(--text-muted)]">{t.dashboard.elevation}</dt>
                <dd>
                  <span
                    className="px-2.5 py-0.5 rounded-full text-xs font-semibold"
                    style={
                      metrics.systemInfo.isElevated
                        ? {
                            backgroundColor: "var(--accent-emerald-soft)",
                            color: "var(--accent-emerald)",
                          }
                        : {
                            backgroundColor: "var(--accent-amber-soft)",
                            color: "var(--accent-amber)",
                          }
                    }
                  >
                    {metrics.systemInfo.isElevated
                      ? t.common.adminBadge
                      : t.common.nonAdminBadge}
                  </span>
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 pt-1">
                <dt className="text-[var(--text-muted)]">{t.dashboard.mode}</dt>
                <dd>
                  <span
                    className="px-2.5 py-0.5 rounded-full text-xs font-semibold"
                    style={
                      metrics.systemInfo.isSimulation
                        ? {
                            backgroundColor: "var(--accent-indigo-soft)",
                            color: "var(--accent-indigo)",
                          }
                        : {
                            backgroundColor: "var(--accent-emerald-soft)",
                            color: "var(--accent-emerald)",
                          }
                    }
                  >
                    {metrics.systemInfo.isSimulation
                      ? t.common.simulationBadge
                      : language === "pt-BR"
                      ? "Windows Nativo"
                      : "Windows Native"}
                  </span>
                </dd>
              </div>
            </dl>
          </section>

          {/* Disks Breakdown */}
          {metrics.disks.length > 0 && (
            <section className="cs-card rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-[var(--accent-primary)]" />
                <span>{t.dashboard.diskUsage}</span>
              </h3>
              <div className="space-y-3">
                {metrics.disks.map((disk) => (
                  <div key={`${disk.mountPoint}-${disk.name}`} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-[var(--text-primary)] truncate">
                        {disk.name || disk.mountPoint}{" "}
                        <span className="text-[var(--text-muted)] font-mono">
                          ({disk.fileSystem})
                        </span>
                      </span>
                      <span className="tabular-nums text-[var(--text-secondary)]">
                        {disk.usagePercent.toFixed(1)}%
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-[var(--bg-elevated)] overflow-hidden border border-[var(--border-subtle)]">
                      <div
                        className="h-full rounded-full transition-all duration-300"
                        style={{
                          width: `${Math.min(100, Math.max(0, disk.usagePercent))}%`,
                          backgroundColor:
                            disk.usagePercent > 90
                              ? "var(--accent-rose)"
                              : disk.usagePercent > 75
                              ? "var(--accent-amber)"
                              : "var(--accent-primary)",
                        }}
                      />
                    </div>
                    <div className="flex justify-between text-[11px] text-[var(--text-muted)] tabular-nums">
                      <span>
                        {formatBytes(disk.usedBytes)}{" "}
                        {language === "pt-BR" ? "usados" : "used"}
                      </span>
                      <span>
                        {formatBytes(disk.availableBytes)}{" "}
                        {language === "pt-BR" ? "livres" : "free"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
};

export default DashboardPage;
