import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HardDrive,
  History,
  Loader2,
  PackageX,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Zap,
} from "lucide-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { MetricCard } from "../components/MetricCard";
import { RiskBadge } from "../components/RiskBadge";
import { ScanProgressBanner } from "../components/ScanProgressBanner";
import { useI18n } from "../i18n";
import { applyQuickScan, runQuickScanPreview } from "../services/tauriApi";
import type {
  AppSettings,
  QuickScanApplyResult,
  QuickScanPreview,
} from "../types/api";

export interface QuickScanPageProps {
  settings: AppSettings;
}

export const QuickScanPage: React.FC<QuickScanPageProps> = ({ settings }) => {
  const { t, language, formatBytes, formatDate } = useI18n();

  const [preview, setPreview] = useState<QuickScanPreview | null>(null);
  const [scanning, setScanning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [applyResult, setApplyResult] = useState<QuickScanApplyResult | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  // Interactive selections
  const [selectedFindings, setSelectedFindings] = useState<string[]>([]);
  const [selectedCleanTargets, setSelectedCleanTargets] = useState<string[]>([]);
  const [selectedUwp, setSelectedUwp] = useState<string[]>([]);
  const [selectedServices, setSelectedServices] = useState<string[]>([]);
  const [selectedTasks, setSelectedTasks] = useState<string[]>([]);
  const [createRestorePoint, setCreateRestorePoint] = useState<boolean>(
    settings.autoRestorePoint
  );

  const handleRunPreview = async () => {
    setScanning(true);
    setError(null);
    setApplyResult(null);
    try {
      const data = await runQuickScanPreview();
      setPreview(data);

      setSelectedFindings(
        data.malwareReport.findings.filter((f) => f.quarantinable).map((f) => f.id)
      );
      setSelectedCleanTargets(
        data.cleanerReport.items
          .filter((item) => item.tier === "default" && item.selectedByDefault)
          .map((item) => item.id)
      );
      setSelectedUwp(
        data.recommendedBloatware
          .filter((app) => !app.isProtected && app.installed)
          .map((app) => app.packageName)
      );
      setSelectedServices(data.recommendedServices.map((svc) => svc.name));
      setSelectedTasks(data.recommendedTasks.map((task) => task.taskPath));
      setCreateRestorePoint(settings.autoRestorePoint);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const safeCleanerItems = useMemo(() => {
    if (!preview) return [];
    return preview.cleanerReport.items.filter((item) => item.tier === "default");
  }, [preview]);

  const selectedDiskBytes = useMemo(() => {
    return safeCleanerItems
      .filter((item) => selectedCleanTargets.includes(item.id))
      .reduce((sum, item) => sum + item.totalBytes, 0);
  }, [safeCleanerItems, selectedCleanTargets]);

  const selectedRamMb = useMemo(() => {
    if (!preview) return 0;
    return preview.recommendedBloatware
      .filter((app) => selectedUwp.includes(app.packageName))
      .reduce((sum, app) => sum + app.estimatedRamMb, 0);
  }, [preview, selectedUwp]);

  const totalSelectedCount =
    selectedFindings.length +
    selectedCleanTargets.length +
    selectedUwp.length +
    selectedServices.length +
    selectedTasks.length;

  const toggleItem = (list: string[], value: string, setter: (next: string[]) => void) => {
    if (list.includes(value)) {
      setter(list.filter((item) => item !== value));
    } else {
      setter([...list, value]);
    }
  };

  const executeApply = async () => {
    setApplying(true);
    setError(null);
    try {
      const hasDebloat =
        selectedUwp.length > 0 ||
        selectedServices.length > 0 ||
        selectedTasks.length > 0;
      const result = await applyQuickScan({
        cleanTargetIds: selectedCleanTargets,
        quarantineFindingIds: selectedFindings,
        debloatProfile: hasDebloat ? "recommended" : null,
        uwpPackageNames: selectedUwp,
        disableServiceNames: selectedServices,
        disableTaskPaths: selectedTasks,
        createRestorePoint,
        dryRun: settings.dryRun,
      });
      setApplyResult(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setConfirmOpen(false);
      setApplying(false);
    }
  };

  const handleApplyClick = () => {
    if (totalSelectedCount === 0 || applying) return;
    if (settings.dryRun) {
      void executeApply();
    } else {
      setConfirmOpen(true);
    }
  };

  const confirmMessage =
    language === "pt-BR"
      ? `Você está prestes a aplicar as ações selecionadas no sistema real:\n• Quarentena: ${selectedFindings.length} achado(s)\n• Limpeza segura: ${selectedCleanTargets.length} alvo(s) (${formatBytes(selectedDiskBytes)})\n• Debloat / Serviços / Telemetria: ${selectedUwp.length + selectedServices.length + selectedTasks.length} item(ns)\n• Ponto de Restauração: ${createRestorePoint ? "Sim" : "Não"}`
      : `You are about to apply the selected actions to your live system:\n• Quarantine: ${selectedFindings.length} finding(s)\n• Safe cleanup: ${selectedCleanTargets.length} target(s) (${formatBytes(selectedDiskBytes)})\n• Debloat / Services / Telemetry: ${selectedUwp.length + selectedServices.length + selectedTasks.length} item(s)\n• System Restore Point: ${createRestorePoint ? "Yes" : "No"}`;

  return (
    <div className="space-y-6">
      {/* Guided Action Header */}
      <section className="cs-card rounded-2xl p-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="space-y-1.5">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full text-xs font-semibold bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]">
            <Zap className="w-3.5 h-3.5" />
            <span>
              {language === "pt-BR" ? "Varredura Inteligente" : "Smart Guided Scan"}
            </span>
          </div>
          <h2 className="text-xl font-bold text-[var(--text-primary)]">
            {t.quickScan.title}
          </h2>
          <p className="text-sm text-[var(--text-secondary)] max-w-2xl">
            {t.quickScan.subtitle}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleRunPreview()}
          disabled={scanning || applying}
          className="inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl text-sm font-semibold text-white shadow-sm transition-all hover:opacity-95 disabled:opacity-60 shrink-0 cursor-pointer"
          style={{ background: "linear-gradient(135deg, #06b6d4, #0284c7)" }}
        >
          {scanning ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4" />
          )}
          <span>{scanning ? t.quickScan.scanning : t.quickScan.runPreview}</span>
        </button>
      </section>

      <ScanProgressBanner
        active={scanning}
        scanKey="quickScan"
        title={t.quickScan.scanning}
        phases={
          language === "pt-BR"
            ? [
                "Coletando métricas e entradas de persistência",
                "Verificando assinaturas no Microsoft Defender",
                "Analisando arquivos locais (heurística e SHA-256)",
                "Medindo temporários e inventário de apps",
              ]
            : [
                "Collecting metrics & persistence entries",
                "Running Microsoft Defender quick check",
                "Scanning local files (heuristics & SHA-256)",
                "Measuring temp junk & app inventory",
              ]
        }
        defaultEstimateSeconds={60}
        estimateRangeLabel="~45s – 2 min"
        lastDurationMs={preview?.durationMs ?? null}
      />

      {settings.dryRun && (
        <div
          className="px-4 py-3 rounded-xl text-sm font-medium flex items-center gap-2.5 border"
          style={{
            backgroundColor: "var(--accent-amber-soft)",
            color: "var(--accent-amber)",
            borderColor: "rgba(245, 158, 11, 0.35)",
          }}
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{t.quickScan.dryRunNotice}</span>
        </div>
      )}

      {error && (
        <div
          className="px-4 py-3 rounded-xl text-sm font-medium flex items-center gap-2.5 border"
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

      {/* Results Summary Panel */}
      {applyResult && (
        <section className="cs-card rounded-2xl p-6 border border-emerald-500/35 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-[var(--accent-emerald)]">
              <CheckCircle2 className="w-6 h-6 shrink-0" />
              <div>
                <h3 className="text-base font-bold text-[var(--text-primary)]">
                  {t.quickScan.applySuccess}
                </h3>
                <p className="text-xs text-[var(--text-muted)]">
                  {formatDate(applyResult.completedAt)}
                  {applyResult.dryRun ? ` · ${t.common.dryRunBadge}` : ""}
                  {applyResult.simulated ? ` · ${t.common.simulationBadge}` : ""}
                </p>
              </div>
            </div>

            {applyResult.snapshotId && (
              <span className="px-3 py-1 rounded-full text-xs font-mono font-semibold bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]">
                Snapshot: {applyResult.snapshotId}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="cs-surface rounded-xl p-4">
              <p className="text-xs font-semibold text-[var(--text-muted)] uppercase">
                {t.quickScan.findingsSection}
              </p>
              <p className="mt-1 text-lg font-bold text-[var(--text-primary)] tabular-nums">
                {applyResult.quarantineResults.filter((r) => r.success).length}{" "}
                {language === "pt-BR" ? "isolado(s)" : "quarantined"}
              </p>
            </div>

            <div className="cs-surface rounded-xl p-4">
              <p className="text-xs font-semibold text-[var(--text-muted)] uppercase">
                {t.cleaner.reclaimedResult}
              </p>
              <p className="mt-1 text-lg font-bold text-[var(--accent-emerald)] tabular-nums">
                {formatBytes(applyResult.cleanResult?.reclaimedBytes ?? 0)}
              </p>
              {applyResult.cleanResult && (
                <p className="text-xs text-[var(--text-muted)]">
                  {applyResult.cleanResult.deletedFilesCount} {t.common.files}
                </p>
              )}
            </div>

            <div className="cs-surface rounded-xl p-4">
              <p className="text-xs font-semibold text-[var(--text-muted)] uppercase">
                {t.quickScan.debloatSection}
              </p>
              <p className="mt-1 text-lg font-bold text-[var(--text-primary)] tabular-nums">
                {applyResult.debloatResult?.appliedCount ?? 0}{" "}
                {language === "pt-BR" ? "otimização(ões)" : "applied"}
              </p>
              {applyResult.restorePointResult && (
                <p className="text-xs text-[var(--accent-emerald)] mt-0.5">
                  {applyResult.restorePointResult.message}
                </p>
              )}
            </div>
          </div>

          {applyResult.errors.length > 0 && (
            <div
              className="p-3 rounded-xl text-xs space-y-1 border"
              style={{
                backgroundColor: "var(--accent-rose-soft)",
                color: "var(--accent-rose)",
                borderColor: "rgba(244, 63, 94, 0.3)",
              }}
            >
              {applyResult.errors.map((errMsg, idx) => (
                <p key={idx}>{errMsg}</p>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Initial Empty State */}
      {!preview && !scanning && (
        <section className="cs-card rounded-2xl p-10 text-center space-y-4">
          <div
            className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center"
            style={{
              backgroundColor: "var(--accent-primary-soft)",
              color: "var(--accent-primary)",
            }}
          >
            <ShieldCheck className="w-8 h-8" />
          </div>
          <div className="max-w-md mx-auto space-y-1.5">
            <h3 className="text-base font-semibold text-[var(--text-primary)]">
              {t.quickScan.summaryTitle}
            </h3>
            <p className="text-sm text-[var(--text-secondary)]">
              {t.quickScan.nothingToClean}
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-2xl mx-auto pt-2 text-left text-xs text-[var(--text-secondary)]">
            <div className="cs-surface rounded-xl p-3">
              <p className="font-semibold text-[var(--text-primary)]">
                1. {t.quickScan.findingsSection}
              </p>
              <p className="mt-1 text-[var(--text-muted)]">
                Defender, Run keys, scheduled tasks &amp; IOC hashes.
              </p>
            </div>
            <div className="cs-surface rounded-xl p-3">
              <p className="font-semibold text-[var(--text-primary)]">
                2. {t.quickScan.cleanerSection}
              </p>
              <p className="mt-1 text-[var(--text-muted)]">
                {language === "pt-BR"
                  ? "Temp, caches e Lixeira preservando senhas e cookies."
                  : "Temp, caches & Recycle Bin preserving passwords and cookies."}
              </p>
            </div>
            <div className="cs-surface rounded-xl p-3">
              <p className="font-semibold text-[var(--text-primary)]">
                3. {t.quickScan.debloatSection}
              </p>
              <p className="mt-1 text-[var(--text-muted)]">
                {language === "pt-BR"
                  ? "Apps pré-instalados e serviços de telemetria seguros."
                  : "Safe preinstalled bloatware and telemetry services."}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Preview Loaded */}
      {preview && (
        <>
          {/* Summary KPIs */}
          <section className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <MetricCard
              title={t.quickScan.threatsFound}
              value={`${preview.threatCount}`}
              subtitle={`${preview.malwareReport.scannedFiles} ${t.common.files} · ${preview.durationMs} ms`}
              accent={preview.threatCount > 0 ? "rose" : "emerald"}
              icon={<ShieldAlert className="w-5 h-5" />}
            />

            <MetricCard
              title={t.quickScan.reclaimableDisk}
              value={formatBytes(selectedDiskBytes)}
              subtitle={`${language === "pt-BR" ? "Total seguro:" : "Safe total:"} ${formatBytes(
                preview.estimatedDiskRecoveryBytes
              )}`}
              accent="cyan"
              icon={<HardDrive className="w-5 h-5" />}
            />

            <MetricCard
              title={t.quickScan.reclaimableRam}
              value={`${selectedRamMb} MB`}
              subtitle={`${preview.recommendedBloatware.length} apps · ${preview.recommendedServices.length} svc · ${preview.recommendedTasks.length} tasks`}
              accent="emerald"
              icon={<Cpu className="w-5 h-5" />}
            />
          </section>

          {/* Section 1: Suspicious Findings */}
          <section className="cs-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="w-5 h-5 text-[var(--accent-rose)]" />
                <h3 className="text-base font-semibold text-[var(--text-primary)]">
                  {t.quickScan.findingsSection} ({preview.malwareReport.findings.length})
                </h3>
              </div>

              {preview.malwareReport.findings.some((f) => f.quarantinable) && (
                <div className="flex items-center gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedFindings(
                        preview.malwareReport.findings
                          .filter((f) => f.quarantinable)
                          .map((f) => f.id)
                      )
                    }
                    className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {t.common.selectAll}
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedFindings([])}
                    className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {t.common.deselectAll}
                  </button>
                </div>
              )}
            </div>

            {preview.malwareReport.findings.length === 0 ? (
              <div className="cs-surface rounded-xl p-4 flex items-center gap-2.5 text-sm text-[var(--accent-emerald)]">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{t.malware.noFindings}</span>
              </div>
            ) : (
              <div className="space-y-2.5">
                {preview.malwareReport.findings.map((finding) => {
                  const checked = selectedFindings.includes(finding.id);
                  return (
                    <label
                      key={finding.id}
                      className={`cs-surface rounded-xl p-3.5 flex items-start gap-3 transition-colors ${
                        finding.quarantinable ? "cursor-pointer hover:bg-[var(--bg-hover)]/40" : "opacity-75"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!finding.quarantinable}
                        onChange={() =>
                          toggleItem(selectedFindings, finding.id, setSelectedFindings)
                        }
                        className="mt-1 h-4 w-4 rounded accent-cyan-500"
                      />
                      <div className="flex-1 min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <RiskBadge level={finding.severity} />
                          <span className="text-[11px] font-mono uppercase px-2 py-0.5 rounded bg-[var(--bg-card)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                            {finding.source}
                          </span>
                          <span className="font-semibold text-sm text-[var(--text-primary)]">
                            {finding.title}
                          </span>
                        </div>
                        <p className="text-xs text-[var(--text-secondary)]">
                          {finding.description}
                        </p>
                        {(finding.filePath || finding.processName) && (
                          <p className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                            {finding.filePath ?? finding.processName}
                          </p>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
          </section>

          {/* Section 2: Safe Cleaner Targets */}
          <section className="cs-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <Sparkles className="w-5 h-5 text-[var(--accent-primary)]" />
                <h3 className="text-base font-semibold text-[var(--text-primary)]">
                  {t.quickScan.cleanerSection} ({safeCleanerItems.length})
                </h3>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setSelectedCleanTargets(safeCleanerItems.map((i) => i.id))}
                  className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {t.common.selectAll}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedCleanTargets([])}
                  className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {t.common.deselectAll}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {safeCleanerItems.map((item) => {
                const checked = selectedCleanTargets.includes(item.id);
                const name = language === "pt-BR" ? item.namePt : item.nameEn;
                const desc = language === "pt-BR" ? item.descriptionPt : item.descriptionEn;
                const preserves =
                  language === "pt-BR" ? item.preservesNotePt : item.preservesNoteEn;

                return (
                  <label
                    key={item.id}
                    className="cs-surface rounded-xl p-3.5 flex items-start gap-3 cursor-pointer hover:bg-[var(--bg-hover)]/40 transition-colors"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        toggleItem(selectedCleanTargets, item.id, setSelectedCleanTargets)
                      }
                      className="mt-1 h-4 w-4 rounded accent-cyan-500"
                    />
                    <div className="flex-1 min-w-0 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sm text-[var(--text-primary)] truncate">
                          {name}
                        </span>
                        <span className="text-xs font-bold tabular-nums text-[var(--accent-primary)] shrink-0">
                          {formatBytes(item.totalBytes)}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)]">{desc}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]">
                          <ShieldCheck className="w-3 h-3 shrink-0" />
                          {preserves}
                        </span>
                        <span className="text-[11px] text-[var(--text-muted)] tabular-nums">
                          {item.fileCount} {t.common.files}
                        </span>
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </section>

          {/* Section 3: Recommended Bloatware, Services & Telemetry */}
          <section className="cs-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <PackageX className="w-5 h-5 text-[var(--accent-emerald)]" />
                <h3 className="text-base font-semibold text-[var(--text-primary)]">
                  {t.quickScan.debloatSection}
                </h3>
              </div>

              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedUwp(
                      preview.recommendedBloatware
                        .filter((a) => !a.isProtected && a.installed)
                        .map((a) => a.packageName)
                    );
                    setSelectedServices(preview.recommendedServices.map((s) => s.name));
                    setSelectedTasks(preview.recommendedTasks.map((tk) => tk.taskPath));
                  }}
                  className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {t.common.selectAll}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedUwp([]);
                    setSelectedServices([]);
                    setSelectedTasks([]);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {t.common.deselectAll}
                </button>
              </div>
            </div>

            <div className="space-y-2.5">
              {/* Recommended UWP Bloatware */}
              {preview.recommendedBloatware.map((app) => {
                const checked = selectedUwp.includes(app.packageName);
                const disabled = app.isProtected;
                return (
                  <label
                    key={app.id}
                    className={`cs-surface rounded-xl p-3.5 flex items-start gap-3 ${
                      disabled ? "opacity-60" : "cursor-pointer hover:bg-[var(--bg-hover)]/40"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabled}
                      onChange={() => toggleItem(selectedUwp, app.packageName, setSelectedUwp)}
                      className="mt-1 h-4 w-4 rounded accent-cyan-500"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-sm text-[var(--text-primary)]">
                            {app.displayName}
                          </span>
                          <RiskBadge level={app.isProtected ? "protected" : app.riskLevel} />
                          <span className="text-[11px] px-2 py-0.5 rounded bg-[var(--bg-card)] text-[var(--text-muted)]">
                            UWP App
                          </span>
                        </div>
                        <span className="text-xs font-semibold text-[var(--accent-emerald)] tabular-nums">
                          ~{app.estimatedRamMb} MB RAM
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] mt-1">
                        {language === "pt-BR" ? app.descriptionPt : app.descriptionEn}
                      </p>
                    </div>
                  </label>
                );
              })}

              {/* Recommended Services */}
              {preview.recommendedServices.map((svc) => {
                const checked = selectedServices.includes(svc.name);
                return (
                  <label
                    key={svc.id}
                    className="cs-surface rounded-xl p-3.5 flex items-start gap-3 cursor-pointer hover:bg-[var(--bg-hover)]/40"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        toggleItem(selectedServices, svc.name, setSelectedServices)
                      }
                      className="mt-1 h-4 w-4 rounded accent-cyan-500"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-sm text-[var(--text-primary)]">
                            {svc.displayName}
                          </span>
                          <RiskBadge level={svc.riskLevel} />
                          <span className="text-[11px] px-2 py-0.5 rounded bg-[var(--bg-card)] text-[var(--text-muted)]">
                            {language === "pt-BR" ? "Serviço" : "Service"}
                          </span>
                        </div>
                        <span className="text-[11px] font-mono text-[var(--text-muted)]">
                          {svc.startupType} → {svc.recommendedStartupType}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] mt-1">
                        {language === "pt-BR" ? svc.descriptionPt : svc.descriptionEn}
                      </p>
                    </div>
                  </label>
                );
              })}

              {/* Recommended Telemetry Tasks */}
              {preview.recommendedTasks.map((task) => {
                const checked = selectedTasks.includes(task.taskPath);
                return (
                  <label
                    key={task.id}
                    className="cs-surface rounded-xl p-3.5 flex items-start gap-3 cursor-pointer hover:bg-[var(--bg-hover)]/40"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        toggleItem(selectedTasks, task.taskPath, setSelectedTasks)
                      }
                      className="mt-1 h-4 w-4 rounded accent-cyan-500"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-sm text-[var(--text-primary)]">
                            {task.displayName}
                          </span>
                          <RiskBadge level={task.riskLevel} />
                          <span className="text-[11px] px-2 py-0.5 rounded bg-[var(--bg-card)] text-[var(--text-muted)]">
                            {language === "pt-BR" ? "Tarefa" : "Task"}
                          </span>
                        </div>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] mt-1">
                        {language === "pt-BR" ? task.descriptionPt : task.descriptionEn}
                      </p>
                      <p className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5 truncate">
                        {task.taskPath}
                      </p>
                    </div>
                  </label>
                );
              })}

              {preview.recommendedBloatware.length === 0 &&
                preview.recommendedServices.length === 0 &&
                preview.recommendedTasks.length === 0 && (
                  <div className="cs-surface rounded-xl p-4 text-sm text-[var(--text-muted)]">
                    {t.common.emptyState}
                  </div>
                )}
            </div>
          </section>

          {/* Bottom Apply Action Bar */}
          <section className="cs-card rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <label className="inline-flex items-center gap-2.5 text-sm text-[var(--text-primary)] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={createRestorePoint}
                onChange={(e) => setCreateRestorePoint(e.target.checked)}
                className="h-4 w-4 rounded accent-cyan-500"
              />
              <History className="w-4 h-4 text-[var(--accent-primary)]" />
              <span>{t.common.createRestorePoint}</span>
            </label>

            <div className="flex items-center gap-3">
              <span className="text-xs text-[var(--text-muted)] tabular-nums">
                {totalSelectedCount}{" "}
                {language === "pt-BR" ? "selecionado(s)" : "selected"}
              </span>

              <button
                type="button"
                onClick={handleApplyClick}
                disabled={totalSelectedCount === 0 || applying}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-all hover:opacity-95 disabled:opacity-50 cursor-pointer"
                style={{
                  background: settings.dryRun
                    ? "linear-gradient(135deg, #f59e0b, #d97706)"
                    : "linear-gradient(135deg, #10b981, #059669)",
                }}
              >
                {applying ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldCheck className="w-4 h-4" />
                )}
                <span>
                  {applying
                    ? t.quickScan.applying
                    : settings.dryRun
                    ? `${t.quickScan.applySafe} (Dry-Run)`
                    : t.quickScan.applySafe}
                </span>
              </button>
            </div>
          </section>
        </>
      )}

      <ConfirmModal
        open={confirmOpen}
        title={
          language === "pt-BR"
            ? "Confirmar aplicação da Varredura Rápida"
            : "Confirm Quick Scan Optimizations"
        }
        message={confirmMessage}
        confirmLabel={t.common.apply}
        cancelLabel={t.common.cancel}
        variant={selectedFindings.length > 0 ? "danger" : "warning"}
        loading={applying}
        onConfirm={executeApply}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
};

export default QuickScanPage;
