import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  FlaskConical,
  History,
  Loader2,
  Lock,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  Zap,
} from "lucide-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { RiskBadge } from "../components/RiskBadge";
import { useI18n } from "../i18n";
import {
  applyDebloat,
  getDebloatInventory,
  restoreSnapshot,
  toggleStartupItem,
} from "../services/tauriApi";
import type {
  AppSettings,
  DebloatActionResult,
  DebloatInventory,
  DebloatProfile,
  RiskLevel,
  RollbackResult,
  ServiceItem,
  SignatureStatus,
  StartupItem,
  TelemetryTaskItem,
  UwpAction,
  UwpActionSelection,
  UwpAppInfo,
} from "../types/api";

export interface DebloatPageProps {
  settings: AppSettings;
  initialTab?: "uwp" | "startup" | "services";
}

type DebloatTabId = "uwp" | "startup" | "services";

const PROFILE_RANK: Record<DebloatProfile, number> = {
  conservative: 1,
  recommended: 2,
  aggressive: 3,
};

function profileIncludes(
  selected: DebloatProfile,
  itemProfile: DebloatProfile
): boolean {
  return PROFILE_RANK[itemProfile] <= PROFILE_RANK[selected];
}

export const DebloatPage: React.FC<DebloatPageProps> = ({
  settings,
  initialTab = "uwp",
}) => {
  const { t, language } = useI18n();
  const isPt = language === "pt-BR";

  const [activeTab, setActiveTab] = useState<DebloatTabId>(initialTab);
  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  const [inventory, setInventory] = useState<DebloatInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // UWP filters & selection
  const [uwpSearch, setUwpSearch] = useState("");
  const [uwpCategoryFilter, setUwpCategoryFilter] = useState<string>("all");
  const [uwpRiskFilter, setUwpRiskFilter] = useState<"all" | RiskLevel>("all");
  const [selectedUwpPackages, setSelectedUwpPackages] = useState<Set<string>>(
    () => new Set()
  );
  const [uwpActionModes, setUwpActionModes] = useState<Record<string, UwpAction>>(
    {}
  );

  // Startup search & immediate toggle state
  const [startupSearch, setStartupSearch] = useState("");
  const [togglingStartupId, setTogglingStartupId] = useState<string | null>(
    null
  );
  const [startupToast, setStartupToast] = useState<string | null>(null);

  // Services & Telemetry state
  const [selectedProfile, setSelectedProfile] = useState<DebloatProfile | null>(
    null
  );
  const [selectedServiceNames, setSelectedServiceNames] = useState<Set<string>>(
    () => new Set()
  );
  const [selectedTaskPaths, setSelectedTaskPaths] = useState<Set<string>>(
    () => new Set()
  );

  // Unified Apply bar & modal/result state
  const [createRestorePoint, setCreateRestorePoint] = useState<boolean>(
    settings.autoRestorePoint
  );
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [applyResult, setApplyResult] = useState<DebloatActionResult | null>(
    null
  );
  const [showAppliedChanges, setShowAppliedChanges] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [rollbackResult, setRollbackResult] = useState<RollbackResult | null>(
    null
  );

  useEffect(() => {
    setCreateRestorePoint(settings.autoRestorePoint);
  }, [settings.autoRestorePoint]);

  const loadInventory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getDebloatInventory();
      setInventory(data);
      setUwpActionModes((prev) => {
        const next: Record<string, UwpAction> = { ...prev };
        for (const app of data.uwpApps) {
          if (!next[app.packageName]) {
            next[app.packageName] =
              app.riskLevel === "safe" || app.backgroundDisabled
                ? "uninstall"
                : "disableBackground";
          }
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInventory();
  }, [loadInventory]);

  // Derived UWP categories & filtered apps
  const uwpCategories = useMemo(() => {
    if (!inventory) return [];
    const unique = new Set<string>();
    for (const app of inventory.uwpApps) {
      unique.add(app.category);
    }
    return Array.from(unique).sort((a, b) => a.localeCompare(b));
  }, [inventory]);

  const filteredUwpApps = useMemo(() => {
    if (!inventory) return [];
    const q = uwpSearch.trim().toLowerCase();
    const list = inventory.uwpApps.filter((app) => {
      if (uwpCategoryFilter !== "all" && app.category !== uwpCategoryFilter) {
        return false;
      }
      if (uwpRiskFilter !== "all" && app.riskLevel !== uwpRiskFilter) {
        return false;
      }
      if (!q) return true;
      return (
        app.displayName.toLowerCase().includes(q) ||
        app.packageName.toLowerCase().includes(q) ||
        app.category.toLowerCase().includes(q) ||
        (app.publisher?.toLowerCase().includes(q) ?? false) ||
        app.descriptionPt.toLowerCase().includes(q) ||
        app.descriptionEn.toLowerCase().includes(q)
      );
    });
    // Show removable bloatware first, protected system apps clearly grouped below
    return [...list].sort((a, b) => {
      const aProt = a.isProtected || a.riskLevel === "protected" ? 1 : 0;
      const bProt = b.isProtected || b.riskLevel === "protected" ? 1 : 0;
      if (aProt !== bProt) return aProt - bProt;
      return a.displayName.localeCompare(b.displayName);
    });
  }, [inventory, uwpSearch, uwpCategoryFilter, uwpRiskFilter]);

  const protectedAppsCount = useMemo(
    () =>
      inventory?.uwpApps.filter(
        (a) => a.isProtected || a.riskLevel === "protected"
      ).length ?? 0,
    [inventory]
  );

  const removableAppsCount = useMemo(
    () =>
      inventory?.uwpApps.filter(
        (a) => !a.isProtected && a.riskLevel !== "protected" && a.installed
      ).length ?? 0,
    [inventory]
  );

  // Derived Startup items
  const filteredStartupItems = useMemo(() => {
    if (!inventory) return [];
    const q = startupSearch.trim().toLowerCase();
    if (!q) return inventory.startupItems;
    return inventory.startupItems.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.command.toLowerCase().includes(q) ||
        item.location.toLowerCase().includes(q) ||
        (item.publisher?.toLowerCase().includes(q) ?? false)
    );
  }, [inventory, startupSearch]);

  // UWP selection handlers
  const toggleUwpSelection = (app: UwpAppInfo) => {
    if (app.isProtected || app.riskLevel === "protected" || !app.installed) {
      return;
    }
    setSelectedUwpPackages((prev) => {
      const next = new Set(prev);
      if (next.has(app.packageName)) {
        next.delete(app.packageName);
      } else {
        next.add(app.packageName);
      }
      return next;
    });
  };

  const setUwpMode = (app: UwpAppInfo, action: UwpAction) => {
    if (app.isProtected || app.riskLevel === "protected" || !app.installed) {
      return;
    }
    setUwpActionModes((prev) => ({
      ...prev,
      [app.packageName]: action,
    }));
  };

  const handleSelectRecommendedBloatware = () => {
    if (!inventory) return;
    const next = new Set<string>();
    for (const app of inventory.uwpApps) {
      if (
        !app.isProtected &&
        app.riskLevel !== "protected" &&
        app.installed &&
        (app.recommendedProfile === "conservative" ||
          app.recommendedProfile === "recommended")
      ) {
        next.add(app.packageName);
      }
    }
    setSelectedUwpPackages(next);
  };

  // Startup immediate toggle handler
  const handleToggleStartup = async (item: StartupItem) => {
    if (item.isProtected || togglingStartupId) return;
    setTogglingStartupId(item.id);
    setError(null);
    setStartupToast(null);
    try {
      const updated = await toggleStartupItem(item.id, !item.enabled);
      setInventory((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          startupItems: prev.startupItems.map((s) =>
            s.id === updated.id ? updated : s
          ),
        };
      });
      setStartupToast(
        isPt
          ? `${updated.name}: ${updated.enabled ? "ativado" : "desativado"} na inicialização.`
          : `${updated.name}: ${updated.enabled ? "enabled" : "disabled"} at startup.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setTogglingStartupId(null);
    }
  };

  // Services & Telemetry profile & individual handlers
  const handleSelectProfile = (profile: DebloatProfile) => {
    if (!inventory) return;
    setSelectedProfile(profile);

    const nextServices = new Set<string>();
    for (const svc of inventory.services) {
      const alreadyOptimized =
        svc.startupType.toLowerCase() === svc.recommendedStartupType.toLowerCase();
      if (svc.exists && !alreadyOptimized && profileIncludes(profile, svc.profile)) {
        nextServices.add(svc.name);
      }
    }
    setSelectedServiceNames(nextServices);

    const nextTasks = new Set<string>();
    for (const task of inventory.telemetryTasks) {
      const alreadyDisabled =
        !task.enabled || task.state.toLowerCase() === "disabled";
      if (!alreadyDisabled && profileIncludes(profile, task.profile)) {
        nextTasks.add(task.taskPath);
      }
    }
    setSelectedTaskPaths(nextTasks);
  };

  const toggleServiceSelection = (svc: ServiceItem) => {
    const alreadyOptimized =
      svc.startupType.toLowerCase() === svc.recommendedStartupType.toLowerCase();
    if (!svc.exists || alreadyOptimized) return;
    setSelectedServiceNames((prev) => {
      const next = new Set(prev);
      if (next.has(svc.name)) {
        next.delete(svc.name);
      } else {
        next.add(svc.name);
      }
      return next;
    });
  };

  const toggleTaskSelection = (task: TelemetryTaskItem) => {
    const alreadyDisabled =
      !task.enabled || task.state.toLowerCase() === "disabled";
    if (alreadyDisabled) return;
    setSelectedTaskPaths((prev) => {
      const next = new Set(prev);
      if (next.has(task.taskPath)) {
        next.delete(task.taskPath);
      } else {
        next.add(task.taskPath);
      }
      return next;
    });
  };

  // Queued optimizations summary
  const queuedUwpActions: UwpActionSelection[] = useMemo(() => {
    if (!inventory) return [];
    const actions: UwpActionSelection[] = [];
    for (const app of inventory.uwpApps) {
      if (
        !app.isProtected &&
        app.riskLevel !== "protected" &&
        app.installed &&
        selectedUwpPackages.has(app.packageName)
      ) {
        actions.push({
          packageName: app.packageName,
          action: uwpActionModes[app.packageName] ?? "disableBackground",
        });
      }
    }
    return actions;
  }, [inventory, selectedUwpPackages, uwpActionModes]);

  const selectedRamSavingsMb = useMemo(() => {
    if (!inventory) return 0;
    return inventory.uwpApps
      .filter(
        (a) =>
          !a.isProtected &&
          a.installed &&
          selectedUwpPackages.has(a.packageName)
      )
      .reduce((acc, a) => acc + a.estimatedRamMb, 0);
  }, [inventory, selectedUwpPackages]);

  const totalQueuedCount =
    queuedUwpActions.length + selectedServiceNames.size + selectedTaskPaths.size;

  const hasDestructiveOrAggressive = useMemo(() => {
    if (queuedUwpActions.some((a) => a.action === "uninstall")) return true;
    if (!inventory) return false;
    for (const svc of inventory.services) {
      if (
        selectedServiceNames.has(svc.name) &&
        (svc.riskLevel === "advanced" || svc.profile === "aggressive")
      ) {
        return true;
      }
    }
    return false;
  }, [queuedUwpActions, inventory, selectedServiceNames]);

  const clearAllQueued = () => {
    setSelectedUwpPackages(new Set());
    setSelectedServiceNames(new Set());
    setSelectedTaskPaths(new Set());
    setSelectedProfile(null);
  };

  const executeApply = async () => {
    if (totalQueuedCount === 0) return;
    setApplying(true);
    setError(null);
    setRollbackResult(null);
    try {
      const result = await applyDebloat({
        // Pass null so backend executes strictly the exact user-selected items
        profile: null,
        uwpActions: queuedUwpActions,
        disableServiceNames: Array.from(selectedServiceNames),
        disableTaskPaths: Array.from(selectedTaskPaths),
        disableStartupIds: [],
        createRestorePoint,
        dryRun: settings.dryRun,
      });
      setApplyResult(result);
      setShowAppliedChanges(result.appliedChanges.length > 0 && result.appliedChanges.length <= 12);
      setConfirmOpen(false);

      if (!result.dryRun) {
        clearAllQueued();
        await loadInventory();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setConfirmOpen(false);
    } finally {
      setApplying(false);
    }
  };

  const handleApplyClick = () => {
    if (totalQueuedCount === 0 || applying) return;
    if (settings.dryRun) {
      void executeApply();
    } else {
      setConfirmOpen(true);
    }
  };

  const handleRollbackSnapshot = async (snapshotId: string) => {
    setRollingBack(true);
    setError(null);
    try {
      const res = await restoreSnapshot(snapshotId);
      setRollbackResult(res);
      await loadInventory();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRollingBack(false);
    }
  };

  const renderSignatureBadge = (status: SignatureStatus) => {
    const map: Record<
      SignatureStatus,
      { label: string; color: string; bg: string; border: string }
    > = {
      signedValid: {
        label: t.malware.signedValid,
        color: "var(--accent-emerald)",
        bg: "var(--accent-emerald-soft)",
        border: "rgba(16, 185, 129, 0.3)",
      },
      signedInvalid: {
        label: t.malware.signedInvalid,
        color: "var(--accent-rose)",
        bg: "var(--accent-rose-soft)",
        border: "rgba(244, 63, 94, 0.3)",
      },
      unsigned: {
        label: t.malware.unsigned,
        color: "var(--accent-amber)",
        bg: "var(--accent-amber-soft)",
        border: "rgba(245, 158, 11, 0.3)",
      },
      unknown: {
        label: t.malware.unknown,
        color: "var(--text-muted)",
        bg: "var(--bg-card)",
        border: "var(--border-subtle)",
      },
    };
    const cfg = map[status];
    return (
      <span
        className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border"
        style={{
          backgroundColor: cfg.bg,
          color: cfg.color,
          borderColor: cfg.border,
        }}
      >
        {cfg.label}
      </span>
    );
  };

  const renderImpactBadge = (impact: string) => {
    const norm = impact.toLowerCase();
    const cfg =
      norm === "high"
        ? {
            label: t.startupServices.impactHigh,
            color: "var(--accent-rose)",
            bg: "var(--accent-rose-soft)",
            border: "rgba(244, 63, 94, 0.3)",
          }
        : norm === "medium"
        ? {
            label: t.startupServices.impactMedium,
            color: "var(--accent-amber)",
            bg: "var(--accent-amber-soft)",
            border: "rgba(245, 158, 11, 0.3)",
          }
        : {
            label: t.startupServices.impactLow,
            color: "var(--accent-emerald)",
            bg: "var(--accent-emerald-soft)",
            border: "rgba(16, 185, 129, 0.3)",
          };

    return (
      <span
        className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold border"
        style={{
          backgroundColor: cfg.bg,
          color: cfg.color,
          borderColor: cfg.border,
        }}
      >
        {cfg.label}
      </span>
    );
  };

  const profileLabel = (profile: DebloatProfile): string => {
    switch (profile) {
      case "conservative":
        return t.debloat.profileConservative;
      case "recommended":
        return t.debloat.profileRecommended;
      case "aggressive":
        return t.debloat.profileAggressive;
    }
  };

  const confirmMessage = useMemo(() => {
    const uninstallCount = queuedUwpActions.filter(
      (a) => a.action === "uninstall"
    ).length;
    const bgDisableCount = queuedUwpActions.filter(
      (a) => a.action === "disableBackground"
    ).length;

    const lines: string[] = [];
    if (isPt) {
      lines.push(
        `Você está prestes a aplicar ${totalQueuedCount} otimização(ões):`
      );
      if (uninstallCount > 0) {
        lines.push(`• ${uninstallCount} app(s) UWP serão desinstalados`);
      }
      if (bgDisableCount > 0) {
        lines.push(
          `• ${bgDisableCount} app(s) terão execução em 2º plano desativada`
        );
      }
      if (selectedServiceNames.size > 0) {
        lines.push(
          `• ${selectedServiceNames.size} serviço(s) opcionais ajustados`
        );
      }
      if (selectedTaskPaths.size > 0) {
        lines.push(
          `• ${selectedTaskPaths.size} tarefa(s) de telemetria desativadas`
        );
      }
      lines.push(
        createRestorePoint
          ? "Um Ponto de Restauração e um Snapshot de Rollback serão criados antes de aplicar."
          : "Um Snapshot de Rollback será gravado (Ponto de Restauração do Windows desmarcado)."
      );
    } else {
      lines.push(
        `You are about to apply ${totalQueuedCount} optimization(s):`
      );
      if (uninstallCount > 0) {
        lines.push(`• ${uninstallCount} UWP app(s) will be uninstalled`);
      }
      if (bgDisableCount > 0) {
        lines.push(
          `• ${bgDisableCount} UWP app(s) will have background activity disabled`
        );
      }
      if (selectedServiceNames.size > 0) {
        lines.push(
          `• ${selectedServiceNames.size} optional service(s) updated`
        );
      }
      if (selectedTaskPaths.size > 0) {
        lines.push(
          `• ${selectedTaskPaths.size} telemetry scheduled task(s) disabled`
        );
      }
      lines.push(
        createRestorePoint
          ? "Both a Windows Restore Point and a Rollback Snapshot will be saved before applying."
          : "A Rollback Snapshot will be saved (Windows Restore Point checkbox unchecked)."
      );
    }
    return lines.join("\n");
  }, [
    isPt,
    totalQueuedCount,
    queuedUwpActions,
    selectedServiceNames.size,
    selectedTaskPaths.size,
    createRestorePoint,
  ]);

  return (
    <div className="space-y-6">
      {/* Top Overview Card */}
      <section className="cs-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold text-[var(--text-primary)]">
                {activeTab === "uwp"
                  ? t.debloat.title
                  : t.startupServices.title}
              </h2>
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
              {inventory?.simulated && (
                <span
                  className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border"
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
            <p className="text-sm text-[var(--text-secondary)]">
              {activeTab === "uwp"
                ? t.debloat.subtitle
                : t.startupServices.subtitle}
            </p>
          </div>

          <button
            type="button"
            onClick={() => void loadInventory()}
            disabled={loading || applying}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--border-strong)] transition-colors disabled:opacity-60 cursor-pointer shrink-0"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            <span>{t.common.refresh}</span>
          </button>
        </div>

        {/* Summary KPI Strip */}
        {inventory && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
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
                {t.debloat.ramEstimate}
              </p>
              <p
                className="mt-1 text-xl font-bold tabular-nums"
                style={{ color: "var(--accent-primary)" }}
              >
                ~{inventory.estimatedPotentialRamSavingsMb} MB
              </p>
              <p className="text-xs text-[var(--text-secondary)] tabular-nums">
                {removableAppsCount}{" "}
                {isPt ? "apps removíveis" : "removable apps"}
              </p>
            </div>

            <div className="cs-surface rounded-xl p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                {t.debloat.protectedBadge}
              </p>
              <p
                className="mt-1 text-xl font-bold tabular-nums"
                style={{ color: "var(--accent-primary)" }}
              >
                {protectedAppsCount}
              </p>
              <p className="text-xs text-[var(--text-muted)]">
                {isPt
                  ? "Bloqueados contra remoção"
                  : "Locked against modification"}
              </p>
            </div>

            <div className="cs-surface rounded-xl p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                {t.startupServices.startupTab}
              </p>
              <p className="mt-1 text-xl font-bold text-[var(--text-primary)] tabular-nums">
                {inventory.startupItems.filter((s) => s.enabled).length}/
                {inventory.startupItems.length}
              </p>
              <p className="text-xs text-[var(--text-muted)]">
                {isPt ? "ativos na inicialização" : "enabled at boot"}
              </p>
            </div>

            <div className="cs-surface rounded-xl p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                {isPt ? "Serviços & Telemetria" : "Services & Telemetry"}
              </p>
              <p className="mt-1 text-xl font-bold text-[var(--text-primary)] tabular-nums">
                {inventory.services.length + inventory.telemetryTasks.length}
              </p>
              <p className="text-xs text-[var(--text-muted)] tabular-nums">
                {inventory.services.length}{" "}
                {isPt ? "serviços" : "services"} •{" "}
                {inventory.telemetryTasks.length}{" "}
                {isPt ? "tarefas" : "tasks"}
              </p>
            </div>
          </div>
        )}

        {/* Sub-tab Navigation */}
        <div
          role="tablist"
          aria-label={isPt ? "Abas de otimização" : "Optimization tabs"}
          className="flex flex-wrap items-center gap-2 pt-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "uwp"}
            onClick={() => setActiveTab("uwp")}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold border transition-colors cursor-pointer"
            style={
              activeTab === "uwp"
                ? {
                    backgroundColor: "var(--accent-primary)",
                    color: "#ffffff",
                    borderColor: "var(--accent-primary)",
                  }
                : {
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    borderColor: "var(--border-subtle)",
                  }
            }
          >
            <AppWindow className="w-4 h-4" />
            <span>{t.debloat.uwpTab}</span>
            {inventory && (
              <span className="px-1.5 py-0.5 rounded-md text-[10px] bg-black/20 tabular-nums">
                {inventory.uwpApps.length}
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "startup"}
            onClick={() => setActiveTab("startup")}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold border transition-colors cursor-pointer"
            style={
              activeTab === "startup"
                ? {
                    backgroundColor: "var(--accent-primary)",
                    color: "#ffffff",
                    borderColor: "var(--accent-primary)",
                  }
                : {
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    borderColor: "var(--border-subtle)",
                  }
            }
          >
            <Power className="w-4 h-4" />
            <span>{t.startupServices.startupTab}</span>
            {inventory && (
              <span className="px-1.5 py-0.5 rounded-md text-[10px] bg-black/20 tabular-nums">
                {inventory.startupItems.length}
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "services"}
            onClick={() => setActiveTab("services")}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold border transition-colors cursor-pointer"
            style={
              activeTab === "services"
                ? {
                    backgroundColor: "var(--accent-primary)",
                    color: "#ffffff",
                    borderColor: "var(--accent-primary)",
                  }
                : {
                    backgroundColor: "var(--bg-elevated)",
                    color: "var(--text-secondary)",
                    borderColor: "var(--border-subtle)",
                  }
            }
          >
            <ServerCog className="w-4 h-4" />
            <span>
              {isPt ? "Serviços & Telemetria" : "Services & Telemetry"}
            </span>
            {inventory && (
              <span className="px-1.5 py-0.5 rounded-md text-[10px] bg-black/20 tabular-nums">
                {inventory.services.length + inventory.telemetryTasks.length}
              </span>
            )}
          </button>
        </div>
      </section>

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

      {/* Apply Result Banner */}
      {applyResult && (
        <section
          className="cs-card rounded-2xl p-5 space-y-4 border"
          style={{
            borderColor: applyResult.dryRun
              ? "rgba(245, 158, 11, 0.45)"
              : "rgba(16, 185, 129, 0.45)",
          }}
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div
                className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: applyResult.dryRun
                    ? "var(--accent-amber-soft)"
                    : "var(--accent-emerald-soft)",
                  color: applyResult.dryRun
                    ? "var(--accent-amber)"
                    : "var(--accent-emerald)",
                }}
              >
                {applyResult.dryRun ? (
                  <FlaskConical className="w-5 h-5" />
                ) : (
                  <CheckCircle2 className="w-5 h-5" />
                )}
              </div>

              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-base font-bold text-[var(--text-primary)]">
                    {applyResult.dryRun
                      ? isPt
                        ? "Simulação de Otimização Concluída"
                        : "Optimization Dry-Run Complete"
                      : isPt
                      ? "Otimizações Aplicadas com Sucesso"
                      : "Optimizations Applied Successfully"}
                  </h3>
                  {applyResult.dryRun && (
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
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs text-[var(--text-secondary)] tabular-nums">
                  <span>
                    <strong className="text-[var(--text-primary)] text-sm">
                      {applyResult.appliedCount}
                    </strong>{" "}
                    {isPt ? "alterações aplicadas" : "applied changes"}
                  </span>
                  <span>
                    <strong className="text-[var(--text-primary)]">
                      {applyResult.skippedProtected.length}
                    </strong>{" "}
                    {t.debloat.skippedProtected}
                  </span>
                  {applyResult.snapshotId && (
                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)]">
                      <History className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
                      Snapshot: {applyResult.snapshotId}
                    </span>
                  )}
                </div>

                {applyResult.skippedProtected.length > 0 && (
                  <p className="text-xs text-[var(--accent-primary)]">
                    {t.debloat.skippedProtected}:{" "}
                    {applyResult.skippedProtected.join(", ")}
                  </p>
                )}

                {applyResult.restorePointResult && (
                  <p className="text-xs text-[var(--accent-emerald)] flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    <span>{applyResult.restorePointResult.message}</span>
                  </p>
                )}

                {rollbackResult && (
                  <p
                    className="text-xs flex items-center gap-1.5 font-medium"
                    style={{
                      color: rollbackResult.success
                        ? "var(--accent-emerald)"
                        : "var(--accent-rose)",
                    }}
                  >
                    <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                    <span>{rollbackResult.message}</span>
                  </p>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {applyResult.snapshotId && !applyResult.dryRun && (
                <button
                  type="button"
                  onClick={() =>
                    void handleRollbackSnapshot(applyResult.snapshotId!)
                  }
                  disabled={rollingBack || Boolean(rollbackResult?.success)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-strong)] bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] hover:opacity-90 transition-opacity disabled:opacity-50 cursor-pointer"
                >
                  {rollingBack ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <RotateCcw className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {rollbackResult?.success
                      ? isPt
                        ? "Snapshot Revertido"
                        : "Snapshot Reverted"
                      : isPt
                      ? "Reverter Snapshot (1 Clique)"
                      : "1-Click Rollback Snapshot"}
                  </span>
                </button>
              )}

              {applyResult.appliedChanges.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowAppliedChanges((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
                >
                  <span>
                    {isPt ? "Detalhes" : "Changes"} (
                    {applyResult.appliedChanges.length})
                  </span>
                  {showAppliedChanges ? (
                    <ChevronUp className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5" />
                  )}
                </button>
              )}
            </div>
          </div>

          {applyResult.errors.length > 0 && (
            <div
              className="rounded-xl p-3 text-xs space-y-1 border"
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

          {showAppliedChanges && applyResult.appliedChanges.length > 0 && (
            <div className="cs-surface rounded-xl p-3 space-y-1.5 max-h-56 overflow-y-auto">
              {applyResult.appliedChanges.map((chg) => (
                <div
                  key={chg.id}
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs"
                >
                  <div className="min-w-0">
                    <span className="font-semibold text-[var(--text-primary)]">
                      {chg.displayName}
                    </span>{" "}
                    <code className="text-[11px] font-mono text-[var(--text-muted)]">
                      ({chg.target})
                    </code>
                    {chg.revertCommandHint && (
                      <p className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5 break-all">
                        {isPt ? "Reverter:" : "Revert:"} {chg.revertCommandHint}
                      </p>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5 font-mono text-[11px] shrink-0">
                    <span className="text-[var(--text-muted)]">
                      {chg.previousState}
                    </span>
                    <ArrowRight className="w-3 h-3 text-[var(--accent-primary)]" />
                    <span className="font-semibold text-[var(--accent-emerald)]">
                      {chg.newState}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Main Content Area */}
      {loading && !inventory ? (
        <div className="cs-card rounded-2xl p-10 flex items-center justify-center gap-3 text-sm text-[var(--text-secondary)]">
          <Loader2 className="w-5 h-5 animate-spin text-[var(--accent-primary)]" />
          <span>{t.common.loading}</span>
        </div>
      ) : (
        inventory && (
          <>
            {/* SUB-TAB 1: UWP / WINDOWS APPS */}
            {activeTab === "uwp" && (
              <section className="cs-card rounded-2xl p-5 space-y-4">
                {/* Filter & Bulk Preset Bar */}
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[260px]">
                    <div className="relative flex-1 min-w-[200px] max-w-xs">
                      <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={uwpSearch}
                        onChange={(e) => setUwpSearch(e.target.value)}
                        placeholder={t.common.search}
                        aria-label={t.common.search}
                        className="w-full pl-9 pr-3 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
                      />
                    </div>

                    <select
                      value={uwpCategoryFilter}
                      onChange={(e) => setUwpCategoryFilter(e.target.value)}
                      aria-label={isPt ? "Filtrar por categoria" : "Filter by category"}
                      className="px-3 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent-primary)]"
                    >
                      <option value="all">
                        {isPt ? "Todas as Categorias" : "All Categories"}
                      </option>
                      {uwpCategories.map((cat) => (
                        <option key={cat} value={cat}>
                          {cat}
                        </option>
                      ))}
                    </select>

                    <select
                      value={uwpRiskFilter}
                      onChange={(e) =>
                        setUwpRiskFilter(e.target.value as "all" | RiskLevel)
                      }
                      aria-label={isPt ? "Filtrar por risco" : "Filter by risk"}
                      className="px-3 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent-primary)]"
                    >
                      <option value="all">
                        {isPt ? "Todos os Níveis" : "All Risk Levels"}
                      </option>
                      <option value="safe">{isPt ? "Seguro" : "Safe"}</option>
                      <option value="moderate">
                        {isPt ? "Moderado" : "Moderate"}
                      </option>
                      <option value="advanced">
                        {isPt ? "Avançado" : "Advanced"}
                      </option>
                      <option value="protected">
                        {t.debloat.protectedBadge}
                      </option>
                    </select>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={handleSelectRecommendedBloatware}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-strong)] bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] hover:opacity-90 transition-opacity cursor-pointer"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      <span>
                        {isPt
                          ? "Selecionar Bloatware Recomendado"
                          : "Select Recommended Bloatware"}
                      </span>
                    </button>

                    {selectedUwpPackages.size > 0 && (
                      <button
                        type="button"
                        onClick={() => setSelectedUwpPackages(new Set())}
                        className="px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
                      >
                        {t.common.deselectAll}
                      </button>
                    )}
                  </div>
                </div>

                {/* App Cards */}
                {filteredUwpApps.length === 0 ? (
                  <p className="text-sm text-[var(--text-muted)] py-6 text-center">
                    {t.debloat.noApps}
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {filteredUwpApps.map((app) => {
                      const isProtectedApp =
                        app.isProtected || app.riskLevel === "protected";
                      const isSelected =
                        !isProtectedApp &&
                        app.installed &&
                        selectedUwpPackages.has(app.packageName);
                      const currentMode: UwpAction =
                        uwpActionModes[app.packageName] ?? "disableBackground";
                      const description = isProtectedApp
                        ? (isPt
                            ? app.protectedReasonPt ?? app.descriptionPt
                            : app.protectedReasonEn ?? app.descriptionEn)
                        : isPt
                        ? app.descriptionPt
                        : app.descriptionEn;

                      return (
                        <div
                          key={app.id}
                          className="cs-surface rounded-xl p-4 border transition-colors"
                          style={{
                            borderColor: isProtectedApp
                              ? "var(--border-strong)"
                              : isSelected
                              ? "var(--accent-primary)"
                              : "var(--border-subtle)",
                            opacity: !app.installed && !isProtectedApp ? 0.65 : 1,
                          }}
                        >
                          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                            <div className="flex items-start gap-3 min-w-0 flex-1">
                              <input
                                id={`uwp-check-${app.packageName}`}
                                type="checkbox"
                                checked={isSelected}
                                disabled={isProtectedApp || !app.installed}
                                onChange={() => toggleUwpSelection(app)}
                                aria-label={app.displayName}
                                className="mt-1 h-4 w-4 rounded accent-cyan-500 cursor-pointer disabled:cursor-not-allowed disabled:opacity-40 shrink-0"
                              />

                              <div className="min-w-0 space-y-1.5 flex-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <label
                                    htmlFor={`uwp-check-${app.packageName}`}
                                    className={`text-sm font-semibold text-[var(--text-primary)] ${
                                      isProtectedApp || !app.installed
                                        ? "cursor-default"
                                        : "cursor-pointer"
                                    }`}
                                  >
                                    {app.displayName}
                                  </label>

                                  {isProtectedApp ? (
                                    <RiskBadge
                                      level="protected"
                                      label={t.debloat.protectedBadge}
                                    />
                                  ) : (
                                    <RiskBadge level={app.riskLevel} />
                                  )}

                                  <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                                    {app.category}
                                  </span>

                                  {!isProtectedApp && app.estimatedRamMb > 0 && (
                                    <span
                                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-semibold border tabular-nums"
                                      style={{
                                        backgroundColor:
                                          "var(--accent-emerald-soft)",
                                        color: "var(--accent-emerald)",
                                        borderColor: "rgba(16, 185, 129, 0.3)",
                                      }}
                                    >
                                      <Cpu className="w-3 h-3" />~
                                      {app.estimatedRamMb} MB RAM
                                    </span>
                                  )}

                                  {!app.installed && (
                                    <span className="px-2 py-0.5 rounded-md text-[11px] font-semibold bg-[var(--bg-card)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                                      {isPt ? "Desinstalado" : "Uninstalled"}
                                    </span>
                                  )}

                                  {app.installed && app.backgroundDisabled && (
                                    <span
                                      className="px-2 py-0.5 rounded-md text-[11px] font-semibold border"
                                      style={{
                                        backgroundColor:
                                          "var(--accent-indigo-soft)",
                                        color: "var(--accent-indigo)",
                                        borderColor: "rgba(99, 102, 241, 0.3)",
                                      }}
                                    >
                                      {isPt
                                        ? "2º Plano Desativado"
                                        : "Background Disabled"}
                                    </span>
                                  )}
                                </div>

                                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                                  {description}
                                </p>

                                <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)]">
                                  <code className="font-mono">
                                    {app.packageName}
                                  </code>
                                  {app.wingetId && !isProtectedApp && (
                                    <span className="inline-flex items-center gap-1 font-mono text-[var(--text-secondary)]">
                                      <Terminal className="w-3 h-3 text-[var(--accent-primary)]" />
                                      {t.debloat.wingetHint}:{" "}
                                      <code>winget install {app.wingetId}</code>
                                    </span>
                                  )}
                                </div>
                              </div>
                            </div>

                            {/* Action Selector (disabled for protected / uninstalled apps) */}
                            <div className="shrink-0 flex items-center gap-2">
                              {isProtectedApp ? (
                                <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border border-[var(--border-strong)] bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] opacity-80 select-none">
                                  <Lock className="w-3.5 h-3.5" />
                                  <span>
                                    {isPt
                                      ? "Protegido pelo sistema"
                                      : "System protected"}
                                  </span>
                                </div>
                              ) : (
                                <div
                                  role="group"
                                  aria-label={`${app.displayName} action`}
                                  className="inline-flex items-center p-0.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)]"
                                >
                                  <button
                                    type="button"
                                    disabled={isProtectedApp || !app.installed}
                                    aria-pressed={
                                      currentMode === "disableBackground"
                                    }
                                    onClick={() =>
                                      setUwpMode(app, "disableBackground")
                                    }
                                    className="px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                                    style={
                                      currentMode === "disableBackground"
                                        ? {
                                            backgroundColor:
                                              "var(--accent-indigo)",
                                            color: "#ffffff",
                                          }
                                        : {
                                            color: "var(--text-secondary)",
                                          }
                                    }
                                  >
                                    {t.debloat.disableBgAction}
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isProtectedApp || !app.installed}
                                    aria-pressed={currentMode === "uninstall"}
                                    onClick={() => setUwpMode(app, "uninstall")}
                                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                                    style={
                                      currentMode === "uninstall"
                                        ? {
                                            backgroundColor: "#e11d48",
                                            color: "#ffffff",
                                          }
                                        : {
                                            color: "var(--text-secondary)",
                                          }
                                    }
                                  >
                                    <Trash2 className="w-3 h-3" />
                                    {t.debloat.uninstallAction}
                                  </button>
                                </div>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            )}

            {/* SUB-TAB 2: STARTUP PROGRAMS */}
            {activeTab === "startup" && (
              <section className="cs-card rounded-2xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5">
                    <h3 className="text-base font-bold text-[var(--text-primary)]">
                      {t.startupServices.startupTab}
                    </h3>
                    <p className="text-xs text-[var(--text-secondary)]">
                      {isPt
                        ? "Alternância imediata não-destrutiva via StartupApproved\\Run. Itens críticos de segurança são protegidos."
                        : "Immediate non-destructive toggle via StartupApproved\\Run. Critical security entries are protected."}
                    </p>
                  </div>

                  <div className="relative w-full sm:w-64">
                    <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={startupSearch}
                      onChange={(e) => setStartupSearch(e.target.value)}
                      placeholder={t.common.search}
                      aria-label={t.common.search}
                      className="w-full pl-9 pr-3 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
                    />
                  </div>
                </div>

                {startupToast && (
                  <div
                    className="px-3.5 py-2 rounded-xl text-xs font-medium flex items-center gap-2 border"
                    style={{
                      backgroundColor: "var(--accent-emerald-soft)",
                      color: "var(--accent-emerald)",
                      borderColor: "rgba(16, 185, 129, 0.3)",
                    }}
                  >
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>{startupToast}</span>
                  </div>
                )}

                {filteredStartupItems.length === 0 ? (
                  <p className="text-sm text-[var(--text-muted)] py-6 text-center">
                    {t.common.emptyState}
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {filteredStartupItems.map((item) => {
                      const isToggling = togglingStartupId === item.id;
                      return (
                        <div
                          key={item.id}
                          className="cs-surface rounded-xl p-4 border border-[var(--border-subtle)] flex flex-col md:flex-row md:items-center justify-between gap-4"
                        >
                          <div className="min-w-0 space-y-1.5 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold text-[var(--text-primary)]">
                                {item.name}
                              </span>
                              {item.isProtected && (
                                <RiskBadge
                                  level="protected"
                                  label={t.debloat.protectedBadge}
                                />
                              )}
                              {renderImpactBadge(item.impactEstimate)}
                              {renderSignatureBadge(item.signatureStatus)}
                              <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                                {item.publisher ??
                                  (isPt
                                    ? "Publicador desconhecido"
                                    : "Unknown publisher")}
                              </span>
                            </div>

                            <div className="space-y-1 text-[11px]">
                              <p className="text-[var(--text-muted)] font-mono break-all">
                                <span className="text-[var(--text-secondary)] font-sans font-medium mr-1.5">
                                  {isPt ? "Local:" : "Location:"}
                                </span>
                                {item.location}
                              </p>
                              <p className="text-[var(--text-secondary)] font-mono break-all bg-[var(--bg-card)] px-2.5 py-1 rounded-lg border border-[var(--border-subtle)]">
                                {item.command}
                              </p>
                            </div>
                          </div>

                          {/* Immediate Toggle Switch */}
                          <div className="flex items-center gap-3 shrink-0">
                            <span
                              className="text-xs font-semibold"
                              style={{
                                color: item.enabled
                                  ? "var(--accent-emerald)"
                                  : "var(--text-muted)",
                              }}
                            >
                              {item.enabled
                                ? t.common.enabled
                                : t.common.disabled}
                            </span>

                            <button
                              type="button"
                              role="switch"
                              aria-checked={item.enabled}
                              aria-label={`${
                                item.enabled
                                  ? t.startupServices.toggleDisable
                                  : t.startupServices.toggleEnable
                              } ${item.name}`}
                              disabled={item.isProtected || isToggling}
                              onClick={() => void handleToggleStartup(item)}
                              className="relative inline-flex h-6 w-11 items-center rounded-full transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                              style={{
                                backgroundColor: item.enabled
                                  ? "var(--accent-emerald)"
                                  : "rgba(100, 116, 139, 0.48)",
                                border: "1px solid var(--border-subtle)",
                              }}
                            >
                              {isToggling ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin text-white mx-auto" />
                              ) : (
                                <span
                                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                                    item.enabled
                                      ? "translate-x-6"
                                      : "translate-x-1"
                                  }`}
                                />
                              )}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            )}

            {/* SUB-TAB 3: SERVICES & TELEMETRY */}
            {activeTab === "services" && (
              <div className="space-y-6">
                {/* Interactive Profile Selector Cards */}
                <section className="cs-card rounded-2xl p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-base font-bold text-[var(--text-primary)]">
                        {t.debloat.profileLabel}
                      </h3>
                      <p className="text-xs text-[var(--text-secondary)]">
                        {isPt
                          ? "Clique em um perfil para pré-selecionar serviços e tarefas correspondentes; depois ajuste itens individuais livremente."
                          : "Click a profile to auto-select matching services and telemetry tasks, then refine any item individually."}
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {(
                      [
                        {
                          id: "conservative" as const,
                          title: t.debloat.profileConservative,
                          risk: "safe" as const,
                          desc: isPt
                            ? "Apenas telemetria diagnóstica, RetailDemo, Fax e RemoteRegistry. Risco mínimo."
                            : "Diagnostic telemetry, RetailDemo, Fax, and RemoteRegistry only. Lowest risk.",
                        },
                        {
                          id: "recommended" as const,
                          title: t.debloat.profileRecommended,
                          risk: "moderate" as const,
                          desc: isPt
                            ? "Inclui Conservador + WerSvc, MapsBroker, WMPNetworkSvc e tarefas de feedback."
                            : "Includes Conservative + WerSvc, MapsBroker, WMPNetworkSvc, and feedback tasks.",
                        },
                        {
                          id: "aggressive" as const,
                          title: t.debloat.profileAggressive,
                          risk: "advanced" as const,
                          desc: isPt
                            ? "Inclui Recomendado + serviços Xbox (Manual) e SysMain (Superfetch)."
                            : "Includes Recommended + Xbox services (Manual) and SysMain (Superfetch).",
                        },
                      ] as const
                    ).map((prof) => {
                      const active = selectedProfile === prof.id;
                      return (
                        <button
                          key={prof.id}
                          type="button"
                          onClick={() => handleSelectProfile(prof.id)}
                          aria-pressed={active}
                          className="text-left rounded-xl p-4 border transition-all cursor-pointer flex flex-col justify-between gap-2.5"
                          style={{
                            backgroundColor: active
                              ? "var(--accent-primary-soft)"
                              : "var(--bg-elevated)",
                            borderColor: active
                              ? "var(--accent-primary)"
                              : "var(--border-subtle)",
                          }}
                        >
                          <div className="flex items-center justify-between gap-2 w-full">
                            <span className="inline-flex items-center gap-1.5 text-sm font-bold text-[var(--text-primary)]">
                              <Zap
                                className="w-4 h-4"
                                style={{
                                  color: active
                                    ? "var(--accent-primary)"
                                    : "var(--text-muted)",
                                }}
                              />
                              {prof.title}
                            </span>
                            <RiskBadge level={prof.risk} />
                          </div>
                          <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                            {prof.desc}
                          </p>
                        </button>
                      );
                    })}
                  </div>
                </section>

                {/* Optional Services List */}
                <section className="cs-card rounded-2xl p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-base font-bold text-[var(--text-primary)]">
                      {t.startupServices.servicesTab}
                    </h3>
                    <span className="text-xs text-[var(--text-muted)] tabular-nums">
                      {selectedServiceNames.size}/{inventory.services.length}{" "}
                      {isPt ? "selecionados" : "selected"}
                    </span>
                  </div>

                  {inventory.services.length === 0 ? (
                    <p className="text-sm text-[var(--text-muted)] py-4 text-center">
                      {t.common.emptyState}
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {inventory.services.map((svc) => {
                        const alreadyOptimized =
                          svc.startupType.toLowerCase() ===
                          svc.recommendedStartupType.toLowerCase();
                        const disabled = !svc.exists || alreadyOptimized;
                        const checked =
                          !disabled && selectedServiceNames.has(svc.name);

                        return (
                          <div
                            key={svc.id}
                            className="cs-surface rounded-xl p-4 border flex items-start gap-3.5"
                            style={{
                              borderColor: checked
                                ? "var(--accent-primary)"
                                : "var(--border-subtle)",
                              opacity: disabled ? 0.72 : 1,
                            }}
                          >
                            <input
                              id={`svc-check-${svc.name}`}
                              type="checkbox"
                              checked={checked}
                              disabled={disabled}
                              onChange={() => toggleServiceSelection(svc)}
                              aria-label={svc.displayName}
                              className="mt-1 h-4 w-4 rounded accent-cyan-500 cursor-pointer disabled:cursor-not-allowed shrink-0"
                            />

                            <div className="flex-1 min-w-0 space-y-1.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <label
                                    htmlFor={`svc-check-${svc.name}`}
                                    className={`text-sm font-semibold text-[var(--text-primary)] ${
                                      disabled ? "cursor-default" : "cursor-pointer"
                                    }`}
                                  >
                                    {svc.displayName}
                                  </label>
                                  <code className="px-2 py-0.5 rounded text-[11px] font-mono bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
                                    {svc.name}
                                  </code>
                                  <RiskBadge level={svc.riskLevel} />
                                  <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                                    {profileLabel(svc.profile)}
                                  </span>
                                </div>

                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  <span
                                    className="px-2 py-0.5 rounded-md font-medium border"
                                    style={
                                      svc.status.toLowerCase() === "running"
                                        ? {
                                            backgroundColor:
                                              "var(--accent-amber-soft)",
                                            color: "var(--accent-amber)",
                                            borderColor:
                                              "rgba(245, 158, 11, 0.3)",
                                          }
                                        : {
                                            backgroundColor: "var(--bg-card)",
                                            color: "var(--text-muted)",
                                            borderColor: "var(--border-subtle)",
                                          }
                                    }
                                  >
                                    {svc.status.toLowerCase() === "running"
                                      ? t.startupServices.running
                                      : svc.status.toLowerCase() === "stopped"
                                      ? t.startupServices.stopped
                                      : svc.status}
                                  </span>

                                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[11px]">
                                    <span className="text-[var(--text-secondary)]">
                                      {t.startupServices.startupType}:{" "}
                                      {svc.startupType}
                                    </span>
                                    <ArrowRight className="w-3 h-3 text-[var(--accent-primary)]" />
                                    <span className="font-semibold text-[var(--accent-emerald)]">
                                      {svc.recommendedStartupType}
                                    </span>
                                  </span>

                                  {alreadyOptimized && (
                                    <span
                                      className="px-2 py-0.5 rounded-md text-[11px] font-semibold border"
                                      style={{
                                        backgroundColor:
                                          "var(--accent-emerald-soft)",
                                        color: "var(--accent-emerald)",
                                        borderColor: "rgba(16, 185, 129, 0.3)",
                                      }}
                                    >
                                      {isPt ? "Já otimizado" : "Already set"}
                                    </span>
                                  )}
                                  {!svc.exists && (
                                    <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                                      {isPt ? "Ausente" : "Not present"}
                                    </span>
                                  )}
                                </div>
                              </div>

                              <p className="text-xs text-[var(--text-secondary)]">
                                {isPt ? svc.descriptionPt : svc.descriptionEn}
                              </p>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                {/* Telemetry Scheduled Tasks List */}
                <section className="cs-card rounded-2xl p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-base font-bold text-[var(--text-primary)]">
                      {t.startupServices.telemetryTab}
                    </h3>
                    <span className="text-xs text-[var(--text-muted)] tabular-nums">
                      {selectedTaskPaths.size}/{inventory.telemetryTasks.length}{" "}
                      {isPt ? "selecionados" : "selected"}
                    </span>
                  </div>

                  {inventory.telemetryTasks.length === 0 ? (
                    <p className="text-sm text-[var(--text-muted)] py-4 text-center">
                      {t.common.emptyState}
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {inventory.telemetryTasks.map((task) => {
                        const alreadyDisabled =
                          !task.enabled ||
                          task.state.toLowerCase() === "disabled";
                        const checked =
                          !alreadyDisabled &&
                          selectedTaskPaths.has(task.taskPath);

                        return (
                          <div
                            key={task.id}
                            className="cs-surface rounded-xl p-4 border flex items-start gap-3.5"
                            style={{
                              borderColor: checked
                                ? "var(--accent-primary)"
                                : "var(--border-subtle)",
                              opacity: alreadyDisabled ? 0.72 : 1,
                            }}
                          >
                            <input
                              id={`task-check-${task.id}`}
                              type="checkbox"
                              checked={checked}
                              disabled={alreadyDisabled}
                              onChange={() => toggleTaskSelection(task)}
                              aria-label={task.displayName}
                              className="mt-1 h-4 w-4 rounded accent-cyan-500 cursor-pointer disabled:cursor-not-allowed shrink-0"
                            />

                            <div className="flex-1 min-w-0 space-y-1.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <label
                                    htmlFor={`task-check-${task.id}`}
                                    className={`text-sm font-semibold text-[var(--text-primary)] ${
                                      alreadyDisabled
                                        ? "cursor-default"
                                        : "cursor-pointer"
                                    }`}
                                  >
                                    {task.displayName}
                                  </label>
                                  <RiskBadge level={task.riskLevel} />
                                  <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-[var(--bg-card)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                                    {profileLabel(task.profile)}
                                  </span>
                                </div>

                                <span
                                  className="px-2 py-0.5 rounded-md text-[11px] font-semibold border"
                                  style={
                                    alreadyDisabled
                                      ? {
                                          backgroundColor:
                                            "var(--accent-emerald-soft)",
                                          color: "var(--accent-emerald)",
                                          borderColor:
                                            "rgba(16, 185, 129, 0.3)",
                                        }
                                      : {
                                          backgroundColor:
                                            "var(--accent-amber-soft)",
                                          color: "var(--accent-amber)",
                                          borderColor:
                                            "rgba(245, 158, 11, 0.3)",
                                        }
                                  }
                                >
                                  {alreadyDisabled
                                    ? t.startupServices.disabledState
                                    : task.state.toLowerCase() === "ready"
                                    ? t.startupServices.ready
                                    : task.state}
                                </span>
                              </div>

                              <p className="text-xs text-[var(--text-secondary)]">
                                {isPt ? task.descriptionPt : task.descriptionEn}
                              </p>

                              <code className="block text-[11px] font-mono text-[var(--text-muted)] break-all">
                                {task.taskPath}
                              </code>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              </div>
            )}

            {/* UNIFIED APPLY SELECTED OPTIMIZATIONS BAR */}
            <section className="cs-card rounded-2xl p-4 sticky bottom-4 z-10 border border-[var(--border-strong)]">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)] tabular-nums">
                      Apps:{" "}
                      <strong className="text-[var(--text-primary)]">
                        {queuedUwpActions.length}
                      </strong>
                    </span>
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)] tabular-nums">
                      {isPt ? "Serviços:" : "Services:"}{" "}
                      <strong className="text-[var(--text-primary)]">
                        {selectedServiceNames.size}
                      </strong>
                    </span>
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)] tabular-nums">
                      {isPt ? "Tarefas:" : "Tasks:"}{" "}
                      <strong className="text-[var(--text-primary)]">
                        {selectedTaskPaths.size}
                      </strong>
                    </span>
                    {selectedRamSavingsMb > 0 && (
                      <span
                        className="px-2.5 py-1 rounded-lg border font-semibold tabular-nums"
                        style={{
                          backgroundColor: "var(--accent-emerald-soft)",
                          color: "var(--accent-emerald)",
                          borderColor: "rgba(16, 185, 129, 0.3)",
                        }}
                      >
                        ~{selectedRamSavingsMb} MB RAM
                      </span>
                    )}
                  </div>

                  {totalQueuedCount > 0 && (
                    <button
                      type="button"
                      onClick={clearAllQueued}
                      className="px-2.5 py-1 rounded-lg text-xs font-medium border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
                    >
                      {t.common.deselectAll}
                    </button>
                  )}

                  <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)] cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={createRestorePoint}
                      onChange={(e) => setCreateRestorePoint(e.target.checked)}
                      className="h-4 w-4 rounded accent-cyan-500 cursor-pointer"
                    />
                    <span>{t.common.createRestorePoint}</span>
                  </label>
                </div>

                <button
                  type="button"
                  onClick={handleApplyClick}
                  disabled={totalQueuedCount === 0 || applying}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white shadow-sm transition-opacity hover:opacity-95 disabled:opacity-50 cursor-pointer shrink-0"
                  style={{
                    backgroundColor: settings.dryRun
                      ? "#d97706"
                      : "var(--accent-primary)",
                  }}
                >
                  {applying ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : settings.dryRun ? (
                    <FlaskConical className="w-4 h-4" />
                  ) : (
                    <ShieldAlert className="w-4 h-4" />
                  )}
                  <span>
                    {applying
                      ? t.debloat.applying
                      : settings.dryRun
                      ? `${isPt ? "Simular Otimizações" : "Simulate Optimizations"} (${totalQueuedCount})`
                      : `${isPt ? "Aplicar Otimizações Selecionadas" : "Apply Selected Optimizations"} (${totalQueuedCount})`}
                  </span>
                </button>
              </div>
            </section>
          </>
        )
      )}

      {/* ConfirmModal when !settings.dryRun */}
      <ConfirmModal
        open={confirmOpen}
        title={
          isPt
            ? "Aplicar otimizações selecionadas?"
            : "Apply selected optimizations?"
        }
        message={confirmMessage}
        confirmLabel={t.debloat.applySelected}
        cancelLabel={t.common.cancel}
        variant={hasDestructiveOrAggressive ? "warning" : "primary"}
        loading={applying}
        onConfirm={executeApply}
        onCancel={() => {
          if (!applying) setConfirmOpen(false);
        }}
      />
    </div>
  );
};

export default DebloatPage;
