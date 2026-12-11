import React from "react";
import {
  Archive,
  Cpu,
  History,
  LayoutDashboard,
  PackageX,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Zap,
} from "lucide-react";
import { useI18n } from "../i18n";

export type PageId =
  | "dashboard"
  | "quickScan"
  | "malware"
  | "quarantine"
  | "cleaner"
  | "debloat"
  | "startupServices"
  | "rollbackLogs"
  | "settings";

export interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  dryRun: boolean;
  isSimulation: boolean;
  quarantineCount?: number;
}

interface NavGroup {
  labelPt: string;
  labelEn: string;
  items: {
    id: PageId;
    labelKey:
      | "dashboard"
      | "quickScan"
      | "malware"
      | "quarantine"
      | "cleaner"
      | "debloat"
      | "startupServices"
      | "rollbackLogs"
      | "settings";
    icon: React.ReactNode;
  }[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  dryRun,
  isSimulation,
  quarantineCount,
}) => {
  const { t, language } = useI18n();

  const groups: NavGroup[] = [
    {
      labelPt: "Visão Geral",
      labelEn: "Overview",
      items: [
        {
          id: "dashboard",
          labelKey: "dashboard",
          icon: <LayoutDashboard className="w-4 h-4 shrink-0" />,
        },
        {
          id: "quickScan",
          labelKey: "quickScan",
          icon: <Zap className="w-4 h-4 shrink-0" />,
        },
      ],
    },
    {
      labelPt: "Segurança",
      labelEn: "Security",
      items: [
        {
          id: "malware",
          labelKey: "malware",
          icon: <ShieldAlert className="w-4 h-4 shrink-0" />,
        },
        {
          id: "quarantine",
          labelKey: "quarantine",
          icon: <Archive className="w-4 h-4 shrink-0" />,
        },
      ],
    },
    {
      labelPt: "Otimização",
      labelEn: "Optimization",
      items: [
        {
          id: "cleaner",
          labelKey: "cleaner",
          icon: <Sparkles className="w-4 h-4 shrink-0" />,
        },
        {
          id: "debloat",
          labelKey: "debloat",
          icon: <PackageX className="w-4 h-4 shrink-0" />,
        },
        {
          id: "startupServices",
          labelKey: "startupServices",
          icon: <Cpu className="w-4 h-4 shrink-0" />,
        },
      ],
    },
    {
      labelPt: "Segurança & Sistema",
      labelEn: "Safety & System",
      items: [
        {
          id: "rollbackLogs",
          labelKey: "rollbackLogs",
          icon: <History className="w-4 h-4 shrink-0" />,
        },
        {
          id: "settings",
          labelKey: "settings",
          icon: <Settings className="w-4 h-4 shrink-0" />,
        },
      ],
    },
  ];

  return (
    <aside className="w-64 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-secondary)] flex flex-col justify-between select-none">
      <div>
        {/* Brand Header */}
        <div className="px-5 py-5 border-b border-[var(--border-subtle)] flex items-center gap-3">
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center shadow-sm border"
            style={{
              backgroundColor: "var(--accent-primary-soft)",
              color: "var(--accent-primary)",
              borderColor: "var(--border-strong)",
            }}
          >
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-tight text-[var(--text-primary)]">
                {t.common.appName}
              </span>
              <span className="text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]">
                v0.1
              </span>
            </div>
            <p className="text-xs text-[var(--text-muted)] truncate">{t.nav.subtitle}</p>
          </div>
        </div>

        {/* Navigation Groups */}
        <nav className="px-3 py-4 space-y-5" aria-label="Main Navigation">
          {groups.map((group) => (
            <div key={group.labelEn}>
              <p className="px-3 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                {language === "pt-BR" ? group.labelPt : group.labelEn}
              </p>
              <div className="space-y-1">
                {group.items.map((item) => {
                  const isActive = activePage === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onNavigate(item.id)}
                      aria-current={isActive ? "page" : undefined}
                      className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl text-sm font-medium transition-all cursor-pointer border ${
                        isActive
                          ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] border-[var(--border-strong)] shadow-sm"
                          : "border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        {item.icon}
                        <span className="truncate">{t.nav[item.labelKey]}</span>
                      </span>
                      {item.id === "quarantine" &&
                        typeof quarantineCount === "number" &&
                        quarantineCount > 0 && (
                          <span
                            className="px-1.5 py-0.5 rounded-full text-[11px] font-bold tabular-nums"
                            style={{
                              backgroundColor: "var(--accent-rose-soft)",
                              color: "var(--accent-rose)",
                            }}
                          >
                            {quarantineCount}
                          </span>
                        )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>

      {/* Bottom Runtime & On-Demand Status */}
      <div className="p-3 border-t border-[var(--border-subtle)] space-y-2">
        <div className="cs-surface rounded-xl p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
              <span
                className="w-2 h-2 rounded-full"
                style={{
                  backgroundColor: isSimulation
                    ? "var(--accent-amber)"
                    : "var(--accent-emerald)",
                }}
              />
              {isSimulation
                ? t.common.simulationBadge
                : language === "pt-BR"
                ? "Windows Nativo"
                : "Windows Native"}
            </span>
          </div>
          <p className="text-[11px] leading-snug text-[var(--text-muted)]">
            {language === "pt-BR"
              ? "Motor sob demanda — zero serviço residente consumindo RAM."
              : "On-demand engine — zero resident background daemon overhead."}
          </p>
          {dryRun && (
            <div
              className="px-2 py-1 rounded-lg text-[11px] font-semibold flex items-center gap-1.5"
              style={{
                backgroundColor: "var(--accent-amber-soft)",
                color: "var(--accent-amber)",
              }}
            >
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
              {t.common.dryRunBadge}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
};

export default Sidebar;
