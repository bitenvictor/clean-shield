import React from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Lock,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { useI18n } from "../i18n";

export type RiskBadgeLevel =
  | "safe"
  | "moderate"
  | "advanced"
  | "protected"
  | "low"
  | "medium"
  | "high"
  | "critical";

export interface RiskBadgeProps {
  level: RiskBadgeLevel;
  label?: string;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({ level, label }) => {
  const { t } = useI18n();

  const configMap: Record<
    RiskBadgeLevel,
    {
      defaultLabel: string;
      bg: string;
      color: string;
      border: string;
      icon: React.ReactNode;
    }
  > = {
    safe: {
      defaultLabel: t.common.safe,
      bg: "var(--accent-emerald-soft)",
      color: "var(--accent-emerald)",
      border: "rgba(16, 185, 129, 0.32)",
      icon: <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />,
    },
    low: {
      defaultLabel: t.malware.severityLow,
      bg: "var(--accent-emerald-soft)",
      color: "var(--accent-emerald)",
      border: "rgba(16, 185, 129, 0.32)",
      icon: <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />,
    },
    moderate: {
      defaultLabel: t.common.moderate,
      bg: "var(--accent-amber-soft)",
      color: "var(--accent-amber)",
      border: "rgba(245, 158, 11, 0.35)",
      icon: <AlertTriangle className="w-3.5 h-3.5 shrink-0" />,
    },
    medium: {
      defaultLabel: t.malware.severityMedium,
      bg: "var(--accent-amber-soft)",
      color: "var(--accent-amber)",
      border: "rgba(245, 158, 11, 0.35)",
      icon: <AlertTriangle className="w-3.5 h-3.5 shrink-0" />,
    },
    advanced: {
      defaultLabel: t.common.advanced,
      bg: "var(--accent-indigo-soft)",
      color: "var(--accent-indigo)",
      border: "rgba(99, 102, 241, 0.35)",
      icon: <Sparkles className="w-3.5 h-3.5 shrink-0" />,
    },
    high: {
      defaultLabel: t.malware.severityHigh,
      bg: "rgba(249, 115, 22, 0.14)",
      color: "#fb923c",
      border: "rgba(249, 115, 22, 0.35)",
      icon: <ShieldAlert className="w-3.5 h-3.5 shrink-0" />,
    },
    critical: {
      defaultLabel: t.malware.severityCritical,
      bg: "var(--accent-rose-soft)",
      color: "var(--accent-rose)",
      border: "rgba(244, 63, 94, 0.38)",
      icon: <AlertOctagon className="w-3.5 h-3.5 shrink-0" />,
    },
    protected: {
      defaultLabel: t.common.protected,
      bg: "var(--accent-primary-soft)",
      color: "var(--accent-primary)",
      border: "var(--border-strong)",
      icon: <Lock className="w-3.5 h-3.5 shrink-0" />,
    },
  };

  const cfg = configMap[level];

  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide whitespace-nowrap border"
      style={{
        backgroundColor: cfg.bg,
        color: cfg.color,
        borderColor: cfg.border,
      }}
    >
      {cfg.icon}
      <span>{label ?? cfg.defaultLabel}</span>
    </span>
  );
};

export default RiskBadge;
