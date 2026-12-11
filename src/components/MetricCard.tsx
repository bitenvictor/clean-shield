import React from "react";

export interface MetricCardProps {
  title: string;
  value: string;
  subtitle?: string;
  percent?: number;
  accent?: "emerald" | "cyan" | "amber" | "rose";
  icon?: React.ReactNode;
}

const ACCENT_MAP: Record<
  NonNullable<MetricCardProps["accent"]>,
  { color: string; soft: string; bar: string }
> = {
  cyan: {
    color: "var(--accent-primary)",
    soft: "var(--accent-primary-soft)",
    bar: "linear-gradient(90deg, #06b6d4, #22d3ee)",
  },
  emerald: {
    color: "var(--accent-emerald)",
    soft: "var(--accent-emerald-soft)",
    bar: "linear-gradient(90deg, #10b981, #34d399)",
  },
  amber: {
    color: "var(--accent-amber)",
    soft: "var(--accent-amber-soft)",
    bar: "linear-gradient(90deg, #f59e0b, #fbbf24)",
  },
  rose: {
    color: "var(--accent-rose)",
    soft: "var(--accent-rose-soft)",
    bar: "linear-gradient(90deg, #f43f5e, #fb7185)",
  },
};

export const MetricCard: React.FC<MetricCardProps> = ({
  title,
  value,
  subtitle,
  percent,
  accent = "cyan",
  icon,
}) => {
  const palette = ACCENT_MAP[accent];
  const clamped =
    percent !== undefined && Number.isFinite(percent)
      ? Math.max(0, Math.min(100, percent))
      : undefined;

  return (
    <div className="cs-card rounded-2xl p-5 flex flex-col justify-between gap-4 transition-transform duration-150 hover:-translate-y-0.5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            {title}
          </p>
          <p className="mt-1.5 text-xl xl:text-2xl font-bold tracking-tight text-[var(--text-primary)] tabular-nums truncate" title={value}>
            {value}
          </p>
        </div>

        {icon && (
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
            style={{
              backgroundColor: palette.soft,
              color: palette.color,
            }}
          >
            {icon}
          </div>
        )}
      </div>

      <div className="space-y-2">
        {clamped !== undefined && (
          <div className="space-y-1.5">
            <div className="h-2 w-full rounded-full overflow-hidden bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div
                className="h-full rounded-full transition-all duration-500 ease-out"
                style={{
                  width: `${clamped}%`,
                  background: palette.bar,
                }}
              />
            </div>
            <div className="flex items-center justify-between gap-2 text-xs text-[var(--text-muted)] tabular-nums">
              <span className="truncate min-w-0" title={subtitle ?? ""}>
                {subtitle ?? ""}
              </span>
              <span className="font-semibold shrink-0" style={{ color: palette.color }}>
                {clamped.toFixed(1)}%
              </span>
            </div>
          </div>
        )}

        {clamped === undefined && subtitle && (
          <p className="text-xs text-[var(--text-secondary)] leading-relaxed truncate" title={subtitle}>
            {subtitle}
          </p>
        )}
      </div>
    </div>
  );
};

export default MetricCard;
