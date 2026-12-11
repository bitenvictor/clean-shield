import React, { useEffect, useMemo, useRef, useState } from "react";
import { Clock, Loader2, Timer } from "lucide-react";
import { useI18n } from "../i18n";

export interface ScanProgressBannerProps {
  active: boolean;
  scanKey: string;
  title: string;
  phases: string[];
  defaultEstimateSeconds: number;
  estimateRangeLabel: string;
  lastDurationMs?: number | null;
}

const STORAGE_PREFIX = "cleanshield.scanAvg.";
const MAX_HISTORY = 5;

function readLearnedAverageSeconds(scanKey: string): number | null {
  if (typeof window === "undefined" || !window.localStorage) return null;
  try {
    const raw = window.localStorage.getItem(`${STORAGE_PREFIX}${scanKey}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) return null;
    const valid = parsed.filter((n): n is number => typeof n === "number" && Number.isFinite(n) && n > 0);
    if (valid.length === 0) return null;
    const avgMs = valid.reduce((a, b) => a + b, 0) / valid.length;
    return Math.max(1, Math.round(avgMs / 1000));
  } catch {
    return null;
  }
}

function recordScanDuration(scanKey: string, durationMs: number): void {
  if (
    typeof window === "undefined" ||
    !window.localStorage ||
    !Number.isFinite(durationMs) ||
    durationMs <= 0
  ) {
    return;
  }
  try {
    const key = `${STORAGE_PREFIX}${scanKey}`;
    const raw = window.localStorage.getItem(key);
    const prev: number[] = raw ? JSON.parse(raw) : [];
    const cleaned = Array.isArray(prev)
      ? prev.filter((n): n is number => typeof n === "number" && Number.isFinite(n) && n > 0)
      : [];
    const next = [...cleaned, Math.round(durationMs)].slice(-MAX_HISTORY);
    window.localStorage.setItem(key, JSON.stringify(next));
  } catch {
    // Ignore storage quota errors
  }
}

function formatClock(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function formatApproxSeconds(totalSeconds: number, isPt: boolean): string {
  const safe = Math.max(1, Math.round(totalSeconds));
  if (safe < 60) {
    return `~${safe}s`;
  }
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  if (secs === 0) {
    return isPt ? `~${mins} min` : `~${mins}m`;
  }
  return `~${mins}m ${secs}s`;
}

export const ScanProgressBanner: React.FC<ScanProgressBannerProps> = ({
  active,
  scanKey,
  title,
  phases,
  defaultEstimateSeconds,
  estimateRangeLabel,
  lastDurationMs = null,
}) => {
  const { language } = useI18n();
  const isPt = language === "pt-BR";

  const [elapsedSec, setElapsedSec] = useState(0);
  const [learnedAvgSec, setLearnedAvgSec] = useState<number | null>(() =>
    readLearnedAverageSeconds(scanKey)
  );
  const lastRecordedRef = useRef<number | null>(null);

  useEffect(() => {
    setLearnedAvgSec(readLearnedAverageSeconds(scanKey));
  }, [scanKey]);

  useEffect(() => {
    if (
      !active &&
      lastDurationMs !== null &&
      lastDurationMs !== undefined &&
      lastDurationMs > 0 &&
      lastDurationMs !== lastRecordedRef.current
    ) {
      lastRecordedRef.current = lastDurationMs;
      recordScanDuration(scanKey, lastDurationMs);
      setLearnedAvgSec(readLearnedAverageSeconds(scanKey));
    }
  }, [active, scanKey, lastDurationMs]);

  useEffect(() => {
    if (!active) {
      setElapsedSec(0);
      return;
    }
    setElapsedSec(0);
    const id = window.setInterval(() => {
      setElapsedSec((prev) => prev + 1);
    }, 1000);
    return () => {
      window.clearInterval(id);
    };
  }, [active]);

  const targetSec = useMemo(
    () => Math.max(2, learnedAvgSec ?? defaultEstimateSeconds),
    [learnedAvgSec, defaultEstimateSeconds]
  );

  if (!active) {
    return null;
  }

  const ratio = elapsedSec / targetSec;
  const progressPct =
    ratio <= 0.85
      ? Math.max(8, Math.round((ratio / 0.85) * 84))
      : Math.min(94, Math.round(84 + (1 - Math.exp(-(ratio - 0.85) * 1.8)) * 10));

  const remainingSec = Math.max(0, targetSec - elapsedSec);
  const safePhases = phases.length > 0 ? phases : [title];
  const phaseIndex = Math.min(
    safePhases.length - 1,
    Math.floor((Math.min(0.99, ratio) * safePhases.length))
  );
  const currentPhase = safePhases[phaseIndex];

  return (
    <section
      aria-live="polite"
      className="cs-card rounded-2xl p-5 border border-[var(--border-strong)] space-y-3.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div
            className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
            style={{
              backgroundColor: "var(--accent-primary-soft)",
              color: "var(--accent-primary)",
            }}
          >
            <Loader2 className="w-5 h-5 animate-spin" />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-bold text-[var(--text-primary)] truncate">
              {title}
            </h3>
            <p className="text-xs text-[var(--text-secondary)] truncate">
              {isPt ? "Etapa" : "Step"} {phaseIndex + 1}/{safePhases.length}:{" "}
              <span className="font-medium text-[var(--accent-primary)]">{currentPhase}</span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] font-mono">
            <Timer className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
            <span>
              {isPt ? "Decorrido:" : "Elapsed:"} {formatClock(elapsedSec)}
            </span>
          </span>

          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
            <Clock className="w-3.5 h-3.5 text-[var(--accent-emerald)]" />
            <span>
              {learnedAvgSec !== null
                ? isPt
                  ? `Média no seu PC: ${formatApproxSeconds(learnedAvgSec, true)}`
                  : `Avg on your PC: ${formatApproxSeconds(learnedAvgSec, false)}`
                : isPt
                ? `Média estimada: ${estimateRangeLabel}`
                : `Est. average: ${estimateRangeLabel}`}
            </span>
          </span>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="space-y-1.5">
        <div className="h-2.5 w-full rounded-full overflow-hidden bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
          <div
            className="h-full rounded-full transition-all duration-700 ease-out"
            style={{
              width: `${progressPct}%`,
              background: "linear-gradient(90deg, #06b6d4, #10b981)",
            }}
          />
        </div>
        <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)] tabular-nums">
          <span>
            {remainingSec > 0
              ? isPt
                ? `Restante aprox.: ${formatApproxSeconds(remainingSec, true)}`
                : `Est. remaining: ${formatApproxSeconds(remainingSec, false)}`
              : isPt
              ? "Finalizando verificação..."
              : "Finalizing scan..."}
          </span>
          <span className="font-semibold text-[var(--accent-primary)]">{progressPct}%</span>
        </div>
      </div>
    </section>
  );
};

export default ScanProgressBanner;
