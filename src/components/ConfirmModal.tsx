import React, { useEffect } from "react";
import { AlertOctagon, AlertTriangle, Loader2, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../i18n";

export interface ConfirmModalProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: "danger" | "warning" | "primary";
  loading?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export const ConfirmModal: React.FC<ConfirmModalProps> = ({
  open,
  title,
  message,
  confirmLabel,
  cancelLabel,
  variant = "primary",
  loading = false,
  onConfirm,
  onCancel,
}) => {
  const { t } = useI18n();

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !loading) {
        onCancel();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, loading, onCancel]);

  if (!open) return null;

  const variantConfig = {
    danger: {
      iconBg: "var(--accent-rose-soft)",
      iconColor: "var(--accent-rose)",
      btnBg: "#e11d48",
      btnHoverBg: "#be123c",
      icon: <AlertOctagon className="w-6 h-6" />,
    },
    warning: {
      iconBg: "var(--accent-amber-soft)",
      iconColor: "var(--accent-amber)",
      btnBg: "#d97706",
      btnHoverBg: "#b45309",
      icon: <AlertTriangle className="w-6 h-6" />,
    },
    primary: {
      iconBg: "var(--accent-primary-soft)",
      iconColor: "var(--accent-primary)",
      btnBg: "var(--accent-primary)",
      btnHoverBg: "var(--accent-primary-hover)",
      icon: <ShieldCheck className="w-6 h-6" />,
    },
  }[variant];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/75 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
      onClick={() => {
        if (!loading) onCancel();
      }}
    >
      <div
        className="cs-card w-full max-w-md rounded-2xl p-6 relative animate-in fade-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onCancel}
          disabled={loading}
          aria-label={t.common.close}
          className="absolute top-4 right-4 p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors disabled:opacity-50"
        >
          <X className="w-4 h-4" />
        </button>

        <div className="flex items-start gap-4">
          <div
            className="w-11 h-11 rounded-xl flex items-center justify-center shrink-0"
            style={{
              backgroundColor: variantConfig.iconBg,
              color: variantConfig.iconColor,
            }}
          >
            {variantConfig.icon}
          </div>

          <div className="flex-1 min-w-0 pt-0.5">
            <h3
              id="confirm-modal-title"
              className="text-lg font-semibold text-[var(--text-primary)] leading-snug pr-6"
            >
              {title}
            </h3>
            <p className="mt-2 text-sm text-[var(--text-secondary)] leading-relaxed whitespace-pre-line">
              {message}
            </p>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={loading}
            className="px-4 py-2 rounded-xl text-sm font-medium border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors disabled:opacity-50"
          >
            {cancelLabel ?? t.common.cancel}
          </button>
          <button
            type="button"
            onClick={() => void onConfirm()}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold text-white shadow-sm transition-opacity hover:opacity-95 disabled:opacity-60 cursor-pointer"
            style={{ backgroundColor: variantConfig.btnBg }}
          >
            {loading && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{confirmLabel ?? t.common.confirm}</span>
          </button>
        </div>
      </div>
    </div>
  );
};

export default ConfirmModal;
