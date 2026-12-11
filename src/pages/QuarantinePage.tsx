import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Copy,
  FileText,
  Hash,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { RiskBadge } from "../components/RiskBadge";
import { useI18n } from "../i18n";
import {
  deleteQuarantineItem,
  listQuarantine,
  restoreQuarantineItem,
} from "../services/tauriApi";
import type { AppSettings, QuarantineItem, QuarantineItemType } from "../types/api";

interface QuarantinePageProps {
  settings: AppSettings;
}

function truncateHash(hash: string): string {
  if (hash.length <= 20) return hash;
  return `${hash.slice(0, 12)}…${hash.slice(-8)}`;
}

export const QuarantinePage: React.FC<QuarantinePageProps> = ({ settings }) => {
  const { t, language, formatBytes, formatDate } = useI18n();
  const tr = (pt: string, en: string) => (language === "pt-BR" ? pt : en);

  const [items, setItems] = useState<QuarantineItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | QuarantineItemType>("all");
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [pendingDeleteItem, setPendingDeleteItem] = useState<QuarantineItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [banner, setBanner] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const fetchItems = useCallback(async (isInitial = false) => {
    if (isInitial) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
    try {
      const data = await listQuarantine();
      setItems(data);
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
    void fetchItems(true);
  }, [fetchItems]);

  const handleRestore = async (item: QuarantineItem) => {
    setRestoringId(item.id);
    setBanner(null);
    try {
      const res = await restoreQuarantineItem(item.id);
      if (res.success) {
        setBanner({
          type: "success",
          text: res.message || t.quarantine.restoredSuccess,
        });
        await fetchItems(false);
      } else {
        setBanner({
          type: "error",
          text: res.message || tr("Não foi possível restaurar o item.", "Failed to restore item."),
        });
      }
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setRestoringId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDeleteItem) return;
    setDeleting(true);
    setBanner(null);
    try {
      const res = await deleteQuarantineItem(pendingDeleteItem.id);
      if (res.success) {
        setBanner({
          type: "success",
          text: res.message || t.quarantine.deletedSuccess,
        });
        await fetchItems(false);
      } else {
        setBanner({
          type: "error",
          text:
            res.message ||
            tr("Não foi possível excluir o item.", "Failed to delete quarantine item."),
        });
      }
    } catch (err) {
      setBanner({
        type: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setDeleting(false);
      setPendingDeleteItem(null);
    }
  };

  const handleCopyHash = async (itemId: string, sha256: string) => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(sha256);
      }
      setCopiedId(itemId);
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === itemId ? null : curr));
      }, 1800);
    } catch {
      // Ignore clipboard failure in headless preview
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (typeFilter !== "all" && item.itemType !== typeFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.originalPath.toLowerCase().includes(q) ||
        item.reason.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q) ||
        (item.sha256 ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, searchQuery, typeFilter]);

  const totalBytes = useMemo(
    () => items.reduce((acc, item) => acc + item.sizeBytes, 0),
    [items]
  );

  const fileCount = useMemo(
    () => items.filter((item) => item.itemType === "file").length,
    [items]
  );

  const persistenceCount = useMemo(
    () => items.filter((item) => item.itemType === "persistence").length,
    [items]
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)] flex items-center gap-2.5">
            <Archive className="w-6 h-6 text-[var(--accent-primary)] shrink-0" />
            <span>{t.quarantine.title}</span>
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-1">{t.quarantine.subtitle}</p>
        </div>

        <button
          type="button"
          onClick={() => void fetchItems(false)}
          disabled={refreshing || loading}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold border border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer shrink-0"
        >
          <RefreshCw className={`w-4 h-4 ${refreshing ? "animate-spin" : ""}`} />
          <span>{t.common.refresh}</span>
        </button>
      </div>

      {/* Vault KPIs + Config Info */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="cs-card rounded-2xl p-4">
          <p className="text-xs text-[var(--text-muted)]">
            {tr("Itens Isolados", "Isolated Items")}
          </p>
          <p className="text-2xl font-bold tabular-nums text-[var(--text-primary)] mt-1">
            {items.length}
          </p>
        </div>

        <div className="cs-card rounded-2xl p-4">
          <p className="text-xs text-[var(--text-muted)]">
            {tr("Arquivos / Persistência", "Files / Persistence")}
          </p>
          <p className="text-2xl font-bold tabular-nums text-[var(--text-primary)] mt-1">
            {fileCount} / {persistenceCount}
          </p>
        </div>

        <div className="cs-card rounded-2xl p-4">
          <p className="text-xs text-[var(--text-muted)]">{t.quarantine.size}</p>
          <p className="text-2xl font-bold tabular-nums text-[var(--text-primary)] mt-1">
            {formatBytes(totalBytes)}
          </p>
        </div>

        <div className="cs-card rounded-2xl p-4">
          <p className="text-xs text-[var(--text-muted)]">
            {tr("Diretório do Cofre", "Vault Directory")}
          </p>
          <p
            className="text-xs font-mono text-[var(--text-secondary)] mt-1.5 truncate"
            title={settings.quarantineDir ?? "CleanShield Default Vault"}
          >
            {settings.quarantineDir ?? tr("Padrão do sistema", "System default")}
          </p>
          {settings.dryRun && (
            <span
              className="inline-block mt-1 px-2 py-0.5 rounded-full text-[11px] font-semibold"
              style={{
                backgroundColor: "var(--accent-amber-soft)",
                color: "var(--accent-amber)",
              }}
            >
              {t.common.dryRunBadge}
            </span>
          )}
        </div>
      </section>

      {/* Feedback Banner */}
      {banner && (
        <div
          className="rounded-xl p-3.5 border flex items-center justify-between gap-3 text-sm"
          style={{
            backgroundColor:
              banner.type === "success"
                ? "var(--accent-emerald-soft)"
                : "var(--accent-rose-soft)",
            borderColor:
              banner.type === "success"
                ? "rgba(16, 185, 129, 0.35)"
                : "rgba(244, 63, 94, 0.35)",
            color:
              banner.type === "success"
                ? "var(--accent-emerald)"
                : "var(--accent-rose)",
          }}
        >
          <div className="flex items-center gap-2.5">
            {banner.type === "success" ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{banner.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="opacity-75 hover:opacity-100 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Filters & Search */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="inline-flex p-1 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] self-start">
          {(
            [
              { id: "all", label: tr("Todos", "All") },
              { id: "file", label: tr("Arquivos", "Files") },
              { id: "persistence", label: tr("Persistência", "Persistence") },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setTypeFilter(tab.id)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                typeFilter === tab.id
                  ? "bg-[var(--accent-primary-soft)] text-[var(--accent-primary)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={t.common.search}
            className="w-full pl-9 pr-3 py-2 rounded-xl text-sm bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent-primary)]"
          />
        </div>
      </div>

      {/* Items List */}
      {loading ? (
        <div className="cs-card rounded-2xl p-10 text-center text-sm text-[var(--text-secondary)]">
          {t.common.loading}
        </div>
      ) : filteredItems.length === 0 ? (
        <div className="cs-card rounded-2xl p-10 text-center space-y-2">
          <ShieldAlert className="w-10 h-10 mx-auto text-[var(--text-muted)]" />
          <p className="text-sm font-medium text-[var(--text-primary)]">
            {items.length === 0 ? t.quarantine.empty : t.common.emptyState}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filteredItems.map((item) => {
            const isRestoring = restoringId === item.id;
            return (
              <article
                key={item.id}
                className="cs-card rounded-2xl p-5 space-y-3.5 transition-colors hover:border-[var(--border-strong)]"
              >
                <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                  <div className="space-y-2 flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <RiskBadge level={item.severity} />

                      <span
                        className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-xs font-semibold border"
                        style={{
                          backgroundColor:
                            item.itemType === "file"
                              ? "var(--accent-primary-soft)"
                              : "var(--accent-indigo-soft)",
                          color:
                            item.itemType === "file"
                              ? "var(--accent-primary)"
                              : "var(--accent-indigo)",
                          borderColor: "var(--border-subtle)",
                        }}
                      >
                        {item.itemType === "file" ? (
                          <FileText className="w-3.5 h-3.5" />
                        ) : (
                          <Terminal className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {item.itemType === "file"
                            ? tr("Arquivo", "File")
                            : tr("Persistência", "Persistence")}
                        </span>
                      </span>

                      <span className="px-2 py-0.5 rounded-md text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
                        {item.source}
                      </span>

                      {item.simulated && (
                        <span className="px-2 py-0.5 rounded-full text-[11px] bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-muted)]">
                          {t.common.simulationBadge}
                        </span>
                      )}
                    </div>

                    <h3 className="text-base font-semibold text-[var(--text-primary)]">
                      {item.name}
                    </h3>
                    <p className="text-sm text-[var(--text-secondary)]">{item.reason}</p>
                  </div>

                  {/* Action Buttons */}
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleRestore(item)}
                      disabled={!item.restorable || isRestoring || deleting}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border border-[var(--border-strong)] bg-[var(--accent-primary-soft)] text-[var(--accent-primary)] hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                    >
                      <RotateCcw className={`w-3.5 h-3.5 ${isRestoring ? "animate-spin" : ""}`} />
                      <span>{t.quarantine.restore}</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setPendingDeleteItem(item)}
                      disabled={isRestoring || deleting}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                      style={{
                        backgroundColor: "var(--accent-rose-soft)",
                        color: "var(--accent-rose)",
                        borderColor: "rgba(244, 63, 94, 0.35)",
                      }}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>{t.quarantine.deletePermanent}</span>
                    </button>
                  </div>
                </div>

                {/* Metadata */}
                <div className="cs-surface rounded-xl p-3 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="md:col-span-2 min-w-0">
                    <span className="text-[var(--text-muted)] block">
                      {t.quarantine.originalPath}
                    </span>
                    <span className="font-mono text-[var(--text-primary)] break-all">
                      {item.originalPath}
                    </span>
                  </div>

                  <div>
                    <span className="text-[var(--text-muted)] block">{t.quarantine.size}</span>
                    <span className="font-semibold tabular-nums text-[var(--text-primary)]">
                      {formatBytes(item.sizeBytes)}
                    </span>
                  </div>

                  <div>
                    <span className="text-[var(--text-muted)] block">
                      {t.quarantine.quarantinedAt}
                    </span>
                    <span className="text-[var(--text-secondary)] tabular-nums">
                      {formatDate(item.quarantinedAt)}
                    </span>
                  </div>

                  {item.sha256 && (
                    <div className="md:col-span-2 lg:col-span-4 flex flex-wrap items-center gap-2 pt-1 border-t border-[var(--border-subtle)]">
                      <span className="text-[var(--text-muted)]">{t.quarantine.sha256}:</span>
                      <span
                        title={item.sha256}
                        className="inline-flex items-center gap-1 font-mono text-[var(--text-primary)]"
                      >
                        <Hash className="w-3 h-3 text-[var(--text-muted)]" />
                        {truncateHash(item.sha256)}
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopyHash(item.id, item.sha256!)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                      >
                        {copiedId === item.id ? (
                          <>
                            <Check className="w-3 h-3 text-[var(--accent-emerald)]" />
                            <span className="text-[var(--accent-emerald)]">
                              {tr("Copiado", "Copied")}
                            </span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>{tr("Copiar", "Copy")}</span>
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>

                {!item.restorable && (
                  <div className="flex items-center gap-2 text-xs text-[var(--accent-amber)]">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      {tr(
                        "Este item não possui backup restaurável — apenas exclusão permanente está disponível.",
                        "This entry has no restorable backup — only permanent deletion is available."
                      )}
                    </span>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}

      <ConfirmModal
        open={pendingDeleteItem !== null}
        title={t.quarantine.confirmDeleteTitle}
        message={
          pendingDeleteItem
            ? `${t.quarantine.confirmDeleteBody}\n\n${pendingDeleteItem.name} (${pendingDeleteItem.originalPath})`
            : t.quarantine.confirmDeleteBody
        }
        confirmLabel={t.quarantine.deletePermanent}
        cancelLabel={t.common.cancel}
        variant="danger"
        loading={deleting}
        onConfirm={() => void handleConfirmDelete()}
        onCancel={() => {
          if (!deleting) setPendingDeleteItem(null);
        }}
      />
    </div>
  );
};

export default QuarantinePage;
