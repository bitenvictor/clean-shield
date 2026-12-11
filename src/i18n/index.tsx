import React, { createContext, useContext, useMemo, useState } from "react";
import type { LanguageCode } from "../types/api";
import { en } from "./en";
import { ptBR, type TranslationDict } from "./ptBR";

interface I18nContextValue {
  language: LanguageCode;
  setLanguage: (lang: LanguageCode) => void;
  t: TranslationDict;
  formatBytes: (bytes: number) => string;
  formatDuration: (seconds: number) => string;
  formatDate: (isoString: string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

const DICTIONARIES: Record<LanguageCode, TranslationDict> = {
  "pt-BR": ptBR,
  en,
};

export function formatBytesValue(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatDurationValue(seconds: number, language: LanguageCode): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "0m";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  parts.push(`${mins}${language === "pt-BR" ? "m" : "m"}`);
  return parts.join(" ");
}

export interface I18nProviderProps {
  initialLanguage?: LanguageCode;
  children: React.ReactNode;
}

export const I18nProvider: React.FC<I18nProviderProps> = ({
  initialLanguage = "pt-BR",
  children,
}) => {
  const [language, setLanguage] = useState<LanguageCode>(initialLanguage);

  const value = useMemo<I18nContextValue>(() => {
    const t = DICTIONARIES[language] ?? ptBR;
    return {
      language,
      setLanguage,
      t,
      formatBytes: formatBytesValue,
      formatDuration: (seconds: number) => formatDurationValue(seconds, language),
      formatDate: (isoString: string) => {
        try {
          return new Intl.DateTimeFormat(language, {
            dateStyle: "short",
            timeStyle: "short",
          }).format(new Date(isoString));
        } catch {
          return isoString;
        }
      },
    };
  }, [language]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used inside an I18nProvider");
  }
  return ctx;
}
