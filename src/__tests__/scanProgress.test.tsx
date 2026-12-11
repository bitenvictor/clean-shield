import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { ScanProgressBanner } from "../components/ScanProgressBanner";
import { I18nProvider } from "../i18n";

afterEach(() => {
  vi.useRealTimers();
  cleanup();
  if (typeof window !== "undefined" && window.localStorage) {
    window.localStorage.clear();
  }
});

describe("ScanProgressBanner", () => {
  it("displays estimated average duration, ticks elapsed clock, and learns rolling average", () => {
    vi.useFakeTimers();

    const { rerender } = render(
      <I18nProvider initialLanguage="pt-BR">
        <ScanProgressBanner
          active={true}
          scanKey="testQuickScan"
          title="Analisando sistema..."
          phases={["Fase 1", "Fase 2"]}
          defaultEstimateSeconds={45}
          estimateRangeLabel="~30s – 1 min"
          lastDurationMs={null}
        />
      </I18nProvider>
    );

    expect(screen.getByText(/Decorrido:\s*00:00/)).toBeTruthy();
    expect(screen.getByText(/Média estimada:\s*~30s – 1 min/)).toBeTruthy();
    expect(screen.getByText(/Restante aprox\.:\s*~45s/)).toBeTruthy();

    act(() => {
      vi.advanceTimersByTime(3000);
    });

    expect(screen.getByText(/Decorrido:\s*00:03/)).toBeTruthy();
    expect(screen.getByText(/Restante aprox\.:\s*~42s/)).toBeTruthy();

    // Finish scan with 12s actual duration -> persists learned average
    rerender(
      <I18nProvider initialLanguage="pt-BR">
        <ScanProgressBanner
          active={false}
          scanKey="testQuickScan"
          title="Analisando sistema..."
          phases={["Fase 1", "Fase 2"]}
          defaultEstimateSeconds={45}
          estimateRangeLabel="~30s – 1 min"
          lastDurationMs={12000}
        />
      </I18nProvider>
    );

    // Re-open scan -> should display learned average ("Média no seu PC: ~12s")
    rerender(
      <I18nProvider initialLanguage="pt-BR">
        <ScanProgressBanner
          active={true}
          scanKey="testQuickScan"
          title="Analisando sistema..."
          phases={["Fase 1", "Fase 2"]}
          defaultEstimateSeconds={45}
          estimateRangeLabel="~30s – 1 min"
          lastDurationMs={12000}
        />
      </I18nProvider>
    );

    expect(screen.getByText(/Média no seu PC:\s*~12s/)).toBeTruthy();
  });
});
