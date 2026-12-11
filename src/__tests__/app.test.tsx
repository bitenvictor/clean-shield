import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "../App";
import { I18nProvider } from "../i18n";
import { en } from "../i18n/en";
import { ptBR } from "../i18n/ptBR";

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

afterEach(() => {
  cleanup();
  if (typeof window !== "undefined" && window.localStorage) {
    window.localStorage.clear();
  }
});

describe("CleanShield App integration", () => {
  it("renders dashboard, navigates tabs, switches PT-BR <-> EN, and toggles Dry-Run", async () => {
    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    const primaryHeadingText = () => screen.getAllByRole("heading", { level: 1 })[0]?.textContent;
    const sidebarNav = () => screen.getByRole("navigation", { name: "Main Navigation" });

    // Wait for bootstrap settings & initial Dashboard render (PT-BR default)
    await waitFor(() => {
      expect(primaryHeadingText()).toBe(ptBR.dashboard.title);
    });

    // Navigate across main tabs via Sidebar
    const navSteps: Array<{ navLabel: string; expectedTitle: string }> = [
      { navLabel: ptBR.nav.quickScan, expectedTitle: ptBR.quickScan.title },
      { navLabel: ptBR.nav.malware, expectedTitle: ptBR.malware.title },
      { navLabel: ptBR.nav.quarantine, expectedTitle: ptBR.quarantine.title },
      { navLabel: ptBR.nav.cleaner, expectedTitle: ptBR.cleaner.title },
      { navLabel: ptBR.nav.debloat, expectedTitle: ptBR.debloat.title },
      { navLabel: ptBR.nav.rollbackLogs, expectedTitle: ptBR.rollback.title },
      { navLabel: ptBR.nav.dashboard, expectedTitle: ptBR.dashboard.title },
    ];

    for (const step of navSteps) {
      const navButton = within(sidebarNav()).getByRole("button", {
        name: new RegExp(`^${escapeRegExp(step.navLabel)}`, "i"),
      });
      fireEvent.click(navButton);
      await waitFor(() => {
        expect(primaryHeadingText()).toBe(step.expectedTitle);
      });
    }

    // Switch language PT-BR -> EN
    const langBtnPt = screen.getByRole("button", { name: ptBR.settings.languageLabel });
    fireEvent.click(langBtnPt);

    await waitFor(() => {
      expect(primaryHeadingText()).toBe(en.dashboard.title);
    });

    // Navigate to Quick Scan in EN via Sidebar to verify full UI translation
    fireEvent.click(
      within(sidebarNav()).getByRole("button", {
        name: new RegExp(`^${escapeRegExp(en.nav.quickScan)}`, "i"),
      })
    );
    await waitFor(() => {
      expect(primaryHeadingText()).toBe(en.quickScan.title);
    });

    // Switch back EN -> PT-BR
    const langBtnEn = screen.getByRole("button", { name: en.settings.languageLabel });
    fireEvent.click(langBtnEn);

    await waitFor(() => {
      expect(primaryHeadingText()).toBe(ptBR.quickScan.title);
    });

    // Toggle Dry-Run ON and verify global banner + aria-pressed state
    const dryRunToggle = screen.getByRole("button", { name: /Dry-Run/i });
    expect(dryRunToggle.getAttribute("aria-pressed")).toBe("false");

    fireEvent.click(dryRunToggle);

    await waitFor(() => {
      expect(dryRunToggle.getAttribute("aria-pressed")).toBe("true");
      expect(screen.getByText(ptBR.common.dryRunActive)).toBeTruthy();
    });

    // Toggle Dry-Run OFF
    fireEvent.click(dryRunToggle);

    await waitFor(() => {
      expect(dryRunToggle.getAttribute("aria-pressed")).toBe("false");
      expect(screen.queryByText(ptBR.common.dryRunActive)).toBeNull();
    });
  });

  it("renders Dashboard Top Processes table with table-fixed and all 4 columns", async () => {
    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(ptBR.dashboard.topProcesses)).toBeTruthy();
    });

    const table = screen.getByRole("table");
    expect(table.className).toContain("table-fixed");
    expect(within(table).getByText(ptBR.dashboard.pid)).toBeTruthy();
    expect(within(table).getByText(ptBR.dashboard.processName)).toBeTruthy();
    expect(within(table).getByText(ptBR.dashboard.memory)).toBeTruthy();
    expect(within(table).getByText(ptBR.dashboard.cpu)).toBeTruthy();
  });
});

