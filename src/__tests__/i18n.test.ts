import { describe, expect, it } from "vitest";
import { formatBytesValue, formatDurationValue } from "../i18n";
import { en } from "../i18n/en";
import { ptBR } from "../i18n/ptBR";

function collectLeafEntries(
  obj: Record<string, unknown>,
  prefix = ""
): Array<[string, unknown]> {
  const entries: Array<[string, unknown]> = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      entries.push(...collectLeafEntries(value as Record<string, unknown>, path));
    } else {
      entries.push([path, value]);
    }
  }
  return entries;
}

describe("i18n dictionaries (ptBR & en)", () => {
  it("keeps exact key parity across ptBR and en with non-empty strings", () => {
    const ptEntries = collectLeafEntries(ptBR as unknown as Record<string, unknown>);
    const enEntries = collectLeafEntries(en as unknown as Record<string, unknown>);

    const ptKeys = ptEntries.map(([k]) => k).sort();
    const enKeys = enEntries.map(([k]) => k).sort();

    expect(ptKeys).toEqual(enKeys);
    expect(ptKeys.length).toBeGreaterThan(100);

    for (const [key, value] of ptEntries) {
      expect(typeof value, `ptBR.${key} should be string`).toBe("string");
      expect((value as string).trim().length, `ptBR.${key} should not be empty`).toBeGreaterThan(0);
    }

    for (const [key, value] of enEntries) {
      expect(typeof value, `en.${key} should be string`).toBe("string");
      expect((value as string).trim().length, `en.${key} should not be empty`).toBeGreaterThan(0);
    }
  });

  it("formats byte sizes and durations cleanly", () => {
    expect(formatBytesValue(0)).toBe("0 B");
    expect(formatBytesValue(512)).toBe("512 B");
    expect(formatBytesValue(1024 * 1024)).toBe("1.0 MB");
    expect(formatDurationValue(3660, "pt-BR")).toBe("1h 1m");
    expect(formatDurationValue(90060, "en")).toBe("1d 1h 1m");
  });
});
