import { describe, expect, it } from "vitest";
import {
  engineLabel,
  formatBytes,
  formatNumber,
  formatPercent,
  formatRisk,
  humanize,
  truncateMiddle,
} from "@/lib/format";

describe("format helpers", () => {
  it("formats counts, percent and risk without inventing values", () => {
    expect(formatNumber(1234567)).toBe("1,234,567");
    expect(formatNumber(null)).toBe("—");
    expect(formatPercent(0.8123)).toBe("81.2%");
    expect(formatPercent(undefined)).toBe("—");
    expect(formatRisk(64.25)).toBe("64.3");
    expect(formatRisk(null)).toBe("—");
  });

  it("formats byte sizes across unit boundaries", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.00 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.00 MB");
    expect(formatBytes(null)).toBe("—");
  });

  it("labels only active engines with friendly names", () => {
    expect(engineLabel("eventlog")).toBe("Event Log");
    expect(engineLabel("memory")).toBe("Memory");
    expect(engineLabel("cmdline")).toBe("Command Line");
    expect(engineLabel("custom_engine")).toBe("Custom Engine");
  });

  it("humanizes identifiers and truncates long hashes in the middle", () => {
    expect(humanize("trained_at_utc")).toBe("Trained At Utc");
    expect(truncateMiddle("0123456789abcdef0123456789abcdef", 8, 6)).toBe("01234567…abcdef");
    expect(truncateMiddle("short", 8, 6)).toBe("short");
  });
});
