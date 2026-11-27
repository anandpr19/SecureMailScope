import { describe, expect, it } from "vitest";

import { formatBytes, formatDateTime, formatDuration, scoreBand, titleCase } from "./format";

describe("formatBytes", () => {
  it("formats byte, KB and MB ranges", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("handles invalid input without throwing", () => {
    expect(formatBytes(Number.NaN)).toBe("-");
    expect(formatBytes(-1)).toBe("-");
  });
});

describe("formatDateTime", () => {
  it("renders an ISO timestamp in UTC", () => {
    expect(formatDateTime("2026-01-01T00:00:00+00:00")).toBe("2026-01-01 00:00:00Z");
  });

  it("returns a placeholder for missing or invalid values", () => {
    expect(formatDateTime(null)).toBe("-");
    expect(formatDateTime("not-a-date")).toBe("-");
  });
});

describe("formatDuration", () => {
  it("switches unit by magnitude", () => {
    expect(formatDuration(0.25)).toBe("250 ms");
    expect(formatDuration(3.5)).toBe("3.50 s");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(null)).toBe("-");
  });
});

describe("scoreBand", () => {
  it("maps scores onto the documented risk bands", () => {
    expect(scoreBand(100).label).toBe("Minimal");
    expect(scoreBand(80).label).toBe("Low");
    expect(scoreBand(60).label).toBe("Moderate");
    expect(scoreBand(30).label).toBe("High");
    expect(scoreBand(0).label).toBe("Critical");
    expect(scoreBand(null).label).toBe("Not scored");
  });
});

describe("titleCase", () => {
  it("humanises snake_case event names", () => {
    expect(titleCase("starttls_request")).toBe("Starttls Request");
    expect(titleCase("cleartext-auth")).toBe("Cleartext Auth");
  });
});

describe("formatDateTime timezone handling", () => {
  it("treats an offset-less timestamp as UTC, not local time", () => {
    expect(formatDateTime("2026-01-01T00:00:00")).toBe("2026-01-01 00:00:00Z");
    expect(formatDateTime("2026-01-01T00:00:00Z")).toBe("2026-01-01 00:00:00Z");
    expect(formatDateTime("2026-01-01T05:30:00+05:30")).toBe("2026-01-01 00:00:00Z");
  });
});
