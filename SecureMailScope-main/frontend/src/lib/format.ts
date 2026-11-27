import type { Severity } from "./types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];


export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#c0392b",
  high: "#d35400",
  medium: "#b7950b",
  low: "#2471a3",
  info: "#5d6d7e",
};

export const ENCRYPTION_LABELS: Record<string, string> = {
  cleartext: "Cleartext",
  implicit_tls: "Implicit TLS",
  starttls_upgraded: "STARTTLS upgraded",
  starttls_failed_cleartext: "Upgrade failed - cleartext",
  tls_without_negotiation: "TLS without negotiation",
  tls_handshake_failed: "TLS handshake failed",
  tls_handshake_incomplete: "TLS handshake incomplete",
  unknown: "Unknown",
};

export const STARTTLS_LABELS: Record<string, string> = {
  not_applicable: "Not applicable (implicit TLS)",
  not_offered: "Not offered",
  offered_not_used: "Offered, not used",
  requested_rejected: "Requested, rejected",
  upgraded: "Upgraded",
  upgrade_claimed_no_tls: "Accepted, no TLS followed",
  tls_without_negotiation: "TLS without negotiation",
  truncated: "Truncated",
  ambiguous: "Ambiguous",
};

export const AVAILABILITY_LABELS: Record<string, string> = {
  observable: "Observable",
  unavailable: "Not available",
  inconclusive: "Inconclusive",
  requires_keylog: "Requires key material",
};

export function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "-";
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB"];
  let size = value / 1024;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unit]}`;
}

const HAS_TIMEZONE = /(?:Z|[+-]\d{2}:?\d{2})$/;

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "-";
  const normalised = HAS_TIMEZONE.test(value) ? value : `${value}Z`;
  const date = new Date(normalised);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "-";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(2)} s`;
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

export function scoreBand(score: number | null | undefined): {
  label: string;
  color: string;
} {
  if (score === null || score === undefined) return { label: "Not scored", color: "#5d6d7e" };
  if (score >= 90) return { label: "Minimal", color: "#1e8449" };
  if (score >= 75) return { label: "Low", color: "#2471a3" };
  if (score >= 50) return { label: "Moderate", color: "#b7950b" };
  if (score >= 25) return { label: "High", color: "#d35400" };
  return { label: "Critical", color: "#c0392b" };
}

export function titleCase(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}
