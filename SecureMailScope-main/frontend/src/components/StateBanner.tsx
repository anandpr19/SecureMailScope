"use client";

import type { ReactNode } from "react";

type Tone = "info" | "warn" | "error";

export function StateBanner({
  tone = "info",
  title,
  children,
  action,
}: {
  tone?: Tone;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div
      className={`notice notice-${tone}`}
      role={tone === "error" ? "alert" : "status"}
      aria-live={tone === "error" ? "assertive" : "polite"}
    >
      <h3>{title}</h3>
      {children}
      {action ? <p>{action}</p> : null}
    </div>
  );
}

export function LoadingState({ label }: { label: string }) {
  return (
    <div className="notice" role="status" aria-live="polite">
      <h3>{label}</h3>
      <p className="muted small">Working locally - no data leaves this machine.</p>
    </div>
  );
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="notice" role="status">
      <h3>{title}</h3>
      {hint ? <p className="muted small">{hint}</p> : null}
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
}: {
  error: { message: string; code?: string; detail?: string | null };
  onRetry?: () => void;
}) {
  return (
    <StateBanner
      tone="error"
      title={error.message}
      action={
        onRetry ? (
          <button type="button" className="button-link" onClick={onRetry}>
            Try again
          </button>
        ) : undefined
      }
    >
      {error.detail ? <p className="small">{error.detail}</p> : null}
      {error.code ? <p className="muted small mono">code: {error.code}</p> : null}
    </StateBanner>
  );
}
