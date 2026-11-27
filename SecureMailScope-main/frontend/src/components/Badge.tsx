import type { Severity } from "@/lib/types";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`badge badge-${severity}`}>
      <span className="visually-hidden">Severity: </span>
      {severity}
    </span>
  );
}

export function OutlineBadge({ children }: { children: React.ReactNode }) {
  return <span className="badge badge-outline">{children}</span>;
}
