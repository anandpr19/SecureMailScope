"use client";

import type { AnalysisJob } from "@/lib/types";

const LABELS: Record<string, string> = {
  queued: "Queued",
  processing: "Processing",
  completed: "Completed",
  failed: "Failed",
};

export function JobStatus({ job }: { job: AnalysisJob | null }) {
  if (!job) return <span className="muted small">No job</span>;
  const percent = Math.round((job.progress ?? 0) * 100);
  return (
    <span className="row" style={{ gap: "0.4rem" }}>
      <span className={`badge ${job.status === "failed" ? "badge-critical" : "badge-outline"}`}>
        {LABELS[job.status] ?? job.status}
      </span>
      {job.status === "processing" || job.status === "queued" ? (
        <span className="muted small">
          {job.stage ?? "starting"} · {percent}%
        </span>
      ) : null}
      {job.status === "failed" && job.error_message ? (
        <span className="small" role="alert">
          {job.error_message}
        </span>
      ) : null}
    </span>
  );
}
