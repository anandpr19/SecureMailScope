"use client";

import { FileCode2, Sparkles } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback } from "react";

import { JobStatus } from "@/components/JobStatus";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateBanner";
import { UploadPanel } from "@/components/UploadPanel";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime, scoreBand } from "@/lib/format";
import type { CaptureSummary, Paginated } from "@/lib/types";
import { useAsyncData } from "@/lib/useAsyncData";

export default function AnalyzePage() {
  const router = useRouter();
  const load = useCallback(() => api.listCaptures({ limit: 15 }), []);
  const { state, reload } = useAsyncData<Paginated<CaptureSummary>>(
    load,
    "Could not load captures",
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
            Capture Ingest
          </p>
          <h1 className="mt-1 text-2xl font-semibold sm:text-3xl">
            Analyze an email traffic capture
          </h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            Upload any <code>.pcap</code>, <code>.pcapng</code>, or <code>.cap</code> file to run
            full passive forensic analysis.
          </p>
        </div>
        <Link href="/dashboard" className="arc-btn-secondary">
          View Activity Dashboard →
        </Link>
      </div>

      <UploadPanel
        onComplete={(capture) => {
          reload();
          router.push(`/captures/${capture.id}`);
        }}
      />

      <div
        className="arc-card flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
        style={{ color: "var(--text-secondary)" }}
      >
        <div className="flex items-center gap-2.5">
          <Sparkles size={15} className="shrink-0" style={{ color: "var(--tone-sky)" }} />
          <span>
            <strong>Demo tip:</strong> Try{" "}
            <code
              className="rounded px-1.5 py-0.5"
              style={{ background: "var(--surface-raised)", border: "1px solid var(--border)" }}
            >
              fixtures/generated/mixed_soc_capture.pcap
            </code>{" "}
            (19 sessions, 77 findings, score 0/100) or{" "}
            <code
              className="rounded px-1.5 py-0.5"
              style={{ background: "var(--surface-raised)", border: "1px solid var(--border)" }}
            >
              smtp_starttls_success.pcap
            </code>{" "}
            (100/100).
          </span>
        </div>
        <span className="mono inline-flex items-center gap-1" style={{ color: "var(--text-muted)" }}>
          <FileCode2 size={14} />
          56 YAML rules active
        </span>
      </div>

      <section className="panel" aria-labelledby="recent-captures-heading">
        <div className="spread mb-3">
          <div className="row">
            <h2 id="recent-captures-heading" style={{ margin: 0 }}>
              Recent captures
            </h2>
            {state.status === "success" ? (
              <span className="badge badge-outline">{state.data.total}</span>
            ) : null}
          </div>
          <button type="button" onClick={reload} disabled={state.status === "loading"}>
            Refresh
          </button>
        </div>

        {state.status === "error" ? (
          <ErrorState error={state.error} onRetry={reload} />
        ) : state.status === "loading" ? (
          <LoadingState label="Loading recent captures" />
        ) : state.data.items.length === 0 ? (
          <EmptyState
            title="No captures analysed yet"
            hint="Upload a synthetic fixture from fixtures/generated/ above to see the dashboard populate."
          />
        ) : (
          <div className="table-scroll">
            <table>
              <caption className="visually-hidden">Recently analysed captures</caption>
              <thead>
                <tr>
                  <th scope="col">Capture</th>
                  <th scope="col">Case</th>
                  <th scope="col">Score</th>
                  <th scope="col">Sessions</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Size</th>
                  <th scope="col">Uploaded</th>
                  <th scope="col">Job</th>
                </tr>
              </thead>
              <tbody>
                {state.data.items.map((capture) => {
                  const band = scoreBand(capture.posture_score);
                  return (
                    <tr key={capture.id}>
                      <td>
                        <Link href={`/captures/${capture.id}`}>{capture.original_filename}</Link>
                        <br />
                        <span className="muted small mono">{capture.sha256.slice(0, 16)}…</span>
                      </td>
                      <td>{capture.case_reference ?? "-"}</td>
                      <td>
                        {capture.posture_score === null ? (
                          <span className="muted">-</span>
                        ) : (
                          <span style={{ color: band.color, fontWeight: 700 }}>
                            {capture.posture_score}{" "}
                            <span className="muted small">{band.label}</span>
                          </span>
                        )}
                      </td>
                      <td>{capture.session_count}</td>
                      <td>{capture.finding_count}</td>
                      <td>{formatBytes(capture.size_bytes)}</td>
                      <td className="small">{formatDateTime(capture.created_at)}</td>
                      <td>
                        <JobStatus job={capture.latest_job} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
