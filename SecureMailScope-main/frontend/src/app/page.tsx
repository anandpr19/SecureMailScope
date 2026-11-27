"use client";

import { useRouter } from "next/navigation";
import { useCallback } from "react";

import { JobStatus } from "@/components/JobStatus";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateBanner";
import { UploadPanel } from "@/components/UploadPanel";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime, scoreBand } from "@/lib/format";
import { useAsyncData } from "@/lib/useAsyncData";
import type { CaptureSummary, Paginated } from "@/lib/types";

export default function CaptureListPage() {
  const router = useRouter();
  const load = useCallback(() => api.listCaptures({ limit: 50 }), []);
  const { state, reload } = useAsyncData<Paginated<CaptureSummary>>(
    load,
    "Could not load captures",
  );

  return (
    <div className="stack" style={{ gap: "1.25rem" }}>
      <section className="capability-grid" aria-label="Analysis capabilities">
        <div className="capability-card">
          <div className="capability-kicker">Protocol Behaviour</div>
          <div className="capability-title">SMTP · IMAP · POP3</div>
          <p className="capability-desc">
            TCP stream reassembly, non-standard port detection, and STARTTLS state-machine replay.
          </p>
        </div>
        <div className="capability-card">
          <div className="capability-kicker">TLS &amp; X.509</div>
          <div className="capability-title">Handshake &amp; Cert Audit</div>
          <p className="capability-desc">
            SSL 2.0–TLS 1.3 cipher inspection, forward secrecy, and epistemic <code>requires_keylog</code> honesty.
          </p>
        </div>
        <div className="capability-card">
          <div className="capability-kicker">Deterministic Policy</div>
          <div className="capability-title">56 Versioned Rules</div>
          <p className="capability-desc">
            Auditable 0–100 posture scoring with severity, confidence, and remediation guidance.
          </p>
        </div>
        <div className="capability-card">
          <div className="capability-kicker">Unsupervised ML</div>
          <div className="capability-title">Isolation Forest</div>
          <p className="capability-desc">
            27-feature outlier detection with MAD-scaled explanations, isolated from rule scores.
          </p>
        </div>
      </section>

      <UploadPanel
        onComplete={(capture) => {
          reload();
          router.push(`/captures/${capture.id}`);
        }}
      />

      <section className="panel" aria-labelledby="captures-heading">
        <div className="spread" style={{ marginBottom: "0.75rem" }}>
          <div className="row">
            <h2 id="captures-heading" style={{ margin: 0 }}>
              Captures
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
          <LoadingState label="Loading captures" />
        ) : state.data.items.length === 0 ? (
          <EmptyState
            title="No captures analysed yet"
            hint="Upload a synthetic fixture from fixtures/generated/ to see the dashboard populate."
          />
        ) : (
          <div className="table-scroll">
            <table>
              <caption className="visually-hidden">Analysed captures</caption>
              <thead>
                <tr>
                  <th scope="col">Capture</th>
                  <th scope="col">Case</th>
                  <th scope="col">Score</th>
                  <th scope="col">Sessions</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Packets</th>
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
                        <a href={`/captures/${capture.id}`}>{capture.original_filename}</a>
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
                      <td>
                        {capture.packet_count}
                        {capture.truncated ? (
                          <span className="badge badge-medium" style={{ marginLeft: "0.3rem" }}>
                            truncated
                          </span>
                        ) : null}
                      </td>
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
