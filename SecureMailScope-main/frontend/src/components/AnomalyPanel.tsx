"use client";

import type { AnomalyDetail } from "@/lib/types";

const TITLES: Record<string, string> = {
  completed: "Anomaly analysis completed",
  insufficient_data: "Insufficient data for anomaly analysis",
  no_variance: "No variation to analyse",
  not_run: "Anomaly analysis was not run",
};

export function AnomalyPanel({ anomaly }: { anomaly: AnomalyDetail | null }) {
  if (!anomaly) {
    return null;
  }
  const insufficient = anomaly.status !== "completed";
  return (
    <section
      className={`panel ${insufficient ? "" : ""}`}
      aria-labelledby="anomaly-heading"
    >
      <div className="spread">
        <h2 id="anomaly-heading">Anomaly indicators</h2>
        <span className={`badge ${insufficient ? "badge-info" : "badge-outline"}`}>
          {anomaly.status.replace(/_/g, " ")}
        </span>
      </div>
      <div className={`notice ${insufficient ? "notice-info" : ""}`} role="status">
        <h3>{TITLES[anomaly.status] ?? anomaly.status}</h3>
        <p className="small">{anomaly.detail}</p>
      </div>
      <p className="muted small" style={{ marginTop: "0.6rem" }}>
        These are <strong>not confirmed findings</strong>. Confirmed issues appear only in the
        prioritised findings list, produced by the deterministic rule engine.
      </p>
      {anomaly.status === "completed" ? (
        <dl className="kv" style={{ marginTop: "0.6rem" }}>
          <dt>Model</dt>
          <dd>{anomaly.model}</dd>
          <dt>Sessions analysed</dt>
          <dd>{anomaly.sessions_analyzed}</dd>
          <dt>Varying features used</dt>
          <dd>{anomaly.features_used}</dd>
          <dt>Flagged as outliers</dt>
          <dd>{anomaly.anomalous_count}</dd>
          <dt>Random seed</dt>
          <dd className="mono">{anomaly.random_seed ?? "-"}</dd>
          <dt>Feature schema</dt>
          <dd className="mono">{anomaly.feature_schema_version}</dd>
        </dl>
      ) : null}
      {anomaly.limitations.length > 0 ? (
        <details style={{ marginTop: "0.6rem" }}>
          <summary>Model limitations</summary>
          <ul className="small">
            {anomaly.limitations.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}
