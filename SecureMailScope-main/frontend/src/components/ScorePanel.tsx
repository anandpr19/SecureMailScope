"use client";

import { scoreBand } from "@/lib/format";
import type { ScoringDetail } from "@/lib/types";

export function ScorePanel({ scoring }: { scoring: ScoringDetail | null }) {
  if (!scoring) {
    return <p className="muted small">Scoring detail is not available for this capture.</p>;
  }
  const band = scoreBand(scoring.score);
  return (
    <section className="panel" aria-labelledby="score-heading">
      <div className="spread">
        <h2 id="score-heading">Posture score</h2>
        <span className="badge badge-outline">model v{scoring.model_version}</span>
      </div>
      <div className="row" style={{ gap: "1rem", alignItems: "baseline" }}>
        <span className="stat-value" style={{ fontSize: "2.6rem", color: band.color }}>
          {scoring.score}
          <span style={{ fontSize: "1rem", color: "var(--muted)" }}>/{scoring.base_score}</span>
        </span>
        <span className="badge badge-outline">{band.label} risk</span>
      </div>
      <p className="muted small">
        Base {scoring.base_score} minus {scoring.total_penalty.toFixed(2)} of rule deductions
        {scoring.penalty_capped ? " (capped at the maximum)" : ""}. The score comes entirely from
        the deterministic rule engine - the anomaly detector never contributes to it.
      </p>

      {scoring.contributions.length === 0 ? (
        <p className="small">No rules fired against this capture.</p>
      ) : (
        <details open>
          <summary>How this score was calculated ({scoring.contributions.length} rules)</summary>
          <div className="table-scroll" style={{ marginTop: "0.5rem" }}>
            <table>
              <caption className="visually-hidden">Score contributions by rule</caption>
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Confidence</th>
                  <th scope="col">Status</th>
                  <th scope="col">Sessions</th>
                  <th scope="col">Base</th>
                  <th scope="col">Multipliers</th>
                  <th scope="col">Deduction</th>
                </tr>
              </thead>
              <tbody>
                {scoring.contributions.map((entry) => (
                  <tr key={entry.rule_id}>
                    <td>
                      <code className="mono">{entry.rule_id}</code>
                      <br />
                      <span className="muted small">{entry.title}</span>
                    </td>
                    <td>{entry.severity}</td>
                    <td>{entry.confidence}</td>
                    <td>{entry.status}</td>
                    <td>{entry.sessions_affected}</td>
                    <td>{entry.base_weight}</td>
                    <td className="muted small">
                      ×{entry.confidence_multiplier} ×{entry.status_multiplier} ×
                      {entry.repetition_multiplier}
                    </td>
                    <td>
                      <strong>{entry.penalty.toFixed(2)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </section>
  );
}
