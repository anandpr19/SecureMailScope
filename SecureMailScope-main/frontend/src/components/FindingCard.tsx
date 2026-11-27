"use client";

import { useState } from "react";

import type { Finding } from "@/lib/types";

import { SeverityBadge } from "./Badge";

function evidenceEntries(finding: Finding): [string, unknown][] {
  const evidence = finding.evidence ?? {};
  return Object.entries(evidence).filter(([key]) => key !== "_matched_conditions");
}

function matchedConditions(finding: Finding): string[] {
  const value = (finding.evidence ?? {})["_matched_conditions"];
  return Array.isArray(value) ? value.map(String) : [];
}

function renderValue(value: unknown): string {
  if (value === null || value === undefined) return "-";
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : "-";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function FindingCard({
  finding,
  sessionHref,
}: {
  finding: Finding;
  sessionHref?: string;
}) {
  const [open, setOpen] = useState(false);
  const conditions = matchedConditions(finding);
  const entries = evidenceEntries(finding);

  return (
    <article className={`finding finding-${finding.severity}`}>
      <div className="finding-head">
        <SeverityBadge severity={finding.severity} />
        <span className="finding-title">{finding.title}</span>
        <code className="mono">{finding.rule_id}</code>
      </div>
      <p className="finding-meta">
        confidence {finding.confidence} · status <strong>{finding.status}</strong>
        {finding.category ? ` · ${finding.category}` : ""}
        {finding.rule_version ? ` · rule v${finding.rule_version}` : ""}
        {finding.packet_range?.[0] != null
          ? ` · packets ${finding.packet_range[0]}-${finding.packet_range[1]}`
          : ""}
        {sessionHref ? (
          <>
            {" · "}
            <a href={sessionHref}>view session</a>
          </>
        ) : null}
      </p>
      <p>{finding.description}</p>
      <button
        type="button"
        className="button-link"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? "Hide evidence and remediation" : "Show evidence and remediation"}
      </button>
      {open ? (
        <div className="stack" style={{ marginTop: "0.5rem" }}>
          {entries.length > 0 ? (
            <div>
              <h3>Evidence</h3>
              <dl className="kv">
                {entries.map(([key, value]) => (
                  <div key={key} style={{ display: "contents" }}>
                    <dt className="mono">{key}</dt>
                    <dd className="mono">{renderValue(value)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          ) : null}
          {conditions.length > 0 ? (
            <div>
              <h3>Matched conditions</h3>
              <ul className="list-plain mono">
                {conditions.map((condition) => (
                  <li key={condition}>{condition}</li>
                ))}
              </ul>
            </div>
          ) : null}
          {finding.standards?.length ? (
            <div>
              <h3>Standards</h3>
              <p>
                {finding.standards.map((standard) => (
                  <span className="tag" key={standard}>
                    {standard}
                  </span>
                ))}
              </p>
            </div>
          ) : null}
          {finding.remediation ? (
            <div>
              <h3>Remediation</h3>
              <p>{finding.remediation}</p>
            </div>
          ) : null}
        </div>
      ) : null}
    </article>
  );
}
