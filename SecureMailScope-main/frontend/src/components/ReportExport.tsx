"use client";

import { api } from "@/lib/api";

export function ReportExport({
  captureId,
  disabled,
}: {
  captureId: string;
  disabled?: boolean;
}) {
  const formats: { key: "json" | "html" | "pdf"; label: string; hint: string }[] = [
    { key: "json", label: "JSON", hint: "Machine-readable, full detail" },
    { key: "html", label: "HTML", hint: "Printable analyst report" },
    { key: "pdf", label: "PDF", hint: "Signed-off case document" },
  ];
  return (
    <section className="panel" aria-labelledby="export-heading">
      <h2 id="export-heading">Export report</h2>
      <p className="muted small">
        All three formats carry identical results, versions and stated limitations.
      </p>
      <div className="row">
        {formats.map((format) => (
          <a
            key={format.key}
            className="badge badge-outline"
            style={{
              padding: "0.4rem 0.7rem",
              fontSize: "0.8rem",
              pointerEvents: disabled ? "none" : undefined,
              opacity: disabled ? 0.5 : 1,
            }}
            href={disabled ? undefined : api.reportUrl(captureId, format.key)}
            target="_blank"
            rel="noreferrer"
            aria-disabled={disabled}
            title={format.hint}
          >
            Download {format.label}
          </a>
        ))}
      </div>
      {disabled ? (
        <p className="muted small" style={{ marginTop: "0.5rem" }}>
          Exports become available once analysis completes.
        </p>
      ) : null}
    </section>
  );
}
