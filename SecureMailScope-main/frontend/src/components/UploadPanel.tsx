"use client";

import { useRef, useState } from "react";

import { ApiError, api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { AnalysisJob, CaptureSummary } from "@/lib/types";

import { ErrorState } from "./StateBanner";

const ACCEPTED = ".pcap,.pcapng,.cap";

export function UploadPanel({
  onComplete,
}: {
  onComplete: (capture: CaptureSummary, job: AnalysisJob, duplicateOf: string | null) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [caseReference, setCaseReference] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  function handleDrop(event: React.DragEvent) {
    event.preventDefault();
    setDragging(false);
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      setFile(dropped);
      setError(null);
    }
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!file || busy) return;
    setBusy(true);
    setError(null);
    setStatus(`Uploading ${file.name} and running analysis…`);
    try {
      const result = await api.uploadCapture(file, caseReference.trim() || undefined);
      setStatus(
        result.duplicate_of
          ? "This capture was already analysed; opening the existing results."
          : `Analysis ${result.job.status}.`,
      );
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
      onComplete(result.capture, result.job, result.duplicate_of);
    } catch (cause) {
      setStatus(null);
      setError(
        cause instanceof ApiError
          ? cause
          : new ApiError(0, "unknown_error", "Upload failed", String(cause)),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" aria-labelledby="upload-heading">
      <h2 id="upload-heading">Analyse a capture</h2>
      <p className="muted small">
        Upload a <code>.pcap</code> or <code>.pcapng</code> file containing SMTP, IMAP or POP3
        traffic. The file is stored and analysed locally; nothing is sent to any external service.
      </p>
      <form onSubmit={submit} className="stack" style={{ marginTop: "0.75rem" }}>
        <label
          htmlFor="capture-file"
          className={`dropzone ${dragging ? "dropzone-active" : ""}`}
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
        >
          <input
            id="capture-file"
            ref={inputRef}
            type="file"
            accept={ACCEPTED}
            required
            className="visually-hidden"
            aria-describedby="capture-file-hint"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
          <svg
            width="28"
            height="28"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ color: "var(--accent)" }}
            aria-hidden="true"
          >
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="17 8 12 3 7 8" />
            <line x1="12" y1="3" x2="12" y2="15" />
          </svg>
          <span className="dropzone-title">
            {file ? "Ready to analyse" : "Drop a PCAP file here, or click to browse"}
          </span>
          <span id="capture-file-hint" className="dropzone-sub">
            Accepted formats: {ACCEPTED} · Try <code>fixtures/generated/mixed_soc_capture.pcap</code>
          </span>
          {file ? (
            <span className="file-pill">
              <span className="mono">{file.name}</span>
              <span className="muted small">({formatBytes(file.size)})</span>
            </span>
          ) : null}
        </label>

        <div className="filters" style={{ marginBottom: 0 }}>
          <div className="field" style={{ flex: "1 1 16rem" }}>
            <label htmlFor="case-reference">Case reference (optional)</label>
            <input
              id="case-reference"
              type="text"
              maxLength={128}
              value={caseReference}
              placeholder="e.g. IR-2026-014"
              onChange={(event) => setCaseReference(event.target.value)}
            />
          </div>
          <div className="field">
            <button type="submit" className="button-primary" disabled={!file || busy}>
              {busy ? "Analysing…" : "Upload and analyse"}
            </button>
          </div>
        </div>
      </form>
      <div aria-live="polite">
        {busy ? (
          <div className="progress" aria-hidden="true">
            <div style={{ width: "60%" }} />
          </div>
        ) : null}
        {status ? <p className="small muted">{status}</p> : null}
      </div>
      {error ? <ErrorState error={error} /> : null}
    </section>
  );
}
