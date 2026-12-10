"use client";

import { Activity, AlertTriangle, FileSearch, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useCallback, useMemo, useState } from "react";

import SegmentedControl from "@/components/arc/segmented-control/segmented-control";
import Timeline, { type TimelineEvent } from "@/components/arc/timeline/timeline";
import { JobStatus } from "@/components/JobStatus";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateBanner";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime, scoreBand } from "@/lib/format";
import type { CaptureSummary, Paginated } from "@/lib/types";
import { useAsyncData } from "@/lib/useAsyncData";

function toneForRisk(risk: string | null): "neutral" | "success" | "danger" {
  if (risk === "minimal" || risk === "low") return "success";
  if (risk === "high" || risk === "critical") return "danger";
  return "neutral";
}

export default function DashboardPage() {
  const load = useCallback(() => api.listCaptures({ limit: 200 }), []);
  const { state, reload } = useAsyncData<Paginated<CaptureSummary>>(
    load,
    "Could not load capture activity",
  );

  const [riskFilter, setRiskFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [view, setView] = useState("timeline");
  const [now] = useState(() => Date.now());

  const items = useMemo(
    () => (state.status === "success" ? state.data.items : []),
    [state],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((c) => {
      if (riskFilter !== "all" && c.risk_classification !== riskFilter) return false;
      if (!q) return true;
      return (
        c.original_filename.toLowerCase().includes(q) ||
        (c.case_reference ?? "").toLowerCase().includes(q) ||
        c.sha256.toLowerCase().includes(q)
      );
    });
  }, [items, riskFilter, search]);

  const stats = useMemo(() => {
    const scored = items.filter((c) => c.posture_score !== null);
    const avgScore = scored.length
      ? Math.round(scored.reduce((acc, c) => acc + (c.posture_score ?? 0), 0) / scored.length)
      : null;
    const totalSessions = items.reduce((acc, c) => acc + c.session_count, 0);
    const totalFindings = items.reduce((acc, c) => acc + c.finding_count, 0);
    return { total: items.length, avgScore, totalSessions, totalFindings };
  }, [items]);

  const timelineEvents: TimelineEvent[] = useMemo(
    () =>
      filtered.map((capture) => {
        const band = scoreBand(capture.posture_score);
        return {
          id: capture.id,
          at: capture.created_at,
          actor: capture.case_reference ?? "PCAP Analysis",
          title:
            capture.posture_score !== null
              ? `${capture.original_filename} — Score ${capture.posture_score}/100 (${band.label})`
              : `${capture.original_filename} — ${capture.latest_job?.status ?? "queued"}`,
          meta: `${capture.session_count} sessions · ${capture.finding_count} findings · ${formatBytes(capture.size_bytes)}`,
          tone: toneForRisk(capture.risk_classification),
          detail: (
            <div className="space-y-2 pt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
              <div className="mono flex flex-wrap gap-x-6 gap-y-1" style={{ color: "var(--text-muted)" }}>
                <span>SHA-256: {capture.sha256.slice(0, 20)}…</span>
                <span>Packets: {capture.packet_count}</span>
                <span>Anomaly ML: {capture.anomaly_status ?? "pending"}</span>
              </div>
              <Link
                href={`/captures/${capture.id}`}
                className="inline-flex items-center gap-1 font-semibold no-underline"
              >
                Open Capture &amp; Anomalies Report →
              </Link>
            </div>
          ),
        };
      }),
    [filtered],
  );

  const avgBand = scoreBand(stats.avgScore);

  return (
    <div className="space-y-6 py-2">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p
            className="text-xs font-semibold uppercase tracking-wider"
            style={{ color: "var(--text-muted)" }}
          >
            Activity &amp; Posture Log
          </p>
          <h1 className="mt-1 text-2xl font-semibold sm:text-3xl">
            Forensic Activity Dashboard
          </h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            Complete history of analysed captures, posture scores, and anomaly assessments.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={reload}
            disabled={state.status === "loading"}
            className="arc-btn-secondary"
          >
            <RefreshCw size={14} />
            Refresh
          </button>
          <Link href="/analyze" className="arc-btn-primary">
            <Plus size={14} />
            Analyze PCAP
          </Link>
        </div>
      </div>

      {/* Aggregate KPIs */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label="Aggregate metrics">
        <div className="stat">
          <div className="flex items-center justify-between" style={{ color: "var(--text-muted)" }}>
            <span className="stat-label">Captures Analysed</span>
            <FileSearch size={15} style={{ color: "var(--tone-sky)" }} />
          </div>
          <div className="stat-value">{stats.total}</div>
          <div className="stat-note">Stored locally in SQLite/DB</div>
        </div>

        <div className="stat">
          <div className="flex items-center justify-between" style={{ color: "var(--text-muted)" }}>
            <span className="stat-label">Average Posture</span>
            <ShieldCheck size={15} style={{ color: "var(--tone-green)" }} />
          </div>
          <div className="stat-value" style={{ color: avgBand.color }}>
            {stats.avgScore ?? "-"}
          </div>
          <div className="stat-note">
            {stats.avgScore !== null ? `${avgBand.label} risk` : "No scored captures"}
          </div>
        </div>

        <div className="stat">
          <div className="flex items-center justify-between" style={{ color: "var(--text-muted)" }}>
            <span className="stat-label">Total Sessions</span>
            <Activity size={15} style={{ color: "var(--tone-sky)" }} />
          </div>
          <div className="stat-value">{stats.totalSessions}</div>
          <div className="stat-note">Reconstructed TCP streams</div>
        </div>

        <div className="stat">
          <div className="flex items-center justify-between" style={{ color: "var(--text-muted)" }}>
            <span className="stat-label">Total Findings</span>
            <AlertTriangle size={15} style={{ color: "var(--tone-amber)" }} />
          </div>
          <div className="stat-value">{stats.totalFindings}</div>
          <div className="stat-note">Across 56 YAML rules</div>
        </div>
      </section>

      {/* Filters & View Switcher */}
      <section className="panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <SegmentedControl
            label="Filter by risk"
            value={riskFilter}
            onValueChange={setRiskFilter}
            options={[
              { value: "all", label: "All" },
              { value: "critical", label: "Critical" },
              { value: "high", label: "High" },
              { value: "moderate", label: "Moderate" },
              { value: "low", label: "Low" },
              { value: "minimal", label: "Minimal" },
            ]}
          />

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              placeholder="Search filename, case, SHA…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search captures"
              className="w-56 text-sm"
            />
            <SegmentedControl
              label="View mode"
              value={view}
              onValueChange={setView}
              options={[
                { value: "timeline", label: "Timeline" },
                { value: "table", label: "Table" },
              ]}
            />
          </div>
        </div>

        {state.status === "error" ? (
          <ErrorState error={state.error} onRetry={reload} />
        ) : state.status === "loading" ? (
          <LoadingState label="Loading activity log" />
        ) : filtered.length === 0 ? (
          <EmptyState
            title={items.length === 0 ? "No activity recorded yet" : "No captures match these filters"}
            hint={
              items.length === 0
                ? "Upload a capture on the Analyze page to start recording forensic activity."
                : "Try clearing the search query or switching the risk filter to All."
            }
          />
        ) : view === "timeline" ? (
          <Timeline
            events={timelineEvents}
            now={now}
            label="Analysed captures activity feed"
          />
        ) : (
          <div className="table-scroll">
            <table>
              <caption className="visually-hidden">Recorded capture analyses</caption>
              <thead>
                <tr>
                  <th scope="col">Capture</th>
                  <th scope="col">Case</th>
                  <th scope="col">Score</th>
                  <th scope="col">Sessions</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Anomaly ML</th>
                  <th scope="col">Size</th>
                  <th scope="col">Analysed</th>
                  <th scope="col">Job</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((capture) => {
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
                      <td className="small mono">{capture.anomaly_status ?? "-"}</td>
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
