"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useMemo, useState } from "react";

import { AnomalyPanel } from "@/components/AnomalyPanel";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/arc/tabs/tabs";
import { DistributionChart, SeverityChart } from "@/components/Charts";
import { FindingCard } from "@/components/FindingCard";
import { ReportExport } from "@/components/ReportExport";
import { ScorePanel } from "@/components/ScorePanel";
import { SessionTable } from "@/components/SessionTable";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateBanner";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime, scoreBand } from "@/lib/format";
import type { Finding, Metrics, Paginated, Severity } from "@/lib/types";
import { useAsyncData } from "@/lib/useAsyncData";

const SEVERITY_FILTERS: (Severity | "")[] = ["", "critical", "high", "medium", "low", "info"];

export default function CaptureDashboardPage() {
  const params = useParams<{ captureId: string }>();
  const captureId = params.captureId;

  const [severity, setSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");

  const loadMetrics = useCallback(() => api.getMetrics(captureId), [captureId]);
  const { state: metricsState, reload } = useAsyncData<Metrics>(
    loadMetrics,
    "Could not load capture metrics",
  );

  const findingParams = useMemo(
    () => ({
      severity: severity ? [severity] : undefined,
      status: status ? [status] : undefined,
      search: search || undefined,
      limit: 500,
    }),
    [severity, status, search],
  );
  const loadFindings = useCallback(
    () => api.listFindings(captureId, findingParams),
    [captureId, findingParams],
  );
  const { state: findingsState } = useAsyncData<Paginated<Finding>>(
    loadFindings,
    "Could not load findings",
  );

  if (metricsState.status === "error") {
    return <ErrorState error={metricsState.error} onRetry={reload} />;
  }
  if (metricsState.status === "loading") return <LoadingState label="Loading capture" />;

  const metrics = metricsState.data;
  const findings: Finding[] = findingsState.status === "success" ? findingsState.data.items : [];
  const findingsLoading = findingsState.status === "loading";

  const capture = metrics.capture;
  const band = scoreBand(metrics.posture_score);
  const confirmed = findings.filter((finding) => finding.status === "confirmed");
  const suspicious = findings.filter((finding) => finding.status === "suspicious");

  return (
    <div className="stack">
      <section className="panel" aria-labelledby="capture-heading">
        <div className="spread">
          <div>
            <h2 id="capture-heading">{capture.original_filename}</h2>
            <p className="muted small mono">
              {capture.sha256}
              {capture.case_reference ? ` · case ${capture.case_reference}` : ""}
            </p>
          </div>
          <Link href="/dashboard">← Activity Dashboard</Link>
        </div>

        <div className="grid grid-metrics" style={{ marginTop: "0.75rem" }}>
          <div className="stat">
            <div className="stat-label">Posture score</div>
            <div className="stat-value" style={{ color: band.color }}>
              {metrics.posture_score ?? "-"}
            </div>
            <div className="stat-note">{band.label} risk</div>
          </div>
          <div className="stat">
            <div className="stat-label">Sessions</div>
            <div className="stat-value">{capture.session_count}</div>
            <div className="stat-note">{capture.packet_count} packets</div>
          </div>
          <div className="stat">
            <div className="stat-label">Findings</div>
            <div className="stat-value">{capture.finding_count}</div>
            <div className="stat-note">
              {confirmed.length} confirmed · {suspicious.length} suspicious
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">Capture</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {capture.file_format ?? "-"}
            </div>
            <div className="stat-note">
              {formatBytes(capture.size_bytes)} · {capture.link_type ?? "-"}
              {capture.truncated ? " · truncated" : ""}
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">Capture window</div>
            <div className="stat-value" style={{ fontSize: "0.85rem" }}>
              {formatDateTime(capture.capture_started_at)}
            </div>
            <div className="stat-note">to {formatDateTime(capture.capture_ended_at)}</div>
          </div>
          <div className="stat">
            <div className="stat-label">Versions</div>
            <div className="stat-value" style={{ fontSize: "0.85rem" }}>
              rules {metrics.ruleset_version ?? "-"}
            </div>
            <div className="stat-note">
              tool {metrics.tool_version ?? "-"} · features {metrics.feature_schema_version ?? "-"}
            </div>
          </div>
        </div>
      </section>

      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">Overview &amp; Score</TabsTrigger>
          <TabsTrigger value="findings">Findings ({capture.finding_count})</TabsTrigger>
          <TabsTrigger value="sessions">Sessions ({capture.session_count})</TabsTrigger>
          <TabsTrigger value="anomalies">Anomalies &amp; ML</TabsTrigger>
          <TabsTrigger value="limitations">Limitations</TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="stack" style={{ marginTop: "0.75rem" }}>
            <div className="grid grid-two">
              <ScorePanel scoring={metrics.scoring} />
              <ReportExport captureId={captureId} disabled={metrics.posture_score === null} />
            </div>

            <section className="panel" aria-labelledby="charts-heading">
              <h2 id="charts-heading">Distribution</h2>
              <div className="grid grid-charts">
                <div>
                  <h3>Findings by severity</h3>
                  <SeverityChart data={metrics.severity_distribution} />
                </div>
                <div>
                  <h3>Protocols</h3>
                  <DistributionChart
                    title="Sessions by protocol"
                    data={metrics.protocol_distribution}
                    variant="pie"
                  />
                </div>
                <div>
                  <h3>Encryption state</h3>
                  <DistributionChart
                    title="Sessions by encryption state"
                    data={metrics.encryption_distribution}
                  />
                </div>
                <div>
                  <h3>TLS versions</h3>
                  <DistributionChart
                    title="Sessions by negotiated TLS version"
                    data={metrics.tls_version_distribution}
                  />
                </div>
                <div>
                  <h3>Cipher suites</h3>
                  <DistributionChart
                    title="Sessions by negotiated cipher suite"
                    data={metrics.cipher_distribution}
                  />
                </div>
                <div>
                  <h3>Certificate chain status</h3>
                  <DistributionChart
                    title="Certificates by chain status"
                    data={metrics.certificate_status_distribution}
                  />
                </div>
              </div>
            </section>
          </div>
        </TabsContent>

        <TabsContent value="findings">
          <section className="panel" style={{ marginTop: "0.75rem" }} aria-labelledby="findings-heading">
            <div className="spread">
              <h2 id="findings-heading">Prioritised findings</h2>
              <p className="muted small" aria-live="polite">
                {findingsLoading ? "Loading…" : `${findings.length} shown`}
              </p>
            </div>
            <div className="filters" role="group" aria-label="Finding filters">
              <div className="field">
                <label htmlFor="finding-search">Search</label>
                <input
                  id="finding-search"
                  type="search"
                  placeholder="rule id or title"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="finding-severity">Severity</label>
                <select
                  id="finding-severity"
                  value={severity}
                  onChange={(event) => setSeverity(event.target.value as Severity | "")}
                >
                  {SEVERITY_FILTERS.map((value) => (
                    <option key={value || "all"} value={value}>
                      {value || "All"}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="finding-status">Status</label>
                <select
                  id="finding-status"
                  value={status}
                  onChange={(event) => setStatus(event.target.value)}
                >
                  <option value="">All</option>
                  <option value="confirmed">Confirmed</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="informational">Informational</option>
                </select>
              </div>
            </div>

            {findingsLoading ? (
              <LoadingState label="Loading findings" />
            ) : findings.length === 0 ? (
              <EmptyState
                title="No findings match these filters"
                hint="Clear the filters, or this capture genuinely produced no findings at this level."
              />
            ) : (
              findings.map((finding) => (
                <FindingCard
                  key={finding.id}
                  finding={finding}
                  sessionHref={
                    finding.session_id
                      ? `/captures/${captureId}/sessions/${finding.session_id}`
                      : undefined
                  }
                />
              ))
            )}
          </section>
        </TabsContent>

        <TabsContent value="sessions">
          <div style={{ marginTop: "0.75rem" }}>
            <SessionTable captureId={captureId} metrics={metrics} />
          </div>
        </TabsContent>

        <TabsContent value="anomalies">
          <div style={{ marginTop: "0.75rem" }}>
            <AnomalyPanel anomaly={metrics.anomaly} />
          </div>
        </TabsContent>

        <TabsContent value="limitations">
          <section className="panel" style={{ marginTop: "0.75rem" }} aria-labelledby="limitations-heading">
            <h2 id="limitations-heading">Analysis limitations</h2>
            {metrics.limitations.length === 0 ? (
              <p className="muted small">No limitations recorded.</p>
            ) : (
              <ul className="small">
                {metrics.limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            )}
          </section>
        </TabsContent>
      </Tabs>
    </div>
  );
}
