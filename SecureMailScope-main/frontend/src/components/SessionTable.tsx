"use client";

import { useCallback, useMemo, useState } from "react";

import { api } from "@/lib/api";
import { ENCRYPTION_LABELS, STARTTLS_LABELS } from "@/lib/format";
import type { Metrics, Paginated, SessionSummary } from "@/lib/types";
import { useAsyncData } from "@/lib/useAsyncData";

import { SeverityBadge } from "./Badge";
import { EmptyState, ErrorState, LoadingState } from "./StateBanner";

export interface SessionFilters {
  protocol: string;
  encryption_state: string;
  starttls_state: string;
  tls_version: string;
  cipher_suite: string;
  certificate_status: string;
  server_ip: string;
  server_port: string;
  min_severity: string;
  anomalous_only: boolean;
  search: string;
}

export const EMPTY_FILTERS: SessionFilters = {
  protocol: "",
  encryption_state: "",
  starttls_state: "",
  tls_version: "",
  cipher_suite: "",
  certificate_status: "",
  server_ip: "",
  server_port: "",
  min_severity: "",
  anomalous_only: false,
  search: "",
};

function options(entries: { key: string; count: number }[] | undefined) {
  return (entries ?? []).filter((entry) => entry.key && entry.key !== "unknown");
}

export function SessionTable({
  captureId,
  metrics,
}: {
  captureId: string;
  metrics: Metrics | null;
}) {
  const [filters, setFilters] = useState<SessionFilters>(EMPTY_FILTERS);

  const params = useMemo(
    () => ({
      protocol: filters.protocol,
      encryption_state: filters.encryption_state,
      starttls_state: filters.starttls_state,
      tls_version: filters.tls_version,
      cipher_suite: filters.cipher_suite,
      certificate_status: filters.certificate_status,
      server_ip: filters.server_ip,
      server_port: filters.server_port,
      min_severity: filters.min_severity,
      anomalous_only: filters.anomalous_only,
      search: filters.search,
      limit: 200,
    }),
    [filters],
  );

  const load = useCallback(
    () => api.listSessions(captureId, params),
    [captureId, params],
  );
  const { state, reload } = useAsyncData<Paginated<SessionSummary>>(
    load,
    "Could not load sessions",
  );

  const loading = state.status === "loading";
  const error = state.status === "error" ? state.error : null;
  const sessions: SessionSummary[] = state.status === "success" ? state.data.items : [];
  const total = state.status === "success" ? state.data.total : 0;

  function update<K extends keyof SessionFilters>(key: K, value: SessionFilters[K]) {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  const active = Object.entries(filters).some(([, value]) => value !== "" && value !== false);

  return (
    <section className="panel" aria-labelledby="sessions-heading">
      <div className="spread">
        <h2 id="sessions-heading">Sessions</h2>
        <p className="muted small" aria-live="polite">
          {loading ? "Loading…" : `${sessions.length} of ${total} shown`}
        </p>
      </div>

      <div className="filters" role="group" aria-label="Session filters">
        <div className="field">
          <label htmlFor="f-search">Search</label>
          <input
            id="f-search"
            type="search"
            placeholder="host, banner, flow"
            value={filters.search}
            onChange={(event) => update("search", event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="f-protocol">Protocol</label>
          <select
            id="f-protocol"
            value={filters.protocol}
            onChange={(event) => update("protocol", event.target.value)}
          >
            <option value="">All</option>
            {options(metrics?.protocol_distribution).map((entry) => (
              <option key={entry.key} value={entry.key}>
                {entry.key} ({entry.count})
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-encryption">Encryption</label>
          <select
            id="f-encryption"
            value={filters.encryption_state}
            onChange={(event) => update("encryption_state", event.target.value)}
          >
            <option value="">All</option>
            {options(metrics?.encryption_distribution).map((entry) => (
              <option key={entry.key} value={entry.key}>
                {ENCRYPTION_LABELS[entry.key] ?? entry.key} ({entry.count})
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-tls">TLS version</label>
          <select
            id="f-tls"
            value={filters.tls_version}
            onChange={(event) => update("tls_version", event.target.value)}
          >
            <option value="">All</option>
            {options(metrics?.tls_version_distribution).map((entry) => (
              <option key={entry.key} value={entry.key}>
                {entry.key} ({entry.count})
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-cipher">Cipher suite</label>
          <select
            id="f-cipher"
            value={filters.cipher_suite}
            onChange={(event) => update("cipher_suite", event.target.value)}
          >
            <option value="">All</option>
            {options(metrics?.cipher_distribution).map((entry) => (
              <option key={entry.key} value={entry.key}>
                {entry.key}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-cert">Certificate status</label>
          <select
            id="f-cert"
            value={filters.certificate_status}
            onChange={(event) => update("certificate_status", event.target.value)}
          >
            <option value="">All</option>
            {options(metrics?.certificate_status_distribution).map((entry) => (
              <option key={entry.key} value={entry.key}>
                {entry.key} ({entry.count})
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-host">Server host</label>
          <input
            id="f-host"
            type="text"
            placeholder="198.51.100.19"
            value={filters.server_ip}
            onChange={(event) => update("server_ip", event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="f-port">Server port</label>
          <input
            id="f-port"
            type="number"
            min={0}
            max={65535}
            style={{ width: "6rem" }}
            value={filters.server_port}
            onChange={(event) => update("server_port", event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="f-severity">Min severity</label>
          <select
            id="f-severity"
            value={filters.min_severity}
            onChange={(event) => update("min_severity", event.target.value)}
          >
            <option value="">Any</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-anomalous">Anomalous only</label>
          <input
            id="f-anomalous"
            type="checkbox"
            checked={filters.anomalous_only}
            onChange={(event) => update("anomalous_only", event.target.checked)}
          />
        </div>
        <div className="field">
          <button
            type="button"
            onClick={() => setFilters(EMPTY_FILTERS)}
            disabled={!active}
          >
            Clear filters
          </button>
        </div>
      </div>

      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading ? (
        <LoadingState label="Loading sessions" />
      ) : sessions.length === 0 ? (
        <EmptyState
          title={active ? "No sessions match these filters" : "No sessions in this capture"}
          hint={
            active
              ? "Clear one or more filters to widen the search."
              : "The capture held no reconstructable TCP conversations."
          }
        />
      ) : (
        <div className="table-scroll">
          <table>
            <caption className="visually-hidden">
              Reconstructed TCP sessions with protocol, encryption and finding counts
            </caption>
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">Client → Server</th>
                <th scope="col">Protocol</th>
                <th scope="col">Encryption</th>
                <th scope="col">STARTTLS</th>
                <th scope="col">TLS</th>
                <th scope="col">Cipher</th>
                <th scope="col">Pkts</th>
                <th scope="col">Findings</th>
                <th scope="col">Anomaly</th>
                <th scope="col">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((session) => (
                <tr key={session.id}>
                  <td>{session.stream_index}</td>
                  <td className="mono">
                    {session.client_ip}:{session.client_port}
                    <br />→ {session.server_ip}:{session.server_port}
                  </td>
                  <td>
                    {session.protocol}
                    <br />
                    <span className="muted small">{session.protocol_evidence}</span>
                  </td>
                  <td>{ENCRYPTION_LABELS[session.encryption_state] ?? session.encryption_state}</td>
                  <td>
                    {session.starttls_state
                      ? (STARTTLS_LABELS[session.starttls_state] ?? session.starttls_state)
                      : "-"}
                  </td>
                  <td>{session.negotiated_version ?? "-"}</td>
                  <td className="mono">{session.negotiated_cipher_suite ?? "-"}</td>
                  <td>{session.packet_count}</td>
                  <td>
                    {session.finding_count}
                    {session.max_severity ? (
                      <>
                        {" "}
                        <SeverityBadge severity={session.max_severity} />
                      </>
                    ) : null}
                  </td>
                  <td>
                    {session.anomaly_label === "anomalous" ? (
                      <span className="badge badge-outline">
                        outlier {session.anomaly_score?.toFixed(2)}
                      </span>
                    ) : (
                      <span className="muted small">{session.anomaly_label ?? "-"}</span>
                    )}
                  </td>
                  <td>
                    <a href={`/captures/${captureId}/sessions/${session.id}`}>Detail</a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
