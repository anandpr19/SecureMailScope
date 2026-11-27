"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback } from "react";

import { FindingCard } from "@/components/FindingCard";
import { ErrorState, LoadingState } from "@/components/StateBanner";
import { api } from "@/lib/api";
import {
  AVAILABILITY_LABELS,
  ENCRYPTION_LABELS,
  STARTTLS_LABELS,
  formatBytes,
  formatDateTime,
  formatDuration,
  titleCase,
} from "@/lib/format";
import type { SessionDetail } from "@/lib/types";
import { useAsyncData } from "@/lib/useAsyncData";

function Availability({ value }: { value: string }) {
  const tone =
    value === "observable" ? "badge-outline" : value === "mismatch" ? "badge-high" : "badge-info";
  return <span className={`badge ${tone}`}>{AVAILABILITY_LABELS[value] ?? value}</span>;
}

export default function SessionDetailPage() {
  const params = useParams<{ captureId: string; sessionId: string }>();
  const { captureId, sessionId } = params;

  const load = useCallback(() => api.getSession(sessionId), [sessionId]);
  const { state, reload } = useAsyncData<SessionDetail>(load, "Could not load session");

  if (state.status === "error") return <ErrorState error={state.error} onRetry={reload} />;
  if (state.status === "loading") return <LoadingState label="Loading session" />;

  const detail = state.data;
  const { session, handshake, certificates, findings, timeline, notes, feature } = detail;

  return (
    <div className="stack">
      <section className="panel" aria-labelledby="session-heading">
        <div className="spread">
          <div>
            <h2 id="session-heading">
              Stream {session.stream_index} -{" "}
              <span className="mono">
                {session.client_ip}:{session.client_port} → {session.server_ip}:
                {session.server_port}
              </span>
            </h2>
            <p className="muted small">
              {session.protocol} (identified from {session.protocol_evidence}, confidence{" "}
              {session.protocol_confidence.toFixed(2)}) · IPv{session.ip_version}
            </p>
          </div>
          <Link href={`/captures/${captureId}`}>← Back to capture</Link>
        </div>

        <div className="grid grid-metrics" style={{ marginTop: "0.75rem" }}>
          <div className="stat">
            <div className="stat-label">Encryption</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {ENCRYPTION_LABELS[session.encryption_state] ?? session.encryption_state}
            </div>
            <div className="stat-note">
              {session.starttls_state
                ? (STARTTLS_LABELS[session.starttls_state] ?? session.starttls_state)
                : "-"}
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">TLS</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {session.negotiated_version ?? "none"}
            </div>
            <div className="stat-note mono">{session.negotiated_cipher_suite ?? "-"}</div>
          </div>
          <div className="stat">
            <div className="stat-label">Traffic</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {session.packet_count} pkts
            </div>
            <div className="stat-note">
              ↑{formatBytes(session.bytes_client_to_server)} ↓
              {formatBytes(session.bytes_server_to_client)}
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">Stream integrity</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {session.gap_count === 0 ? "complete" : `${session.gap_count} gap(s)`}
            </div>
            <div className="stat-note">
              {session.retransmission_count} retrans · {session.out_of_order_count} out-of-order
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">Timing</div>
            <div className="stat-value" style={{ fontSize: "0.85rem" }}>
              {formatDateTime(session.started_at)}
            </div>
            <div className="stat-note">
              {formatDuration(session.duration_seconds)} · closed by{" "}
              {session.termination ?? "-"}
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">Anomaly</div>
            <div className="stat-value" style={{ fontSize: "1rem" }}>
              {session.anomaly_label ?? "not scored"}
            </div>
            <div className="stat-note">
              {session.anomaly_score !== null ? `score ${session.anomaly_score.toFixed(3)}` : "-"}
            </div>
          </div>
        </div>
      </section>

      <section className="panel" aria-labelledby="timeline-heading">
        <h2 id="timeline-heading">Protocol timeline and encryption transition</h2>
        {timeline.length === 0 ? (
          <p className="muted small">
            No cleartext protocol exchange was observed - this session was encrypted from the
            first byte.
          </p>
        ) : (
          <ol className="timeline">
            {timeline.map((entry) => (
              <li key={entry.order}>
                <span className="when">
                  pkt {entry.packet_index}
                  <br />
                  {entry.direction}
                </span>
                <span>
                  <strong>{titleCase(entry.event)}</strong>{" "}
                  <span className={entry.encryption === "tls" ? "tls" : "cleartext"}>
                    [{entry.encryption}]
                  </span>
                  <br />
                  <span className="mono small">{entry.detail}</span>
                </span>
              </li>
            ))}
          </ol>
        )}
        {notes.length > 0 ? (
          <div className="notice notice-warn" style={{ marginTop: "0.75rem" }}>
            <h3>Analyst notes</h3>
            <ul className="small">
              {notes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          </div>
        ) : null}
        {detail.server_banner || detail.capabilities.length > 0 ? (
          <dl className="kv" style={{ marginTop: "0.75rem" }}>
            {detail.server_banner ? (
              <>
                <dt>Server banner</dt>
                <dd className="mono">{detail.server_banner}</dd>
              </>
            ) : null}
            {detail.capabilities.length > 0 ? (
              <>
                <dt>Advertised capabilities</dt>
                <dd>
                  {detail.capabilities.map((capability) => (
                    <span className="tag mono" key={capability}>
                      {capability}
                    </span>
                  ))}
                </dd>
              </>
            ) : null}
            {detail.auth_mechanisms.length > 0 ? (
              <>
                <dt>Auth mechanisms</dt>
                <dd>
                  {detail.auth_mechanisms.map((mechanism) => (
                    <span className="tag mono" key={mechanism}>
                      {mechanism}
                    </span>
                  ))}
                </dd>
              </>
            ) : null}
          </dl>
        ) : null}
      </section>

      <section className="panel" aria-labelledby="tls-heading">
        <h2 id="tls-heading">TLS handshake</h2>
        {!handshake ? (
          <p className="muted small">No TLS records were observed in this session.</p>
        ) : (
          <>
            <dl className="kv">
              <dt>Negotiated version</dt>
              <dd>
                {handshake.negotiated_version ?? "-"}{" "}
                {handshake.version_source ? (
                  <span className="muted small">(from {handshake.version_source})</span>
                ) : null}
              </dd>
              <dt>Offered versions</dt>
              <dd>{handshake.offered_versions?.join(", ") || "-"}</dd>
              <dt>Cipher suite</dt>
              <dd className="mono">{handshake.negotiated_cipher_suite ?? "-"}</dd>
              <dt>Key exchange / auth</dt>
              <dd>
                {handshake.key_exchange ?? "-"} / {handshake.authentication ?? "-"}
              </dd>
              <dt>Encryption / MAC</dt>
              <dd>
                {handshake.encryption_algorithm ?? "-"} / {handshake.mac_algorithm ?? "-"}
              </dd>
              <dt>Forward secrecy</dt>
              <dd>{handshake.forward_secrecy ?? "-"}</dd>
              <dt>Negotiated group</dt>
              <dd>{handshake.negotiated_group ?? "-"}</dd>
              <dt>Supported groups</dt>
              <dd>{handshake.supported_groups?.join(", ") || "-"}</dd>
              <dt>Signature algorithms</dt>
              <dd className="small">{handshake.signature_algorithms?.join(", ") || "-"}</dd>
              <dt>SNI</dt>
              <dd className="mono">{handshake.sni ?? "-"}</dd>
              <dt>ALPN</dt>
              <dd>{handshake.alpn_selected ?? handshake.alpn_offered?.join(", ") ?? "-"}</dd>
              <dt>Session reuse</dt>
              <dd>{handshake.session_reuse ?? "-"}</dd>
              <dt>Handshake completed</dt>
              <dd>{handshake.handshake_complete ? "yes" : "no"}</dd>
              <dt>Certificate visibility</dt>
              <dd>
                <Availability value={handshake.certificate_visibility} />
              </dd>
            </dl>

            {handshake.alerts && handshake.alerts.length > 0 ? (
              <div className="notice notice-warn" style={{ marginTop: "0.75rem" }}>
                <h3>TLS alerts</h3>
                <ul className="small">
                  {handshake.alerts.map((alert, index) => (
                    <li key={`${alert.description}-${index}`}>
                      {alert.level} · {alert.description} (from {alert.direction})
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {handshake.field_availability ? (
              <details style={{ marginTop: "0.75rem" }}>
                <summary>What this capture could and could not observe</summary>
                <div className="table-scroll" style={{ marginTop: "0.5rem" }}>
                  <table>
                    <caption className="visually-hidden">Field observability</caption>
                    <thead>
                      <tr>
                        <th scope="col">Field</th>
                        <th scope="col">Availability</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(handshake.field_availability).map(([field, value]) => (
                        <tr key={field}>
                          <td className="mono">{field}</td>
                          <td>
                            <Availability value={value} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ) : null}

            {handshake.offered_cipher_suites && handshake.offered_cipher_suites.length > 0 ? (
              <details style={{ marginTop: "0.5rem" }}>
                <summary>
                  Offered cipher suites ({handshake.offered_cipher_suites.length})
                </summary>
                <div className="table-scroll" style={{ marginTop: "0.5rem" }}>
                  <table>
                    <caption className="visually-hidden">Cipher suites offered by the client</caption>
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Name</th>
                        <th scope="col">KX</th>
                        <th scope="col">PFS</th>
                        <th scope="col">AEAD</th>
                        <th scope="col">Flags</th>
                      </tr>
                    </thead>
                    <tbody>
                      {handshake.offered_cipher_suites.map((suite) => (
                        <tr key={suite.id}>
                          <td className="mono">{suite.id}</td>
                          <td className="mono">{suite.name}</td>
                          <td>{suite.key_exchange}</td>
                          <td>{suite.forward_secrecy}</td>
                          <td>{suite.aead ? "yes" : "no"}</td>
                          <td>
                            {suite.weak_cipher ? <span className="badge badge-high">weak</span> : null}{" "}
                            {suite.anonymous ? <span className="badge badge-critical">anon</span> : null}{" "}
                            {suite.export_grade ? (
                              <span className="badge badge-critical">export</span>
                            ) : null}{" "}
                            {suite.null_encryption ? (
                              <span className="badge badge-critical">null</span>
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ) : null}
          </>
        )}
      </section>

      <section className="panel" aria-labelledby="cert-heading">
        <h2 id="cert-heading">Certificates</h2>
        {certificates.length === 0 ? (
          <div className="notice notice-info" role="status">
            <h3>No certificate observable</h3>
            <p className="small">
              {handshake?.certificate_visibility === "requires_keylog"
                ? "TLS 1.3 encrypts the server Certificate message. Certificate posture cannot be assessed from a passive capture without key material."
                : "No Certificate message was captured for this session."}
            </p>
          </div>
        ) : (
          certificates.map((certificate) => (
            <div key={certificate.id} className="panel" style={{ marginBottom: "0.6rem" }}>
              <div className="row">
                <strong>
                  {certificate.chain_position === 0 ? "Leaf" : `Chain position ${certificate.chain_position}`}
                </strong>
                <span className="badge badge-outline">{certificate.chain_status}</span>
                {certificate.is_expired ? <span className="badge badge-high">expired</span> : null}
                {certificate.is_not_yet_valid ? (
                  <span className="badge badge-high">not yet valid</span>
                ) : null}
                {certificate.self_signed ? (
                  <span className="badge badge-medium">self-signed</span>
                ) : null}
                {certificate.chain_position === 0 ? (
                  <span className="badge badge-outline">hostname: {certificate.hostname_match}</span>
                ) : null}
              </div>
              <dl className="kv" style={{ marginTop: "0.5rem" }}>
                <dt>Subject</dt>
                <dd className="mono">{certificate.subject ?? "-"}</dd>
                <dt>Issuer</dt>
                <dd className="mono">{certificate.issuer ?? "-"}</dd>
                <dt>SAN (DNS)</dt>
                <dd className="mono">{certificate.san_dns?.join(", ") || "-"}</dd>
                <dt>Validity</dt>
                <dd>
                  {formatDateTime(certificate.not_before)} → {formatDateTime(certificate.not_after)}
                  {certificate.days_until_expiry !== null ? (
                    <span className="muted small"> ({certificate.days_until_expiry} days)</span>
                  ) : null}
                </dd>
                <dt>Public key</dt>
                <dd>
                  {certificate.public_key_algorithm ?? "-"}
                  {certificate.public_key_size ? ` ${certificate.public_key_size}-bit` : ""}
                  {certificate.public_key_curve ? ` (${certificate.public_key_curve})` : ""}
                </dd>
                <dt>Signature</dt>
                <dd>{certificate.signature_algorithm ?? "-"}</dd>
                <dt>Serial</dt>
                <dd className="mono">{certificate.serial_number ?? "-"}</dd>
                <dt>SHA-256 fingerprint</dt>
                <dd className="mono">{certificate.sha256_fingerprint ?? "-"}</dd>
                <dt>Basic constraints</dt>
                <dd>CA: {certificate.basic_constraints_ca ? "true" : "false"}</dd>
                <dt>Key usage</dt>
                <dd>{certificate.key_usage?.join(", ") || "-"}</dd>
                <dt>Extended key usage</dt>
                <dd>{certificate.extended_key_usage?.join(", ") || "-"}</dd>
              </dl>
              {certificate.chain_notes && certificate.chain_notes.length > 0 ? (
                <ul className="small muted">
                  {certificate.chain_notes.map((note) => (
                    <li key={note}>{note}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ))
        )}
      </section>

      <section className="panel" aria-labelledby="session-findings-heading">
        <h2 id="session-findings-heading">Findings for this session ({findings.length})</h2>
        {findings.length === 0 ? (
          <p className="muted small">No rule fired against this session.</p>
        ) : (
          findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)
        )}
      </section>

      {feature ? (
        <section className="panel" aria-labelledby="feature-heading">
          <div className="spread">
            <h2 id="feature-heading">Anomaly indicators</h2>
            <span className="badge badge-outline">schema v{feature.schema_version}</span>
          </div>
          <p className="muted small">
            Statistical context only - a deviation is not a confirmed finding.
          </p>
          {feature.anomaly_label ? (
            <p>
              This session is <strong>{feature.anomaly_label}</strong> relative to the rest of the
              capture{feature.anomaly_score !== null ? ` (score ${feature.anomaly_score.toFixed(3)})` : ""}.
            </p>
          ) : (
            <p className="small muted">
              Anomaly scoring did not run for this capture - usually because it held too few
              analysable sessions.
            </p>
          )}
          {feature.contributions && feature.contributions.length > 0 ? (
            <>
              <h3>What made it stand out</h3>
              <ul className="small">
                {feature.contributions.map((contribution) => (
                  <li key={contribution.feature}>{contribution.explanation}</li>
                ))}
              </ul>
            </>
          ) : null}
          <details style={{ marginTop: "0.5rem" }}>
            <summary>Full feature vector</summary>
            <div className="table-scroll" style={{ marginTop: "0.5rem" }}>
              <table>
                <caption className="visually-hidden">Session feature vector</caption>
                <thead>
                  <tr>
                    <th scope="col">Feature</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(feature.features).map(([name, value]) => (
                    <tr key={name}>
                      <td className="mono">{name}</td>
                      <td>{value.toFixed(4)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </section>
      ) : null}
    </div>
  );
}
