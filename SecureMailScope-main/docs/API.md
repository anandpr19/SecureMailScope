# API reference

Base path `/api/v1`. The live OpenAPI schema is at `/openapi.json`, with
interactive docs at `/docs` and `/redoc`. A generated snapshot is committed at
[`docs/openapi.json`](openapi.json).

## Errors

Every error uses one shape:

```json
{ "error": { "code": "capture_unsupported",
             "message": "Unrecognised capture file magic",
             "detail": "leading bytes 0x4e4f5441 match no supported signature" } }
```

| Code | Status | Meaning |
|---|---|---|
| `unsupported_extension` | 400 | Extension not in the allow-list |
| `empty_file` | 400 | Zero-byte upload |
| `path_traversal` | 400 | Resolved path escaped the storage directory |
| `unsupported_format` | 400 | Report format other than json/html/pdf |
| `not_found` | 404 | No such capture, session, job or finding |
| `analysis_incomplete` | 409 | Report requested before analysis finished |
| `capture_file_missing` | 409 | Stored capture removed from disk |
| `file_too_large` | 413 | Upload exceeds `SMS_MAX_UPLOAD_BYTES` |
| `capture_invalid` | 422 | Malformed capture header or body |
| `capture_unsupported` | 422 | Unrecognised magic or link type |
| `capture_truncated` | 422 | Cut before the first complete record |
| `capture_encrypted` | 422 | Compressed/encrypted container, not a raw capture |
| `ruleset_invalid` | 422 | Rule pack failed validation |
| `validation_error` | 422 | Query/body parameters rejected |

## Endpoints

### Health and introspection

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness |
| `GET` | `/ready` | Readiness: database, queue, rule set, storage; plus a `capabilities` block that reports `live_capture`, `tls_decryption`, `keylog_decryption`, `tshark_integration` and `external_telemetry` |
| `GET` | `/rules` | Active rule set: version, content hash, standards baseline, every rule |
| `GET` | `/feature-schema` | Anomaly feature schema, model, seed, minimum sessions |

### Captures and jobs

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/captures` | Upload a capture and create an analysis job. Multipart: `file`, optional `case_reference`, `notes`. Returns `201` with capture, job and `duplicate_of`. |
| `GET` | `/captures` | List captures - `limit`, `offset`, `case_reference`, `risk_classification` |
| `GET` | `/captures/{id}` | One capture with counts and latest job |
| `POST` | `/captures/{id}/reanalyze` | Re-run with the current rule set |
| `DELETE` | `/captures/{id}` | Delete the capture, its file and every derived artefact (`204`) |
| `GET` | `/jobs/{id}` | Job status: `queued` / `processing` / `completed` / `failed`, stage, progress, error code |
| `GET` | `/jobs` | List jobs - `capture_id`, `status`, `limit` |

### Analysis results

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/captures/{id}/metrics` | Dashboard summary: score, scoring breakdown, anomaly block, six distributions, top findings, limitations, versions |
| `GET` | `/captures/{id}/sessions` | Filter: `protocol`, `encryption_state`, `starttls_state`, `server_ip`, `server_port`, `tls_version`, `cipher_suite`, `certificate_status`, `min_severity`, `anomalous_only`, `search`; sort: `sort`, `order`; page: `limit`, `offset` |
| `GET` | `/sessions/{id}` | Full detail: handshake with field availability, certificate chain, findings, timeline, notes, feature vector and anomaly explanation |
| `GET` | `/captures/{id}/findings` | Filter: `severity` (repeatable), `min_severity`, `status` (repeatable), `confidence`, `category`, `rule_id`, `protocol`, `server_ip`, `server_port`, `session_id`, `search` |
| `GET` | `/findings/{id}` | One finding with evidence, standards and remediation |

### Reports

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/captures/{id}/report.json` | Machine-readable report (`?download=true` to attach) |
| `GET` | `/captures/{id}/report.html` | Printable report, served with `Content-Security-Policy: default-src 'none'` and `X-Content-Type-Options: nosniff` |
| `GET` | `/captures/{id}/report.pdf` | PDF, always `Content-Disposition: attachment` |
| `GET` | `/captures/{id}/reports` | Previously generated artefacts with sizes and hashes |

All three formats render the same document, so their results cannot drift.

## Examples

```bash
# Upload and analyse
curl -s -X POST http://localhost:8000/api/v1/captures \
  -F "file=@fixtures/generated/mixed_soc_capture.pcap" \
  -F "case_reference=IR-2026-014"

# Only confirmed critical findings
curl -s "http://localhost:8000/api/v1/captures/$ID/findings?min_severity=critical&status=confirmed"

# Cleartext SMTP sessions
curl -s "http://localhost:8000/api/v1/captures/$ID/sessions?protocol=smtp&encryption_state=cleartext"

# PDF report
curl -s -o report.pdf "http://localhost:8000/api/v1/captures/$ID/report.pdf"
```
