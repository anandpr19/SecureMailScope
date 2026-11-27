# Architecture

## Data flow

```
 .pcap / .pcapng
        │
        ▼
┌───────────────────┐  validate magic, extension, size · SHA-256 · duplicate check
│  Ingestion        │  randomised on-disk name (no traversal, no symlink tricks)
│  pcap_reader.py   │  structural truncation scan · link-layer + IPv4/IPv6 decode
└────────┬──────────┘
         ▼
┌───────────────────┐  bidirectional flows keyed by endpoint pair
│  TCP reassembly   │  out-of-order · retransmission · duplicate · overlap
│  tcp_reassembly.py│  seq wraparound · FIN/RST · gaps kept as holes, never spliced
└────────┬──────────┘  every byte range maps back to its packet index
         ▼
┌───────────────────┐  behavioural scoring first, ports only as a tie-break
│  Protocol ID      │  SMTP · IMAP · POP3 · unknown
│  protocols/       │  STARTTLS / STLS state machines with a full event timeline
└────────┬──────────┘  credential redaction happens here, before anything is stored
         ▼
┌───────────────────┐  record layer · ClientHello / ServerHello · alerts
│  TLS analysis     │  versions, suites, groups, sigalgs, ALPN, SNI, reuse
│  tls/             │  every field carries an availability marker
└────────┬──────────┘
         ▼
┌───────────────────┐  subject/issuer/SAN/validity/key/signature/constraints
│  X.509 assessment │  structural chain check - no trust store, no revocation
│  tls/certificates │  hostname match against observed SNI
└────────┬──────────┘
         ▼
┌───────────────────┐  flat dotted fact dictionary (the rule/ML contract)
│  Fact builder     │  rules/facts.py - FACT_SCHEMA_VERSION
└────────┬──────────┘
         ├──────────────────────────────┐
         ▼                              ▼
┌───────────────────┐        ┌───────────────────────┐
│  Rule engine      │        │  Feature extraction   │
│  56 YAML rules    │        │  27 documented features│
│  hit / skip       │        └───────────┬───────────┘
└────────┬──────────┘                    ▼
         ▼                    ┌───────────────────────┐
┌───────────────────┐         │  Isolation Forest     │
│  Posture score    │         │  or insufficient_data │
│  deterministic    │         └───────────┬───────────┘
└────────┬──────────┘                     │
         └──────────────┬─────────────────┘
                        ▼
              ┌───────────────────┐
              │  Persistence      │  9 tables, provenance preserved
              └────────┬──────────┘
                       ▼
         ┌─────────────┴─────────────┐
         ▼                           ▼
┌──────────────────┐        ┌──────────────────┐
│  REST API        │        │  Reports         │
│  FastAPI, 16 ops │        │  JSON · HTML · PDF│
└────────┬─────────┘        └──────────────────┘
         ▼
┌──────────────────┐
│  Next.js SOC UI  │
└──────────────────┘
```

The anomaly detector branches off the same facts as the rule engine but never
feeds back into it. The posture score is produced by rules alone, so it stays
auditable.

## Components

| Path | Responsibility |
|---|---|
| `backend/app/analysis/pcap_reader.py` | Format sniffing, validation, link-layer/IP decode, truncation detection |
| `backend/app/analysis/tcp_reassembly.py` | Bidirectional stream reconstruction with provenance |
| `backend/app/analysis/protocols/` | Behavioural protocol ID and the three STARTTLS state machines |
| `backend/app/analysis/tls/` | Record layer, handshake reconstruction, cipher semantics, X.509 |
| `backend/app/analysis/rules/` | YAML loading/validation, fact building, rule evaluation |
| `backend/app/analysis/ml/` | Feature schema and Isolation Forest with explanations |
| `backend/app/analysis/scoring.py` | Deterministic posture score |
| `backend/app/analysis/pipeline.py` | Orchestration and capture-level limitations |
| `backend/app/api/` | FastAPI routers and structured errors |
| `backend/app/reports/` | One report document, three renderers |
| `backend/app/worker/` | Inline and RQ job backends |
| `frontend/src/` | Next.js analyst dashboard |
| `rules/` | Versioned, hashed security policy |
| `scripts/` | Fixture generation and the end-to-end smoke test |

## Design decisions

**Gaps are holes, not splices.** A direction is reconstructed into *runs* of
contiguous bytes. Concatenating across a gap would fabricate protocol lines and
TLS records that were never observed, so consumers see the holes explicitly and
`NEG-STREAM-GAPS` records that findings rest on partial evidence.

**Behaviour before ports.** Protocol identification scores what the endpoints
actually say. Ports break ties, and are the sole basis only when a session is
encrypted from the first byte - which the API reports as
`protocol_evidence: "port_only_encrypted"` rather than hiding.

**Directional stream order is preserved.** Lines are merged with a two-way
merge on a monotonic per-direction key, not a global sort by arrival time.
Sorting globally reorders a direction's own bytes whenever segments arrive out
of order, which silently changes state-machine outcomes.

**Redaction at parse time, escaping at render time.** Credentials are removed
before anything reaches the database, so no stored artefact can leak them.
Escaping is separate and happens in each renderer.

**Availability markers everywhere.** A TLS field is `observable`,
`unavailable`, `inconclusive` or `requires_keylog`. Rules declare which markers
they need; when the evidence is not there the rule is *skipped* and the skip is
recorded, never treated as a pass.

## Database model

`Capture` → `AnalysisJob`, `NetworkSession`, `Finding`, `ReportArtifact`
`NetworkSession` → `TLSHandshake` → `Certificate`, and `AnalysisFeature`
`RuleSetVersion` records the exact rule content hash used for each capture.

Only portable column types are used (`JSON`, not `JSONB`; string UUIDs, not
native `uuid`), so one Alembic revision serves both PostgreSQL and SQLite -
the same schema whether you run against a full database or a single file.
Indexes cover the filter paths the dashboard uses: capture+severity,
capture+rule, capture+protocol, capture+encryption state, capture+server.
