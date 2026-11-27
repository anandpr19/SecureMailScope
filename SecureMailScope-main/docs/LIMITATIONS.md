# Limitations and boundaries

This page is deliberately blunt. A forensics tool that overstates what it knows
is worse than one that says nothing.

## What this tool does not do

| Not done | Why |
|---|---|
| Live packet capture | Analysis is offline only. No interface is opened and no privileged capability is needed - the service runs as an ordinary user. |
| TLS decryption | No key material is handled. Encrypted payload is never decrypted, and there is no code path that could. |
| SSLKEYLOGFILE handling | Deliberately not implemented. `SMS_ENABLE_KEYLOG_DECRYPTION` exists only so `/ready` can report the capability honestly; enabling it does not enable decryption. |
| Certificate revocation checks | CRL and OCSP require network access, which this tool never makes. |
| Trust-anchor validation | No CA bundle is shipped. Chains are assessed *structurally* only. |
| Active probing | The tool never connects to any host named in a capture. |
| Telemetry | Nothing is reported anywhere. There is no analytics, no crash reporting, no update check. |
| Authentication | No user model exists. The API is unauthenticated and intended for local analyst use only - see *Deployment* below. |

## What passive analysis cannot see

### TLS 1.3 certificates

TLS 1.3 encrypts the server `Certificate` message under handshake keys
(RFC 8446 §4.4.2). It is not recoverable from a passive capture without key
material. The tool reports `certificate_visibility: "requires_keylog"`, skips
every certificate rule, and raises the informational finding
`CERT-NOT-OBSERVABLE-TLS13`. It does **not** guess from the ClientHello, and it
does not silently report "no certificate problems found".

To assess certificates on a TLS 1.3 link you need an authorised active check,
e.g. `openssl s_client -starttls smtp -connect host:587`.

### Session resumption

A resumed session carries no `Certificate` message. This is reported as
`inconclusive`, not as an absent certificate.

### Anonymous key exchange

An aNULL suite genuinely presents no certificate. `certificate_visibility` is
`inconclusive` and `CIPHER-ANONYMOUS-KEY-EXCHANGE` fires - the absence is the
finding.

### Mid-stream captures

When no SYN/SYN-ACK is observed, any earlier negotiation - including a
STARTTLS exchange - is outside the capture. `NEG-INCOMPLETE-TCP-HANDSHAKE`
records this, and the session's findings should be read as partial.

### Stream gaps

Dropped packets leave permanent holes. Runs of contiguous bytes are preserved
separately rather than spliced together, because splicing would fabricate
protocol lines that were never observed. `NEG-STREAM-GAPS` flags affected
sessions.

## Field availability vocabulary

Every TLS field carries one of four markers, surfaced by the API and the
session detail view:

| Marker | Meaning |
|---|---|
| `observable` | Read directly from captured bytes |
| `unavailable` | Not present in this capture at all |
| `inconclusive` | Evidence exists but does not settle the question |
| `requires_keylog` | Encrypted; needs key material this tool does not handle |

## Interpretation caveats

* **A score of 100 is not a clean bill of health.** It means no rule fired on
  what was captured. Sessions outside the capture window are invisible.
* **Suspicious ≠ confirmed.** `STARTTLS-CAPABILITY-STRIPPED` is a strong
  indicator of interference, but a broken server can produce similar output.
  The tool marks it `suspicious` with `medium` confidence and tells the analyst
  what to compare it against.
* **A "chain consistent" certificate is not trusted.** It means each
  certificate verifies against the next one *presented*. Without a trust
  anchor, trust is unestablished.
* **Anomaly ≠ attack.** See [SCORING.md](SCORING.md).
* **Protocol identification on an encrypted session rests on the port.** When a
  session is TLS from the first byte there is no cleartext behaviour to
  observe. The API says so via `protocol_evidence: "port_only_encrypted"` and a
  reduced confidence value.

## Fixture reproducibility

`scripts/generate_fixtures.py` is deterministic - fixed timestamps, sequence
numbers, TLS randoms and certificate validity windows; EC keys derived from
fixed scalars. RSA keys cannot be derived deterministically, so they are
generated once and cached in `fixtures/.keycache/` (gitignored, never
committed). With that cache present, re-running reproduces every capture byte
for byte; without it, only the RSA key material differs and every assertion
still holds.

`cryptography` refuses to sign with SHA-1/MD5, so weak-signature fixtures are
produced by rewriting the two `AlgorithmIdentifier` OIDs in an otherwise valid
DER encoding. The certificate parses and reports the weak hash - exactly what
the rule must detect - but its signature does not verify. That is harmless
here because those fixtures are self-signed leaves, which are not
signature-checked.

## Deployment boundary

This is a **local demonstration and analysis tool**. It has no authentication,
no authorisation and no multi-tenancy, and the development server binds to
`127.0.0.1` only.

Do not expose it to an untrusted network. Anyone who can reach the API can
upload captures, read every finding and delete any capture.

## Handling real captures

The bundled fixtures are entirely synthetic. If you analyse a real capture:

* Message bodies are never stored - only protocol control lines - but banners,
  hostnames, SNI values and certificate subjects **are** retained as evidence.
* Credentials are redacted at parse time, before anything is written to the
  database, so no stored artefact contains them.
* Set `SMS_CAPTURE_RETENTION_DAYS` to your policy. `DELETE /api/v1/captures/{id}`
  removes the stored file and every derived artefact immediately.
* Treat the database and `var/` directory at the same classification as the
  capture itself.
