# Rule authoring

Security policy lives in YAML under [`rules/`](../rules). Analysts change what
is flagged, how severely, and what remediation is offered **without touching
application code and without a rebuild**.

## Layout

| File | Contents |
|---|---|
| `ruleset.yaml` | Index: version, effective date, pinned standards baseline, notes |
| `scoring.yaml` | Score weights, multipliers and risk bands |
| `tls_versions.yaml` | SSL 2.0/3.0, TLS 1.0/1.1 deprecation, NIST minimum |
| `cipher_suites.yaml` | NULL, anonymous, export, RC4, DES/3DES, weak MAC, forward secrecy, compression |
| `certificates.yaml` | Validity, weak keys and signatures, SAN, chain structure, hostname |
| `starttls.yaml` | Upgrade offered/used/rejected, stripping signatures, cleartext transactions |
| `authentication.yaml` | Cleartext credentials, reusable secrets, plaintext mechanism advertisement |
| `negotiation.yaml` | Alerts, downgrade indicators, evidence-quality reporting |

Every load hashes all files together. The hash is stored with each analysis, so
a finding can always be traced to the exact rule text that produced it.

## Rule shape

```yaml
- id: CIPHER-RC4                       # stable, unique, referenced in reports
  title: RC4 cipher suite negotiated
  description: >
    Why this matters, in analyst language.
  severity: high                       # critical | high | medium | low | info
  confidence: high                     # high | medium | low
  status: confirmed                    # confirmed | suspicious | informational
  category: cipher_suite
  match:
    all:
      - {field: tls.cipher_family, op: equals, value: "RC4"}
  evidence:
    required_fields: [tls.negotiated_cipher_suite]
    required_availability:
      tls.negotiated_cipher_suite: [observable]
    fields: [tls.negotiated_cipher_suite, tls.encryption_algorithm]
  standards: ["RFC 7465", "NIST SP 800-52 Rev. 2 Appendix A"]
  remediation: >
    Concrete, actionable guidance. This text is what appears in the report.
  version: "2026.01.0"
  effective_date: "2026-01-01"
  tags: [broken_crypto]
```

`severity`, `confidence`, `status`, `standards` and `remediation` are all
mandatory and validated at load time. A malformed pack raises `ruleset_invalid`
rather than silently disabling rules.

### Semantics of the three axes

* **severity** - how bad the condition is.
* **confidence** - how directly the capture evidences it. A `medium` confidence
  rule fires on evidence that permits another explanation.
* **status** - `confirmed` when the observation settles the question,
  `suspicious` when it is an indicator worth investigating, `informational`
  when it is context. Informational findings never affect the score.

### Evidence gating

`evidence.required_fields` and `evidence.required_availability` decide whether
a rule can be *evaluated at all*. If the capture cannot answer the question the
rule is **skipped**, and the skip is recorded with a reason - it is never
treated as a pass.

This is what stops the tool asserting that a TLS 1.3 server has a healthy
certificate: `CERT-EXPIRED` requires `tls.certificates` to be `observable`, and
on TLS 1.3 it is `requires_keylog`, so the rule skips and
`CERT-NOT-OBSERVABLE-TLS13` reports the limitation instead.

## Conditions

Combine with `all`, `any`, `none` (nestable).

| Operator | Meaning |
|---|---|
| `equals`, `not_equals` | Scalar comparison |
| `in`, `not_in` | Membership of the value in a list |
| `contains`, `not_contains` | Membership of a list field |
| `contains_any`, `contains_none` | Set intersection with a list |
| `lt`, `lte`, `gt`, `gte` | Numeric comparison |
| `exists`, `not_exists` | Presence |
| `is_true`, `is_false` | Boolean |
| `matches`, `any_matches` | Case-insensitive regex on a scalar / list |
| `length_gte`, `length_lte` | List length |

## Fact namespace

Rules address a flat dotted namespace built by
[`rules/facts.py`](../backend/app/analysis/rules/facts.py). Highlights:

| Prefix | Examples |
|---|---|
| `session.` | `protocol`, `protocol_evidence`, `encryption_state`, `starttls_state`, `cleartext_auth_observed`, `server_port`, `gap_count`, `termination`, `complete_handshake`, `capabilities`, `auth_mechanisms` |
| `session.indicators.` | `starttls_capability_blanked`, `starttls_rejection_code`, `starttls_requested_unadvertised`, `cleartext_auth_mechanisms`, `logindisabled`, `apop_challenge_offered` |
| `tls.` | `negotiated_version`, `offered_versions`, `negotiated_cipher_suite`, `cipher_weak`, `cipher_anonymous`, `cipher_export_grade`, `cipher_null_encryption`, `cipher_weak_mac`, `cipher_aead`, `cipher_family`, `forward_secrecy`, `key_exchange`, `alerts`, `fatal_alert`, `certificate_visibility`, `compression_enabled` |
| `certificate.` | `present`, `chain_length`, `any_expired`, `weak_signature_hashes`, `min_key_size`, `chain_statuses` |
| `certificate.leaf.` | `public_key_algorithm`, `public_key_size`, `signature_hash`, `is_expired`, `is_not_yet_valid`, `days_until_expiry`, `self_signed`, `chain_status`, `hostname_match`, `san_dns_count`, `basic_constraints_ca`, `key_usage` |
| `availability.` | Per-field observability markers, keyed by literal dotted name |

`GET /api/v1/rules` returns the loaded rule set with its hash and the pinned
standards baseline.

## Workflow for changing policy

1. Edit a pack under `rules/`.
2. Bump `version` and `effective_date` in `rules/ruleset.yaml`.
3. Restart the API, or just hit any endpoint - packs are re-read automatically
   when a file's mtime or size changes.
4. Re-analyse an existing capture: `POST /api/v1/captures/{id}/reanalyze`.
5. Confirm the new hash in `GET /api/v1/rules` and in the report's versions
   section.

`backend/tests/test_rules_and_scoring.py` covers loader validation, hashing,
per-scenario expectations and rejection of malformed rules.

## Standards baseline

The packs are written against pinned document revisions, listed in
`rules/ruleset.yaml`:

RFC 8996, RFC 7568, RFC 6176, RFC 7465, RFC 3207, RFC 2595, RFC 8314,
RFC 5280, RFC 6125, NIST SP 800-52 Rev. 2 (August 2019),
NIST SP 800-131A Rev. 2 (March 2019).

> These are the revisions this policy was written against. They are **not**
> asserted to be the newest revisions available. Verify against the issuing
> bodies before relying on them for compliance reporting.
