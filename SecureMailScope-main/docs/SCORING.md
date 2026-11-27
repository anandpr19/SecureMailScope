# Posture scoring and anomaly analysis

## The score

The cryptographic posture score is a number from 0 to 100 produced **entirely
by the deterministic rule engine**. The anomaly detector never contributes to
it. Mixing an unsupervised signal into a score would make the number
unauditable, and an analyst could not defend it in a report.

```
score = max(0, 100 − min(100, Σ per-rule deduction))

per-rule deduction = severity_weight
                   × confidence_multiplier
                   × status_multiplier
                   × repetition_multiplier
```

Deductions are computed **per distinct rule**, not per finding, so a rule that
fires on twenty sessions does not deduct twenty times.

### Weights

All weights live in [`rules/scoring.yaml`](../rules/scoring.yaml) and can be
changed without touching application code.

| Severity | Weight | | Confidence | × | | Status | × |
|---|---|---|---|---|---|---|---|
| critical | 30.0 | | high | 1.0 | | confirmed | 1.0 |
| high | 18.0 | | medium | 0.7 | | suspicious | 0.6 |
| medium | 8.0 | | low | 0.4 | | informational | **0.0** |
| low | 3.0 | | | | | | |
| info | 0.0 | | | | | | |

**Repetition.** `1 + 0.10 × (sessions_affected − 1)`, capped at `1.5`. A
repeated issue is worse than an isolated one, but the cap stops a single
repeated low-severity rule from driving a large capture to zero.

**Informational findings never reduce the score.** They exist to record
context - a TLS 1.3 certificate that cannot be observed, a capture with gaps,
a session that is not email traffic at all.

### Risk bands

| Score | Classification |
|---|---|
| 90-100 | minimal |
| 75-89 | low |
| 50-74 | moderate |
| 25-49 | high |
| 0-24 | critical |

### Worked example

`fixtures/generated/smtp_weak_rc4_1024.pcap` scores **22.0 (critical)**:

| Rule | Severity | Conf | Status | Sessions | Deduction |
|---|---|---|---|---|---|
| `CERT-WEAK-RSA-KEY` | high | high | confirmed | 1 | 18.00 |
| `CERT-WEAK-SIGNATURE-HASH` | high | high | confirmed | 1 | 18.00 |
| `CIPHER-RC4` | high | high | confirmed | 1 | 18.00 |
| `CERT-SELF-SIGNED` | medium | high | confirmed | 1 | 8.00 |
| `CIPHER-NO-FORWARD-SECRECY` | medium | high | confirmed | 1 | 8.00 |
| `CIPHER-WEAK-MAC` | medium | high | confirmed | 1 | 8.00 |
| `CIPHER-WEAK-OFFERED` | low | high | informational | 1 | 0.00 |
| … | | | | | |

Every contribution is returned by `GET /api/v1/captures/{id}/metrics`, shown in
the dashboard's "How this score was calculated" table, and printed in all three
report formats.

### Reproducibility

The same capture always produces the same score. There is no clock-dependent
input other than certificate validity comparison, no randomness, and no
network lookup. Re-running analysis with an unchanged rule set gives an
identical number, which the smoke test asserts.

### Limitations of the score

* It measures **observable cryptographic posture on the captured link**. It is
  not a CVSS score, not a compliance verdict, and not a measure of whether an
  attack occurred.
* A capture that observes only healthy sessions scores 100 - that says nothing
  about sessions the capture did not contain.
* Severity reflects exposure of email credentials and message confidentiality.
  An organisation with a different threat model should edit
  `rules/scoring.yaml` rather than reinterpret the number.
* The cap at 100 total deduction means two very bad captures can both score 0
  without being equally bad. Compare the contribution tables, not just the
  scores.

## Anomaly analysis

An **Isolation Forest** (scikit-learn) runs over per-session feature vectors,
strictly as a secondary signal.

| Property | Value |
|---|---|
| Model | `IsolationForest`, 200 estimators, `bootstrap=False` |
| Random seed | `20260101` (configurable, fixed by default) |
| Contamination | `0.15` |
| Minimum sessions | `12` |
| Feature schema | version `1.1.0`, 27 features |
| Row order | session ids sorted, so results do not depend on input order |

### Guarantees

* **`insufficient_data` is returned honestly.** Below the minimum session
  count the model does not run and the API says so; rule findings and the
  posture score are unaffected.
* **`no_variance` is returned** when fewer than two features vary - there is no
  outlier structure to find.
* **Nothing is called an attack.** Labels are `anomalous` and `typical`. The
  returned limitations state explicitly that an anomaly is not a confirmed
  attack.
* **Every anomaly is explained.** Each flagged session lists the features that
  drove it, as a robust deviation (median ± MAD) from the capture's own centre,
  in plain language.
* **Features never include rule output.** Feeding findings back in would make
  the detector a restatement of the rules instead of an independent signal.

### Feature schema (v1.1.0)

All 27 features are numeric and bounded to `[0, 1]`. `GET /api/v1/feature-schema`
returns the live schema with each feature's description and direction.

| Group | Features |
|---|---|
| Encryption outcome | `encryption_state`, `starttls_offered`, `starttls_completed`, `handshake_complete`, `fatal_alert` |
| TLS strength | `tls_version_rank`, `cipher_strength`, `forward_secrecy`, `aead_cipher`, `weak_offer_ratio`, `offered_cipher_count` |
| Credentials | `cleartext_auth`, `cleartext_transaction` |
| Certificates | `certificate_observable`, `certificate_key_strength`, `certificate_weak_signature`, `certificate_expired`, `certificate_self_signed`, `hostname_match` |
| Stream quality | `gap_ratio`, `retransmission_ratio` |
| Shape | `duration_log`, `bytes_log`, `packet_count_log`, `port_class`, `protocol_class`, `protocol_confidence` |

### Limitations of the anomaly signal

* The model is trained on **the capture being analysed**. A result means
  "unlike the rest of this capture", never "matches known attack traffic".
* A uniformly insecure capture produces no anomalies - everything is typical.
  This is the main reason the signal cannot replace the rules.
* Changing the feature schema requires a version bump; stored vectors record
  the version they were built under so old and new results are not compared
  silently.
