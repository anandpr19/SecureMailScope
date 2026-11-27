# SecureMailScope

**Passive network-forensics analysis of email-protocol cryptographic posture.**

Built for Smart India Hackathon 2026, problem statement **26159**
([sih.gov.in/sih2026PS](https://www.sih.gov.in/sih2026PS)).

SecureMailScope takes an offline PCAP containing SMTP, IMAP or POP3 traffic and
answers one question with evidence: **was this email traffic actually
protected, and if not, exactly where did it fail?**

It reconstructs TCP sessions, identifies protocols by behaviour rather than by
port, replays the STARTTLS/STLS state machines, parses every observable TLS
handshake and certificate, evaluates a versioned YAML security policy, and
produces a reproducible cryptographic posture score with JSON, HTML and PDF
forensic reports.

## Quick start

Works the same on **macOS, Windows and Linux**. You need **Python 3.12+** and
**Node.js 20+** — nothing else. No database server, no message broker, no
containers: the defaults use a SQLite file and run analysis in-process.

### 1. Install

<table>
<tr><th align="left">macOS / Linux</th><th align="left">Windows (PowerShell)</th></tr>
<tr valign="top">
<td>

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
.venv/bin/python scripts/generate_fixtures.py
```

</td>
<td>

```powershell
python -m venv .venv
.venv\Scripts\pip install -r backend\requirements-dev.txt
.venv\Scripts\python scripts\generate_fixtures.py
```

</td>
</tr>
</table>

The last command builds the 26 synthetic demo captures.

### 2. Start the API — terminal 1

<table>
<tr><th align="left">macOS / Linux</th><th align="left">Windows (PowerShell)</th></tr>
<tr valign="top">
<td>

```bash
.venv/bin/python scripts/dev_backend.py
```

</td>
<td>

```powershell
.venv\Scripts\python scripts\dev_backend.py
```

</td>
</tr>
</table>

Runs the database migrations, then serves on **http://127.0.0.1:8000**.
API docs at http://127.0.0.1:8000/docs.

### 3. Start the dashboard — terminal 2

<table>
<tr><th align="left">macOS / Linux</th><th align="left">Windows (PowerShell)</th></tr>
<tr valign="top">
<td>

```bash
.venv/bin/python scripts/dev_frontend.py
```

</td>
<td>

```powershell
.venv\Scripts\python scripts\dev_frontend.py
```

</td>
</tr>
</table>

Installs npm dependencies on first run, then serves on
**http://localhost:3000**. Open that in your browser.

> **Port already in use?** Add `--port`:
> `python scripts/dev_frontend.py --port 3100`, or
> `python scripts/dev_backend.py --port 8001 --host 127.0.0.1`.

### Environment variables

**You need none.** Every setting has a working default; `.env.example` documents
them all if you want to change upload limits, retention or the anomaly seed.

### Optional: PostgreSQL and Redis

Both are optional. Point the environment at them and start a worker:

```bash
export SMS_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5432/securemailscope"
export SMS_JOB_BACKEND=rq
export SMS_REDIS_URL="redis://localhost:6379/0"

.venv/bin/python scripts/dev_backend.py                  # migrates and serves
(cd backend && ../.venv/bin/python -m app.worker.main)   # worker, its own terminal
```

The same models and the same migration serve both databases. If Redis is
unreachable the API logs a warning and runs the analysis in-process rather than
failing the upload.

## Getting a capture to analyse

You need a `.pcap` file. There are four ways to get one, easiest first.

### Option A — use the built-in demo files (no setup)

26 synthetic captures ship with the project. They contain **fabricated traffic
only** — no real email, no real credentials — so they are safe to share.

```bash
.venv/bin/python scripts/generate_fixtures.py
ls fixtures/generated/
```

Start with `mixed_soc_capture.pcap`: 19 sessions, 77 findings, scores 0/100.

### Option B — record your own email traffic

Only record traffic on **your own machine and your own network**. On a company
or third-party network you need written authorisation first; in many countries
capturing without it is illegal.

<details open>
<summary><b>macOS</b></summary>

`tcpdump` is already installed. Nothing to download.

1. Find your interface (usually `en0` for Wi-Fi):
   ```bash
   route get default | grep interface
   ```
2. Start recording — leave this terminal open:
   ```bash
   sudo tcpdump -i en0 -s 0 -w ~/Desktop/myemail.pcap \
     'tcp port 25 or tcp port 110 or tcp port 143 or tcp port 465 or tcp port 587 or tcp port 993 or tcp port 995'
   ```
   It asks for your Mac password.
3. Open Mail (or Outlook/Thunderbird) and send or receive a message.
4. Press **Ctrl+C** to stop.
5. Upload `~/Desktop/myemail.pcap` on the dashboard.

`-i any` also works if you prefer it — that produces Apple's PKTAP format,
which SecureMailScope reads.
</details>

<details>
<summary><b>Windows</b></summary>

Windows has no built-in capture tool, so install **Wireshark** once — it
includes the Npcap driver. Get it from wireshark.org and keep "Install Npcap"
ticked.

**Using the Wireshark window:**

1. Open Wireshark.
2. In the capture-filter box just above the interface list, paste:
   ```
   tcp port 25 or tcp port 110 or tcp port 143 or tcp port 465 or tcp port 587 or tcp port 993 or tcp port 995
   ```
3. Double-click your active adapter (usually **Wi-Fi** or **Ethernet**).
4. Open Outlook/Thunderbird and send or receive a message.
5. Click the red square to stop.
6. **File → Save As**, choose **Wireshark/tcpdump/… pcap** as the type, save as
   `myemail.pcap`.
7. Upload it on the dashboard.

> Save as **pcap** or **pcapng** — both work. Do not pick any other format.

**Or from PowerShell**, using the bundled `dumpcap`:

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -D          # list interfaces, note the number
& "C:\Program Files\Wireshark\dumpcap.exe" -i 1 -w "$HOME\Desktop\myemail.pcap" -f "tcp port 25 or tcp port 110 or tcp port 143 or tcp port 465 or tcp port 587 or tcp port 993 or tcp port 995"
```

Press **Ctrl+C** to stop.
</details>

<details>
<summary><b>Linux</b></summary>

Install `tcpdump` if it is missing:

```bash
sudo apt install tcpdump          # Debian / Ubuntu
sudo dnf install tcpdump          # Fedora / RHEL
```

1. Find your interface:
   ```bash
   ip route get 1.1.1.1 | awk '{print $5; exit}'
   ```
2. Start recording:
   ```bash
   sudo tcpdump -i eth0 -s 0 -w ~/myemail.pcap \
     'tcp port 25 or tcp port 110 or tcp port 143 or tcp port 465 or tcp port 587 or tcp port 993 or tcp port 995'
   ```
   Replace `eth0` with your interface. `-i any` also works.
3. Send or receive mail.
4. Press **Ctrl+C** to stop.
5. Upload `~/myemail.pcap` on the dashboard.

To capture without `sudo` every time:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(which tcpdump)
```
</details>

**Capture formats that work.** Whatever the standard command on your platform
produces is accepted:

| Platform | Command | Format | Supported |
|---|---|---|---|
| macOS | `tcpdump -i en0` | EN10MB | ✅ |
| macOS | `tcpdump -i any` | PKTAP | ✅ |
| macOS | `tcpdump -i lo0` | NULL/loopback | ✅ |
| Linux | `tcpdump -i eth0` | EN10MB | ✅ |
| Linux | `tcpdump -i any` | LINUX_SLL / SLL2 | ✅ |
| Windows | Wireshark / `dumpcap` | EN10MB | ✅ |
| any | Raw IP captures | RAW / IPV4 / IPV6 | ✅ |
| any | Wi-Fi monitor mode | IEEE802_11 | ❌ rejected with a clear error |

Both `.pcap` and `.pcapng` are accepted.

### Option C — build your own test capture

`scripts/make_capture.py` builds a capture with exactly the weakness you want,
tells you what SecureMailScope *should* report, and can run the analysis on the
spot so you can check it.

```bash
# POP3 with the password sent in the clear
.venv/bin/python scripts/make_capture.py --protocol pop3 --encryption none --auth cleartext

# SMTP that upgrades to TLS but negotiates RC4 with a weak certificate,
# and show the findings immediately
.venv/bin/python scripts/make_capture.py --protocol smtp --encryption starttls \
    --cipher rc4 --cert weak --analyze
```

| Option | Choices |
|---|---|
| `--protocol` | `smtp`, `imap`, `pop3` |
| `--encryption` | `none`, `starttls`, `implicit` |
| `--tls-version` | `SSL3.0`, `TLS1.0`, `TLS1.1`, `TLS1.2`, `TLS1.3` |
| `--cipher` | `strong`, `rc4`, `3des`, `aes-cbc`, `anon`, `export` |
| `--cert` | `good`, `expired`, `weak`, `self-signed`, `mismatch`, `incomplete-chain`, `none` |
| `--auth` | `none`, `cleartext` |
| `--starttls-offered` | advertise an upgrade but never use it |
| `--reject-upgrade` | server refuses the upgrade request |
| `--port`, `-o`, `--analyze` | custom port, output path, analyse immediately |

Files land in `fixtures/custom/`. Upload them on the dashboard like any other
capture.

`backend/tests/test_make_capture.py` checks that what the builder promises is
what the analyser actually reports, so the two cannot drift apart.

### Option D — download a public sample

The **Wireshark Sample Captures wiki** hosts free SMTP, IMAP and POP3 examples.
Most are old and unencrypted, which makes them useful — the tool lights up with
cleartext findings. Save any `.pcap` and upload it.

### What to expect from your own capture

Modern email is well protected, so a capture of your own Gmail or iCloud
traffic will usually show:

* **A score near 100** — correct, your mail really is encrypted.
* **Certificates marked `requires_keylog`** — modern servers negotiate TLS 1.3,
  which encrypts the certificate. The tool says it cannot see it rather than
  guessing. This is expected behaviour, not a bug.
* **Very few findings** — nothing is wrong.

To watch the tool actually find problems, use `mixed_soc_capture.pcap` from
Option A. It is deliberately full of broken configurations.

## Demo flow

```bash
# 1. Build the synthetic corpus (26 captures, no real traffic anywhere)
.venv/bin/python scripts/generate_fixtures.py

# 2. Prove the whole pipeline works, end to end
.venv/bin/python scripts/smoke_test.py

# 3. Start the stack, then upload the demo capture
curl -s -X POST http://localhost:8000/api/v1/captures \
  -F "file=@fixtures/generated/mixed_soc_capture.pcap" \
  -F "case_reference=SIH-DEMO-01"
```

`mixed_soc_capture.pcap` holds 19 sessions covering 19 distinct scenarios and
scores **0/100 (critical)** with 77 findings. Walk it in this order:

| Step | What to show |
|---|---|
| **Posture score** | Expand *How this score was calculated* - 31 rules, each with severity, confidence, status, sessions affected and its exact deduction. Nothing is a black box. |
| **Distribution** | Protocol, encryption state, TLS version, cipher suite and certificate chain status at a glance. |
| **Sessions** | Filter `encryption_state = cleartext` → 6 sessions. Filter `protocol = pop3` → 3. Every filter hits the API. |
| **Non-standard port** | One SMTP session runs on port **10025**. It is still identified as SMTP, with `protocol_evidence: "payload"` - behaviour, not port. |
| **STARTTLS stripping** | Open the port-25 session whose EHLO contains `XXXXXXXX`. That is the classic capability-blanking signature, reported as **suspicious / medium confidence**, not as a confirmed attack. |
| **TLS 1.3 honesty** | Open the port-993 session. Certificate visibility is `requires_keylog`, the certificate list is empty, and the limitation is stated in the report. |
| **Session detail** | Timeline shows the exact cleartext → TLS transition with packet indices. Credentials appear as `[REDACTED]`. |
| **Anomaly panel** | 3 outliers, each explained by named features - clearly separated from confirmed findings. |
| **Export** | JSON, HTML and PDF. All three carry identical results, versions and limitations. |

Contrast with `smtp_starttls_success.pcap` (100/100, minimal) to show the score
discriminates.

## What makes it trustworthy

The hard part of this problem is not finding weak crypto - it is **not
overstating what a passive capture can prove**. Four properties are enforced in
code, not just documented:

1. **Nothing is fabricated.** Every TLS field carries an availability marker:
   `observable`, `unavailable`, `inconclusive` or `requires_keylog`. When
   TLS 1.3 encrypts the server `Certificate` message, the tool says so and
   *skips* every certificate rule rather than reporting "no problems found".
2. **Skipped ≠ passed.** Rules declare the evidence they need. When the capture
   cannot answer, the skip is recorded with a reason.
3. **The score is auditable.** It comes entirely from deterministic rules. The
   anomaly detector never touches it, and every deduction is shown with its
   rule, severity, confidence, status and multipliers.
4. **An anomaly is never called an attack.** The unsupervised model returns
   `anomalous` / `typical` with the features that drove it, or
   `insufficient_data` when the capture is too small to model.

## Architecture

```
PCAP → ingest → TCP reassembly → protocol ID + STARTTLS state machines
     → TLS handshake → X.509 assessment → facts
     → ├─ rule engine (56 YAML rules) → posture score
       └─ feature extraction (27 features) → Isolation Forest
     → PostgreSQL → REST API → Next.js dashboard + JSON/HTML/PDF reports
```

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic |
| Packet analysis | `dpkt` (parsing and fixture synthesis) |
| Cryptography | `cryptography` (X.509 only - nothing is ever decrypted) |
| ML | scikit-learn `IsolationForest`, fixed seed, versioned feature schema |
| Jobs | Redis + RQ, with an in-process `inline` backend for local runs |
| Database | SQLite by default; PostgreSQL supported by the same migration |
| Frontend | Next.js 16, TypeScript (strict), Recharts |
| Reports | Jinja2 (HTML), ReportLab (PDF) |

Full detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Detection coverage

**Protocols** - SMTP (25/465/587/2525), IMAP (143/993), POP3 (110/995), and
any of them on a non-standard port, identified from behaviour.

**STARTTLS/STLS states** - `upgraded`, `offered_not_used`,
`requested_rejected`, `not_offered`, `upgrade_claimed_no_tls`,
`tls_without_negotiation`, `not_applicable`, `ambiguous`.

**56 rules across six packs** -

| Pack | Covers |
|---|---|
| `tls_versions` | SSL 2.0/3.0, TLS 1.0/1.1 deprecation (RFC 8996), NIST SP 800-52r2 minimum |
| `cipher_suites` | NULL, anonymous, export-grade, RC4, DES/3DES, weak MAC, missing forward secrecy, compression |
| `certificates` | Expiry, weak RSA/EC keys, MD5/SHA-1 signatures, missing SAN, hostname mismatch, chain structure, CA-as-leaf |
| `starttls` | Offered-not-used, rejection, capability stripping, cleartext transactions, TLS expected by port |
| `authentication` | Cleartext credentials, reusable secrets, plaintext mechanisms advertised pre-TLS |
| `negotiation` | Fatal alerts, certificate alerts, downgrade indicators, stream gaps, incomplete handshakes |

Rules are data. Edit YAML under [`rules/`](rules), bump the version, restart -
no rebuild. See [docs/RULES.md](docs/RULES.md).

## Scoring

`score = 100 − Σ (severity × confidence × status × repetition)`, bounded to
`[0, 100]`. Informational findings never deduct. Weights live in
[`rules/scoring.yaml`](rules/scoring.yaml).

| Score | Risk |
|---|---|
| 90-100 | minimal |
| 75-89 | low |
| 50-74 | moderate |
| 25-49 | high |
| 0-24 | critical |

Every contribution is exposed via the API, the dashboard and all three report
formats. Full model in [docs/SCORING.md](docs/SCORING.md).

## Synthetic fixtures

`scripts/generate_fixtures.py` builds **26 captures** with byte-accurate TCP and
TLS. No real email content, credentials, private keys or third-party captures
are used anywhere; message bodies are never synthesised.

Covered: strong implicit TLS · SMTP/IMAP/POP3 upgrade success · offered-unused ·
upgrade rejected · capability stripping · cleartext auth (POP3 and IMAP) ·
deprecated TLS 1.0 · SSL 3.0 + 3DES · RC4 + RSA-1024 + SHA-1 · expired cert ·
not-yet-valid cert · hostname mismatch · broken chain · anonymous suite over
IPv6 · SSLv2 ClientHello · handshake failure · SMTP on port 10025 ·
out-of-order/retransmit/duplicate/gap · mid-stream capture · truncated file ·
corrupt header · a 19-session mixed SOC capture.

## Security and privacy

* No live capture, no privileged networking, no outbound connection, no
  telemetry - asserted by a test that breaks the socket layer during analysis.
* Uploads are extension-checked, size-capped while streaming, content-sniffed,
  SHA-256 hashed, deduplicated and stored under a random name.
* Credentials are redacted **at parse time**, before anything reaches the
  database, so no stored artefact can leak them.
* Packet-derived text is control-character-stripped on ingest and escaped at
  render time; the HTML report ships `Content-Security-Policy: default-src 'none'`.
* Message bodies are never stored - only protocol control lines.
* Configurable retention; `DELETE /api/v1/captures/{id}` removes the file and
  every derived artefact.
* **No authentication.** This is a local analyst tool - do not expose it to an
  untrusted network. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Testing

```bash
# Backend - 256 tests
cd backend && ../.venv/bin/python -m pytest

# Lint and format
.venv/bin/python -m ruff check backend scripts

# Migrations (upgrade and downgrade)
cd backend && ../.venv/bin/python -m alembic upgrade head
cd backend && ../.venv/bin/python -m alembic downgrade base

# Frontend - 42 tests, types, lint, production build
cd frontend && npx vitest run && npx tsc --noEmit && npx eslint . && npm run build

# End-to-end synthetic-PCAP smoke test (58 checks)
.venv/bin/python scripts/smoke_test.py
```

## Repository layout

```
backend/     FastAPI service, analysis engine, Alembic migrations, 256 tests
frontend/    Next.js analyst dashboard, 42 tests
rules/       Versioned YAML security policy and scoring model
fixtures/    Generated synthetic captures (gitignored) + manifest
scripts/     Fixture generation, cross-platform dev servers, smoke test
docs/        Architecture, scoring, rule authoring, limitations, API
var/         Local runtime state: SQLite DB, stored captures, reports (gitignored)
```

### Requirements

Python **3.12+** and Node **20+**. Nothing else is required. `tshark`,
PostgreSQL and Redis are all optional; the tool detects and reports what is
available via `GET /api/v1/ready`.

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Data flow, components, design decisions, database model |
| [SCORING.md](docs/SCORING.md) | Score formula, weights, worked example, anomaly model and its limits |
| [RULES.md](docs/RULES.md) | Rule schema, operators, fact namespace, how to change policy |
| [LIMITATIONS.md](docs/LIMITATIONS.md) | What passive analysis cannot see, and how to read the output |
| [API.md](docs/API.md) | Endpoints, filters, error codes, examples |
| [openapi.json](docs/openapi.json) | Generated OpenAPI schema |

## Licence and scope

Built as a hackathon deliverable. No paid API, proprietary dataset or cloud
service is used, and the whole stack runs offline on one machine with no
elevated privileges.
