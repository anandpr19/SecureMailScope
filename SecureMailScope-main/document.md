# SecureMailScope — Agent & Developer Onboarding Guide

> **Smart India Hackathon 2026 · Problem Statement 26159**
> Passive network-forensics analysis of email-protocol cryptographic posture (`SMTP`, `IMAP`, `POP3`) from offline `.pcap` / `.pcapng` / `.cap` files.

---

## 1. Core Purpose & Non-Negotiable Invariants

SecureMailScope answers one forensic question with verifiable evidence: **was captured email traffic actually protected by TLS, and if not, where did it fail?**

Every agent working in this repository **must preserve** these core invariants:
1. **100% Passive & Offline**: Never open outbound sockets, never run live packet capture, never perform CRL/OCSP network lookups, and never decrypt traffic. (`scripts/smoke_test.py` asserts this by monkey-patching `socket`.)
2. **Epistemic Honesty (No Fabrication)**:
   - Every TLS field carries an availability marker: `observable`, `unavailable`, `inconclusive`, or `requires_keylog`.
   - When TLS 1.3 is negotiated, the server `Certificate` message is encrypted—mark `certificate_visibility = "requires_keylog"` and **skip** certificate rules rather than guessing or reporting "no issues".
   - **Skipped ≠ Passed**: Missing evidence produces an explicit `RuleSkip` record.
3. **Deterministic, Auditable Scoring**:
   - The 0–100 posture score comes **only** from deterministic YAML rules (`rules/*.yaml` + `rules/scoring.yaml`).
   - The unsupervised ML model (`IsolationForest`) **never** alters the posture score and never labels traffic as an "attack" (`typical` / `anomalous` / `insufficient_data` only).
4. **Parse-Time Credential Redaction**:
   - `AUTH`, `PASS`, `USER`, `APOP`, `LOGIN`, and SASL base64 exchanges are replaced with `[REDACTED]` in `backend/app/analysis/redaction.py` before reaching the database, API, or reports. Message bodies are never stored.

---

## 2. Repository Structure

```text
SecureMailScope-main/
├── backend/
│   ├── alembic/                 # SQLAlchemy migrations (SQLite & PostgreSQL)
│   ├── app/
│   │   ├── analysis/
│   │   │   ├── ml/              # features.py (27 features), anomaly.py (IsolationForest)
│   │   │   ├── protocols/       # detector.py, smtp.py, imap.py, pop3.py, starttls.py
│   │   │   ├── rules/           # loader.py, facts.py, engine.py
│   │   │   ├── tls/             # records.py, handshake.py, certificates.py, constants.py
│   │   │   ├── pcap_reader.py   # dpkt PCAP/PCAPNG reader & link-layer decoder
│   │   │   ├── tcp_reassembly.py# Bi-directional TCP stream reconstruction
│   │   │   ├── redaction.py     # Parse-time credential redaction & text sanitization
│   │   │   ├── scoring.py       # Deterministic 0-100 posture scoring
│   │   │   └── pipeline.py      # End-to-end analyze_capture() orchestrator
│   │   ├── api/                 # FastAPI routers (/api/v1/captures, findings, sessions, reports, etc.)
│   │   ├── reports/             # JSON, Jinja2 HTML (CSP: default-src 'none'), ReportLab PDF
│   │   ├── services/            # persistence.py, ruleset.py
│   │   └── worker/              # inline (default) or Redis + RQ background worker
│   └── tests/                   # 256 pytest tests
├── frontend/
│   ├── src/
│   │   ├── app/
│   │   │   ├── layout.tsx       # Root layout: Geist, Inter, JetBrains Mono + Arc foundation.css
│   │   │   ├── globals.css      # Tailwind v4 + legacy class mappings to Arc tokens
│   │   │   ├── page.tsx         # "/" Landing page
│   │   │   ├── analyze/         # "/analyze" PCAP upload & recent captures
│   │   │   ├── how-it-works/    # "/how-it-works" Interactive 6-stage architecture & methodology
│   │   │   ├── dashboard/       # "/dashboard" Activity log (Arc Timeline & Table) + KPIs
│   │   │   └── captures/[captureId]/
│   │   │       ├── page.tsx     # Tabbed Capture & Anomalies report
│   │   │       └── sessions/[sessionId]/page.tsx # Session timeline & TLS/X.509 detail
│   │   ├── components/
│   │   │   ├── arc/             # Installed uiarc.dev (Arc UI) primitives & foundation.css
│   │   │   ├── AppHeader.tsx    # Wraps Arc SiteHeader with Next.js router
│   │   │   ├── PipelineFlow.tsx # Interactive 6-stage animated pipeline inspector
│   │   │   ├── UploadPanel.tsx  # Drag-and-drop PCAP upload
│   │   │   ├── ScorePanel.tsx, AnomalyPanel.tsx, Charts.tsx, SessionTable.tsx, FindingCard.tsx
│   │   └── lib/                 # api.ts, types.ts, format.ts, useAsyncData.ts
│   └── package.json             # Next.js 16, React 19, Tailwind v4, motion, lucide-react, Recharts, Vitest
├── rules/                       # 56 YAML rules across 6 packs + ruleset.yaml + scoring.yaml
├── scripts/                     # dev_backend.py, dev_frontend.py, generate_fixtures.py, smoke_test.py
├── docs/                        # ARCHITECTURE.md, SCORING.md, RULES.md, LIMITATIONS.md, API.md
└── var/                         # Gitignored local runtime state (securemailscope.db, captures/, reports/)
```

---

## 3. Backend Analysis Pipeline

Orchestrated by `analyze_capture()` in `backend/app/analysis/pipeline.py`:

```text
PCAP file
  → read_tcp_packets()      # dpkt reader (EN10MB, PKTAP, SLL/SLL2, NULL, RAW IP)
  → reassemble()            # Bi-directional TCP streams, gap & retransmit tracking
  → identify_and_analyze()  # Behavioural protocol ID (not port-based) + STARTTLS/STLS state machine
  → analyze_handshake()     # ClientHello, ServerHello, Cipher Suites, Alerts, TLS 1.3 detection
  → analyze_chain()         # Structural X.509 inspection (key size, sig alg, expiry, SAN/SNI match)
  → build_facts()           # Flat per-session fact dictionary + availability markers
  → evaluate()              # 56 YAML rules → RuleHits (with evidence) + RuleSkips
  → build_feature_vector()  # 27 bounded [0, 1] numeric features (schema v1.1.0, no rule outputs)
  → detect_anomalies()      # IsolationForest (200 trees, seed 20260101, min 12 sessions)
  → compute_score()         # 100 − Σ(severity × confidence × status × repetition), bounded [0, 100]
```

### Scoring Bands (`rules/scoring.yaml`)
- **90–100**: `minimal` · **75–89**: `low` · **50–74**: `moderate` · **25–49**: `high` · **0–24**: `critical`
- Informational findings have weight `0.0` and never reduce the score.

---

## 4. Frontend Architecture & Design System

- **Framework**: Next.js 16 (App Router) + TypeScript (strict) + Tailwind CSS v4.
- **UI System**: **Arc UI (`uiarc.dev`)** installed under `frontend/src/components/arc/`:
  - `foundation.css` + `motion-tokens.ts` (loaded in `layout.tsx` with `data-theme="dark" data-accent="blue"`).
  - Fonts loaded via `next/font/google`: `Geist` (`--font-geist`), `Inter` (`--font-inter`), `JetBrains_Mono` (`--font-mono`).
  - Installed Arc primitives: `SiteHeader`, `Tabs`, `Timeline`, `SegmentedControl`, plus `motion/react` and `lucide-react`.
  - **Styling rule**: Always use Arc's CSS variables (`var(--background)`, `var(--surface)`, `var(--surface-raised)`, `var(--border)`, `var(--foreground)`, `var(--text-secondary)`, `var(--text-muted)`, `var(--tone-*)`, `var(--control-on)`) rather than hardcoded Tailwind `slate-*` or neon `sky-*` colors so every page matches `SiteHeader` and `foundation.css`.
- **API Proxy**: `frontend/next.config.ts` rewrites `/api/v1/:path*` to `BACKEND_URL` (default `http://localhost:8000`). If the backend is offline, `frontend/src/lib/api.ts` catches non-JSON `500` proxy responses and displays a clear `"Backend API is unreachable on port 8000"` notice.

---

## 5. Local Development & Testing Commands

All commands below assume working directory `SecureMailScope-main/` (unless noted).

### First-Time Setup
```powershell
# Backend virtual environment & dependencies
python -m venv .venv
.venv\Scripts\pip install -r backend\requirements-dev.txt

# Generate 26 synthetic PCAP fixtures (into fixtures/generated/)
.venv\Scripts\python scripts\generate_fixtures.py

# Frontend dependencies (uses pnpm / npm)
cd frontend
pnpm install   # or npm install
```

### Running Locally (Two Terminals)
```powershell
# Terminal 1 — Backend API (http://127.0.0.1:8000, Swagger at /docs)
# IMPORTANT: Always use dev_backend.py, NOT raw `uvicorn` inside backend/,
# so SQLite paths and `alembic upgrade head` run automatically.
.venv\Scripts\python scripts\dev_backend.py --reload

# Terminal 2 — Frontend Dashboard (http://localhost:3000)
.venv\Scripts\python scripts\dev_frontend.py
```

### Verification & Test Suites
```powershell
# Backend unit & integration tests (256 tests)
cd backend; ..\.venv\Scripts\python -m pytest

# Backend linter
.venv\Scripts\python -m ruff check backend scripts

# End-to-end synthetic-PCAP smoke test (58 checks)
.venv\Scripts\python scripts\smoke_test.py

# Frontend tests, typecheck, lint & production build
cd frontend
npx vitest run
npx tsc --noEmit
npx eslint .
npm run build
```

---

## 6. Known Environment & Platform Notes

- **Zero Required Env Vars**: Defaults use SQLite (`var/securemailscope.db`) and `SMS_JOB_BACKEND=inline`. Optional PostgreSQL + Redis/RQ settings are documented in `.env.example`.
- **Windows `smoke_test.py`**: `_block_network()` must be called *after* entering `with TestClient(create_app()) as client:` because Windows `asyncio.ProactorEventLoop` uses `socket.socketpair().connect()` on `127.0.0.1` during loop initialization.
- **Pylance in `scripts/`**: `scripts/smoke_test.py` modifies `sys.path` at runtime to import `app.*` from `backend/`. Static `reportMissingImports` warnings in `scripts/` are expected unless `backend/` is added to `python.analysis.extraPaths`.
- **pnpm v10+ Builds**: If adding npm packages via `pnpm`/`shadcn` on Windows, run `pnpm approve-builds` if `ERR_PNPM_IGNORED_BUILDS` blocks `esbuild` or `unrs-resolver`.
