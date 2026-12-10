"use client";

import {
  ArrowRight,
  BrainCircuit,
  FileSpreadsheet,
  GitBranch,
  KeyRound,
  Network,
  Pause,
  Play,
  ShieldCheck,
} from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useState } from "react";

import { motionTokens } from "@/components/arc/lib/motion-tokens";

interface Stage {
  id: string;
  number: string;
  title: string;
  short: string;
  icon: typeof Network;
  summary: string;
  input: string;
  output: string;
  guarantee: string;
}

const STAGES: Stage[] = [
  {
    id: "reassembly",
    number: "01",
    title: "PCAP Ingest & TCP Reassembly",
    short: "Stream reconstruction",
    icon: Network,
    summary:
      "Reads raw .pcap / .pcapng files offline via dpkt, handles EN10MB, PKTAP, SLL2, and raw IP link layers, and reassembles bi-directional TCP byte streams—even with out-of-order packets or retransmissions.",
    input: "Raw PCAP packets (capped at 500k packets)",
    output: "Ordered DirectionStreams with gap & truncation markers",
    guarantee: "Zero live sockets, zero network calls, zero elevated privileges",
  },
  {
    id: "starttls",
    number: "02",
    title: "Behavioural Protocol ID & STARTTLS",
    short: "State machine replay",
    icon: GitBranch,
    summary:
      "Identifies SMTP, IMAP, and POP3 from protocol banners and command sequences—not port numbers. Replays STARTTLS/STLS transitions and detects capability-blanking signatures (e.g. XXXXXX in EHLO).",
    input: "Reassembled client ↔ server byte streams",
    output: "8-state STARTTLS status + timeline with [REDACTED] credentials",
    guarantee: "Passwords & SASL base64 tokens redacted at parse time",
  },
  {
    id: "tls",
    number: "03",
    title: "TLS Handshake & X.509 Audit",
    short: "Crypto inspection",
    icon: KeyRound,
    summary:
      "Parses ClientHello, ServerHello, Cipher Suites, Forward Secrecy (ECDHE/DHE), ALPN, SNI, TLS Alerts, and X.509 leaf/chain structure (RSA/EC key lengths, MD5/SHA-1 signatures, expiry, SAN match).",
    input: "TLS record payloads post-upgrade (or implicit port)",
    output: "HandshakeAnalysis + CertificateAnalysis + availability markers",
    guarantee: "TLS 1.3 encrypted certs marked requires_keylog—never guessed",
  },
  {
    id: "rules",
    number: "04",
    title: "56-Rule Deterministic Engine",
    short: "YAML policy audit",
    icon: ShieldCheck,
    summary:
      "Evaluates 6 versioned YAML rule packs (tls_versions, cipher_suites, certificates, starttls, authentication, negotiation). Every rule declares its required evidence.",
    input: "Structured per-session fact dictionary",
    output: "Prioritised RuleHits with evidence + explicit RuleSkips",
    guarantee: "Skipped ≠ passed: missing evidence is always reported",
  },
  {
    id: "ml",
    number: "05",
    title: "27-Feature Isolation Forest ML",
    short: "Outlier detection",
    icon: BrainCircuit,
    summary:
      "Extracts 27 bounded numeric features from observed protocol state (never from rule hits) and runs an unsupervised Isolation Forest (fixed seed 20260101) when ≥12 sessions are present.",
    input: "27-feature matrix across analysable sessions",
    output: "typical / anomalous labels + top-5 MAD-scaled feature drivers",
    guarantee: "ML anomalies never alter the deterministic posture score",
  },
  {
    id: "score",
    number: "06",
    title: "Auditable Score & Forensic Reports",
    short: "0–100 posture + export",
    icon: FileSpreadsheet,
    summary:
      "Computes 100 − Σ(severity × confidence × status × repetition), assigns a risk band (minimal to critical), and renders identical JSON, CSP-hardened HTML, and PDF reports.",
    input: "Confirmed & suspicious rule contributions",
    output: "Reproducible Posture Score + JSON / HTML / PDF artefacts",
    guarantee: "Every point deducted is traced to a specific rule and session",
  },
];

export function PipelineFlow() {
  const reduced = useReducedMotion();
  const [activeIndex, setActiveIndex] = useState(0);
  const [playing, setPlaying] = useState(true);

  useEffect(() => {
    if (!playing || reduced) return;
    const timer = setInterval(() => {
      setActiveIndex((prev) => (prev + 1) % STAGES.length);
    }, 3600);
    return () => clearInterval(timer);
  }, [playing, reduced]);

  const current = STAGES[activeIndex] ?? STAGES[0]!;
  const CurrentIcon = current.icon;

  return (
    <div className="arc-card space-y-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span
            className="text-xs font-semibold uppercase tracking-wider"
            style={{ color: "var(--text-muted)" }}
          >
            Interactive Architecture
          </span>
          <h2 className="mt-0.5 text-xl font-semibold">
            6-Stage Passive Forensic Pipeline
          </h2>
        </div>

        <div className="flex items-center gap-3">
          <span className="mono text-xs" style={{ color: "var(--text-muted)" }}>
            Stage {current.number} / 0{STAGES.length}
          </span>
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            className="arc-btn-secondary h-8 px-3 text-xs"
          >
            {playing ? <Pause size={13} /> : <Play size={13} />}
            {playing ? "Pause flow" : "Auto-play"}
          </button>
        </div>
      </div>

      {/* Stage Selector Cards */}
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-6">
        {STAGES.map((stage, idx) => {
          const Icon = stage.icon;
          const isActive = idx === activeIndex;
          return (
            <button
              key={stage.id}
              type="button"
              onClick={() => {
                setPlaying(false);
                setActiveIndex(idx);
              }}
              className="relative flex flex-col justify-between p-3.5 text-left transition"
              style={{
                borderRadius: "var(--radius-control)",
                background: isActive ? "var(--surface-muted)" : "var(--surface-raised)",
                borderColor: isActive ? "var(--border-strong)" : "var(--border)",
                color: isActive ? "var(--foreground)" : "var(--text-secondary)",
              }}
            >
              {isActive && !reduced ? (
                <motion.div
                  layoutId="pipeline-active-ring"
                  className="pointer-events-none absolute inset-0"
                  style={{
                    borderRadius: "var(--radius-control)",
                    boxShadow: "inset 0 0 0 1px var(--border-strong)",
                  }}
                  transition={motionTokens.spring.smooth}
                />
              ) : null}
              <div className="flex items-center justify-between gap-2">
                <span
                  className="mono text-[11px] font-semibold"
                  style={{ color: isActive ? "var(--foreground)" : "var(--text-muted)" }}
                >
                  {stage.number}
                </span>
                <Icon
                  size={15}
                  style={{ color: isActive ? "var(--foreground)" : "var(--text-muted)" }}
                />
              </div>
              <div className="mt-2.5 text-xs font-semibold leading-snug">{stage.short}</div>
            </button>
          );
        })}
      </div>

      {/* Stage Inspector */}
      <AnimatePresence mode="wait">
        <motion.div
          key={current.id}
          initial={reduced ? false : { opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={reduced ? undefined : { opacity: 0, y: -4 }}
          transition={motionTokens.spring.smooth}
          className="arc-card-raised p-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div
                className="flex h-10 w-10 items-center justify-center rounded-lg"
                style={{
                  background: "var(--surface-muted)",
                  border: "1px solid var(--border)",
                  color: "var(--foreground)",
                }}
              >
                <CurrentIcon size={18} />
              </div>
              <div>
                <div className="mono text-xs" style={{ color: "var(--text-muted)" }}>
                  Stage {current.number}
                </div>
                <h3 className="text-lg font-semibold">{current.title}</h3>
              </div>
            </div>
            <span
              className="arc-pill"
              style={{
                color: "var(--tone-green)",
                borderColor: "color-mix(in oklab, var(--tone-green) 35%, transparent)",
                background: "color-mix(in oklab, var(--tone-green) 10%, var(--surface))",
              }}
            >
              <ShieldCheck size={13} />
              {current.guarantee}
            </span>
          </div>

          <p className="mt-3 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {current.summary}
          </p>

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div
              className="rounded-lg p-3"
              style={{ background: "var(--surface)", border: "1px solid var(--border-subtle)" }}
            >
              <div
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: "var(--text-muted)" }}
              >
                Input
              </div>
              <div className="mono mt-1 text-xs" style={{ color: "var(--foreground)" }}>
                {current.input}
              </div>
            </div>
            <div
              className="rounded-lg p-3"
              style={{ background: "var(--surface)", border: "1px solid var(--border-subtle)" }}
            >
              <div
                className="flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: "var(--tone-sky)" }}
              >
                <ArrowRight size={12} />
                Output
              </div>
              <div className="mono mt-1 text-xs" style={{ color: "var(--foreground)" }}>
                {current.output}
              </div>
            </div>
          </div>
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
