"use client";

import { ArrowRight, CheckCircle2, LockKeyhole, ShieldAlert } from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import Link from "next/link";
import { useState } from "react";

import { motionTokens } from "@/components/arc/lib/motion-tokens";
import SegmentedControl from "@/components/arc/segmented-control/segmented-control";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/arc/tabs/tabs";
import { PipelineFlow } from "@/components/PipelineFlow";

const AUDIENCE_CONTENT: Record<
  string,
  { role: string; challenge: string; solution: string; outcomes: string[] }
> = {
  soc: {
    role: "Security Operations Centers (SOC)",
    challenge:
      "Alert fatigue from raw packet captures makes it slow to tell whether an email session was genuinely protected or silently downgraded to cleartext.",
    solution:
      "SecureMailScope gives analysts an instant 0–100 posture score, severity-ranked findings, and ML outlier indicators—every deduction backed by packet indices.",
    outcomes: [
      "Spots STARTTLS capability stripping (XXXXXX) with suspicious/medium confidence",
      "Separates confirmed rule violations from unsupervised Isolation Forest outliers",
      "Exports standalone HTML/PDF briefings for shift handovers",
    ],
  },
  dfir: {
    role: "Digital Forensics & Incident Response (DFIR)",
    challenge:
      "Post-incident PCAP investigations require strict chain-of-custody honesty: guessing missing TLS 1.3 certificates or leaking captured passwords ruins forensic credibility.",
    solution:
      "Every TLS field carries an availability marker (observable, unavailable, inconclusive, requires_keylog), and credentials are replaced with [REDACTED] at parse time.",
    outcomes: [
      "Zero outbound connections—proven by socket-layer test assertions",
      "SHA-256 capture deduplication with deterministic, reproducible scoring",
      "Explicit RuleSkip records whenever passive evidence cannot answer a rule",
    ],
  },
  admin: {
    role: "Enterprise Mail Administrators",
    challenge:
      "Legacy relays, misconfigured port 587/465 endpoints, weak RSA-1024 keys, or deprecated TLS 1.0/1.1 ciphers often linger undetected across mail gateways.",
    solution:
      "Identify protocols on any port (even non-standard 10025), inspect X.509 chains structurally, and receive actionable remediation steps mapped to NIST & RFC 8996.",
    outcomes: [
      "Editable YAML policy packs—update rules without recompiling code",
      "Detects cleartext AUTH/PASS/LOGIN before encryption takes effect",
      "Verifies Forward Secrecy (ECDHE/DHE) and AEAD cipher negotiation",
    ],
  },
};

const AVAILABILITY_MARKERS = [
  {
    marker: "observable",
    tone: "var(--tone-green)",
    desc: "The field was present in plaintext on the wire and parsed directly from the capture.",
  },
  {
    marker: "requires_keylog",
    tone: "var(--tone-amber)",
    desc: "TLS 1.3 encrypted the server Certificate message; certificate rules are skipped rather than fabricated.",
  },
  {
    marker: "inconclusive",
    tone: "var(--tone-sky)",
    desc: "Handshake started but ended early (mid-stream capture, resumption, or fatal alert).",
  },
  {
    marker: "unavailable",
    tone: "var(--text-muted)",
    desc: "No TLS bytes were observed in this session (e.g. pure cleartext communication).",
  },
];

export default function HowItWorksPage() {
  const reduced = useReducedMotion();
  const [audience, setAudience] = useState("soc");
  const activeAudience = AUDIENCE_CONTENT[audience] ?? AUDIENCE_CONTENT.soc!;

  return (
    <div className="space-y-10 py-4">
      {/* Header */}
      <section className="space-y-3">
        <span className="arc-pill">Architecture &amp; Methodology</span>
        <h1 className="text-3xl font-semibold sm:text-4xl">
          How SecureMailScope turns raw PCAPs into cryptographic proof
        </h1>
        <p className="max-w-3xl text-base" style={{ color: "var(--text-secondary)" }}>
          Packet decoders show you bytes; SecureMailScope answers whether your email infrastructure
          actually enforced modern TLS—and proves every finding without decrypting traffic or
          touching the network.
        </p>
      </section>

      {/* Target Audience Switcher */}
      <section className="arc-card space-y-5 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <p
              className="text-xs font-semibold uppercase tracking-wider"
              style={{ color: "var(--text-muted)" }}
            >
              Built For Your Team
            </p>
            <h2 className="mt-0.5 text-xl font-semibold">
              The problem &amp; how we solve it
            </h2>
          </div>

          <SegmentedControl
            label="Target audience"
            value={audience}
            onValueChange={setAudience}
            options={[
              { value: "soc", label: "SOC Analysts" },
              { value: "dfir", label: "DFIR Teams" },
              { value: "admin", label: "Mail Admins" },
            ]}
          />
        </div>

        <AnimatePresence mode="wait">
          <motion.div
            key={audience}
            initial={reduced ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={reduced ? undefined : { opacity: 0, y: -4 }}
            transition={motionTokens.spring.smooth}
            className="grid gap-4 pt-1 lg:grid-cols-12"
          >
            <div className="arc-card-raised space-y-3 p-4 lg:col-span-7">
              <div className="text-sm font-semibold">{activeAudience.role}</div>
              <div
                className="rounded-lg p-3"
                style={{
                  background: "color-mix(in oklab, var(--tone-rose) 8%, var(--surface))",
                  border: "1px solid color-mix(in oklab, var(--tone-rose) 25%, transparent)",
                }}
              >
                <div
                  className="flex items-center gap-1.5 text-xs font-semibold"
                  style={{ color: "var(--tone-rose)" }}
                >
                  <ShieldAlert size={14} />
                  The Challenge
                </div>
                <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                  {activeAudience.challenge}
                </p>
              </div>
              <div
                className="rounded-lg p-3"
                style={{
                  background: "color-mix(in oklab, var(--tone-sky) 8%, var(--surface))",
                  border: "1px solid color-mix(in oklab, var(--tone-sky) 25%, transparent)",
                }}
              >
                <div
                  className="flex items-center gap-1.5 text-xs font-semibold"
                  style={{ color: "var(--tone-sky)" }}
                >
                  <LockKeyhole size={14} />
                  SecureMailScope Approach
                </div>
                <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                  {activeAudience.solution}
                </p>
              </div>
            </div>

            <div className="arc-card-raised flex flex-col justify-between p-4 lg:col-span-5">
              <div>
                <div
                  className="text-xs font-semibold uppercase tracking-wider"
                  style={{ color: "var(--text-muted)" }}
                >
                  Key Capabilities
                </div>
                <ul className="mt-3 space-y-2.5">
                  {activeAudience.outcomes.map((item) => (
                    <li
                      key={item}
                      className="flex items-start gap-2 text-sm"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <CheckCircle2
                        size={16}
                        className="mt-0.5 shrink-0"
                        style={{ color: "var(--tone-green)" }}
                      />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div
                className="mt-5 pt-3"
                style={{ borderTop: "1px solid var(--border-subtle)" }}
              >
                <Link
                  href="/analyze"
                  className="inline-flex items-center gap-1.5 text-sm font-semibold no-underline"
                >
                  Try it on a capture now
                  <ArrowRight size={14} />
                </Link>
              </div>
            </div>
          </motion.div>
        </AnimatePresence>
      </section>

      {/* Interactive 6-Stage Pipeline */}
      <PipelineFlow />

      {/* Epistemic Honesty & Scoring Explorer */}
      <section className="arc-card p-6">
        <div className="mb-4">
          <p
            className="text-xs font-semibold uppercase tracking-wider"
            style={{ color: "var(--text-muted)" }}
          >
            Trust &amp; Scoring Model
          </p>
          <h2 className="mt-0.5 text-xl font-semibold">
            Designed so nothing is ever fabricated
          </h2>
        </div>

        <Tabs defaultValue="honesty">
          <TabsList>
            <TabsTrigger value="honesty">Availability Markers</TabsTrigger>
            <TabsTrigger value="scoring">Posture Scoring Formula</TabsTrigger>
            <TabsTrigger value="ml">ML Separation</TabsTrigger>
          </TabsList>

          <TabsContent value="honesty">
            <div className="grid gap-3 pt-4 sm:grid-cols-2">
              {AVAILABILITY_MARKERS.map((item) => (
                <div key={item.marker} className="arc-card-raised p-4">
                  <span
                    className="mono inline-block rounded-md px-2 py-0.5 text-xs font-semibold"
                    style={{
                      color: item.tone,
                      border: `1px solid color-mix(in oklab, ${item.tone} 35%, transparent)`,
                      background: `color-mix(in oklab, ${item.tone} 10%, var(--surface))`,
                    }}
                  >
                    {item.marker}
                  </span>
                  <p className="mt-2 text-sm" style={{ color: "var(--text-secondary)" }}>
                    {item.desc}
                  </p>
                </div>
              ))}
            </div>
          </TabsContent>

          <TabsContent value="scoring">
            <div className="space-y-4 pt-4">
              <div className="arc-card-raised mono p-4 text-sm" style={{ color: "var(--foreground)" }}>
                score = max(0, 100 − Σ (severity_weight × confidence × status × repetition))
              </div>
              <div className="grid gap-3 sm:grid-cols-5">
                {[
                  { band: "Minimal", range: "90–100", tone: "var(--tone-green)" },
                  { band: "Low", range: "75–89", tone: "var(--tone-sky)" },
                  { band: "Moderate", range: "50–74", tone: "var(--tone-amber)" },
                  { band: "High", range: "25–49", tone: "var(--tone-amber)" },
                  { band: "Critical", range: "0–24", tone: "var(--tone-rose)" },
                ].map((b) => (
                  <div key={b.band} className="arc-card-raised p-3 text-center">
                    <div className="text-sm font-semibold" style={{ color: b.tone }}>
                      {b.band}
                    </div>
                    <div className="mono mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
                      {b.range}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </TabsContent>

          <TabsContent value="ml">
            <div
              className="space-y-3 pt-4 text-sm leading-relaxed"
              style={{ color: "var(--text-secondary)" }}
            >
              <p>
                The <strong>Isolation Forest</strong> detector (200 trees, fixed seed{" "}
                <code>20260101</code>) trains strictly on the 27 observed protocol features of the
                current capture—never on rule findings.
              </p>
              <p>
                Results are reported strictly as <code>typical</code> or{" "}
                <code style={{ color: "var(--tone-amber)" }}>anomalous</code> with MAD-scaled
                feature explanations, or <code>insufficient_data</code> below 12 sessions. It
                never alters the deterministic posture score.
              </p>
            </div>
          </TabsContent>
        </Tabs>
      </section>
    </div>
  );
}
