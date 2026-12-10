"use client";

import {
  Activity,
  ArrowRight,
  CheckCircle2,
  EyeOff,
  FileCheck2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { motion, useReducedMotion } from "motion/react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { motionTokens } from "@/components/arc/lib/motion-tokens";

const TRACE_STEPS = [
  {
    step: "01",
    label: "TCP Reassembly",
    detail: "stream-04 · 10.0.4.12:51920 → 198.51.100.25:587",
    badge: "38 packets",
    tone: "var(--tone-sky)",
  },
  {
    step: "02",
    label: "Protocol & STARTTLS",
    detail: "220 mail.corp ESMTP → EHLO → STARTTLS → 220 Ready",
    badge: "upgraded",
    tone: "var(--tone-green)",
  },
  {
    step: "03",
    label: "TLS Handshake & X.509",
    detail: "TLS 1.3 · TLS_AES_256_GCM_SHA384 · cert: requires_keylog",
    badge: "epistemic",
    tone: "var(--tone-amber)",
  },
  {
    step: "04",
    label: "56-Rule Audit & ML",
    detail: "0 critical · 1 info · Isolation Forest: typical",
    badge: "Score 96 / 100",
    tone: "var(--tone-green)",
  },
];

const PROBLEM_CARDS = [
  {
    icon: Terminal,
    title: "Beyond port-based guessing",
    problem: "Traditional tools assume port 25 = SMTP and stop at raw packet hex.",
    solution:
      "SecureMailScope identifies SMTP, IMAP, and POP3 from payload behaviour—catching mail traffic on non-standard ports like 10025.",
  },
  {
    icon: ShieldAlert,
    title: "Auditable, not a black box",
    problem: "Opaque ML risk scores leave SOC teams unable to explain why a score dropped.",
    solution:
      "Every posture score is computed deterministically from 56 versioned YAML rules. Isolation Forest anomalies are shown separately as signals.",
  },
  {
    icon: EyeOff,
    title: "Epistemic honesty on TLS 1.3",
    problem: "Many scanners silently report 'no cert issues' when TLS 1.3 encrypts the cert.",
    solution:
      "Encrypted certificates are marked requires_keylog and certificate rules are explicitly skipped—skipped never means passed.",
  },
];

const GUARANTEES = [
  { icon: Lock, label: "Zero Outbound Sockets", sub: "100% offline PCAP analysis" },
  { icon: ShieldCheck, label: "Parse-Time Redaction", sub: "Credentials replaced with [REDACTED]" },
  { icon: FileCheck2, label: "3 Export Formats", sub: "Identical JSON, HTML & PDF reports" },
  { icon: Activity, label: "26 Synthetic Fixtures", sub: "Ready for instant demo & verification" },
];

export default function LandingPage() {
  const reduced = useReducedMotion();
  const [activeStep, setActiveStep] = useState(0);

  useEffect(() => {
    if (reduced) return;
    const timer = setInterval(() => {
      setActiveStep((prev) => (prev + 1) % TRACE_STEPS.length);
    }, 2400);
    return () => clearInterval(timer);
  }, [reduced]);

  return (
    <div className="space-y-16 py-6">
      {/* Hero */}
      <section className="grid gap-10 lg:grid-cols-12 lg:items-center">
        <motion.div
          className="space-y-6 lg:col-span-7"
          initial={reduced ? false : { opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={motionTokens.spring.smooth}
        >
          <span className="arc-pill">
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ background: "var(--tone-green)" }}
            />
            SIH 2026 · Passive Email Cryptography Forensics
          </span>

          <h1
            className="text-4xl font-semibold sm:text-5xl"
            style={{
              fontFamily: "var(--font-display)",
              letterSpacing: "var(--tracking-display)",
              lineHeight: 1.06,
            }}
          >
            Verify if your email traffic was actually encrypted—with cryptographic proof.
          </h1>

          <p
            className="max-w-2xl text-base leading-relaxed"
            style={{ color: "var(--text-secondary)" }}
          >
            Upload an offline{" "}
            <code
              className="rounded px-1.5 py-0.5 text-sm"
              style={{ background: "var(--surface-raised)", border: "1px solid var(--border)" }}
            >
              .pcap
            </code>{" "}
            or{" "}
            <code
              className="rounded px-1.5 py-0.5 text-sm"
              style={{ background: "var(--surface-raised)", border: "1px solid var(--border)" }}
            >
              .pcapng
            </code>{" "}
            capture of SMTP, IMAP, or POP3 traffic. SecureMailScope reconstructs TCP streams,
            replays STARTTLS state machines, audits TLS handshakes against 56 YAML rules, and flags
            anomalies with Isolation Forest ML.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Link href="/analyze" className="arc-btn-primary">
              Analyze a Capture
              <ArrowRight size={15} />
            </Link>
            <Link href="/how-it-works" className="arc-btn-secondary">
              See How It Works
            </Link>
            <Link
              href="/dashboard"
              className="px-3 py-2 text-sm font-medium no-underline transition hover:opacity-80"
              style={{ color: "var(--text-secondary)" }}
            >
              Activity Dashboard →
            </Link>
          </div>
        </motion.div>

        {/* Forensic Trace Card */}
        <motion.div
          className="lg:col-span-5"
          initial={reduced ? false : { opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ ...motionTokens.spring.smooth, delay: 0.06 }}
        >
          <div className="arc-card-raised overflow-hidden">
            <div
              className="flex items-center justify-between px-4 py-3"
              style={{ borderBottom: "1px solid var(--border-subtle)" }}
            >
              <div className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: "var(--border-strong)" }} />
              </div>
              <span className="mono text-xs" style={{ color: "var(--text-muted)" }}>
                forensic-pipeline · offline
              </span>
            </div>

            <div className="space-y-2 p-4">
              {TRACE_STEPS.map((item, idx) => {
                const isActive = idx === activeStep;
                return (
                  <button
                    key={item.step}
                    type="button"
                    onClick={() => setActiveStep(idx)}
                    className="w-full text-left transition"
                    style={{
                      padding: "0.75rem 0.85rem",
                      borderRadius: "var(--radius-control)",
                      background: isActive ? "var(--surface-muted)" : "var(--surface)",
                      borderColor: isActive ? "var(--border-strong)" : "var(--border-subtle)",
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="mono text-xs" style={{ color: "var(--text-muted)" }}>
                          {item.step}
                        </span>
                        <span className="text-sm font-semibold" style={{ color: "var(--foreground)" }}>
                          {item.label}
                        </span>
                      </div>
                      <span className="mono text-xs font-semibold" style={{ color: item.tone }}>
                        {item.badge}
                      </span>
                    </div>
                    <p className="mono mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
                      {item.detail}
                    </p>
                  </button>
                );
              })}
            </div>

            <div
              className="flex items-center justify-between px-4 py-2.5 text-xs"
              style={{
                borderTop: "1px solid var(--border-subtle)",
                color: "var(--text-muted)",
              }}
            >
              <span className="inline-flex items-center gap-1.5" style={{ color: "var(--tone-green)" }}>
                <CheckCircle2 size={14} />
                Credentials redacted at parse time
              </span>
              <span className="mono">0 external calls</span>
            </div>
          </div>
        </motion.div>
      </section>

      {/* Problem vs Solution Grid */}
      <section className="space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Why SecureMailScope
            </p>
            <h2 className="mt-1 text-2xl font-semibold">
              Built for forensic credibility, not guesswork
            </h2>
          </div>
          <Link
            href="/how-it-works"
            className="text-sm font-medium no-underline"
            style={{ color: "var(--text-secondary)" }}
          >
            Explore the 6-stage architecture →
          </Link>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {PROBLEM_CARDS.map((card, idx) => {
            const Icon = card.icon;
            return (
              <motion.div
                key={card.title}
                className="arc-card flex flex-col justify-between"
                initial={reduced ? false : { opacity: 0, y: 10 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true }}
                transition={{ ...motionTokens.spring.smooth, delay: idx * 0.05 }}
              >
                <div>
                  <div
                    className="mb-4 inline-flex h-9 w-9 items-center justify-center rounded-lg"
                    style={{
                      background: "var(--surface-raised)",
                      border: "1px solid var(--border)",
                      color: "var(--foreground)",
                    }}
                  >
                    <Icon size={17} />
                  </div>
                  <h3 className="text-base font-semibold">{card.title}</h3>
                  <p className="mt-2 text-xs font-medium" style={{ color: "var(--tone-rose)" }}>
                    Problem: {card.problem}
                  </p>
                  <p className="mt-2 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                    {card.solution}
                  </p>
                </div>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* Guarantees Strip */}
      <section className="arc-card grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {GUARANTEES.map((item) => {
          const Icon = item.icon;
          return (
            <div key={item.label} className="flex items-start gap-3">
              <Icon size={17} className="mt-0.5 shrink-0" style={{ color: "var(--text-secondary)" }} />
              <div>
                <div className="text-sm font-semibold">{item.label}</div>
                <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                  {item.sub}
                </div>
              </div>
            </div>
          );
        })}
      </section>
    </div>
  );
}
