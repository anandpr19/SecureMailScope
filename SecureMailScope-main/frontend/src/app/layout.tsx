import type { Metadata } from "next";
import Link from "next/link";

import "./globals.css";
import { Geist } from "next/font/google";
import { cn } from "@/lib/utils";

const geist = Geist({subsets:['latin'],variable:'--font-sans'});

export const metadata: Metadata = {
  title: "SecureMailScope - email cryptography forensics",
  description:
    "Passive PCAP analysis of SMTP, IMAP and POP3 cryptographic posture with evidence-backed findings.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={cn("font-sans", geist.variable)}>
      <body>
        <a className="skip-link" href="#main">
          Skip to main content
        </a>
        <header className="app-header">
          <div className="app-header-inner">
            <div className="brand-row">
              <span className="brand-icon" aria-hidden="true">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  <path d="m9 12 2 2 4-4" />
                </svg>
              </span>
              <div>
                <h1 className="app-title">
                  <Link href="/">SecureMailScope</Link>
                </h1>
                <p className="app-tagline">
                  Passive email-protocol cryptography forensics · local analysis only
                </p>
              </div>
            </div>
            <nav className="header-nav" aria-label="Primary">
              <span className="status-pill" title="All analysis runs locally on this machine">
                <span className="status-dot" aria-hidden="true" />
                Offline Engine
              </span>
              <Link className="nav-link" href="/">
                Captures
              </Link>
            </nav>
          </div>
        </header>
        <main id="main" className="container">
          {children}
        </main>
      </body>
    </html>
  );
}
