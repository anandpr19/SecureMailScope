import type { Metadata } from "next";
import { Geist, Inter, JetBrains_Mono } from "next/font/google";

import { AppHeader } from "@/components/AppHeader";
import "@/components/arc/foundation.css";
import "./globals.css";

const geist = Geist({
  subsets: ["latin"],
  variable: "--font-geist",
  display: "swap",
});

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "SecureMailScope — Email Cryptography Forensics",
  description:
    "Passive PCAP analysis of SMTP, IMAP and POP3 cryptographic posture with evidence-backed findings.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      data-theme="dark"
      data-accent="blue"
      className={`${geist.variable} ${inter.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen antialiased">
        <a className="skip-link" href="#main">
          Skip to main content
        </a>
        <AppHeader />
        <main id="main" className="container">
          {children}
        </main>
      </body>
    </html>
  );
}
