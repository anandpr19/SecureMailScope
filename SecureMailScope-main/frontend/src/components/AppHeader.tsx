"use client";

import { ShieldCheck } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";

import { SiteHeader, type SiteHeaderItem } from "@/components/arc/blocks/site-header/site-header";

const NAV_ITEMS: SiteHeaderItem[] = [
  { value: "home", label: "Home", href: "/" },
  { value: "analyze", label: "Analyze", href: "/analyze" },
  { value: "how-it-works", label: "How It Works", href: "/how-it-works" },
  { value: "dashboard", label: "Dashboard", href: "/dashboard" },
];

function currentForPath(pathname: string): string {
  if (pathname === "/") return "home";
  if (pathname.startsWith("/analyze")) return "analyze";
  if (pathname.startsWith("/how-it-works")) return "how-it-works";
  if (pathname.startsWith("/dashboard") || pathname.startsWith("/captures")) return "dashboard";
  return "home";
}

export function AppHeader() {
  const pathname = usePathname();
  const router = useRouter();
  const current = currentForPath(pathname);

  return (
    <SiteHeader
      variant="centered"
      brand={{
        name: "SecureMailScope",
        href: "/",
        mark: <ShieldCheck size={20} strokeWidth={2} aria-hidden="true" />,
      }}
      items={NAV_ITEMS}
      current={current}
      secondaryAction={null}
      primaryAction={{
        label: "Analyze PCAP",
        href: "/analyze",
      }}
      onNavigate={(destination) => {
        if (destination.href) {
          router.push(destination.href);
        }
      }}
    />
  );
}
