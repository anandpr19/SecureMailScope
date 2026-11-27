import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { makeFinding } from "@/test/factories";

import { FindingCard } from "./FindingCard";

describe("FindingCard", () => {
  it("shows severity, rule id and confidence up front", () => {
    render(<FindingCard finding={makeFinding()} />);
    expect(screen.getByText("RC4 cipher suite negotiated")).toBeInTheDocument();
    expect(screen.getByText("CIPHER-RC4")).toBeInTheDocument();
    expect(screen.getByText("high")).toBeInTheDocument();
    expect(screen.getByText(/confidence high/)).toBeInTheDocument();
    expect(screen.getByText(/packets 12-48/)).toBeInTheDocument();
  });

  it("keeps evidence collapsed until requested", async () => {
    render(<FindingCard finding={makeFinding()} />);
    expect(screen.queryByText("Evidence")).not.toBeInTheDocument();

    const toggle = screen.getByRole("button", { name: /show evidence/i });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggle);

    expect(screen.getByText("Evidence")).toBeInTheDocument();
    expect(screen.getByText("TLS_RSA_WITH_RC4_128_MD5")).toBeInTheDocument();
    expect(screen.getByText("Matched conditions")).toBeInTheDocument();
    expect(screen.getByText("RFC 7465")).toBeInTheDocument();
    expect(screen.getByText("Remove RC4 from the cipher list.")).toBeInTheDocument();
    expect(toggle).toHaveAttribute("aria-expanded", "true");
  });

  it("renders packet-derived text literally, never as markup", async () => {
    const finding = makeFinding({
      evidence: { "session.server_banner": '220 <script>alert(1)</script> ESMTP' },
    });
    const { container } = render(<FindingCard finding={finding} />);
    await userEvent.click(screen.getByRole("button", { name: /show evidence/i }));
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeInTheDocument();
  });

  it("links to the owning session when one is given", () => {
    render(<FindingCard finding={makeFinding()} sessionHref="/captures/cap1/sessions/s1" />);
    expect(screen.getByRole("link", { name: /view session/i })).toHaveAttribute(
      "href",
      "/captures/cap1/sessions/s1",
    );
  });

  it("omits empty evidence sections", async () => {
    render(<FindingCard finding={makeFinding({ evidence: {}, standards: [], remediation: null })} />);
    await userEvent.click(screen.getByRole("button", { name: /show evidence/i }));
    expect(screen.queryByText("Evidence")).not.toBeInTheDocument();
    expect(screen.queryByText("Standards")).not.toBeInTheDocument();
  });
});
