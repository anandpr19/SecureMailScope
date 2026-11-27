import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { EmptyState, ErrorState, LoadingState, StateBanner } from "./StateBanner";

describe("state banners", () => {
  it("announces loading politely", () => {
    render(<LoadingState label="Loading sessions" />);
    const status = screen.getByRole("status");
    expect(status).toHaveAttribute("aria-live", "polite");
    expect(status).toHaveTextContent("Loading sessions");
  });

  it("announces errors assertively and offers a retry", async () => {
    const retry = vi.fn();
    render(
      <ErrorState
        error={{ message: "Could not load", code: "network_error", detail: "ECONNREFUSED" }}
        onRetry={retry}
      />,
    );
    const alert = screen.getByRole("alert");
    expect(alert).toHaveAttribute("aria-live", "assertive");
    expect(screen.getByText("ECONNREFUSED")).toBeInTheDocument();
    expect(screen.getByText("code: network_error")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(retry).toHaveBeenCalledOnce();
  });

  it("renders an empty state with a hint", () => {
    render(<EmptyState title="Nothing here" hint="Upload a capture to begin." />);
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    expect(screen.getByText("Upload a capture to begin.")).toBeInTheDocument();
  });

  it("supports an informational tone", () => {
    render(<StateBanner tone="info" title="Heads up">content</StateBanner>);
    expect(screen.getByRole("status")).toHaveTextContent("Heads up");
  });
});
