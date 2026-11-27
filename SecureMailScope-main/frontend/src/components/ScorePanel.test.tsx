import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { makeScoring } from "@/test/factories";

import { ScorePanel } from "./ScorePanel";

describe("ScorePanel", () => {
  it("shows the score with its band and model version", () => {
    render(<ScorePanel scoring={makeScoring()} />);
    expect(screen.getByText("42.5")).toBeInTheDocument();
    expect(screen.getByText("High risk")).toBeInTheDocument();
    expect(screen.getByText("model v1.1.0")).toBeInTheDocument();
  });

  it("exposes every contributing rule and its multipliers", () => {
    render(<ScorePanel scoring={makeScoring()} />);
    expect(screen.getByText("AUTH-CLEARTEXT-CREDENTIALS")).toBeInTheDocument();
    expect(screen.getByText("42.00")).toBeInTheDocument();
    expect(screen.getByText("×1 ×1 ×1.4")).toBeInTheDocument();
  });

  it("states that the anomaly detector does not affect the score", () => {
    render(<ScorePanel scoring={makeScoring()} />);
    expect(screen.getByText(/anomaly detector never contributes/i)).toBeInTheDocument();
  });

  it("handles a capture with no findings", () => {
    render(<ScorePanel scoring={makeScoring({ score: 100, contributions: [], total_penalty: 0 })} />);
    expect(screen.getByText("No rules fired against this capture.")).toBeInTheDocument();
  });

  it("degrades when scoring detail is missing", () => {
    render(<ScorePanel scoring={null} />);
    expect(screen.getByText(/not available/i)).toBeInTheDocument();
  });
});
