import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { makeAnomaly } from "@/test/factories";

import { AnomalyPanel } from "./AnomalyPanel";

describe("AnomalyPanel", () => {
  it("separates anomalies from confirmed findings in the copy", () => {
    render(<AnomalyPanel anomaly={makeAnomaly()} />);
    expect(screen.getByText(/not confirmed findings/i)).toBeInTheDocument();
    expect(screen.getByText(/deterministic rule engine/i)).toBeInTheDocument();
  });

  it("renders the completed state with reproducibility metadata", () => {
    render(<AnomalyPanel anomaly={makeAnomaly()} />);
    expect(screen.getByText("Anomaly analysis completed")).toBeInTheDocument();
    expect(screen.getByText("20260101")).toBeInTheDocument();
    expect(screen.getByText("IsolationForest")).toBeInTheDocument();
  });

  it("renders an explicit insufficient-data state", () => {
    render(
      <AnomalyPanel
        anomaly={makeAnomaly({
          status: "insufficient_data",
          detail: "1 analysable session(s); the model requires at least 12.",
          anomalous_count: 0,
        })}
      />,
    );
    expect(screen.getByText("Insufficient data for anomaly analysis")).toBeInTheDocument();
    expect(screen.getByText(/requires at least 12/)).toBeInTheDocument();
    expect(screen.queryByText("Random seed")).not.toBeInTheDocument();
  });

  it("renders nothing when the capture has no anomaly record", () => {
    const { container } = render(<AnomalyPanel anomaly={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});
