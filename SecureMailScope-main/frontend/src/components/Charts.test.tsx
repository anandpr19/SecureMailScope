import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { DistributionChart, SeverityChart } from "./Charts";

describe("charts", () => {
  it("labels the severity chart for assistive technology", () => {
    render(
      <SeverityChart
        data={[
          { key: "critical", count: 3 },
          { key: "high", count: 5 },
        ]}
      />,
    );
    expect(screen.getByRole("img", { name: "Findings by severity" })).toBeInTheDocument();
  });

  it("exposes the same numbers as a text table", () => {
    render(
      <SeverityChart
        data={[
          { key: "critical", count: 3 },
          { key: "high", count: 5 },
        ]}
      />,
    );
    const table = screen.getByRole("table", { name: "Findings by severity" });
    expect(table).toHaveTextContent("critical");
    expect(table).toHaveTextContent("3");
  });

  it("states plainly when there is nothing to chart", () => {
    render(<SeverityChart data={[]} />);
    expect(screen.getByText("No findings to chart.")).toBeInTheDocument();
    render(<DistributionChart title="TLS versions" data={[{ key: "x", count: 0 }]} />);
    expect(screen.getByText(/nothing observed for tls versions/i)).toBeInTheDocument();
  });

  it("renders a pie variant with a label", () => {
    render(
      <DistributionChart
        title="Sessions by protocol"
        variant="pie"
        data={[
          { key: "smtp", count: 4 },
          { key: "imap", count: 2 },
        ]}
      />,
    );
    expect(screen.getByRole("img", { name: "Sessions by protocol" })).toBeInTheDocument();
  });
});
