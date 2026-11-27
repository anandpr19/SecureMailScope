import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";
import { makeMetrics, makeSession } from "@/test/factories";

import { SessionTable } from "./SessionTable";

afterEach(() => vi.restoreAllMocks());

function stubSessions(items = [makeSession()], total = items.length) {
  return vi
    .spyOn(api, "listSessions")
    .mockResolvedValue({ items, total, limit: 200, offset: 0 });
}

describe("SessionTable", () => {
  it("renders reconstructed sessions with their encryption state", async () => {
    stubSessions();
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    expect(await screen.findByText("STARTTLS upgraded")).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(
      within(table).getByText("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    ).toBeInTheDocument();
    expect(within(table).getByText("192.0.2.64:44001", { exact: false })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Detail" })).toHaveAttribute(
      "href",
      "/captures/cap1/sessions/s1",
    );
  });

  it("passes each filter through to the API", async () => {
    const spy = stubSessions();
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    await screen.findByText("STARTTLS upgraded");

    await userEvent.selectOptions(screen.getByLabelText("Protocol"), "imap");
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith("cap1", expect.objectContaining({ protocol: "imap" })),
    );

    await userEvent.selectOptions(screen.getByLabelText("TLS version"), "TLS1.3");
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith(
        "cap1",
        expect.objectContaining({ tls_version: "TLS1.3" }),
      ),
    );

    await userEvent.selectOptions(screen.getByLabelText("Min severity"), "critical");
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith(
        "cap1",
        expect.objectContaining({ min_severity: "critical" }),
      ),
    );

    await userEvent.click(screen.getByLabelText("Anomalous only"));
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith(
        "cap1",
        expect.objectContaining({ anomalous_only: true }),
      ),
    );

    await userEvent.type(screen.getByLabelText("Search"), "198.51");
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith("cap1", expect.objectContaining({ search: "198.51" })),
    );
  });

  it("clears every filter at once", async () => {
    const spy = stubSessions();
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    await screen.findByText("STARTTLS upgraded");

    const clear = screen.getByRole("button", { name: /clear filters/i });
    expect(clear).toBeDisabled();

    await userEvent.selectOptions(screen.getByLabelText("Protocol"), "smtp");
    await waitFor(() => expect(clear).toBeEnabled());
    await userEvent.click(clear);
    await waitFor(() =>
      expect(spy).toHaveBeenLastCalledWith("cap1", expect.objectContaining({ protocol: "" })),
    );
  });

  it("distinguishes an empty result from an empty capture", async () => {
    stubSessions([], 0);
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    expect(await screen.findByText("No sessions in this capture")).toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText("Protocol"), "pop3");
    expect(await screen.findByText("No sessions match these filters")).toBeInTheDocument();
  });

  it("surfaces a backend error with a retry affordance", async () => {
    vi.spyOn(api, "listSessions").mockRejectedValue(
      Object.assign(new Error("Database unavailable"), {
        name: "ApiError",
        code: "db_error",
        detail: null,
        status: 503,
      }),
    );
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByRole("button", { name: /try again/i })).toBeInTheDocument();
  });

  it("marks anomalous sessions distinctly from rule findings", async () => {
    stubSessions([makeSession({ anomaly_label: "anomalous", anomaly_score: 0.87 })]);
    render(<SessionTable captureId="cap1" metrics={makeMetrics()} />);
    expect(await screen.findByText(/outlier 0.87/)).toBeInTheDocument();
  });
});
