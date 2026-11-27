import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, api } from "./api";

function mockFetch(response: Partial<Response> & { json?: () => Promise<unknown> }) {
  const fetchMock = vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    json: async () => ({}),
    ...response,
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("builds query strings and drops empty values", async () => {
    const fetchMock = mockFetch({ json: async () => ({ items: [], total: 0, limit: 1, offset: 0 }) });
    await api.listSessions("cap1", {
      protocol: "smtp",
      server_ip: "",
      anomalous_only: false,
      min_severity: "high",
      limit: 50,
    });
    const url = String(fetchMock.mock.calls[0]?.[0]);
    expect(url).toContain("/api/v1/captures/cap1/sessions?");
    expect(url).toContain("protocol=smtp");
    expect(url).toContain("min_severity=high");
    expect(url).not.toContain("server_ip");
    expect(url).not.toContain("anomalous_only");
  });

  it("surfaces the backend error code and detail", async () => {
    mockFetch({
      ok: false,
      status: 422,
      json: async () => ({
        error: { code: "capture_unsupported", message: "Unrecognised magic", detail: "0xdeadbeef" },
      }),
    });
    await expect(api.getCapture("missing")).rejects.toMatchObject({
      code: "capture_unsupported",
      message: "Unrecognised magic",
      detail: "0xdeadbeef",
      status: 422,
    });
  });

  it("degrades gracefully when the error body is not JSON", async () => {
    mockFetch({
      ok: false,
      status: 500,
      json: async () => {
        throw new Error("not json");
      },
    });
    const error = await api
      .getCapture("x")
      .then(() => null)
      .catch((cause: unknown) => cause as ApiError);
    expect(error).not.toBeNull();
    expect(error).toBeInstanceOf(ApiError);
    expect(error!.code).toBe("http_error");
    expect(error!.status).toBe(500);
  });

  it("reports an unreachable backend as a network error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")));
    const error = await api
      .listCaptures()
      .then(() => null)
      .catch((cause: unknown) => cause as ApiError);
    expect(error).not.toBeNull();
    expect(error!.code).toBe("network_error");
    expect(error!.message).toContain("Could not reach");
  });

  it("posts a multipart body when uploading", async () => {
    const fetchMock = mockFetch({ status: 201, json: async () => ({}) });
    const file = new File([new Uint8Array([1, 2, 3])], "capture.pcap");
    await api.uploadCapture(file, "IR-1");
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(init.method).toBe("POST");
    expect(init.body).toBeInstanceOf(FormData);
    expect((init.body as FormData).get("case_reference")).toBe("IR-1");
  });

  it("builds report URLs per format", () => {
    expect(api.reportUrl("cap1", "pdf")).toBe("/api/v1/captures/cap1/report.pdf");
    expect(api.reportUrl("cap1", "json")).toContain("download=true");
  });
});
