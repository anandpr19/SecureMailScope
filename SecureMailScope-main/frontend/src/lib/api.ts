

import type {
  AnalysisJob,
  CaptureSummary,
  Finding,
  Metrics,
  Paginated,
  SessionDetail,
  SessionSummary,
  UploadResponse,
} from "./types";

export const API_BASE = "/api/v1";

export class ApiError extends Error {
  readonly code: string;
  readonly detail: string | null;
  readonly status: number;

  constructor(status: number, code: string, message: string, detail: string | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: "application/json", ...(init?.headers ?? {}) },
    });
  } catch (cause) {
    throw new ApiError(
      0,
      "network_error",
      "Could not reach the SecureMailScope API",
      cause instanceof Error ? cause.message : String(cause),
    );
  }

  if (!response.ok) {
    let code = "http_error";
    let message = `Request failed with status ${response.status}`;
    let detail: string | null = null;
    try {
      const body = await response.json();
      if (body?.error) {
        code = body.error.code ?? code;
        message = body.error.message ?? message;
        detail = body.error.detail ?? null;
      }
    } catch {
      if (response.status >= 500) {
        code = "backend_unreachable";
        message = "Backend API is unreachable on port 8000";
        detail = "Start the backend server with: .venv\\Scripts\\python scripts\\dev_backend.py";
      }
    }
    throw new ApiError(response.status, code, message, detail);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function query(params: Record<string, unknown>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) continue;
    if (Array.isArray(value)) {
      for (const item of value) search.append(key, String(item));
    } else {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export const api = {
  uploadCapture(file: File, caseReference?: string): Promise<UploadResponse> {
    const form = new FormData();
    form.append("file", file);
    if (caseReference) form.append("case_reference", caseReference);
    return request<UploadResponse>("/captures", { method: "POST", body: form });
  },

  listCaptures(params: { limit?: number; offset?: number } = {}) {
    return request<Paginated<CaptureSummary>>(`/captures${query(params)}`);
  },

  getCapture(id: string) {
    return request<CaptureSummary>(`/captures/${id}`);
  },

  deleteCapture(id: string) {
    return request<void>(`/captures/${id}`, { method: "DELETE" });
  },

  getJob(id: string) {
    return request<AnalysisJob>(`/jobs/${id}`);
  },

  getMetrics(captureId: string) {
    return request<Metrics>(`/captures/${captureId}/metrics`);
  },

  listSessions(captureId: string, params: Record<string, unknown> = {}) {
    return request<Paginated<SessionSummary>>(`/captures/${captureId}/sessions${query(params)}`);
  },

  getSession(sessionId: string) {
    return request<SessionDetail>(`/sessions/${sessionId}`);
  },

  listFindings(captureId: string, params: Record<string, unknown> = {}) {
    return request<Paginated<Finding>>(`/captures/${captureId}/findings${query(params)}`);
  },

  reportUrl(captureId: string, format: "json" | "html" | "pdf"): string {
    return `${API_BASE}/captures/${captureId}/report.${format}${
      format === "json" ? "?download=true" : ""
    }`;
  },
};
