import type { CapabilityDetail, CapabilitySummary, PhaseSummary, RunResult } from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  systemInfo: () => request<any>("/api/v1/system/info"),
  hostInfo: () => request<any>("/api/v1/system/host"),
  phases: () => request<PhaseSummary[]>("/api/v1/phases"),
  phaseAvailability: () => request<any[]>("/api/v1/system/phase-availability"),
  capabilities: (phase?: string) => request<CapabilitySummary[]>(`/api/v1/capabilities${phase ? `?phase=${encodeURIComponent(phase)}` : ""}`),
  capability: (id: string) => request<CapabilityDetail>(`/api/v1/capabilities/${encodeURIComponent(id)}`),
  operations: (id: string) => request<any[]>(`/api/v1/capabilities/${encodeURIComponent(id)}/operations`),
  plan: (body: any) => request<any>("/api/v1/runs/plan", { method: "POST", body: JSON.stringify(body) }),
  run: (body: any) => request<{ run_id: string; status: string }>("/api/v1/runs", { method: "POST", body: JSON.stringify(body) }),
  runs: () => request<any[]>("/api/v1/runs"),
  runDetail: (id: string) => request<RunResult>(`/api/v1/runs/${encodeURIComponent(id)}`),
  runOutput: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/output`),
  runRaw: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/raw`),
  runProcessed: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/processed`),
  saveRunProcessed: (id: string, text: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/processed`, { method: "PUT", body: JSON.stringify({ text }) }),
  capabilityRuns: (id: string) => request<any[]>(`/api/v1/capabilities/${encodeURIComponent(id)}/runs`),
  latestCapabilityRun: (id: string) => request<any>(`/api/v1/capabilities/${encodeURIComponent(id)}/runs/latest`),
  exportRun: (id: string, format: string) => `/api/v1/runs/${encodeURIComponent(id)}/export?format=${encodeURIComponent(format)}`,
  runProof: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/proof`),
  resumeRun: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/resume`, { method: "POST" }),
  stopRun: (id: string) => request<any>(`/api/v1/runs/${encodeURIComponent(id)}/stop`, { method: "POST" }),
  artifacts: () => request<any>("/api/v1/artifacts"),
  saveReport: (runId: string, scope = "all") => request<any>(`/api/v1/runs/${encodeURIComponent(runId)}/save-report`, { method: "POST", body: JSON.stringify({ scope }) }),
  reports: () => request<any[]>("/api/v1/reports"),
  reportContent: (id: string) => request<any>(`/api/v1/reports/${encodeURIComponent(id)}/content`),
  saveReportContent: (id: string, content: string) => request<any>(`/api/v1/reports/${encodeURIComponent(id)}/content`, { method: "PUT", body: JSON.stringify({ content }) }),
  deleteReport: (id: string) => request<any>(`/api/v1/reports/${encodeURIComponent(id)}`, { method: "DELETE" }),
  payloads: () => request<any>("/api/v1/payloads"),
  payloadDownloadUrl: (name: string) => `/api/v1/payloads/download?name=${encodeURIComponent(name)}`,
  deletePayload: (name: string) => request<any>("/api/v1/payloads/delete", { method: "POST", body: JSON.stringify({ name }) }),
  settings: () => request<any>("/api/v1/settings"),
  patchSettings: (body: any) => request<any>("/api/v1/settings", { method: "PATCH", body: JSON.stringify(body) }),
  providers: () => request<any[]>("/api/v1/providers"),
  getProviders: () => request<any[]>("/api/v1/providers"),
  probeProviders: () => request<any[]>("/api/v1/providers/probe", { method: "POST" }),
  installProvider: (name: string) => request<any>("/api/v1/providers/install", { method: "POST", body: JSON.stringify({ name }) }),
  credentials: () => request<any[]>("/api/v1/credentials"),
  upsertCredential: (body: {provider:string; key_name:string; value:string}) => request<any>("/api/v1/credentials", { method: "PUT", body: JSON.stringify(body) }),
};
