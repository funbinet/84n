import type { CapabilityDetail, CapabilitySummary, PhaseSummary, RunResult } from "./types";

const TOKEN_KEY = "84n.access_token";

export function getToken(): string {
  try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}
export function setToken(token: string) {
  try { if (token) localStorage.setItem(TOKEN_KEY, token); else localStorage.removeItem(TOKEN_KEY); } catch {}
}
export function clearToken() { setToken(""); }
export function wsUrl(path: string): string {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const sep = path.includes("?") ? "&" : "?";
  const t = getToken();
  return `${proto}://${location.host}${path}${t ? `${sep}token=${encodeURIComponent(t)}` : ""}`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = { "Content-Type": "application/json", ...((init?.headers as Record<string, string>) || {}) };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(path, { ...init, headers });
  if (res.status === 401 && !path.includes("/auth/login") && !path.includes("/auth/refresh")) {
    window.dispatchEvent(new Event("84n:unauthorized"));
  }
  if (!res.ok) {
    const text = await res.text();
    let msg = text || `HTTP ${res.status}`;
    try { const j = JSON.parse(text); if (j?.error?.message) msg = j.error.message; } catch {}
    throw new Error(msg);
  }
  const ct = res.headers.get("content-type") || "";
  if (res.status === 204 || !ct.includes("application/json")) {
    const text = await res.text();
    return (text as unknown) as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  hasToken: () => !!getToken(),
  login: async (email: string, password: string) => {
    const r = await request<any>("/api/v2/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
    setToken(r.access_token);
    try { localStorage.setItem("84n.refresh_token", r.refresh_token || ""); } catch {}
    return r.user;
  },
  logout: async () => {
    let refresh_token = "";
    try { refresh_token = localStorage.getItem("84n.refresh_token") || ""; } catch {}
    try { await request<any>("/api/v2/auth/logout", { method: "POST", body: JSON.stringify({ refresh_token }) }); } catch {}
    clearToken();
    try { localStorage.removeItem("84n.refresh_token"); } catch {}
  },
  me: () => request<any>("/api/v2/me"),
  tenants: () => request<any[]>("/api/v2/tenants"),
  createTenant: (body: any) => request<any>("/api/v2/tenants", { method: "POST", body: JSON.stringify(body) }),
  users: () => request<any[]>("/api/v2/users"),
  createUser: (body: any) => request<any>("/api/v2/users", { method: "POST", body: JSON.stringify(body) }),
  targets: () => request<any[]>("/api/v2/targets"),
  createTarget: (body: any) => request<any>("/api/v2/targets", { method: "POST", body: JSON.stringify(body) }),
  targetGraph: (id: string) => request<any>(`/api/v2/targets/${encodeURIComponent(id)}/graph`),
  addGraphNode: (id: string, body: any) => request<any>(`/api/v2/targets/${encodeURIComponent(id)}/graph/nodes`, { method: "POST", body: JSON.stringify(body) }),
  targetDossier: (id: string) => request<any>(`/api/v2/targets/${encodeURIComponent(id)}/dossier`),
  audit: (limit = 100) => request<any[]>(`/api/v2/audit?limit=${limit}`),
  verifyAudit: () => request<any>("/api/v2/audit/verify"),
  egressProfiles: () => request<any[]>("/api/v2/egress-profiles"),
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
  exportRun: (id: string, format: string) => `/api/v1/runs/${encodeURIComponent(id)}/export?format=${encodeURIComponent(format)}&token=${encodeURIComponent(getToken())}`,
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
  payloadDownloadUrl: (name: string) => `/api/v1/payloads/download?name=${encodeURIComponent(name)}&token=${encodeURIComponent(getToken())}`,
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
