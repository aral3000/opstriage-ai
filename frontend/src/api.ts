import type {
  DecisionType,
  HealthResponse,
  IncidentDetail,
  IncidentSummary,
  Runbook,
  SimulatorScenario,
  WebhookResponse,
} from "./types";

const API_BASE = import.meta.env.VITE_API_URL || "/api";
const SECRET_STORAGE_KEY = "opstriage_api_secret";

export function setApiSecret(secret: string): void {
  if (secret.trim()) {
    sessionStorage.setItem(SECRET_STORAGE_KEY, secret.trim());
  } else {
    sessionStorage.removeItem(SECRET_STORAGE_KEY);
  }
}

export function getApiSecret(): string {
  return sessionStorage.getItem(SECRET_STORAGE_KEY) || "";
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const secret = getApiSecret();
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(secret ? { "X-Webhook-Secret": secret } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") detail = data.detail;
    } catch {
      // Keep HTTP status message when error body is not JSON.
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export function fetchHealth(): Promise<HealthResponse> {
  return request<HealthResponse>("/healthz");
}

export function fetchScenarios(): Promise<SimulatorScenario[]> {
  return request<SimulatorScenario[]>("/simulator/scenarios");
}

export function fetchIncidents(status?: string, severity?: string): Promise<IncidentSummary[]> {
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);
  const qs = params.toString();
  return request<IncidentSummary[]>(`/incidents${qs ? `?${qs}` : ""}`);
}

export function fetchIncidentDetail(id: number): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/incidents/${id}`);
}

export function triggerScenario(scenarioId: string, unique = false): Promise<WebhookResponse> {
  return request<WebhookResponse>(`/simulator/trigger/${encodeURIComponent(scenarioId)}?unique=${unique}`, {
    method: "POST",
  });
}

export function submitDecision(
  incidentId: number,
  reviewer: string,
  decision: DecisionType,
  note: string
): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/incidents/${incidentId}/decision`, {
    method: "POST",
    body: JSON.stringify({ reviewer, decision, note }),
  });
}

export function fetchRunbooks(): Promise<Runbook[]> {
  return request<Runbook[]>("/runbooks");
}
