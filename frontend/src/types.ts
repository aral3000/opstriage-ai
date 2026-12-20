export type Severity = "P1" | "P2" | "P3";
export type IncidentStatus = "OPEN" | "TRIAGED" | "AWAITING_APPROVAL" | "RESOLVED" | "REJECTED";
export type DecisionType = "APPROVED" | "REJECTED";

export interface HealthResponse {
  status: "ok" | "degraded";
  database: "up" | "down";
  llm_configured: boolean;
  langfuse_configured: boolean;
}

export interface SimulatorScenario {
  id: string;
  label: string;
  service: string;
  title: string;
  description: string;
}

export interface ToolCall {
  id: number;
  step_order: number;
  tool_name: string;
  status: string;
  latency_ms: number;
  input_summary: string;
  output_summary: string;
  created_at: string;
}

export interface AgentRun {
  id: number;
  trace_id: string;
  model_used: string;
  mode: string;
  fallback_reason: string | null;
  input_tokens: number;
  output_tokens: number;
  latency_ms: number;
  status: string;
  created_at: string;
  tool_calls: ToolCall[];
}

export interface ApprovalAudit {
  id: number;
  reviewer: string;
  decision: DecisionType;
  note: string;
  previous_status: string;
  new_status: string;
  created_at: string;
}

export interface IncidentSummary {
  id: number;
  fingerprint: string;
  source: string;
  service: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  prompt_injection_flagged: boolean;
  matched_runbook_slug: string | null;
  occurrence_count: number;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  redacted_log: string;
  redaction_counts: Record<string, number>;
  injection_matches: string[];
  summary: string;
  root_cause_hypothesis: string;
  suggested_commands: string[];
  blocked_commands: string[];
  post_mortem_draft: string;
  runs: AgentRun[];
  approvals: ApprovalAudit[];
}

export interface WebhookResponse {
  deduplicated: boolean;
  incident: IncidentDetail;
}

export interface Runbook {
  id: number;
  slug: string;
  title: string;
  service: string;
  keywords: string[];
  severity_hint: Severity;
  diagnostic_steps: string[];
  remediation_notes: string;
}
