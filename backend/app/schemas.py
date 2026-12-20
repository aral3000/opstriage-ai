from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["P1", "P2", "P3"]
IncidentStatus = Literal["OPEN", "TRIAGED", "AWAITING_APPROVAL", "RESOLVED", "REJECTED"]
DecisionType = Literal["APPROVED", "REJECTED"]


class AlertWebhookRequest(BaseModel):
    service: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=3, max_length=200)
    raw_log: str = Field(min_length=5, max_length=20000)
    source: str = Field(default="webhook", max_length=64)
    fingerprint: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")


class DecisionRequest(BaseModel):
    reviewer: str = Field(min_length=2, max_length=80)
    decision: DecisionType
    note: str = Field(default="", max_length=1000)


class LlmTriageOutput(BaseModel):
    severity: Severity
    summary: str = Field(min_length=5, max_length=600)
    root_cause_hypothesis: str = Field(min_length=5, max_length=800)
    diagnostic_commands: list[str] = Field(default_factory=list, max_length=8)
    post_mortem_draft: str = Field(min_length=10, max_length=3000)


class ToolCallOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    step_order: int
    tool_name: str
    status: str
    latency_ms: int
    input_summary: str
    output_summary: str
    created_at: datetime


class AgentRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    trace_id: str
    model_used: str
    mode: str
    fallback_reason: str | None
    input_tokens: int
    output_tokens: int
    latency_ms: int
    status: str
    created_at: datetime
    tool_calls: list[ToolCallOut] = Field(default_factory=list)


class ApprovalAuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    reviewer: str
    decision: str
    note: str
    previous_status: str
    new_status: str
    created_at: datetime


class IncidentSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    fingerprint: str
    source: str
    service: str
    title: str
    severity: str
    status: str
    prompt_injection_flagged: bool
    matched_runbook_slug: str | None
    occurrence_count: int
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentSummaryOut):
    redacted_log: str
    redaction_counts: dict[str, int]
    injection_matches: list[str]
    summary: str
    root_cause_hypothesis: str
    suggested_commands: list[str]
    blocked_commands: list[str]
    post_mortem_draft: str
    runs: list[AgentRunOut] = Field(default_factory=list)
    approvals: list[ApprovalAuditOut] = Field(default_factory=list)


class WebhookResponse(BaseModel):
    deduplicated: bool
    incident: IncidentDetailOut


class RunbookOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    slug: str
    title: str
    service: str
    keywords: list[str]
    severity_hint: str
    diagnostic_steps: list[str]
    remediation_notes: str


class SimulatorScenarioOut(BaseModel):
    id: str
    label: str
    service: str
    title: str
    description: str


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["up", "down"]
    llm_configured: bool
    langfuse_configured: bool
