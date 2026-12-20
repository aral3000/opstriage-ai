import hashlib
import hmac
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import desc, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.agent import triage_incident
from app.config import get_settings
from app.db import check_db_health, get_session, init_db
from app.guardrails import redact_sensitive
from app.models import AgentRun, ApprovalAuditLog, Incident, Runbook
from app.schemas import (
    AlertWebhookRequest,
    DecisionRequest,
    HealthResponse,
    IncidentDetailOut,
    IncidentSummaryOut,
    RunbookOut,
    SimulatorScenarioOut,
    WebhookResponse,
)
from app.seed import SIMULATOR_SCENARIOS
from app.tracing import configure_logging


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    await init_db()
    yield


app = FastAPI(title="OpsTriage AI", version="0.1.0", lifespan=lifespan)

settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _require_write_secret(x_webhook_secret: str | None = Header(default=None)) -> None:
    # ponytail: shared header secret covers single-operator deployments; switch to OAuth/IAM for team RBAC.
    cfg = get_settings()
    if cfg.webhook_secret:
        if not x_webhook_secret or not hmac.compare_digest(x_webhook_secret, cfg.webhook_secret):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing webhook secret")


def _compute_fingerprint(payload: AlertWebhookRequest) -> str:
    if payload.fingerprint:
        return payload.fingerprint.strip()
    raw = f"{payload.service.strip().lower()}|{payload.title.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


async def _load_incident_detail(session: AsyncSession, incident_id: int) -> Incident:
    stmt = (
        select(Incident)
        .where(Incident.id == incident_id)
        .options(
            selectinload(Incident.runs).selectinload(AgentRun.tool_calls),
            selectinload(Incident.approvals),
        )
    )
    incident = await session.scalar(stmt)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


async def _atomic_bump_occurrence(session: AsyncSession, fingerprint: str) -> Incident | None:
    # Atomic SQL increment avoids lost updates under concurrent webhook retries.
    await session.execute(
        update(Incident)
        .where(Incident.fingerprint == fingerprint)
        .values(occurrence_count=Incident.occurrence_count + 1, updated_at=datetime.now(timezone.utc))
    )
    await session.commit()
    return await session.scalar(select(Incident).where(Incident.fingerprint == fingerprint))


async def _ingest_alert(session: AsyncSession, payload: AlertWebhookRequest) -> WebhookResponse:
    fp = _compute_fingerprint(payload)
    existing = await session.scalar(select(Incident).where(Incident.fingerprint == fp))
    if existing:
        existing = await _atomic_bump_occurrence(session, fp)
        if existing is None:
            raise HTTPException(status_code=500, detail="Incident disappeared during dedup update")
        # Retry triage if a prior run failed before leaving OPEN status.
        if existing.status == "OPEN":
            await triage_incident(session, existing, payload.raw_log)
            return WebhookResponse(
                deduplicated=False,
                incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
            )
        return WebhookResponse(
            deduplicated=True,
            incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
        )

    safe_service = redact_sensitive(payload.service.strip().lower()).text
    safe_title = redact_sensitive(payload.title.strip()).text
    incident = Incident(
        fingerprint=fp,
        source=payload.source,
        service=safe_service,
        title=safe_title,
        status="OPEN",
        redacted_log="",
    )
    session.add(incident)
    try:
        await session.commit()
        await session.refresh(incident)
    except IntegrityError:
        await session.rollback()
        existing = await _atomic_bump_occurrence(session, fp)
        if existing is None:
            raise
        if existing.status == "OPEN":
            await triage_incident(session, existing, payload.raw_log)
            return WebhookResponse(
                deduplicated=False,
                incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
            )
        return WebhookResponse(
            deduplicated=True,
            incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
        )

    await triage_incident(session, incident, payload.raw_log)
    return WebhookResponse(
        deduplicated=False,
        incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, incident.id)),
    )


@app.get("/healthz", response_model=HealthResponse)
async def healthz():
    db_ok = await check_db_health()
    cfg = get_settings()
    body = HealthResponse(
        status="ok" if db_ok else "degraded",
        database="up" if db_ok else "down",
        llm_configured=bool(cfg.gemini_api_key),
        langfuse_configured=bool(cfg.langfuse_public_key and cfg.langfuse_secret_key),
    )
    return JSONResponse(status_code=200 if db_ok else 503, content=body.model_dump())


@app.post("/webhooks/alerts", response_model=WebhookResponse, dependencies=[Depends(_require_write_secret)])
async def receive_alert(
    payload: AlertWebhookRequest,
    session: AsyncSession = Depends(get_session),
):
    return await _ingest_alert(session, payload)


@app.get("/simulator/scenarios", response_model=list[SimulatorScenarioOut])
async def list_scenarios():
    return [
        SimulatorScenarioOut(
            id=s["id"],
            label=s["label"],
            service=s["service"],
            title=s["title"],
            description=s["description"],
        )
        for s in SIMULATOR_SCENARIOS
    ]


@app.post("/simulator/trigger/{scenario_id}", response_model=WebhookResponse, dependencies=[Depends(_require_write_secret)])
async def trigger_scenario(
    scenario_id: str,
    unique: bool = Query(default=False, description="Generate a unique fingerprint for repeated simulation"),
    session: AsyncSession = Depends(get_session),
):
    scenario = next((s for s in SIMULATOR_SCENARIOS if s["id"] == scenario_id), None)
    if scenario is None:
        raise HTTPException(status_code=404, detail="Unknown scenario")
    fp = f"sim-{scenario_id}-{uuid.uuid4().hex[:8]}" if unique else f"sim-{scenario_id}"
    payload = AlertWebhookRequest(
        service=scenario["service"],
        title=scenario["title"],
        raw_log=scenario["raw_log"],
        source="simulator",
        fingerprint=fp,
    )
    return await _ingest_alert(session, payload)


@app.get("/incidents", response_model=list[IncidentSummaryOut])
async def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
):
    stmt = select(Incident).order_by(desc(Incident.updated_at), desc(Incident.id))
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter.upper())
    if severity:
        stmt = stmt.where(Incident.severity == severity.upper())
    rows = (await session.scalars(stmt)).all()
    return [IncidentSummaryOut.model_validate(r) for r in rows]


@app.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
async def get_incident(incident_id: int, session: AsyncSession = Depends(get_session)):
    return IncidentDetailOut.model_validate(await _load_incident_detail(session, incident_id))


@app.post("/incidents/{incident_id}/decision", response_model=IncidentDetailOut, dependencies=[Depends(_require_write_secret)])
async def submit_decision(
    incident_id: int,
    body: DecisionRequest,
    session: AsyncSession = Depends(get_session),
):
    incident = await session.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if incident.status != "AWAITING_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident in status {incident.status} cannot accept a decision",
        )

    prev_status = incident.status
    new_status = "RESOLVED" if body.decision == "APPROVED" else "REJECTED"
    incident.status = new_status
    session.add(
        ApprovalAuditLog(
            incident_id=incident.id,
            reviewer=body.reviewer.strip(),
            decision=body.decision,
            note=body.note.strip(),
            previous_status=prev_status,
            new_status=new_status,
        )
    )
    await session.commit()
    return IncidentDetailOut.model_validate(await _load_incident_detail(session, incident.id))


@app.get("/runbooks", response_model=list[RunbookOut])
async def list_runbooks(session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(Runbook).order_by(Runbook.service, Runbook.slug))).all()
    return [RunbookOut.model_validate(r) for r in rows]
