import hashlib
import hmac
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import and_, desc, or_, select, update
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


_TRIAGE_LEASE_SECONDS = 120


async def _claim_for_triage(session: AsyncSession, incident_id: int) -> bool:
    # Atomic claim covers OPEN incidents and expired TRIAGED leases (e.g., hard worker crash).
    now = datetime.now(timezone.utc)
    lease_cutoff = now - timedelta(seconds=_TRIAGE_LEASE_SECONDS)
    res = await session.execute(
        update(Incident)
        .where(
            Incident.id == incident_id,
            or_(
                Incident.status == "OPEN",
                and_(
                    Incident.status == "TRIAGED",
                    or_(Incident.claimed_at.is_(None), Incident.claimed_at < lease_cutoff),
                ),
            ),
        )
        .values(status="TRIAGED", claimed_at=now, updated_at=now)
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    return (res.rowcount or 0) == 1


async def _run_claimed_triage(session: AsyncSession, incident: Incident, raw_log: str) -> None:
    incident_id = incident.id
    try:
        await triage_incident(session, incident, raw_log)
    except BaseException:
        # Roll back broken transaction before releasing TRIAGED -> OPEN (handles CancelledError too).
        await session.rollback()
        await session.execute(
            update(Incident)
            .where(Incident.id == incident_id, Incident.status == "TRIAGED")
            .values(status="OPEN", claimed_at=None, updated_at=datetime.now(timezone.utc))
        )
        await session.commit()
        raise


async def _atomic_bump_by_id(session: AsyncSession, incident_id: int) -> Incident | None:
    await session.execute(
        update(Incident)
        .where(Incident.id == incident_id)
        .values(occurrence_count=Incident.occurrence_count + 1, updated_at=datetime.now(timezone.utc))
    )
    await session.commit()
    return await session.scalar(select(Incident).where(Incident.id == incident_id))


async def _ingest_alert(session: AsyncSession, payload: AlertWebhookRequest) -> WebhookResponse:
    safe_service = redact_sensitive(payload.service.strip().lower()).text
    safe_title = redact_sensitive(payload.title.strip()).text
    explicit_fp = bool(payload.fingerprint and payload.fingerprint.strip())
    base_fp = _compute_fingerprint(payload)

    if explicit_fp:
        existing = await session.scalar(select(Incident).where(Incident.fingerprint == base_fp))
        fp = base_fp
        active_key: str | None = None
    else:
        existing = await session.scalar(select(Incident).where(Incident.active_key == base_fp))
        active_key = base_fp
        if existing is not None:
            fp = existing.fingerprint
        else:
            fp_taken = await session.scalar(select(Incident.id).where(Incident.fingerprint == base_fp))
            fp = f"{base_fp[:23]}-{uuid.uuid4().hex[:8]}" if fp_taken is not None else base_fp

    if existing:
        existing = await _atomic_bump_by_id(session, existing.id)
        if existing is None:
            raise HTTPException(status_code=500, detail="Incident disappeared during dedup update")
        if existing.status in {"OPEN", "TRIAGED"} and await _claim_for_triage(session, existing.id):
            await _run_claimed_triage(session, existing, payload.raw_log)
            return WebhookResponse(
                deduplicated=False,
                incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
            )
        return WebhookResponse(
            deduplicated=True,
            incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
        )

    incident = Incident(
        fingerprint=fp,
        active_key=active_key,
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
        if explicit_fp:
            existing = await session.scalar(select(Incident).where(Incident.fingerprint == fp))
        else:
            existing = await session.scalar(select(Incident).where(Incident.active_key == base_fp))
        if existing is None:
            raise
        existing = await _atomic_bump_by_id(session, existing.id)
        if existing is None:
            raise HTTPException(status_code=500, detail="Incident disappeared during dedup update")
        if existing.status in {"OPEN", "TRIAGED"} and await _claim_for_triage(session, existing.id):
            await _run_claimed_triage(session, existing, payload.raw_log)
            return WebhookResponse(
                deduplicated=False,
                incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
            )
        return WebhookResponse(
            deduplicated=True,
            incident=IncidentDetailOut.model_validate(await _load_incident_detail(session, existing.id)),
        )

    if await _claim_for_triage(session, incident.id):
        await _run_claimed_triage(session, incident, payload.raw_log)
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
    prev_status = "AWAITING_APPROVAL"
    new_status = "RESOLVED" if body.decision == "APPROVED" else "REJECTED"
    # Atomic state transition prevents concurrent double-approval race conditions.
    # Clearing active_key allows future auto-fingerprinted recurrences to open a new incident atomically.
    res = await session.execute(
        update(Incident)
        .where(Incident.id == incident_id, Incident.status == prev_status)
        .values(status=new_status, active_key=None, updated_at=datetime.now(timezone.utc))
    )
    if (res.rowcount or 0) != 1:
        await session.rollback()
        current_status = await session.scalar(select(Incident.status).where(Incident.id == incident_id))
        if current_status is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident in status {current_status} cannot accept a decision",
        )

    session.add(
        ApprovalAuditLog(
            incident_id=incident_id,
            reviewer=body.reviewer.strip(),
            decision=body.decision,
            note=body.note.strip(),
            previous_status=prev_status,
            new_status=new_status,
        )
    )
    await session.commit()
    return IncidentDetailOut.model_validate(await _load_incident_detail(session, incident_id))


@app.get("/runbooks", response_model=list[RunbookOut])
async def list_runbooks(session: AsyncSession = Depends(get_session)):
    rows = (await session.scalars(select(Runbook).order_by(Runbook.service, Runbook.slug))).all()
    return [RunbookOut.model_validate(r) for r in rows]
