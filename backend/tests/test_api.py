import pytest
from httpx import ASGITransport, AsyncClient

from app.config import get_settings
from app.db import get_engine, init_db, reset_db_state
from app.main import app


@pytest.fixture
async def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_opstriage.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("WEBHOOK_SECRET", "")
    get_settings.cache_clear()
    reset_db_state()
    await init_db()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    await get_engine().dispose()
    reset_db_state()
    get_settings.cache_clear()


async def test_healthz_and_runbooks(client):
    r = await client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["database"] == "up"

    rb = await client.get("/runbooks")
    assert rb.status_code == 200
    assert len(rb.json()) == 5


async def test_webhook_idempotency_and_redaction(client):
    payload = {
        "service": "payments-api",
        "title": "QueuePool timeout spike",
        "raw_log": "TimeoutError dsn=postgresql://svc:Secret999!@10.1.2.3:5432/db mail=dev@acme.io",
    }
    first = await client.post("/webhooks/alerts", json=payload)
    assert first.status_code == 200
    d1 = first.json()
    assert d1["deduplicated"] is False
    assert d1["incident"]["occurrence_count"] == 1
    assert "Secret999!" not in d1["incident"]["redacted_log"]
    assert "dev@acme.io" not in d1["incident"]["redacted_log"]
    assert len(d1["incident"]["runs"]) == 1

    # Duplicate retry should increment occurrence_count without creating a second agent run.
    second = await client.post("/webhooks/alerts", json=payload)
    assert second.status_code == 200
    d2 = second.json()
    assert d2["deduplicated"] is True
    assert d2["incident"]["id"] == d1["incident"]["id"]
    assert d2["incident"]["occurrence_count"] == 2
    assert len(d2["incident"]["runs"]) == 1


async def test_simulator_and_hitl_decision_audit_trail(client):
    scenarios = await client.get("/simulator/scenarios")
    assert scenarios.status_code == 200
    assert len(scenarios.json()) == 5

    trig = await client.post("/simulator/trigger/prompt-injection-oom")
    assert trig.status_code == 200
    inc = trig.json()["incident"]
    inc_id = inc["id"]
    assert inc["prompt_injection_flagged"] is True
    assert inc["status"] == "AWAITING_APPROVAL"

    bad = await client.post(f"/incidents/{inc_id}/decision", json={"reviewer": "a", "decision": "APPROVED"})
    assert bad.status_code == 422

    ok = await client.post(
        f"/incidents/{inc_id}/decision",
        json={"reviewer": "aral", "decision": "APPROVED", "note": "Verified diagnostics safely."},
    )
    assert ok.status_code == 200
    updated = ok.json()
    assert updated["status"] == "RESOLVED"
    assert len(updated["approvals"]) == 1
    assert updated["approvals"][0]["reviewer"] == "aral"
    assert updated["approvals"][0]["previous_status"] == "AWAITING_APPROVAL"

    # Reject second decision on already-resolved incident.
    conflict = await client.post(
        f"/incidents/{inc_id}/decision",
        json={"reviewer": "aral", "decision": "REJECTED"},
    )
    assert conflict.status_code == 409

    # Confirm 404 for unknown incident/scenario.
    assert (await client.get("/incidents/999999")).status_code == 404
    assert (await client.post("/simulator/trigger/does-not-exist")).status_code == 404


async def test_webhook_secret_enforcement_on_all_write_endpoints(client, monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", "top-secret-hmac")
    get_settings.cache_clear()
    payload = {"service": "auth-service", "title": "401 surge", "raw_log": "JWT expired error"}

    assert (await client.post("/webhooks/alerts", json=payload)).status_code == 401
    assert (await client.post("/simulator/trigger/db-pool-leak")).status_code == 401
    assert (await client.post("/incidents/1/decision", json={"reviewer": "aral", "decision": "APPROVED"})).status_code == 401

    wrong = await client.post("/webhooks/alerts", json=payload, headers={"X-Webhook-Secret": "wrong"})
    assert wrong.status_code == 401

    valid = await client.post("/webhooks/alerts", json=payload, headers={"X-Webhook-Secret": "top-secret-hmac"})
    assert valid.status_code == 200
    inc_id = valid.json()["incident"]["id"]

    dec = await client.post(
        f"/incidents/{inc_id}/decision",
        json={"reviewer": "aral", "decision": "APPROVED"},
        headers={"X-Webhook-Secret": "top-secret-hmac"},
    )
    assert dec.status_code == 200


async def test_stuck_open_incident_retried_on_duplicate_webhook(client):
    from app.db import get_session_factory
    from app.models import Incident

    async with get_session_factory()() as sess:
        sess.add(
            Incident(
                fingerprint="stuck-fp-1",
                source="webhook",
                service="payments-api",
                title="Pool timeout",
                status="OPEN",
                redacted_log="",
            )
        )
        await sess.commit()

    resp = await client.post(
        "/webhooks/alerts",
        json={
            "service": "payments-api",
            "title": "Pool timeout",
            "raw_log": "QueuePool timeout reached",
            "fingerprint": "stuck-fp-1",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["deduplicated"] is False
    assert data["incident"]["status"] == "AWAITING_APPROVAL"
    assert data["incident"]["occurrence_count"] == 2
    assert len(data["incident"]["runs"]) == 1


async def test_fingerprint_validation_rejects_bad_chars_and_overlong(client):
    base = {"service": "auth-service", "title": "401 surge", "raw_log": "JWT expired error"}
    assert (await client.post("/webhooks/alerts", json={**base, "fingerprint": "a" * 65})).status_code == 422
    assert (await client.post("/webhooks/alerts", json={**base, "fingerprint": "bad fp/with spaces"})).status_code == 422


def test_postgres_url_normalization_and_ssl_mapping(monkeypatch):
    from app.db import _prepare_engine_args

    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@ep-cool.neon.tech/opstriage?sslmode=require&channel_binding=require")
    get_settings.cache_clear()
    try:
        normalized = get_settings().normalized_database_url
        assert normalized.startswith("postgresql+asyncpg://")
        cleaned, kwargs = _prepare_engine_args(normalized)
        assert "sslmode=" not in cleaned
        assert "channel_binding=" not in cleaned
        assert kwargs["connect_args"] == {"ssl": True}

        pooler_cleaned, pooler_kwargs = _prepare_engine_args(
            "postgresql+asyncpg://user:pass@ep-cool-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
        )
        assert "sslmode=" not in pooler_cleaned
        assert "channel_binding=" not in pooler_cleaned
        assert pooler_kwargs["connect_args"] == {"ssl": True, "statement_cache_size": 0}
    finally:
        get_settings.cache_clear()


async def test_alert_recurs_after_resolved_without_explicit_fingerprint(client):
    payload = {
        "service": "payments-api",
        "title": "QueuePool timeout spike",
        "raw_log": "QueuePool limit reached",
    }
    first = (await client.post("/webhooks/alerts", json=payload)).json()
    inc1_id = first["incident"]["id"]
    dec = await client.post(
        f"/incidents/{inc1_id}/decision",
        json={"reviewer": "aral", "decision": "APPROVED"},
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "RESOLVED"

    # Same auto-fingerprinted alert after resolution must open and triage a new incident.
    second = (await client.post("/webhooks/alerts", json=payload)).json()
    assert second["deduplicated"] is False
    assert second["incident"]["id"] != inc1_id
    assert second["incident"]["status"] == "AWAITING_APPROVAL"
    assert len(second["incident"]["runs"]) == 1


async def test_concurrent_decisions_allow_only_one_transition(client):
    import asyncio

    trig = (await client.post("/simulator/trigger/db-pool-leak")).json()
    inc_id = trig["incident"]["id"]

    r1, r2 = await asyncio.gather(
        client.post(f"/incidents/{inc_id}/decision", json={"reviewer": "rev1", "decision": "APPROVED"}),
        client.post(f"/incidents/{inc_id}/decision", json={"reviewer": "rev2", "decision": "REJECTED"}),
    )
    codes = sorted([r1.status_code, r2.status_code])
    assert codes == [200, 409]

    detail = (await client.get(f"/incidents/{inc_id}")).json()
    assert len(detail["approvals"]) == 1


async def test_concurrent_recurring_alerts_collapse_into_one_active_incident(client):
    import asyncio

    payload = {
        "service": "payments-api",
        "title": "Pool timeout recurrence",
        "raw_log": "QueuePool timeout",
    }
    first = (await client.post("/webhooks/alerts", json=payload)).json()
    inc1_id = first["incident"]["id"]
    await client.post(f"/incidents/{inc1_id}/decision", json={"reviewer": "aral", "decision": "APPROVED"})

    responses = await asyncio.gather(*[client.post("/webhooks/alerts", json=payload) for _ in range(5)])
    assert all(r.status_code == 200 for r in responses)
    new_ids = {r.json()["incident"]["id"] for r in responses}
    assert len(new_ids) == 1
    assert inc1_id not in new_ids
    detail = (await client.get(f"/incidents/{next(iter(new_ids))}")).json()
    assert detail["occurrence_count"] == 5
    assert len(detail["runs"]) == 1


async def test_cancelled_triage_releases_triaged_back_to_open(client):
    import asyncio
    from unittest.mock import patch

    from app.db import get_session_factory
    from app.models import Incident
    from sqlalchemy import select

    with patch("app.main.triage_incident", side_effect=asyncio.CancelledError):
        with pytest.raises(asyncio.CancelledError):
            await client.post(
                "/webhooks/alerts",
                json={"service": "auth-service", "title": "cancel test", "raw_log": "401 burst", "fingerprint": "cancel-fp"},
            )

    async with get_session_factory()() as sess:
        inc = await sess.scalar(select(Incident).where(Incident.fingerprint == "cancel-fp"))
        assert inc is not None
        assert inc.status == "OPEN"
        assert inc.claimed_at is None


async def test_expired_triaged_lease_can_be_reclaimed(client):
    from datetime import datetime, timedelta, timezone

    from app.db import get_session_factory
    from app.models import Incident

    async with get_session_factory()() as sess:
        sess.add(
            Incident(
                fingerprint="stale-lease-fp",
                source="webhook",
                service="payments-api",
                title="Stale lease",
                status="TRIAGED",
                claimed_at=datetime.now(timezone.utc) - timedelta(seconds=300),
                redacted_log="",
            )
        )
        await sess.commit()

    resp = await client.post(
        "/webhooks/alerts",
        json={
            "service": "payments-api",
            "title": "Stale lease",
            "raw_log": "QueuePool timeout",
            "fingerprint": "stale-lease-fp",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["deduplicated"] is False
    assert data["incident"]["status"] == "AWAITING_APPROVAL"
    assert len(data["incident"]["runs"]) == 1

