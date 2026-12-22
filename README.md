# OpsTriage AI

LLM-assisted incident triage and runbook workflow built with **FastAPI**, **React + TypeScript**, **PostgreSQL**, **Docker**, and **automated testing (`pytest` + `Vitest`)**, deployed on **Vercel + Neon PostgreSQL** (with an optional, not-yet-activated **GCP Cloud Run** CI/CD blueprint).

## Live Demo

- **Frontend Console:** https://opstriage-ai-three.vercel.app
- **Backend API:** https://opstriage-ai-api.vercel.app ([`/healthz`](https://opstriage-ai-api.vercel.app/healthz), [`/runbooks`](https://opstriage-ai-api.vercel.app/runbooks), [`/incidents`](https://opstriage-ai-api.vercel.app/incidents))
- **Runtime:** Vercel Hobby (zero-config FastAPI Fluid Compute + Vite) + **Neon PostgreSQL** + **`gemini-flash-lite-latest`** (~3.2s live end-to-end triage)
- **GCP Cloud Run status:** not deployed yet (requires an active GCP billing account / card). The `Dockerfile`s and `.github/workflows/ci-deploy.yml` (WIF, Artifact Registry, Secret Manager, Cloud Run) are ready in the repo for future cutover.
- **Write auth:** mutating endpoints (`/webhooks/alerts`, `/simulator/trigger/{id}`, `/incidents/{id}/decision`) require `X-Webhook-Secret`.

> Note: The frontend UI is a utilitarian operational *draft without direction* (no separate `DESIGN.md` was provided), using dials `ENERGY 1 / RHYTHM 1 / MOTION 1`.

## Architecture

```text
Webhook / Alert Simulator
        |
        v
React + TypeScript Console  --(/api)-->  FastAPI Agent Service
                                           |-- Input Guardrails (secret/JWT/PII redaction + prompt-injection detection)
                                           |-- Runbook & Prior Incident Lookup (PostgreSQL)
                                           |-- Gemini API Triage (timeout + rule-based fallback on 429/invalid JSON)
                                           |-- Output Guardrails (read-only command allowlist + shell-chaining block)
                                           |-- Observability (structlog JSON + agent_runs/tool_calls + optional Langfuse)
                                           |-- Human-in-the-Loop Approval & Audit Trail (PostgreSQL)
```

## Database Schema (PostgreSQL)

- `runbooks`: seeded SRE runbooks with keywords, severity hints, and diagnostic steps.
- `incidents`: persisted alerts with **`UNIQUE(fingerprint)`** for webhook retry idempotency, redacted logs, redaction counts, prompt-injection flags, and triage outputs.
- `agent_runs`: per-run `trace_id`, model, mode (`llm` or `fallback`), `input_tokens`, `output_tokens`, and `latency_ms`.
- `tool_calls`: step-by-step tool spans linked to each `agent_run`.
- `approval_audit_logs`: immutable HITL reviewer decision transitions (`AWAITING_APPROVAL -> RESOLVED | REJECTED`).

Neon/Supabase `postgres://` and `postgresql://` URLs are normalized to `postgresql+asyncpg://`. `sslmode=require` maps to `connect_args={"ssl": True}`, `channel_binding` is stripped for `asyncpg` compatibility, and Neon `-pooler` (PgBouncer transaction mode) hosts automatically disable prepared-statement caching (`statement_cache_size=0`).

## Local Development

### Option 1: Docker Compose (with PostgreSQL 16)

```bash
docker compose up --build
```

- Frontend: `http://localhost:8080`
- Backend API: `http://localhost:8000`
- Health check: `http://localhost:8000/healthz`

### Option 2: Direct Dev (No Docker Required)

Backend (defaults to local SQLite file if `DATABASE_URL` is unset; set `DATABASE_URL` for PostgreSQL):

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` to `http://127.0.0.1:8000`.

## Testing

```bash
# Backend unit + integration tests (20/20 passing)
cd backend && pytest -v

# Frontend component tests (4/4 passing) + typecheck + production build
cd frontend && npm test && npm run build
```

## Security & Guardrails Notes

- **Guardrail hardening (2026-12-22):** fixed known bypasses found in AI-assisted review (`guardrails.py`, `main.py`, `db.py`); filters are best-effort defense-in-depth, not complete sandboxes.
- **Webhook & write authentication:** set `WEBHOOK_SECRET` to enforce `X-Webhook-Secret` header validation (`hmac.compare_digest`) across all mutating endpoints (`/webhooks/alerts`, `/simulator/trigger/{id}`, `/incidents/{id}/decision`). The UI prompts for the secret in `sessionStorage` when a write call returns `401`. Note: read endpoints (`GET /incidents`) remain unauthenticated for the public demo console.
- **Untrusted inputs (best-effort):** `service`, `title`, `prior_incidents`, and `raw_log` are redacted with regex patterns (DB/Redis/AMQP URIs, Basic/Bearer/Slack/cloud keys, CLI `--password`, Cookie headers, prefixed env vars, quoted JSON keys), scanned with EN/ID prompt-injection heuristics, and wrapped inside `<untrusted_log>...</untrusted_log>` with closing-tag escaping.
- **No automated execution:** suggested commands are tokenized with `shlex.split` and validated against per-subcommand resource and flag allowlists (`kubectl` allows only workload/node/event resources and read flags; `docker stats` requires `--no-stream`; `docker inspect` is disallowed; `systemctl status` rejects remote host flags; `journalctl` allows read flags incl. `-n50`; `psql` allows fixed read-only catalog query templates with no `query` column).
- **Concurrency & recurrence:** `active_key` unique index collapses concurrent auto-fingerprinted alerts into one active incident and clears on `RESOLVED`/`REJECTED` so recurrences re-triage cleanly; triage claims `OPEN -> TRIAGED` with a 120s `claimed_at` lease and rolls back before releasing on exceptions incl. `CancelledError`; reviewer decisions use conditional SQL `UPDATE` (`WHERE status = 'AWAITING_APPROVAL'`).
- **API key hygiene:** Gemini API key is passed in the `x-goog-api-key` header (never in query strings), and `fallback_reason` is redacted before storage/logging.
- **Resilient fallback:** missing `GEMINI_API_KEY`, HTTP 429, timeouts, or malformed JSON automatically drop back to deterministic rule-based triage so the API returns `200 OK`.

## Zero-Card Live Deploy (Vercel + Neon PostgreSQL)

Both services currently run on Vercel's free Hobby tier without a credit card:

- **Backend (`backend/`):** zero-config FastAPI Fluid Compute via `[tool.vercel] entrypoint = "app.main:app"` and `[project] dependencies` in `backend/pyproject.toml` (Vercel's `uv` builder reads `pyproject.toml` when present). Required env vars: `DATABASE_URL`, `GEMINI_API_KEY`, `GEMINI_MODEL` (`gemini-flash-lite-latest`), `WEBHOOK_SECRET`, `CORS_ORIGINS`.
- **Frontend (`frontend/`):** Vite build with `VITE_API_URL` pointing to the deployed backend origin.
- Both directories include `.vercelignore` so local `.venv/`, `node_modules/`, `tests/`, and `.env*` are never uploaded.

## Optional GCP Cloud Run Deploy (Blueprint, Not Yet Active)

> Status: configuration ready only (requires GCP billing activation). Live production currently runs on Vercel + Neon PostgreSQL above. The workflow's deploy job stays skipped until `vars.GCP_PROJECT_ID` is set.

1. Provision a free PostgreSQL database on **Neon** or **Supabase**.
2. In GCP, enable `run.googleapis.com`, `artifactregistry.googleapis.com`, and `secretmanager.googleapis.com`.
3. Create an Artifact Registry Docker repo named `opstriage` in `asia-southeast2`.
4. Store `DATABASE_URL` (`opstriage-database-url`), `GEMINI_API_KEY` (`opstriage-gemini-key`), and `WEBHOOK_SECRET` (`opstriage-webhook-secret`) in Secret Manager.
5. Configure GitHub Actions repository variables `GCP_PROJECT_ID` (and optional `CORS_ORIGINS`) plus secrets `GCP_WIF_PROVIDER` + `GCP_DEPLOY_SA` (Workload Identity Federation).
6. Push to `main`. The workflow runs `pytest`, `Vitest`, `npm run build`, builds multi-stage images (with `.dockerignore` and no dev test deps in runtime), and deploys both services with `--min-instances 0 --max-instances 1 --cpu-throttling` to avoid idle cost.
7. Set a `$1` billing budget alert in GCP Billing.

## Deliberate Simplifications (`ponytail:`)

- `guardrails.py`: regex redaction covers common token/PII formats; add Microsoft Presidio or cloud DLP for arbitrary custom secrets.
- `agent.py`: keyword runbook matching handles small catalogs cleanly; move to `pgvector` once runbooks exceed ~200 entries.
- `db.py`: `create_all` assumes single-instance boot (`--max-instances=1`); switch to Alembic migrations before scaling out or altering schemas in prod.
- `main.py`: shared write secret without per-user SSO; add OAuth/RBAC and rate limiting before team or public multi-user rollout.
