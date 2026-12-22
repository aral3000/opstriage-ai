from collections.abc import AsyncGenerator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _prepare_engine_args(raw_url: str) -> tuple[str, dict]:
    is_sqlite = raw_url.startswith("sqlite")
    if is_sqlite:
        return raw_url, {"connect_args": {"check_same_thread": False}}

    # asyncpg rejects psycopg-style sslmode and channel_binding query params; map sslmode to connect_args["ssl"].
    parts = urlsplit(raw_url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    sslmode = query.pop("sslmode", "").lower()
    query.pop("channel_binding", None)
    cleaned_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))

    kwargs: dict = {"pool_pre_ping": True, "pool_size": 2, "max_overflow": 2}
    connect_args: dict = {}
    if sslmode in {"require", "verify-ca", "verify-full"}:
        connect_args["ssl"] = True
    # Neon pooler runs PgBouncer in transaction mode; asyncpg prepared statements break across pooled connections.
    if "-pooler" in (parts.hostname or ""):
        connect_args["statement_cache_size"] = 0
    if connect_args:
        kwargs["connect_args"] = connect_args
    return cleaned_url, kwargs


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        url, kwargs = _prepare_engine_args(settings.normalized_database_url)
        _engine = create_async_engine(url, **kwargs)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _session_factory


def reset_db_state() -> None:
    global _engine, _session_factory
    _engine = None
    _session_factory = None


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with get_session_factory()() as session:
        yield session


async def _ensure_incident_columns(conn) -> None:
    # ponytail: lightweight ALTER TABLE keeps existing Neon/SQLite tables working until Alembic is introduced.
    dialect = conn.dialect.name
    if dialect == "sqlite":
        rows = (await conn.execute(text("PRAGMA table_info(incidents)"))).all()
        cols = {row[1] for row in rows}
        ts_type = "TIMESTAMP"
    else:
        rows = (
            await conn.execute(
                text("SELECT column_name FROM information_schema.columns WHERE table_name = 'incidents'")
            )
        ).all()
        cols = {row[0] for row in rows}
        ts_type = "TIMESTAMPTZ"

    if "active_key" not in cols:
        await conn.execute(text("ALTER TABLE incidents ADD COLUMN active_key VARCHAR(64)"))
    if "claimed_at" not in cols:
        await conn.execute(text(f"ALTER TABLE incidents ADD COLUMN claimed_at {ts_type}"))
    await conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_incidents_active_key ON incidents(active_key)"))


async def init_db() -> None:
    from app import models  # noqa: F401
    from app.seed import seed_runbooks

    engine = get_engine()
    async with engine.begin() as conn:
        # ponytail: create_all assumes single-instance boot (--max-instances=1); switch to Alembic before scaling out.
        await conn.run_sync(Base.metadata.create_all)
        await _ensure_incident_columns(conn)

    async with get_session_factory()() as session:
        await seed_runbooks(session)


async def check_db_health() -> bool:
    try:
        async with get_engine().connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
