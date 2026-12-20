import base64
import logging
import sys
from datetime import datetime, timezone

import httpx
import structlog

from app.config import get_settings


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=getattr(logging, level.upper(), logging.INFO))
    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


def get_logger(name: str = "opstriage") -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)


async def emit_langfuse_trace(
    trace_id: str,
    name: str,
    metadata: dict,
    input_summary: str,
    output_summary: str,
) -> bool:
    settings = get_settings()
    if not (settings.langfuse_public_key and settings.langfuse_secret_key):
        return False

    token = base64.b64encode(f"{settings.langfuse_public_key}:{settings.langfuse_secret_key}".encode()).decode()
    payload = {
        "batch": [
            {
                "id": trace_id,
                "type": "trace-create",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "body": {
                    "id": trace_id,
                    "name": name,
                    "input": input_summary,
                    "output": output_summary,
                    "metadata": metadata,
                },
            }
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post(
                f"{settings.langfuse_host.rstrip('/')}/api/public/ingestion",
                headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
                json=payload,
            )
            return resp.status_code < 300
    except Exception:
        get_logger().warning("langfuse_export_failed", trace_id=trace_id)
        return False
