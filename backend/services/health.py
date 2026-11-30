"""Integration statuses. Never report an external service as connected without evidence."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.db.base import utcnow
from backend.db.models import ModelVersion, Sensor
from backend.services.analysis import get_catalog
from backend.services.llm import get_llm_provider
from intelligence.llm.providers import AVAILABILITY


def integrations(db: Session, workspace_id) -> list[dict]:
    s = get_settings()
    out = []
    try:
        db.execute(text("SELECT 1"))
        out.append({"name": "Database", "state": "Healthy", "detail": db.get_bind().dialect.name})
    except Exception as exc:  # noqa: BLE001
        out.append({"name": "Database", "state": "Error", "detail": type(exc).__name__})
    st = get_llm_provider().status()
    out.append({"name": "LLM provider", "state": st.state, "availability": AVAILABILITY.get(st.state, "unknown"),
                "detail": f"{st.provider} {st.model} {st.detail}".strip()})
    out.append({"name": "Embeddings / vector search", "state": "Not Configured",
                "detail": "Lexical BM25 retrieval fallback in use; pgvector adapter not connected."})
    out.append({"name": "Supabase", "state": "Not Tested" if s.supabase_url else "Not Configured",
                "detail": "No Supabase client is implemented in local mode." if not s.supabase_url
                else "URL set but integration not implemented/tested."})
    out.append({"name": "Redis", "state": "Not Tested" if s.redis_url else "Not Configured",
                "detail": "In-process rate limiter in use."})
    real = db.scalars(select(Sensor).where(Sensor.workspace_id == workspace_id, Sensor.is_synthetic.is_(False))).all()
    if not real:
        out.append({"name": "Cowrie sensor", "state": "Not Configured", "detail": "No real sensor registered."})
    else:
        recent = [x for x in real if x.last_event_at and x.last_event_at > utcnow() - timedelta(hours=24)]
        out.append({"name": "Cowrie sensor", "state": "Connected" if recent else "Not Tested",
                    "detail": f"{len(recent)}/{len(real)} sensor(s) sent events in the last 24h"})
    mv = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
    out.append({"name": "ML command classifier", "state": "Healthy" if mv else "Not Configured",
                "detail": f"{mv.name}@{mv.version}" if mv else "MODEL STATUS: NOT TRAINED"})
    out.append({"name": "MITRE ATT&CK catalog", "state": "Healthy", "detail": get_catalog().source})
    return out
