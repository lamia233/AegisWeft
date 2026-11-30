from __future__ import annotations

import uuid
from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.db.base import utcnow
from backend.db.models import AttackSession, Event, Sensor


def stats(db: Session, ws: uuid.UUID) -> dict:
    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(model.workspace_id == ws, *where)) or 0

    since = utcnow() - timedelta(hours=24)
    risk = dict(db.execute(select(AttackSession.risk_level, func.count()).where(AttackSession.workspace_id == ws)
                           .group_by(AttackSession.risk_level)).all())
    top_ips = db.execute(select(AttackSession.src_ip, func.count()).where(AttackSession.workspace_id == ws,
                                                                          AttackSession.src_ip.is_not(None))
                         .group_by(AttackSession.src_ip).order_by(func.count().desc()).limit(10)).all()
    cmds = db.scalars(select(Event.command).where(Event.workspace_id == ws, Event.command.is_not(None))
                      .order_by(Event.occurred_at.desc()).limit(5000)).all()
    top_cmds = Counter(c.strip().split()[0] for c in cmds if c and c.strip()).most_common(10)
    types = dict(db.execute(select(Event.event_type, func.count()).where(Event.workspace_id == ws)
                            .group_by(Event.event_type)).all())
    times = db.scalars(select(Event.occurred_at).where(Event.workspace_id == ws)
                       .order_by(Event.occurred_at.desc()).limit(20000)).all()
    hourly = Counter(t.replace(minute=0, second=0, microsecond=0).isoformat() for t in times)
    return {
        "sessions": count(AttackSession), "synthetic_sessions": count(AttackSession, AttackSession.is_synthetic),
        "events": count(Event), "synthetic_events": count(Event, Event.is_synthetic),
        "events_24h": count(Event, Event.ingested_at >= since), "sensors": count(Sensor),
        "unique_source_ips": db.scalar(select(func.count(func.distinct(AttackSession.src_ip)))
                                       .where(AttackSession.workspace_id == ws)) or 0,
        "successful_logins": count(AttackSession, AttackSession.login_success),
        "risk_levels": {str(k or "unanalysed"): v for k, v in risk.items()},
        "top_source_ips": [{"ip": ip, "sessions": n} for ip, n in top_ips],
        "top_commands": [{"command": c, "count": n} for c, n in top_cmds],
        "event_types": types,
        "events_by_hour": [{"hour": h, "count": n} for h, n in sorted(hourly.items())][-72:],
    }
