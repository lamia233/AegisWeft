from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from backend.core.security import redact
from backend.db.models import AuditLog


def _clean(value):
    if isinstance(value, str):
        return redact(value)[:2000]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k.lower() not in ("password", "api_key", "token")}
    if isinstance(value, list):
        return [_clean(v) for v in value[:100]]
    return value


def audit(db: Session, action: str, *, ctx=None, workspace_id: uuid.UUID | None = None,
          user_id: uuid.UUID | None = None, target_type: str | None = None, target_id=None,
          details: dict | None = None, severity: str = "info", ip: str | None = None) -> AuditLog:
    if ctx is not None:
        workspace_id = workspace_id or ctx.ws_id
        user_id = user_id or ctx.user.id
        ip = ip or ctx.ip
    entry = AuditLog(workspace_id=workspace_id, user_id=user_id, action=action, severity=severity,
                     target_type=target_type, target_id=str(target_id) if target_id else None,
                     details=_clean(details or {}), ip=ip)
    db.add(entry)
    return entry
