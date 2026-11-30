from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select

from backend.api import serializers as S
from backend.api.deps import Ctx, CtxDep, DbDep, require
from backend.api.pagination import PageParams, paginate
from backend.core.config import get_settings
from backend.core.errors import AppError, not_found
from backend.core.rbac import ROLES
from backend.core.security import hash_password
from backend.db.models import AuditLog, ModelVersion, User, WorkspaceMember
from backend.services import demo, health
from backend.services.audit import audit
from backend.services.llm import get_llm_provider
from backend.services.ml import register_from_dir
from intelligence.llm.base import ChatMessage, LLMNotConfiguredError, LLMProviderError

router = APIRouter(tags=["system"])


class UserIn(BaseModel):
    email: EmailStr
    display_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=10, max_length=200)
    role: str = Field(pattern="^(" + "|".join(ROLES) + ")$")


@router.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "aegisweft-api", "version": "0.1.0"}


@router.get("/system/health")
def system_health(ctx: CtxDep, db: DbDep) -> dict:
    s = get_settings()
    return {"environment": s.env, "database": s.resolved_database_url.split(":", 1)[0],
            "integrations": health.integrations(db, ctx.ws_id),
            "notes": ["Local SQLite is not encrypted at rest.", "Rate limiting is in-process (single instance)."]}


@router.post("/system/llm/test")
def test_llm(db: DbDep, ctx: Ctx = require("settings:manage")) -> dict:
    p = get_llm_provider()
    try:
        r = p.complete([ChatMessage("user", 'Reply with the JSON object {"ok": true}.')], json_mode=True)
        result = {"state": "Healthy", "latency_ms": round(r.latency_ms, 1), "model": r.model}
    except LLMNotConfiguredError as exc:
        result = {"state": "Not Configured", "detail": str(exc)}
    except LLMProviderError as exc:
        result = {"state": "Error", "detail": str(exc)}
    audit(db, "system.llm_test", ctx=ctx, details=result)
    db.commit()
    return result


@router.get("/audit")
def audit_logs(db: DbDep, p: PageParams = Depends(), action: str | None = None, severity: str | None = None,
               ctx: Ctx = require("audit:read")):
    stmt = select(AuditLog).where(AuditLog.workspace_id == ctx.ws_id)
    if action:
        stmt = stmt.where(AuditLog.action.like(f"{action}%"))
    if severity:
        stmt = stmt.where(AuditLog.severity == severity)
    return paginate(db, stmt.order_by(AuditLog.created_at.desc()), p, S.audit_log)


@router.get("/users")
def list_users(db: DbDep, ctx: Ctx = require("users:manage")) -> list[dict]:
    rows = db.scalars(select(WorkspaceMember).where(WorkspaceMember.workspace_id == ctx.ws_id))
    return [S.user(m.user, m.role) for m in rows]


@router.post("/users", status_code=201)
def create_user(body: UserIn, db: DbDep, ctx: Ctx = require("users:manage")) -> dict:
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise AppError(409, "duplicate_user", "Email already registered")
    u = User(email=email, display_name=body.display_name, password_hash=hash_password(body.password))
    db.add(u)
    db.flush()
    db.add(WorkspaceMember(workspace_id=ctx.ws_id, user_id=u.id, role=body.role))
    audit(db, "user.created", ctx=ctx, target_type="user", target_id=u.id, details={"role": body.role})
    db.commit()
    return S.user(u, body.role)


@router.patch("/users/{user_id}")
def update_user(user_id: uuid.UUID, db: DbDep, role: str | None = None, is_active: bool | None = None,
                ctx: Ctx = require("users:manage")) -> dict:
    m = db.scalar(select(WorkspaceMember).where(WorkspaceMember.workspace_id == ctx.ws_id,
                                                WorkspaceMember.user_id == user_id))
    if not m:
        raise not_found("User")
    if m.user_id == ctx.user.id and (role not in (None, "admin") or is_active is False):
        raise AppError(400, "self_lockout", "You cannot demote or deactivate yourself")
    if role:
        if role not in ROLES:
            raise AppError(400, "bad_role", f"role must be one of {ROLES}")
        m.role = role
    if is_active is not None:
        m.user.is_active = is_active
    audit(db, "user.updated", ctx=ctx, target_type="user", target_id=user_id,
          details={"role": role, "is_active": is_active})
    db.commit()
    return S.user(m.user, m.role)


@router.post("/system/demo-data")
def load_demo(db: DbDep, ctx: Ctx = require("settings:manage")) -> dict:
    res = demo.load_demo(db, ctx.ws_id, ctx.user.id)
    audit(db, "demo.loaded", ctx=ctx, details={"synthetic": True, **res["events"]})
    db.commit()
    return res


@router.delete("/system/demo-data")
def remove_demo(db: DbDep, ctx: Ctx = require("settings:manage")) -> dict:
    res = demo.remove_demo(db, ctx.ws_id)
    audit(db, "demo.removed", ctx=ctx, severity="warning", details=res)
    db.commit()
    return res


@router.get("/ml/models")
def list_models(ctx: CtxDep, db: DbDep) -> dict:
    models = db.scalars(select(ModelVersion).order_by(ModelVersion.created_at.desc())).all()
    active = next((m for m in models if m.is_active), None)
    return {"status": "TRAINED" if active else "NOT TRAINED",
            "active": S.model_version(active) if active else None,
            "models": [S.model_version(m) for m in models],
            "instructions": "Provide a human-labelled CSV/JSONL (session_id, command, label) and run "
                            "scripts/train_models.ps1 -Data <path>. Results are never fabricated."}


@router.post("/ml/models/register")
def register_models(db: DbDep, ctx: Ctx = require("models:manage")) -> dict:
    added = register_from_dir(db, Path(get_settings().models_dir))
    audit(db, "ml.register", ctx=ctx, details={"added": added})
    db.commit()
    return {"registered": added}


@router.post("/ml/models/{model_id}/activate")
def activate(model_id: uuid.UUID, db: DbDep, ctx: Ctx = require("models:manage")) -> dict:
    mv = db.get(ModelVersion, model_id)
    if not mv:
        raise not_found("Model")
    for m in db.scalars(select(ModelVersion).where(ModelVersion.is_active.is_(True))):
        m.is_active = False
    mv.is_active = True
    audit(db, "ml.activate", ctx=ctx, target_type="model", target_id=mv.id)
    db.commit()
    return S.model_version(mv)
