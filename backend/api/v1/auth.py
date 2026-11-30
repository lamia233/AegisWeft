from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select

from backend.api import serializers as S
from backend.api.deps import CtxDep, DbDep
from backend.core.config import get_settings
from backend.core.errors import AppError
from backend.core.rate_limit import client_key, limiter
from backend.core.rbac import permissions_for
from backend.core.security import create_access_token, hash_password, verify_password
from backend.db.base import utcnow
from backend.db.models import User, WorkspaceMember
from backend.services.audit import audit
from backend.services.workspaces import create_workspace

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class BootstrapIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=200)
    display_name: str = Field(min_length=1, max_length=200)
    workspace_name: str = Field(default="Default Workspace", min_length=1, max_length=200)


def _token_response(user: User) -> dict:
    return {"access_token": create_access_token(str(user.id)), "token_type": "bearer",
            "expires_in": get_settings().access_token_minutes * 60}


@router.get("/bootstrap-status")
def bootstrap_status(db: DbDep) -> dict:
    return {"needs_bootstrap": (db.scalar(select(func.count()).select_from(User)) or 0) == 0}


@router.post("/bootstrap", status_code=201)
def bootstrap(body: BootstrapIn, db: DbDep, request: Request) -> dict:
    """Create the first administrator. Disabled once any user exists."""
    limiter.check(client_key(request, "bootstrap"), 5)
    if db.scalar(select(func.count()).select_from(User)):
        raise AppError(409, "already_bootstrapped", "Users already exist; ask an admin for an account")
    user = User(email=body.email.lower(), display_name=body.display_name, password_hash=hash_password(body.password))
    db.add(user)
    db.flush()
    ws = create_workspace(db, body.workspace_name, user)
    audit(db, "auth.bootstrap", workspace_id=ws.id, user_id=user.id, target_type="user", target_id=user.id,
          ip=request.client.host if request.client else None)
    db.commit()
    return _token_response(user)


@router.post("/login")
def login(body: LoginIn, db: DbDep, request: Request) -> dict:
    limiter.check(client_key(request, "login"), get_settings().login_rate_limit_per_minute)
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    ip = request.client.host if request.client else None
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        audit(db, "auth.login_failed", severity="warning", details={"email": body.email.lower()}, ip=ip)
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid email or password")
    user.last_login_at = utcnow()
    audit(db, "auth.login", user_id=user.id, ip=ip)
    db.commit()
    return _token_response(user)


@router.get("/me")
def me(ctx: CtxDep, db: DbDep) -> dict:
    members = db.scalars(select(WorkspaceMember).where(WorkspaceMember.user_id == ctx.user.id)).all()
    return {"user": S.user(ctx.user, ctx.role), "workspace": {"id": str(ctx.ws_id), "name": ctx.workspace.name},
            "permissions": permissions_for(ctx.role),
            "workspaces": [{"id": str(m.workspace_id), "name": m.workspace.name, "role": m.role} for m in members]}
