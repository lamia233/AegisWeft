"""Request dependencies: DB session, authenticated user, workspace context and permission checks."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.errors import AppError
from backend.core.rbac import role_has
from backend.core.security import decode_access_token
from backend.db.models import User, Workspace, WorkspaceMember
from backend.db.session import get_db

DbDep = Annotated[Session, Depends(get_db)]
_bearer = HTTPBearer(auto_error=False)


@dataclass
class Ctx:
    user: User
    workspace: Workspace
    role: str
    ip: str | None

    @property
    def ws_id(self) -> uuid.UUID:
        return self.workspace.id

    def can(self, permission: str) -> bool:
        return role_has(self.role, permission)


def get_current_user(db: DbDep, creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> User:
    if creds is None:
        raise AppError(401, "unauthenticated", "Authentication required")
    try:
        payload = decode_access_token(creds.credentials)
        user_id = uuid.UUID(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise AppError(401, "invalid_token", "Invalid or expired token") from exc
    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise AppError(401, "invalid_token", "User inactive or not found")
    return user


def get_ctx(request: Request, db: DbDep, user: User = Depends(get_current_user),
            x_workspace_id: str | None = Header(default=None)) -> Ctx:
    stmt = select(WorkspaceMember).where(WorkspaceMember.user_id == user.id)
    if x_workspace_id:
        try:
            stmt = stmt.where(WorkspaceMember.workspace_id == uuid.UUID(x_workspace_id))
        except ValueError as exc:
            raise AppError(400, "bad_workspace", "Invalid X-Workspace-Id") from exc
    member = db.scalars(stmt.order_by(WorkspaceMember.created_at)).first()
    if member is None:
        raise AppError(403, "no_workspace_access", "No access to the requested workspace")
    return Ctx(user, member.workspace, member.role, request.client.host if request.client else None)


CtxDep = Annotated[Ctx, Depends(get_ctx)]


def require(permission: str):
    def _check(ctx: CtxDep) -> Ctx:
        if not ctx.can(permission):
            raise AppError(403, "forbidden", f"Missing permission: {permission}")
        return ctx

    return Depends(_check)
