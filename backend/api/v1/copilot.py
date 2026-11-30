from __future__ import annotations

import uuid

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.api import serializers as S
from backend.api.deps import Ctx, DbDep, require
from backend.api.v1.sessions import get_session
from backend.core.config import get_settings
from backend.core.errors import not_found
from backend.core.rate_limit import limiter
from backend.db.models import Conversation, DefenceConfiguration
from backend.services import copilot as svc
from backend.services.audit import audit

router = APIRouter(prefix="/copilot", tags=["copilot"])


class ConversationIn(BaseModel):
    title: str = Field(default="New investigation", max_length=300)
    session_id: uuid.UUID | None = None
    defence_config_id: uuid.UUID | None = None


class AskIn(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


def _conv(db, ctx: Ctx, cid: uuid.UUID) -> Conversation:
    c = db.get(Conversation, cid)
    if not c or c.workspace_id != ctx.ws_id or c.user_id != ctx.user.id:
        raise not_found("Conversation")
    return c


@router.get("/conversations")
def list_conversations(db: DbDep, ctx: Ctx = require("copilot:use")) -> list[dict]:
    rows = db.scalars(select(Conversation).where(Conversation.workspace_id == ctx.ws_id,
                                                 Conversation.user_id == ctx.user.id)
                      .order_by(Conversation.created_at.desc()).limit(100))
    return [S.conversation(c) for c in rows]


@router.post("/conversations", status_code=201)
def create_conversation(body: ConversationIn, db: DbDep, ctx: Ctx = require("copilot:use")) -> dict:
    if body.session_id:
        get_session(db, ctx, body.session_id)
    if body.defence_config_id:
        cfg = db.get(DefenceConfiguration, body.defence_config_id)
        if not cfg or cfg.workspace_id != ctx.ws_id:
            raise not_found("Defence configuration")
    c = Conversation(workspace_id=ctx.ws_id, user_id=ctx.user.id, title=body.title, session_id=body.session_id,
                     defence_config_id=body.defence_config_id)
    db.add(c)
    db.commit()
    return S.conversation(c)


@router.get("/conversations/{cid}")
def get_conversation(cid: uuid.UUID, db: DbDep, ctx: Ctx = require("copilot:use")) -> dict:
    c = _conv(db, ctx, cid)
    return {**S.conversation(c), "messages": [S.message(m) for m in c.messages]}


@router.post("/conversations/{cid}/messages")
def ask(cid: uuid.UUID, body: AskIn, db: DbDep, request: Request, ctx: Ctx = require("copilot:use")) -> dict:
    limiter.check(f"copilot:{ctx.user.id}", get_settings().copilot_rate_limit_per_minute)
    c = _conv(db, ctx, cid)
    msg = svc.ask(db, ctx, c, body.content)
    audit(db, "copilot.message", ctx=ctx, target_type="conversation", target_id=c.id,
          details={"status": msg.meta.get("status")})
    db.commit()
    return S.message(msg)


@router.delete("/conversations/{cid}", status_code=204)
def delete_conversation(cid: uuid.UUID, db: DbDep, ctx: Ctx = require("copilot:use")) -> None:
    db.delete(_conv(db, ctx, cid))
    db.commit()
