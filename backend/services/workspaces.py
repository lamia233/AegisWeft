from __future__ import annotations

import re
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models import DefenceConfiguration, User, Workspace, WorkspaceMember
from intelligence.pgep.controls import PRESETS, ablation_presets


def ensure_builtin_configs(db: Session, workspace: Workspace) -> None:
    existing = {c.mode for c in db.scalars(select(DefenceConfiguration).where(
        DefenceConfiguration.workspace_id == workspace.id, DefenceConfiguration.is_builtin.is_(True)))}
    for mode, preset in {**PRESETS, **ablation_presets()}.items():
        if mode not in existing:
            db.add(DefenceConfiguration(workspace_id=workspace.id, name=preset["name"], mode=mode,
                                        controls=dict(preset["controls"]), is_builtin=True,
                                        description=preset["description"]))


def create_workspace(db: Session, name: str, owner: User) -> Workspace:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "workspace"
    if db.scalar(select(Workspace).where(Workspace.slug == slug)):
        slug = f"{slug}-{secrets.token_hex(3)}"
    ws = Workspace(name=name, slug=slug)
    db.add(ws)
    db.flush()
    db.add(WorkspaceMember(workspace_id=ws.id, user_id=owner.id, role="admin"))
    ensure_builtin_configs(db, ws)
    return ws
