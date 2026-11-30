import sqlalchemy as sa

from backend.core.rbac import permissions_for
from backend.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    redact,
    verify_password,
)


def test_password_hashing():
    h = hash_password("s3cret-password")
    assert h != "s3cret-password" and verify_password("s3cret-password", h)
    assert not verify_password("wrong", h)
    assert hash_password("s3cret-password") != h


def test_jwt_roundtrip():
    assert decode_access_token(create_access_token("abc"))["sub"] == "abc"


def test_redaction():
    assert "sk-abcdefghijklmnopqrstuvwx" not in (redact("key sk-abcdefghijklmnopqrstuvwx here") or "")


def test_rbac():
    assert "users:manage" in permissions_for("admin")
    assert "users:manage" not in permissions_for("viewer")
    assert "evaluation:run" in permissions_for("researcher")


def test_alembic_upgrade_downgrade(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config

    from backend.core.config import PROJECT_ROOT, get_settings

    url = f"sqlite:///{(tmp_path / 'mig.db').as_posix()}"
    monkeypatch.setenv("AEGIS_DATABASE_URL", url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(PROJECT_ROOT / "backend" / "migrations"))
        command.upgrade(cfg, "head")
        tables = sa.inspect(sa.create_engine(url)).get_table_names()
        assert {"users", "events", "attack_sessions", "audit_logs", "benchmark_cases"} <= set(tables)
        command.downgrade(cfg, "base")
        assert sa.inspect(sa.create_engine(url)).get_table_names() == ["alembic_version"]
    finally:
        get_settings.cache_clear()


def test_workspace_isolation(client, admin_headers):
    from tests.conftest import make_user

    client.post("/api/v1/system/demo-data", headers=admin_headers)
    sid = client.get("/api/v1/sessions", headers=admin_headers).json()["items"][0]["id"]
    other = make_user(client, admin_headers, "analyst", "a@example.com")
    # A second workspace's admin must not see first workspace data.
    from backend.db.models import User
    from backend.db.session import SessionLocal
    from backend.services.workspaces import create_workspace

    db = SessionLocal()
    u = db.query(User).filter_by(email="a@example.com").one()
    ws = create_workspace(db, "Other", u)
    db.commit()
    hdr = {**other, "X-Workspace-Id": str(ws.id)}
    db.close()
    assert client.get(f"/api/v1/sessions/{sid}", headers=hdr).status_code == 404
    assert client.get("/api/v1/sessions", headers=hdr).json()["total"] == 0
