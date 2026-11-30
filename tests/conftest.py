from __future__ import annotations

import os

import pytest

os.environ.setdefault("AEGIS_ENV", "test")
os.environ.setdefault("AEGIS_SECRET_KEY", "test-secret-key-not-for-production-0123456789")
os.environ.setdefault("AEGIS_LLM_PROVIDER", "disabled")


@pytest.fixture()
def engine(tmp_path):
    from backend.db import models  # noqa: F401
    from backend.db.base import Base
    from backend.db.session import make_engine, set_engine

    eng = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(eng)
    set_engine(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def db(engine):
    from backend.db.session import SessionLocal

    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture()
def client(engine):
    from fastapi.testclient import TestClient

    from backend.core.rate_limit import limiter
    from backend.main import create_app

    limiter.reset()
    with TestClient(create_app(auto_migrate=False)) as c:
        yield c


ADMIN = {"email": "admin@example.com", "password": "correct-horse-battery", "display_name": "Admin"}


@pytest.fixture()
def admin_headers(client):
    r = client.post("/api/v1/auth/bootstrap", json=ADMIN)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def make_user(client, admin_headers, role: str, email: str) -> dict:
    pw = "another-strong-password"
    r = client.post("/api/v1/users", headers=admin_headers,
                    json={"email": email, "display_name": role, "password": pw, "role": role})
    assert r.status_code == 201, r.text
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": pw}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}
