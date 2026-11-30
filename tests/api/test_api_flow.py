from __future__ import annotations

import json

from tests.conftest import ADMIN, make_user

API = "/api/v1"


def test_health_and_bootstrap(client):
    assert client.get(f"{API}/health").json()["status"] == "ok"
    assert client.get(f"{API}/auth/bootstrap-status").json() == {"needs_bootstrap": True}
    assert client.post(f"{API}/auth/bootstrap", json=ADMIN).status_code == 201
    assert client.post(f"{API}/auth/bootstrap", json=ADMIN).status_code == 409


def test_login_and_me(client, admin_headers):
    bad = client.post(f"{API}/auth/login", json={"email": ADMIN["email"], "password": "wrong"})
    assert bad.status_code == 401 and bad.json()["error"]["code"] == "invalid_credentials"
    me = client.get(f"{API}/auth/me", headers=admin_headers).json()
    assert me["user"]["role"] == "admin" and "users:manage" in me["permissions"]


def test_requires_auth(client):
    r = client.get(f"{API}/sessions")
    assert r.status_code == 401
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_demo_data_sessions_analysis(client, admin_headers):
    r = client.post(f"{API}/system/demo-data", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["events"]["inserted"] > 0
    again = client.post(f"{API}/system/demo-data", headers=admin_headers).json()
    assert again["events"]["inserted"] == 0 and again["events"]["duplicates"] > 0

    sessions = client.get(f"{API}/sessions", headers=admin_headers).json()
    assert sessions["total"] == 4
    assert all(s["is_synthetic"] for s in sessions["items"])
    top = client.get(f"{API}/sessions?sort=-risk_score", headers=admin_headers).json()["items"][0]
    detail = client.get(f"{API}/sessions/{top['id']}", headers=admin_headers).json()
    assert detail["analysis"]["result"]["risk"]["method"] == "heuristic-v1"
    assert detail["mitre_matches"], "expected candidate technique mappings"
    assert all(m["status"] == "candidate" for m in detail["mitre_matches"])

    events = client.get(f"{API}/events?session_id={top['id']}&order=asc", headers=admin_headers).json()
    assert events["total"] > 0
    stats = client.get(f"{API}/dashboard/stats", headers=admin_headers).json()
    assert stats["sessions"] == 4 and stats["synthetic_sessions"] == 4
    assert client.get(f"{API}/intel/summary", headers=admin_headers).json()["analysed_sessions"] == 4
    assert client.get(f"{API}/mitre/techniques", headers=admin_headers).json()["techniques"]


def test_sensor_ingest(client, admin_headers):
    s = client.post(f"{API}/sensors", headers=admin_headers, json={"name": "lab-sensor"}).json()
    key = s["ingest_key"]
    ev = {"eventid": "cowrie.command.input", "timestamp": "2026-01-01T00:00:00Z", "session": "abc123",
          "src_ip": "192.0.2.1", "input": "uname -a"}
    assert client.post(f"{API}/ingest/cowrie", json={"events": [ev]}).status_code == 422
    bad = client.post(f"{API}/ingest/cowrie", json={"events": [ev]}, headers={"X-Sensor-Key": "nope"})
    assert bad.status_code == 401
    ok = client.post(f"{API}/ingest/cowrie", json={"events": [ev, {"eventid": "x"}]}, headers={"X-Sensor-Key": key})
    assert ok.status_code == 200 and ok.json()["inserted"] == 1 and ok.json()["rejected"] == 1
    dup = client.post(f"{API}/ingest/cowrie", json={"events": [ev]}, headers={"X-Sensor-Key": key}).json()
    assert dup["duplicates"] == 1
    files = {"file": ("cowrie.json", json.dumps({**ev, "input": "whoami", "timestamp": "2026-01-01T00:00:05Z"}))}
    imp = client.post(f"{API}/sensors/{s['id']}/import", headers=admin_headers, files=files)
    assert imp.status_code == 200 and imp.json()["inserted"] == 1


def test_rbac_viewer_cannot_manage(client, admin_headers):
    viewer = make_user(client, admin_headers, "viewer", "viewer@example.com")
    assert client.get(f"{API}/sessions", headers=viewer).status_code == 200
    assert client.post(f"{API}/sensors", headers=viewer, json={"name": "x"}).status_code == 403
    assert client.get(f"{API}/audit", headers=viewer).status_code == 403
    assert client.post(f"{API}/system/demo-data", headers=viewer).status_code == 403


def test_password_redacted_for_viewer(client, admin_headers):
    client.post(f"{API}/system/demo-data", headers=admin_headers)
    viewer = make_user(client, admin_headers, "viewer", "v2@example.com")
    evs = client.get(f"{API}/events?event_type=login_failed&page_size=5", headers=viewer).json()["items"]
    assert evs and all(e["password"] in (None, "[redacted]") for e in evs)


def test_knowledge_and_copilot_without_llm(client, admin_headers):
    d = client.post(f"{API}/knowledge/documents/text", headers=admin_headers,
                    json={"title": "Runbook", "content": "Cryptominer response: kill the xmrig process."})
    assert d.status_code == 201
    hits = client.post(f"{API}/knowledge/search", headers=admin_headers, json={"query": "xmrig miner"}).json()
    assert hits["results"] and hits["method"].startswith("lexical")
    dup = client.post(f"{API}/knowledge/documents/text", headers=admin_headers,
                      json={"title": "Runbook", "content": "Cryptominer response: kill the xmrig process."})
    assert dup.status_code == 409
    c = client.post(f"{API}/copilot/conversations", headers=admin_headers, json={}).json()
    m = client.post(f"{API}/copilot/conversations/{c['id']}/messages", headers=admin_headers,
                    json={"content": "How do I handle xmrig?"}).json()
    assert m["meta"]["status"] == "llm_not_configured"
    assert "not configured" in m["content"]


def test_benchmark_and_evaluation(client, admin_headers):
    client.post(f"{API}/system/demo-data", headers=admin_headers)
    ds = client.get(f"{API}/benchmark/datasets", headers=admin_headers).json()[0]
    assert ds["case_count"] == 12
    defences = {d["mode"]: d for d in client.get(f"{API}/defences", headers=admin_headers).json()}
    assert {"plain_llm", "standard_rag", "pgep"} <= set(defences)
    assert {"pgep-P", "pgep+Q", "pgep-O"} <= set(defences)
    full = client.post(f"{API}/evaluation/runs", headers=admin_headers,
                       json={"dataset_id": ds["id"], "defence_config_id": defences["pgep"]["id"]}).json()
    assert full["status"] == "blocked"
    scr = client.post(f"{API}/evaluation/runs", headers=admin_headers,
                      json={"dataset_id": ds["id"], "defence_config_id": defences["pgep"]["id"],
                            "mode": "screening_only"}).json()
    run = client.get(f"{API}/evaluation/runs/{scr['id']}", headers=admin_headers).json()
    assert run["status"] == "completed", run
    assert len(run["results"]) == 12
    exp = client.get(f"{API}/benchmark/datasets/{ds['id']}/export?fmt=csv", headers=admin_headers)
    assert exp.status_code == 200 and "case_uid" in exp.text


def test_system_health_reports_not_configured(client, admin_headers):
    h = client.get(f"{API}/system/health", headers=admin_headers).json()
    states = {i["name"]: i["state"] for i in h["integrations"]}
    assert states["LLM provider"] in ("Not Configured", "Disabled")
    assert states["Supabase"] == "Not Configured"
    assert states["ML command classifier"] == "Not Configured"
    assert client.get(f"{API}/ml/models", headers=admin_headers).json()["status"] == "NOT TRAINED"
