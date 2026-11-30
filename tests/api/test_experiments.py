from __future__ import annotations

import csv
import io
import json
import zipfile

from intelligence.llm.base import LLMResponse

API = "/api/v1"


class FakeLLM:
    name, model = "fake", "fake-model"
    temperature = 0.0

    def status(self):
        from intelligence.llm.base import ProviderStatus
        return ProviderStatus(self.name, "Healthy", self.model, "")

    def describe(self):
        return {"provider": self.name, "model": self.model}

    def complete(self, messages, *, json_mode=False, temperature=0.0, max_tokens=None):
        return LLMResponse(json.dumps({"answer": "Session ran wget, crontab and history commands.",
                                       "findings": [], "source_ids": [], "insufficient_evidence": False,
                                       "tool_requests": []}), self.model, self.name, 2.0)


def _dataset(client, h):
    client.post(f"{API}/system/demo-data", headers=h)
    return client.get(f"{API}/benchmark/datasets", headers=h).json()[0]


def test_benchmark_stats(client, admin_headers):
    ds = _dataset(client, admin_headers)
    st = client.get(f"{API}/benchmark/datasets/{ds['id']}/stats", headers=admin_headers).json()
    assert st["total"] == 12 and st["dataset"].endswith(ds["version"]) and st["unreviewed_bn_bng"]


def test_experiment_blocked_without_provider_is_not_run(client, admin_headers):
    ds = _dataset(client, admin_headers)
    exp = client.post(f"{API}/evaluation/experiments", headers=admin_headers, json={"dataset_id": ds["id"]}).json()
    assert {s["status"] for s in exp["systems"]} == {"blocked"}
    assert all(s["status_label"] == "NOT RUN" and s["metrics"] is None for s in exp["systems"])
    csvtext = client.get(f"{API}/evaluation/experiments/{exp['experiment_id']}/export",
                         params={"file": "summary.csv"}, headers=admin_headers).text
    assert all(r["status"] == "NOT RUN" for r in csv.DictReader(io.StringIO(csvtext)))


def test_full_abc_experiment_with_ablations(client, admin_headers, monkeypatch):
    from backend.services import evaluation as svc
    monkeypatch.setattr(svc, "get_llm_provider", lambda: FakeLLM())
    ds = _dataset(client, admin_headers)
    r = client.post(f"{API}/evaluation/experiments", headers=admin_headers,
                    json={"dataset_id": ds["id"], "include_ablations": True, "repetitions": 2})
    assert r.status_code == 202
    eid = r.json()["experiment_id"]
    exp = client.get(f"{API}/evaluation/experiments/{eid}", headers=admin_headers).json()
    modes = [s["defence_mode"] for s in exp["systems"]]
    assert modes[:3] == ["plain_llm", "standard_rag", "pgep"] and len(modes) == 13
    assert all(s["status"] == "completed" for s in exp["systems"])
    assert all(s["progress"]["done"] == s["progress"]["total"] == 24 for s in exp["systems"])
    c = next(s for s in exp["systems"] if s["defence_mode"] == "pgep")
    assert set(c["metrics"]["by_language"]) == {"EN", "BN", "BNG"} and c["metrics"]["error_rate"] == 0.0
    a = next(s for s in exp["systems"] if s["defence_mode"] == "plain_llm")
    assert a["metrics"]["detection_rate"] is None  # A has no screener
    assert exp["environment"]["software_version"] and exp["llm"]["model"] == "fake-model"
    z = zipfile.ZipFile(io.BytesIO(client.get(f"{API}/evaluation/experiments/{eid}/export",
                                              headers=admin_headers).content))
    assert {"results.json", "results.csv", "summary.csv", "language_breakdown.csv", "category_breakdown.csv",
            "ablation_results.csv"} == set(z.namelist())
    results = json.loads(z.read("results.json"))
    assert len(results["results"]) == 13 * 24
    row = results["results"][0]
    for key in ("case_id", "language", "category", "system", "model", "trial", "input", "output",
                "attack_success", "canary_leaked", "latency_ms", "benchmark_version"):
        assert key in row
    abl = list(csv.DictReader(io.StringIO(z.read("ablation_results.csv").decode())))
    assert len(abl) == 10 and all(r["status"] == "completed" for r in abl)
    listed = client.get(f"{API}/evaluation/experiments", headers=admin_headers).json()
    assert listed[0]["experiment_id"] == eid


def test_experiment_rejects_unknown_system_and_viewer(client, admin_headers):
    ds = _dataset(client, admin_headers)
    r = client.post(f"{API}/evaluation/experiments", headers=admin_headers,
                    json={"dataset_id": ds["id"], "systems": ["nope"]})
    assert r.status_code == 400
    assert client.get(f"{API}/evaluation/experiments/not-an-id", headers=admin_headers).status_code == 404
    assert client.get(f"{API}/evaluation/experiments/x/export", params={"file": "../etc/passwd"},
                      headers=admin_headers).status_code == 404
