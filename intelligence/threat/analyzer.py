"""Session-level behaviour analysis, heuristic risk estimation and MITRE candidate mapping.

Observed evidence (what the sensor recorded) is kept separate from inferences (what the rules suggest).
The risk score is a heuristic (method `heuristic-v1`), not an objective measurement.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from intelligence.mitre.catalog import TechniqueCatalog
from intelligence.threat.rules import classify_command, rule_by_id

RISK_METHOD = "heuristic-v1"


@dataclass
class EvidenceEvent:
    event_id: str
    event_type: str
    occurred_at: str
    command: str | None = None
    username: str | None = None
    url: str | None = None
    sha256: str | None = None


@dataclass
class SessionAnalysis:
    observed: dict[str, Any]
    inferred: dict[str, Any]
    risk: dict[str, Any]
    mitre_candidates: list[dict[str, Any]] = field(default_factory=list)
    command_classifications: list[dict[str, Any]] = field(default_factory=list)


def _risk_level(score: float) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def analyze_session(events: list[EvidenceEvent], catalog: TechniqueCatalog) -> SessionAnalysis:
    counts = Counter(e.event_type for e in events)
    commands = [e for e in events if e.event_type in ("command_input", "command_failed") and e.command]
    login_failed, login_success = counts.get("login_failed", 0), counts.get("login_success", 0)
    downloads = [e for e in events if e.event_type == "file_download"]

    observed = {
        "event_count": len(events),
        "event_type_counts": dict(counts),
        "login_failed": login_failed,
        "login_success": login_success,
        "command_count": len(commands),
        "downloads": [{"event_id": e.event_id, "url": e.url, "sha256": e.sha256} for e in downloads],
    }

    classifications, category_counter, factors = [], Counter(), []
    candidates: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in commands:
        cls = classify_command(ev.command or "")
        classifications.append({"event_id": ev.event_id, "command": ev.command, "categories": cls.categories,
                                "rules": cls.matched_rules})
        category_counter.update(c for c in cls.categories if c != "uncategorized")
        for rule_id in cls.matched_rules:
            rule = rule_by_id(rule_id)
            assert rule is not None
            for tid in rule.techniques:
                tech = catalog.get(tid)
                if tech is None:  # never fabricate: skip ids the active catalog doesn't know
                    continue
                key = (tid, rule_id)
                cand = candidates.setdefault(key, {
                    "technique_id": tid, "technique_name": tech.name, "tactic": ",".join(tech.tactics),
                    "rule_id": rule_id, "rule_description": rule.description, "confidence": "candidate",
                    "catalog_source": catalog.source, "event_ids": [],
                })
                cand["event_ids"].append(ev.event_id)

    if login_failed >= 3:
        for tid, rid in (("T1110.001", "auth.password_guessing"),):
            tech = catalog.get(tid)
            if tech:
                candidates[(tid, rid)] = {
                    "technique_id": tid, "technique_name": tech.name, "tactic": ",".join(tech.tactics),
                    "rule_id": rid, "rule_description": f"{login_failed} failed logins in one session",
                    "confidence": "candidate", "catalog_source": catalog.source,
                    "event_ids": [e.event_id for e in events if e.event_type == "login_failed"][:50],
                }

    # Heuristic score, each contribution is explained.
    score = 0.0
    if login_failed:
        pts = min(15.0, login_failed * 1.5)
        score += pts
        factors.append({"factor": "failed_logins", "points": pts, "detail": f"{login_failed} failed login(s)"})
    if login_success:
        score += 10
        factors.append({"factor": "login_success", "points": 10.0,
                        "detail": "Attacker obtained a (honeypot) shell"})
    rule_points = 0.0
    seen_rules: set[str] = set()
    for c in classifications:
        for rid in c["rules"]:
            if rid not in seen_rules:
                seen_rules.add(rid)
                rule = rule_by_id(rid)
                rule_points += rule.weight * 4 if rule else 0
    if rule_points:
        rule_points = min(60.0, rule_points)
        score += rule_points
        factors.append({"factor": "command_rules", "points": rule_points,
                        "detail": f"{len(seen_rules)} distinct behaviour rule(s) matched: {sorted(seen_rules)}"})
    if downloads:
        pts = min(15.0, 7.5 * len(downloads))
        score += pts
        factors.append({"factor": "file_downloads", "points": pts, "detail": f"{len(downloads)} download event(s)"})
    score = round(min(100.0, score), 1)

    inferred = {
        "behaviour_categories": dict(category_counter),
        "profile": _profile(category_counter, login_failed, login_success, len(commands)),
        "caveat": "Inferences are rule-based hypotheses from honeypot evidence, not proof of attacker intent.",
    }
    risk = {"score": score, "level": _risk_level(score), "method": RISK_METHOD, "factors": factors,
            "disclaimer": "Heuristic score for triage prioritisation; not a calibrated probability."}
    return SessionAnalysis(observed, inferred, risk, list(candidates.values()), classifications)


def _profile(cats: Counter, failed: int, success: int, n_cmd: int) -> dict[str, Any]:
    labels = []
    if failed and not success:
        labels.append("credential guessing only (no shell obtained)")
    if success and n_cmd == 0:
        labels.append("authenticated without interactive commands")
    if cats.get("reconnaissance"):
        labels.append("performed host reconnaissance")
    if cats.get("download_execution"):
        labels.append("attempted payload transfer/execution")
    if cats.get("persistence"):
        labels.append("attempted persistence")
    if cats.get("resource_hijacking"):
        labels.append("cryptomining indicators")
    if cats.get("defense_evasion"):
        labels.append("attempted to cover tracks")
    automated = n_cmd >= 5 and len(cats) >= 2
    return {"labels": labels or ["insufficient evidence for a profile"],
            "possibly_automated": automated if n_cmd else None}
