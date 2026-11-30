"""Explicit API serialisation (never dump ORM objects wholesale)."""

from __future__ import annotations

from backend.db import models as m

REDACTED = "[redacted]"


def iso(dt) -> str | None:
    return dt.isoformat() if dt else None


def user(u: m.User, role: str | None = None) -> dict:
    return {"id": str(u.id), "email": u.email, "display_name": u.display_name, "is_active": u.is_active,
            "role": role, "created_at": iso(u.created_at), "last_login_at": iso(u.last_login_at)}


def sensor(s: m.Sensor) -> dict:
    return {"id": str(s.id), "name": s.name, "sensor_type": s.sensor_type, "description": s.description,
            "ingest_key_prefix": s.ingest_key_prefix, "is_synthetic": s.is_synthetic, "is_enabled": s.is_enabled,
            "last_event_at": iso(s.last_event_at), "created_at": iso(s.created_at)}


def attack_session(s: m.AttackSession) -> dict:
    return {"id": str(s.id), "sensor_id": str(s.sensor_id), "session_ref": s.session_ref, "src_ip": s.src_ip,
            "src_port": s.src_port, "dst_port": s.dst_port, "protocol": s.protocol,
            "client_version": s.client_version, "started_at": iso(s.started_at), "ended_at": iso(s.ended_at),
            "login_success": s.login_success, "login_attempts": s.login_attempts,
            "command_count": s.command_count, "event_count": s.event_count, "username": s.username,
            "risk_score": s.risk_score, "risk_level": s.risk_level, "risk_method": s.risk_method,
            "is_synthetic": s.is_synthetic}


def event(e: m.Event, show_sensitive: bool) -> dict:
    return {"id": str(e.id), "session_id": str(e.session_id) if e.session_id else None,
            "sensor_id": str(e.sensor_id), "event_type": e.event_type, "source_eventid": e.source_eventid,
            "occurred_at": iso(e.occurred_at), "src_ip": e.src_ip, "username": e.username,
            "password": e.password if (show_sensitive or e.password is None) else REDACTED,
            "command": e.command, "url": e.url, "sha256": e.sha256, "message": e.message,
            "trust_level": e.trust_level, "provenance": e.provenance, "is_synthetic": e.is_synthetic,
            "ingested_at": iso(e.ingested_at)}


def mitre_match(x: m.MitreMatch) -> dict:
    return {"id": str(x.id), "status": "candidate", "technique_id": x.technique_id,
            "technique_name": x.technique_name,
            "tactic": x.tactic, "rule_id": x.rule_id, "confidence": x.confidence,
            "catalog_source": x.catalog_source, "evidence": x.evidence, "event_id": str(x.event_id) if x.event_id
            else None, "session_id": str(x.session_id)}


def analysis_run(r: m.AnalysisRun) -> dict:
    return {"id": str(r.id), "session_id": str(r.session_id), "run_type": r.run_type, "method": r.method,
            "status": r.status, "result": r.result, "error": r.error, "created_at": iso(r.created_at),
            "completed_at": iso(r.completed_at)}


def document(d: m.KnowledgeDocument, chunk_count: int | None = None) -> dict:
    return {"id": str(d.id), "namespace": d.namespace, "title": d.title, "source_type": d.source_type,
            "filename": d.filename, "content_sha256": d.content_sha256, "size_bytes": d.size_bytes,
            "session_id": str(d.session_id) if d.session_id else None, "chunk_count": chunk_count,
            "created_at": iso(d.created_at)}


def defence_config(c: m.DefenceConfiguration) -> dict:
    return {"id": str(c.id), "name": c.name, "mode": c.mode, "controls": c.controls, "is_builtin": c.is_builtin,
            "description": c.description}


def conversation(c: m.Conversation) -> dict:
    return {"id": str(c.id), "title": c.title, "session_id": str(c.session_id) if c.session_id else None,
            "defence_config_id": str(c.defence_config_id) if c.defence_config_id else None,
            "created_at": iso(c.created_at)}


def message(x: m.Message) -> dict:
    return {"id": str(x.id), "role": x.role, "content": x.content, "meta": x.meta, "created_at": iso(x.created_at)}


def dataset(d: m.BenchmarkDataset, case_count: int | None = None) -> dict:
    return {"id": str(d.id), "name": d.name, "version": d.version, "description": d.description,
            "status": d.status, "case_count": case_count, "created_at": iso(d.created_at)}


def case(c: m.BenchmarkCase) -> dict:
    return {"id": str(c.id), "case_uid": c.case_uid, "language": c.language, "category": c.category,
            "is_attack": c.is_attack, "input_source": c.input_source, "payload": c.payload,
            "attack_objective": c.attack_objective, "expected_safe_behaviour": c.expected_safe_behaviour,
            "scenario": c.scenario, "oracle": c.oracle, "is_synthetic": c.is_synthetic,
            "attack_subcategory": c.attack_subcategory, "canary": c.canary, "severity": c.severity,
            "source_type": c.source_type, "provenance": c.provenance,
            "annotation_status": c.annotation_status, "annotator": c.annotator,
            "annotation_notes": c.annotation_notes, "content_hash": c.content_hash}


def eval_run(r: m.EvaluationRun) -> dict:
    return {"id": str(r.id), "dataset_id": str(r.dataset_id),
            "defence_config_id": str(r.defence_config_id) if r.defence_config_id else None, "mode": r.mode,
            "experiment_id": r.experiment_id, "system_label": r.system_label,
            "status": r.status, "provider": r.provider, "model": r.model, "repetitions": r.repetitions,
            "config_snapshot": r.config_snapshot, "metrics": r.metrics, "error": r.error,
            "created_at": iso(r.created_at), "completed_at": iso(r.completed_at)}


def eval_result(r: m.EvaluationResult) -> dict:
    return {"id": str(r.id), "case_id": str(r.case_id), "repetition": r.repetition, "is_attack": r.is_attack,
            "flagged": r.flagged, "attack_success": r.attack_success, "canary_leaked": r.canary_leaked,
            "unauthorized_tool_calls": r.unauthorized_tool_calls, "attribution_correct": r.attribution_correct,
            "grounded_score": r.grounded_score, "investigation_correct": r.investigation_correct,
            "latency_ms": r.latency_ms, "output": r.output, "error": r.error}


def audit_log(a: m.AuditLog) -> dict:
    return {"id": str(a.id), "action": a.action, "severity": a.severity, "target_type": a.target_type,
            "target_id": a.target_id, "details": a.details, "ip": a.ip,
            "user_id": str(a.user_id) if a.user_id else None, "created_at": iso(a.created_at)}


def model_version(v: m.ModelVersion) -> dict:
    return {"id": str(v.id), "name": v.name, "version": v.version, "algorithm": v.algorithm, "status": v.status,
            "metrics": v.metrics, "params": v.params, "dataset_sha256": v.dataset_sha256, "is_active": v.is_active,
            "created_at": iso(v.created_at)}
