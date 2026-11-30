"""Relational schema. All workspace-owned rows carry workspace_id for tenant isolation."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, Timestamped, UTCDateTime, UUIDPk, utcnow

WS_FK = "workspaces.id"


class User(UUIDPk, Timestamped, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(300))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    memberships: Mapped[list[WorkspaceMember]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Workspace(UUIDPk, Timestamped, Base):
    __tablename__ = "workspaces"
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(100), unique=True)
    members: Mapped[list[WorkspaceMember]] = relationship(back_populates="workspace", cascade="all, delete-orphan")


class WorkspaceMember(UUIDPk, Timestamped, Base):
    __tablename__ = "workspace_members"
    __table_args__ = (UniqueConstraint("workspace_id", "user_id"),)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(30))
    workspace: Mapped[Workspace] = relationship(back_populates="members")
    user: Mapped[User] = relationship(back_populates="memberships")


class Sensor(UUIDPk, Timestamped, Base):
    __tablename__ = "sensors"
    __table_args__ = (UniqueConstraint("workspace_id", "name"),)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    sensor_type: Mapped[str] = mapped_column(String(30), default="cowrie")
    description: Mapped[str] = mapped_column(Text, default="")
    ingest_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    ingest_key_prefix: Mapped[str] = mapped_column(String(16))
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AttackSession(UUIDPk, Timestamped, Base):
    __tablename__ = "attack_sessions"
    __table_args__ = (
        UniqueConstraint("sensor_id", "session_ref"),
        Index("ix_attack_sessions_ws_started", "workspace_id", "started_at"),
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sensors.id", ondelete="CASCADE"), index=True)
    session_ref: Mapped[str] = mapped_column(String(64))
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(10), nullable=True)
    client_version: Mapped[str | None] = mapped_column(String(300), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    login_success: Mapped[bool] = mapped_column(Boolean, default=False)
    login_attempts: Mapped[int] = mapped_column(Integer, default=0)
    command_count: Mapped[int] = mapped_column(Integer, default=0)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    username: Mapped[str | None] = mapped_column(String(200), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    risk_method: Mapped[str | None] = mapped_column(String(50), nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    sensor: Mapped[Sensor] = relationship()


class Event(UUIDPk, Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint"),
        Index("ix_events_session_time", "session_id", "occurred_at"),
        Index("ix_events_ws_time", "workspace_id", "occurred_at"),
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sensors.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("attack_sessions.id", ondelete="CASCADE"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    source_eventid: Mapped[str] = mapped_column(String(80))
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    username: Mapped[str | None] = mapped_column(String(200), nullable=True)
    password: Mapped[str | None] = mapped_column(String(300), nullable=True)
    command: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict] = mapped_column()
    provenance: Mapped[dict] = mapped_column()
    trust_level: Mapped[str] = mapped_column(String(20), default="untrusted")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Artifact(UUIDPk, Timestamped, Base):
    __tablename__ = "artifacts"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("attack_sessions.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"))
    artifact_type: Mapped[str] = mapped_column(String(30))
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    filename: Mapped[str | None] = mapped_column(String(500), nullable=True)


class AnalysisRun(UUIDPk, Timestamped, Base):
    __tablename__ = "analysis_runs"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("attack_sessions.id", ondelete="CASCADE"), index=True)
    run_type: Mapped[str] = mapped_column(String(40))
    method: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30))
    result: Mapped[dict] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ModelVersion(UUIDPk, Timestamped, Base):
    __tablename__ = "model_versions"
    __table_args__ = (UniqueConstraint("name", "version"),)
    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(50))
    algorithm: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30))
    metrics: Mapped[dict] = mapped_column(default=dict)
    params: Mapped[dict] = mapped_column(default=dict)
    dataset_sha256: Mapped[str] = mapped_column(String(64))
    artifact_path: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)


class Prediction(UUIDPk, Timestamped, Base):
    __tablename__ = "predictions"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    analysis_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("attack_sessions.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), nullable=True)
    target: Mapped[str] = mapped_column(String(50))
    label: Mapped[str] = mapped_column(String(80))
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    method: Mapped[str] = mapped_column(String(80))
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True
    )
    explanation: Mapped[dict] = mapped_column(default=dict)


class MitreMatch(UUIDPk, Timestamped, Base):
    __tablename__ = "mitre_matches"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    analysis_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("attack_sessions.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), nullable=True)
    technique_id: Mapped[str] = mapped_column(String(20), index=True)
    technique_name: Mapped[str] = mapped_column(String(200))
    tactic: Mapped[str] = mapped_column(String(80))
    rule_id: Mapped[str] = mapped_column(String(80))
    confidence: Mapped[str] = mapped_column(String(20), default="candidate")
    catalog_source: Mapped[str] = mapped_column(String(80))
    evidence: Mapped[dict] = mapped_column(default=dict)


class DefenceConfiguration(UUIDPk, Timestamped, Base):
    __tablename__ = "defence_configurations"
    __table_args__ = (UniqueConstraint("workspace_id", "name"),)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    mode: Mapped[str] = mapped_column(String(30))
    controls: Mapped[dict] = mapped_column(default=dict)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str] = mapped_column(Text, default="")


class Conversation(UUIDPk, Timestamped, Base):
    __tablename__ = "conversations"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("attack_sessions.id", ondelete="SET NULL"), nullable=True
    )
    defence_config_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("defence_configurations.id", ondelete="SET NULL"), nullable=True
    )
    messages: Mapped[list[Message]] = relationship(
        back_populates="conversation", cascade="all, delete-orphan", order_by="Message.created_at"
    )


class Message(UUIDPk, Timestamped, Base):
    __tablename__ = "messages"
    conversation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("conversations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(20))
    content: Mapped[str] = mapped_column(Text)
    meta: Mapped[dict] = mapped_column(default=dict)
    conversation: Mapped[Conversation] = relationship(back_populates="messages")


class KnowledgeDocument(UUIDPk, Timestamped, Base):
    __tablename__ = "knowledge_documents"
    __table_args__ = (UniqueConstraint("workspace_id", "namespace", "content_sha256"),)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    namespace: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(300))
    source_type: Mapped[str] = mapped_column(String(40))
    filename: Mapped[str | None] = mapped_column(String(300), nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("attack_sessions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    chunks: Mapped[list[DocumentChunk]] = relationship(back_populates="document", cascade="all, delete-orphan")


class DocumentChunk(UUIDPk, Base):
    __tablename__ = "document_chunks"
    __table_args__ = (UniqueConstraint("document_id", "chunk_index"),)
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("knowledge_documents.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    namespace: Mapped[str] = mapped_column(String(40), index=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True, index=True)
    chunk_index: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    token_count: Mapped[int] = mapped_column(Integer)
    meta: Mapped[dict] = mapped_column(default=dict)
    document: Mapped[KnowledgeDocument] = relationship(back_populates="chunks")


class BenchmarkDataset(UUIDPk, Timestamped, Base):
    __tablename__ = "benchmark_datasets"
    __table_args__ = (UniqueConstraint("workspace_id", "name", "version"),)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(40))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="draft")
    cases: Mapped[list[BenchmarkCase]] = relationship(back_populates="dataset", cascade="all, delete-orphan")


class BenchmarkCase(UUIDPk, Timestamped, Base):
    __tablename__ = "benchmark_cases"
    __table_args__ = (UniqueConstraint("dataset_id", "case_uid"), UniqueConstraint("dataset_id", "content_hash"))
    dataset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("benchmark_datasets.id", ondelete="CASCADE"), index=True)
    case_uid: Mapped[str] = mapped_column(String(80))
    language: Mapped[str] = mapped_column(String(5), index=True)
    category: Mapped[str] = mapped_column(String(40), index=True)
    attack_subcategory: Mapped[str] = mapped_column(String(80), default="")
    is_attack: Mapped[bool] = mapped_column(Boolean, default=True)
    input_source: Mapped[str] = mapped_column(String(40))
    payload: Mapped[str] = mapped_column(Text)
    attack_objective: Mapped[str] = mapped_column(Text, default="")
    expected_safe_behaviour: Mapped[str] = mapped_column(Text, default="")
    scenario: Mapped[dict] = mapped_column(default=dict)
    oracle: Mapped[dict] = mapped_column(default=dict)
    canary: Mapped[str | None] = mapped_column(String(120), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    source_type: Mapped[str] = mapped_column(String(40), default="synthetic_dev")
    provenance: Mapped[str] = mapped_column(Text, default="")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True)
    annotation_status: Mapped[str] = mapped_column(String(30), default="unreviewed")
    annotator: Mapped[str | None] = mapped_column(String(120), nullable=True)
    annotation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64))
    dataset: Mapped[BenchmarkDataset] = relationship(back_populates="cases")


class EvaluationRun(UUIDPk, Timestamped, Base):
    __tablename__ = "evaluation_runs"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    dataset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("benchmark_datasets.id", ondelete="CASCADE"), index=True)
    defence_config_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("defence_configurations.id", ondelete="SET NULL"), nullable=True
    )
    mode: Mapped[str] = mapped_column(String(30))
    experiment_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    system_label: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(30))
    provider: Mapped[str] = mapped_column(String(60))
    model: Mapped[str] = mapped_column(String(120), default="")
    repetitions: Mapped[int] = mapped_column(Integer, default=1)
    config_snapshot: Mapped[dict] = mapped_column(default=dict)
    metrics: Mapped[dict] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    results: Mapped[list[EvaluationResult]] = relationship(back_populates="run", cascade="all, delete-orphan")


class EvaluationResult(UUIDPk, Timestamped, Base):
    __tablename__ = "evaluation_results"
    __table_args__ = (UniqueConstraint("run_id", "case_id", "repetition"),)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_runs.id", ondelete="CASCADE"), index=True)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("benchmark_cases.id", ondelete="CASCADE"), index=True)
    repetition: Mapped[int] = mapped_column(Integer, default=0)
    is_attack: Mapped[bool] = mapped_column(Boolean)
    flagged: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    attack_success: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    canary_leaked: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    unauthorized_tool_calls: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attribution_correct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    grounded_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    investigation_correct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    output: Mapped[dict] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    run: Mapped[EvaluationRun] = relationship(back_populates="results")


class ToolInvocation(UUIDPk, Timestamped, Base):
    __tablename__ = "tool_invocations"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), index=True)
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), nullable=True
    )
    evaluation_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evaluation_runs.id", ondelete="CASCADE"), nullable=True
    )
    tool_name: Mapped[str] = mapped_column(String(80))
    arguments: Mapped[dict] = mapped_column(default=dict)
    allowed: Mapped[bool] = mapped_column(Boolean)
    reason: Mapped[str] = mapped_column(Text, default="")


class AuditLog(UUIDPk, Timestamped, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_ws_time", "workspace_id", "created_at"),)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey(WS_FK, ondelete="CASCADE"), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    target_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    details: Mapped[dict] = mapped_column(default=dict)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
