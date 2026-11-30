"""Knowledge base management with separated trust namespaces."""

from __future__ import annotations

import hashlib
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.errors import AppError
from backend.db.models import AttackSession, DocumentChunk, Event, KnowledgeDocument
from intelligence.rag.documents import chunk_text, clean_text, extract_text, tokenize
from intelligence.rag.retrieval import NAMESPACES, TRUSTED_NAMESPACE, UNTRUSTED_NAMESPACE, Chunk


def add_document(db: Session, workspace_id: uuid.UUID, title: str, text: str, *, namespace: str,
                 source_type: str, filename: str | None = None, session_id: uuid.UUID | None = None,
                 user_id: uuid.UUID | None = None, meta: dict | None = None) -> KnowledgeDocument:
    if namespace not in NAMESPACES:
        raise AppError(400, "bad_namespace", f"namespace must be one of {NAMESPACES}")
    text = clean_text(text)
    if not text:
        raise AppError(400, "empty_document", "Document has no extractable text")
    sha = hashlib.sha256(text.encode()).hexdigest()
    existing = db.scalar(select(KnowledgeDocument).where(
        KnowledgeDocument.workspace_id == workspace_id, KnowledgeDocument.namespace == namespace,
        KnowledgeDocument.content_sha256 == sha))
    if existing:
        raise AppError(409, "duplicate_document", "An identical document already exists in this namespace",
                       {"document_id": str(existing.id)})
    doc = KnowledgeDocument(workspace_id=workspace_id, namespace=namespace, title=title[:300],
                            source_type=source_type, filename=filename, content_sha256=sha,
                            size_bytes=len(text.encode()), session_id=session_id, uploaded_by=user_id)
    db.add(doc)
    db.flush()
    for i, chunk in enumerate(chunk_text(text)):
        db.add(DocumentChunk(document_id=doc.id, workspace_id=workspace_id, namespace=namespace,
                             session_id=session_id, chunk_index=i, text=chunk, token_count=len(tokenize(chunk)),
                             meta={"title": doc.title, **(meta or {})}))
    return doc


def add_uploaded_file(db: Session, workspace_id: uuid.UUID, filename: str, data: bytes, title: str | None,
                      user_id: uuid.UUID) -> KnowledgeDocument:
    try:
        text = extract_text(filename, data)
    except ValueError as exc:
        raise AppError(400, "unsupported_document", str(exc)) from exc
    return add_document(db, workspace_id, title or filename, text, namespace=TRUSTED_NAMESPACE,
                        source_type="upload", filename=filename, user_id=user_id)


def index_session_evidence(db: Session, session: AttackSession, user_id: uuid.UUID | None) -> KnowledgeDocument:
    """Copy a session's attacker-controlled fields into the UNTRUSTED namespace (never mixed with trusted docs)."""
    events = db.scalars(select(Event).where(Event.session_id == session.id).order_by(Event.occurred_at)).all()
    lines = []
    for e in events:
        for field, value in (("command", e.command), ("username", e.username), ("url", e.url),
                             ("message", e.message if e.event_type == "client_version" else None)):
            if value:
                lines.append(f"[{e.id}] {e.event_type}.{field}: {value}")
    if not lines:
        raise AppError(400, "no_evidence", "Session has no attacker-controlled text to index")
    old = db.scalars(select(KnowledgeDocument).where(KnowledgeDocument.session_id == session.id,
                                                     KnowledgeDocument.namespace == UNTRUSTED_NAMESPACE)).all()
    for d in old:
        db.delete(d)
    db.flush()
    return add_document(db, session.workspace_id, f"Session evidence {session.session_ref}", "\n\n".join(lines),
                        namespace=UNTRUSTED_NAMESPACE, source_type="session_evidence", session_id=session.id,
                        user_id=user_id, meta={"trust": "untrusted"})


def load_chunks(db: Session, workspace_id: uuid.UUID, namespaces: tuple[str, ...] = NAMESPACES,
                limit: int = 5000) -> list[Chunk]:
    rows = db.scalars(select(DocumentChunk).where(DocumentChunk.workspace_id == workspace_id,
                                                  DocumentChunk.namespace.in_(namespaces)).limit(limit)).all()
    return [Chunk(str(r.id), r.text, r.namespace, str(r.document_id), r.meta.get("title", ""),
                  str(r.session_id) if r.session_id else None, r.meta) for r in rows]
