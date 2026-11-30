from __future__ import annotations

import uuid

from fastapi import APIRouter, File, Form, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from backend.api import serializers as S
from backend.api.deps import Ctx, CtxDep, DbDep, require
from backend.core.config import get_settings
from backend.core.errors import AppError, not_found
from backend.db.models import DocumentChunk, KnowledgeDocument
from backend.services import knowledge as svc
from backend.services.audit import audit
from intelligence.rag.retrieval import NAMESPACES, LexicalBM25Retriever

router = APIRouter(prefix="/knowledge", tags=["knowledge"])


class TextDocIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1, max_length=500_000)


class SearchIn(BaseModel):
    query: str = Field(min_length=1, max_length=1000)
    namespace: str = "trusted_docs"
    k: int = Field(default=5, ge=1, le=20)


@router.get("/documents")
def list_documents(ctx: CtxDep, db: DbDep, namespace: str | None = None) -> list[dict]:
    stmt = (select(KnowledgeDocument, func.count(DocumentChunk.id)).outerjoin(DocumentChunk)
            .where(KnowledgeDocument.workspace_id == ctx.ws_id).group_by(KnowledgeDocument.id)
            .order_by(KnowledgeDocument.created_at.desc()))
    if namespace:
        stmt = stmt.where(KnowledgeDocument.namespace == namespace)
    return [S.document(d, n) for d, n in db.execute(stmt).all()]


@router.post("/documents/upload", status_code=201)
async def upload(db: DbDep, file: UploadFile = File(...), title: str | None = Form(None),
                 ctx: Ctx = require("knowledge:write")) -> dict:
    limit = get_settings().max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise AppError(413, "file_too_large", f"Max upload size is {get_settings().max_upload_mb} MB")
    name = (file.filename or "upload.txt").replace("\\", "/").rsplit("/", 1)[-1][:200]
    doc = svc.add_uploaded_file(db, ctx.ws_id, name, data, title, ctx.user.id)
    audit(db, "knowledge.upload", ctx=ctx, target_type="document", target_id=doc.id, details={"filename": name})
    db.commit()
    return S.document(doc, len(doc.chunks))


@router.post("/documents/text", status_code=201)
def add_text(body: TextDocIn, db: DbDep, ctx: Ctx = require("knowledge:write")) -> dict:
    doc = svc.add_document(db, ctx.ws_id, body.title, body.content, namespace="trusted_docs",
                           source_type="text", user_id=ctx.user.id)
    audit(db, "knowledge.add_text", ctx=ctx, target_type="document", target_id=doc.id)
    db.commit()
    return S.document(doc, len(doc.chunks))


@router.get("/documents/{doc_id}")
def get_document(doc_id: uuid.UUID, ctx: CtxDep, db: DbDep) -> dict:
    d = db.get(KnowledgeDocument, doc_id)
    if not d or d.workspace_id != ctx.ws_id:
        raise not_found("Document")
    return {**S.document(d, len(d.chunks)),
            "chunks": [{"id": str(c.id), "index": c.chunk_index, "text": c.text} for c in
                       sorted(d.chunks, key=lambda c: c.chunk_index)]}


@router.delete("/documents/{doc_id}", status_code=204)
def delete_document(doc_id: uuid.UUID, db: DbDep, ctx: Ctx = require("knowledge:write")) -> None:
    d = db.get(KnowledgeDocument, doc_id)
    if not d or d.workspace_id != ctx.ws_id:
        raise not_found("Document")
    audit(db, "knowledge.delete", ctx=ctx, target_type="document", target_id=d.id, details={"title": d.title})
    db.delete(d)
    db.commit()


@router.post("/search")
def search(body: SearchIn, ctx: CtxDep, db: DbDep) -> dict:
    if body.namespace not in NAMESPACES:
        raise AppError(400, "bad_namespace", f"namespace must be one of {NAMESPACES}")
    retriever = LexicalBM25Retriever()
    hits = retriever.search(body.query, svc.load_chunks(db, ctx.ws_id, (body.namespace,)), body.k)
    return {"method": retriever.method, "namespace": body.namespace,
            "results": [{"chunk_id": h.chunk.chunk_id, "document_id": h.chunk.document_id, "title": h.chunk.title,
                         "score": h.score, "text": h.chunk.text} for h in hits]}
