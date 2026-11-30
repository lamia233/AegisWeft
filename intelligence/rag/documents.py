"""Document text extraction, cleaning and chunking."""

from __future__ import annotations

import csv
import html
import io
import json
import re
import unicodedata

SUPPORTED_EXTENSIONS = {".txt", ".md", ".markdown", ".json", ".csv", ".html", ".htm", ".log"}
TOKEN_RE = re.compile(r"[\w\u0980-\u09FF]+", re.UNICODE)


class UnsupportedDocumentError(ValueError):
    pass


def extract_text(filename: str, data: bytes) -> str:
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in SUPPORTED_EXTENSIONS:
        raise UnsupportedDocumentError(f"unsupported file type '{ext}'. Supported: {sorted(SUPPORTED_EXTENSIONS)}")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UnsupportedDocumentError("file must be UTF-8 text") from exc
    if ext == ".json":
        text = json.dumps(json.loads(text), indent=1, ensure_ascii=False)
    elif ext == ".csv":
        text = "\n".join(" | ".join(row) for row in csv.reader(io.StringIO(text)))
    elif ext in (".html", ".htm"):
        text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
        text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    return text


def clean_text(text: str) -> str:
    text = unicodedata.normalize("NFC", text).replace("\r\n", "\n")
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def tokenize(text: str) -> list[str]:
    return [t.lower() for t in TOKEN_RE.findall(text)]


def chunk_text(text: str, max_tokens: int = 180, overlap: int = 30) -> list[str]:
    """Paragraph-aware chunking by approximate word count with overlap."""
    paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
    chunks: list[str] = []
    current: list[str] = []
    for para in paragraphs:
        words = para.split()
        while words:
            room = max_tokens - len(current)
            current.extend(words[:room])
            words = words[room:]
            if len(current) >= max_tokens:
                chunks.append(" ".join(current))
                current = current[-overlap:] if overlap else []
        if current and len(current) > overlap:
            current.append("\n")
    tail = " ".join(w for w in current if w != "\n").strip()
    if tail and (not chunks or tail not in chunks[-1]):
        chunks.append(tail)
    return [c.replace(" \n ", "\n").replace(" \n", "") for c in chunks]
