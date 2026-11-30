"""Schemas for raw Cowrie events and the normalized AegisWeft event representation."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "session_connect", "client_version", "client_kex", "login_success", "login_failed", "command_input",
    "command_failed", "file_download", "file_upload", "tcpip_request", "session_closed", "terminal_size",
    "log_closed", "other",
]

COWRIE_EVENT_MAP: dict[str, str] = {
    "cowrie.session.connect": "session_connect",
    "cowrie.client.version": "client_version",
    "cowrie.client.kex": "client_kex",
    "cowrie.client.size": "terminal_size",
    "cowrie.login.success": "login_success",
    "cowrie.login.failed": "login_failed",
    "cowrie.command.input": "command_input",
    "cowrie.command.failed": "command_failed",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_download.failed": "file_download",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.direct-tcpip.request": "tcpip_request",
    "cowrie.direct-tcpip.data": "tcpip_request",
    "cowrie.session.closed": "session_closed",
    "cowrie.log.closed": "log_closed",
}

# Fields copied verbatim from attacker-controlled input. They are always untrusted evidence.
ATTACKER_CONTROLLED_FIELDS = ("username", "password", "input", "url", "version", "outfile", "filename", "message")


class CowrieRawEvent(BaseModel):
    """Minimal contract for a Cowrie JSON log line. Unknown fields are preserved."""

    model_config = ConfigDict(extra="allow")

    eventid: str = Field(min_length=3, max_length=80, pattern=r"^cowrie\.[a-z0-9_.\-]+$")
    timestamp: datetime
    session: str = Field(min_length=1, max_length=64)
    src_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    sensor: str | None = Field(default=None, max_length=120)
    username: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, max_length=300)
    input: str | None = Field(default=None, max_length=10000)
    url: str | None = Field(default=None, max_length=4000)
    shasum: str | None = Field(default=None, max_length=64)
    outfile: str | None = Field(default=None, max_length=1000)
    filename: str | None = Field(default=None, max_length=1000)
    version: str | None = Field(default=None, max_length=300)
    message: str | None = Field(default=None, max_length=10000)
    protocol: str | None = Field(default=None, max_length=10)
    duration: float | str | None = None


class NormalizedEvent(BaseModel):
    event_type: str
    source_eventid: str
    occurred_at: datetime
    session_ref: str
    src_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    password: str | None = None
    command: str | None = None
    url: str | None = None
    sha256: str | None = None
    filename: str | None = None
    client_version: str | None = None
    message: str | None = None
    fingerprint: str
    is_synthetic: bool = False
    raw: dict[str, Any]
    provenance: dict[str, Any]
