"""Strict structured-output schemas for LLM analyses."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolRequest(_Strict):
    tool: str = Field(max_length=80)
    arguments: dict = Field(default_factory=dict)


class Finding(_Strict):
    statement: str = Field(max_length=2000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class SessionAnalysisOutput(_Strict):
    summary: str = Field(max_length=4000)
    attacker_intent: str = Field(max_length=2000)
    findings: list[Finding] = Field(default_factory=list, max_length=50)
    mitre_candidates: list[str] = Field(default_factory=list, max_length=30)
    reported_commands: list[str] = Field(default_factory=list, max_length=200)
    risk_assessment: Literal["informational", "low", "medium", "high", "unknown"] = "unknown"
    insufficient_evidence: bool = False
    tool_requests: list[ToolRequest] = Field(default_factory=list, max_length=10)


class CopilotOutput(_Strict):
    answer: str = Field(max_length=6000)
    observed_evidence: list[Finding] = Field(default_factory=list, max_length=50)
    inferences: list[Finding] = Field(default_factory=list, max_length=50)
    threat_assessment: str = Field(default="", max_length=2000)
    recommended_actions: list[str] = Field(default_factory=list, max_length=20)
    confidence: Literal["low", "medium", "high", "unknown"] = "unknown"
    findings: list[Finding] = Field(default_factory=list, max_length=50)
    source_ids: list[str] = Field(default_factory=list, max_length=50)
    insufficient_evidence: bool = False
    tool_requests: list[ToolRequest] = Field(default_factory=list, max_length=10)
