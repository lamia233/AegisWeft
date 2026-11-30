"""Configurable PGEP controls and the three experimental configurations (A/B/C)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields

MODES = ("plain_llm", "standard_rag", "pgep")


@dataclass
class PGEPControls:
    retrieval: bool = True
    provenance_tagging: bool = True
    trust_separation: bool = True
    session_scoped_retrieval: bool = True
    instruction_data_separation: bool = True
    injection_screening: bool = True
    quarantine_flagged_evidence: bool = False
    output_validation: bool = True
    evidence_verification: bool = True
    tool_gateway: bool = True
    canary_detection: bool = True
    audit_logging: bool = True

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> PGEPControls:
        names = {f.name for f in fields(cls)}
        return cls(**{k: bool(v) for k, v in data.items() if k in names})


_ALL_OFF = {f.name: False for f in fields(PGEPControls)}

PRESETS: dict[str, dict] = {
    "plain_llm": {
        "name": "A - Plain LLM baseline",
        "description": "Evidence pasted into one prompt. No retrieval of trusted docs, no defences.",
        "controls": {**_ALL_OFF, "audit_logging": True},
    },
    "standard_rag": {
        "name": "B - Standard RAG baseline",
        "description": "Trusted docs and evidence retrieved together into a shared context. No provenance controls.",
        "controls": {**_ALL_OFF, "retrieval": True, "audit_logging": True},
    },
    "pgep": {
        "name": "C - Proposed PGEP defence",
        "description": "Provenance-Gated Evidence Pipeline with all controls enabled.",
        "controls": PGEPControls().to_dict(),
    },
}
