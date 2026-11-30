"""MITRE ATT&CK technique catalog behind a provider-independent interface.

`CuratedCatalog` contains a small, hand-checked subset of real ATT&CK Enterprise techniques that the
rule baseline can reference. `StixCatalog` loads the official STIX 2.1 bundle (enterprise-attack.json)
when supplied. Matches are always *candidates*, never confirmed attribution.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    url: str
    description: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["tactics"] = list(self.tactics)
        return d


class TechniqueCatalog(Protocol):
    source: str

    def get(self, technique_id: str) -> Technique | None: ...
    def all(self) -> list[Technique]: ...


def _t(tid: str, name: str, *tactics: str) -> Technique:
    path = tid.replace(".", "/")
    return Technique(tid, name, tactics, f"https://attack.mitre.org/techniques/{path}/")


_CURATED = [
    _t("T1110", "Brute Force", "credential-access"),
    _t("T1110.001", "Password Guessing", "credential-access"),
    _t("T1078", "Valid Accounts", "defense-evasion", "persistence", "privilege-escalation", "initial-access"),
    _t("T1059.004", "Unix Shell", "execution"),
    _t("T1082", "System Information Discovery", "discovery"),
    _t("T1033", "System Owner/User Discovery", "discovery"),
    _t("T1057", "Process Discovery", "discovery"),
    _t("T1016", "System Network Configuration Discovery", "discovery"),
    _t("T1049", "System Network Connections Discovery", "discovery"),
    _t("T1083", "File and Directory Discovery", "discovery"),
    _t("T1003.008", "/etc/passwd and /etc/shadow", "credential-access"),
    _t("T1105", "Ingress Tool Transfer", "command-and-control"),
    _t("T1222.002", "Linux and Mac File and Directory Permissions Modification", "defense-evasion"),
    _t("T1053.003", "Cron", "execution", "persistence", "privilege-escalation"),
    _t("T1098.004", "SSH Authorized Keys", "persistence", "privilege-escalation"),
    _t("T1543.002", "Systemd Service", "persistence", "privilege-escalation"),
    _t("T1070.003", "Clear Command History", "defense-evasion"),
    _t("T1070.002", "Clear Linux or Mac System Logs", "defense-evasion"),
    _t("T1070.004", "File Deletion", "defense-evasion"),
    _t("T1496", "Resource Hijacking", "impact"),
    _t("T1136.001", "Local Account", "persistence"),
    _t("T1090", "Proxy", "command-and-control"),
]


class CuratedCatalog:
    source = "aegisweft-curated-subset"

    def __init__(self) -> None:
        self._by_id = {t.technique_id: t for t in _CURATED}

    def get(self, technique_id: str) -> Technique | None:
        return self._by_id.get(technique_id)

    def all(self) -> list[Technique]:
        return sorted(self._by_id.values(), key=lambda t: t.technique_id)


class StixCatalog:
    """Loads attack-pattern objects from an official MITRE ATT&CK STIX bundle."""

    source = "mitre-attack-stix"

    def __init__(self, bundle_path: str | Path):
        data = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        self._by_id: dict[str, Technique] = {}
        for obj in data.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ref = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if not ref or not ref.get("external_id"):
                continue
            tactics = tuple(p["phase_name"] for p in obj.get("kill_chain_phases", [])
                            if p.get("kill_chain_name") == "mitre-attack")
            self._by_id[ref["external_id"]] = Technique(
                ref["external_id"], obj.get("name", ""), tactics, ref.get("url", ""),
                (obj.get("description") or "")[:2000],
            )

    def get(self, technique_id: str) -> Technique | None:
        return self._by_id.get(technique_id)

    def all(self) -> list[Technique]:
        return sorted(self._by_id.values(), key=lambda t: t.technique_id)


def load_catalog(stix_path: str = "") -> TechniqueCatalog:
    if stix_path and Path(stix_path).exists():
        return StixCatalog(stix_path)
    return CuratedCatalog()
