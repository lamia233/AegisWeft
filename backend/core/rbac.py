"""Role-based permissions (workspace-scoped)."""

from __future__ import annotations

ROLES = ("admin", "analyst", "researcher", "viewer")

PERMISSIONS: dict[str, set[str]] = {
    "workspace:read": {"admin", "analyst", "researcher", "viewer"},
    "events:ingest": {"admin", "analyst"},
    "sensors:manage": {"admin"},
    "analysis:run": {"admin", "analyst", "researcher"},
    "copilot:use": {"admin", "analyst", "researcher"},
    "knowledge:write": {"admin", "analyst"},
    "benchmark:write": {"admin", "researcher"},
    "evaluation:run": {"admin", "researcher"},
    "audit:read": {"admin"},
    "users:manage": {"admin"},
    "settings:manage": {"admin"},
    "sensitive:read": {"admin", "analyst"},
    "models:manage": {"admin", "researcher"},
}


def role_has(role: str, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, set())


def permissions_for(role: str) -> list[str]:
    return sorted(p for p, roles in PERMISSIONS.items() if role in roles)
