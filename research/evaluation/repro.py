"""Reproducibility metadata recorded with every evaluation run."""

from __future__ import annotations

import os
import platform
import subprocess
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOFTWARE_VERSION = "0.2.0"


@lru_cache
def git_commit() -> str | None:
    if os.environ.get("AEGIS_GIT_COMMIT"):
        return os.environ["AEGIS_GIT_COMMIT"]
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=3,  # noqa: S603,S607
                             check=False)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def environment() -> dict:
    return {"software_version": SOFTWARE_VERSION, "git_commit": git_commit(), "python": platform.python_version(),
            "platform": platform.platform(terse=True), "recorded_at": datetime.now(UTC).isoformat()}
