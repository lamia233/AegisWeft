from __future__ import annotations

import re

_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_URL = re.compile(r"\b(?:https?|ftp|tftp)://\S+", re.IGNORECASE)
_HEX = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
_NUM = re.compile(r"\b\d+\b")


def normalize_command(text: str) -> str:
    """Replace volatile tokens (IPs, URLs, hashes, numbers) with placeholders to reduce overfitting."""
    text = _URL.sub(" <url> ", text)
    text = _IP.sub(" <ip> ", text)
    text = _HEX.sub(" <hex> ", text)
    text = _NUM.sub(" <num> ", text)
    return re.sub(r"\s+", " ", text).strip().lower()
