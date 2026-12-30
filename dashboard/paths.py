"""Local-path guards. Dashboard never fetches URLs."""

from __future__ import annotations

from pathlib import Path


def reject_remote(value: str) -> str:
    text = (value or "").strip()
    lowered = text.lower()
    if lowered.startswith(("http://", "https://", "ftp://", "file://")):
        raise ValueError("local paths only; URLs are not allowed")
    return text


def resolve_local(value: str) -> Path:
    return Path(reject_remote(value)).expanduser().resolve()
