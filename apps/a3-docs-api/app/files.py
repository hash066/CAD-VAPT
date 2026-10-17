"""Disk storage for A3 uploads: always under a dedicated directory, never webroot."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import HTTPException


def default_upload_root() -> Path:
    env = os.environ.get("A3_UPLOAD_ROOT")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[1] / "data" / "uploads"


def ensure_upload_root(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def persist_bytes(upload_root: Path, stored_name: str, data: bytes) -> Path:
    if not stored_name or "/" in stored_name or "\\" in stored_name or ".." in stored_name:
        raise HTTPException(status_code=400, detail="invalid storage name")
    root = upload_root.resolve()
    dest = (root / stored_name).resolve()
    try:
        dest.relative_to(root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid storage path") from exc
    if dest.parent != root:
        raise HTTPException(status_code=400, detail="invalid storage path")
    dest.write_bytes(data)
    return dest


def read_stored(upload_root: Path, stored_name: str) -> bytes:
    root = upload_root.resolve()
    dest = (root / stored_name).resolve()
    try:
        dest.relative_to(root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid storage path") from exc
    if not dest.is_file():
        raise HTTPException(status_code=404, detail="not found")
    return dest.read_bytes()


def delete_stored(upload_root: Path, stored_name: str) -> None:
    root = upload_root.resolve()
    dest = (root / stored_name).resolve()
    try:
        dest.relative_to(root)
    except ValueError:
        return
    if dest.is_file():
        dest.unlink()
