"""JWT, passwords, and upload MIME/size/path validation for the A3 docs portal."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from fastapi import HTTPException, status

ALLOWED_MIME = {
    "application/pdf": {".pdf"},
    "text/plain": {".txt"},
    "image/png": {".png"},
}

MAX_UPLOAD_BYTES = 512_000
PBKDF2_ROUNDS = 30_000
JWT_ALG = "HS256"


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ROUNDS)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ROUNDS).hex()
    return hmac.compare_digest(candidate, digest)


def create_token(user_id: int, username: str, role: str, secret: str, hours: int = 8) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=hours)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALG)


def decode_token(token: str, secret: str) -> dict:
    try:
        return jwt.decode(token, secret, algorithms=[JWT_ALG])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid token") from exc


def jwt_secret_from_env() -> str:
    return os.environ.get("JWT_SECRET", "dev-only-change-me")


def validate_upload_meta(filename: str | None, content_type: str | None, data: bytes) -> str:
    """Return a randomised stored basename (uuid + allowed ext). Never returns a user path."""
    if not filename:
        raise HTTPException(status_code=400, detail="invalid filename")
    if ".." in filename or "/" in filename or "\\" in filename or "\x00" in filename or ":" in filename:
        raise HTTPException(status_code=400, detail="invalid filename")
    if Path(filename).name != filename:
        raise HTTPException(status_code=400, detail="invalid filename")
    if not content_type or content_type.split(";")[0].strip() not in ALLOWED_MIME:
        raise HTTPException(status_code=400, detail="disallowed MIME type")
    mime = content_type.split(";")[0].strip()
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_MIME[mime]:
        raise HTTPException(status_code=400, detail="MIME/extension mismatch")
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail="file too large")
    return f"{secrets.token_hex(16)}{ext}"
