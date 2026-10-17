"""Shared FastAPI dependencies. Routes stay in routers/ (not A1-style main.py handlers)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.security import decode_token
from app.store import Store

bearer = HTTPBearer(auto_error=False)


def get_store(request: Request) -> Store:
    return request.app.state.store


def get_upload_root(request: Request) -> Path:
    return request.app.state.upload_root


def current_user(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
) -> Any:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    secret = request.app.state.jwt_secret
    payload = decode_token(creds.credentials, secret)
    user = get_store(request).user_by_id(int(payload["sub"]))
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="not authenticated")
    return user
