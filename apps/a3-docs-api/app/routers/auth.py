from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from app.deps import current_user, get_store
from app.security import create_token, verify_password
from app.store import Store

router = APIRouter()


class LoginIn(BaseModel):
    username: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserPublic(BaseModel):
    id: int
    username: str
    role: str


@router.post("/auth/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, store: Store = Depends(get_store)) -> TokenOut:
    user = store.user_by_username(body.username)
    if user is None or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
    token = create_token(user["id"], user["username"], user["role"], request.app.state.jwt_secret)
    return TokenOut(access_token=token)


@router.get("/auth/me", response_model=UserPublic)
def me(user: Any = Depends(current_user)) -> UserPublic:
    return UserPublic(id=user["id"], username=user["username"], role=user["role"])
