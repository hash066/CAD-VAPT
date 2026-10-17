from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.deps import current_user, get_store
from app.store import Store

router = APIRouter()


class UserPublic(BaseModel):
    id: int
    username: str
    role: str


@router.get("/admin/roster", response_model=list[UserPublic])
def admin_roster(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[UserPublic]:
    if user["role"] != "manager":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]
