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


class CabinetAdminOut(BaseModel):
    id: int
    owner_id: int
    title: str
    created_at: str


def _require_admin(user: Any) -> None:
    if user["role"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")


@router.get("/admin/users", response_model=list[UserPublic])
def admin_users(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[UserPublic]:
    _require_admin(user)
    return [UserPublic(id=r["id"], username=r["username"], role=r["role"]) for r in store.list_users_public()]


@router.get("/admin/cabinets", response_model=list[CabinetAdminOut])
def admin_cabinets(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[CabinetAdminOut]:
    _require_admin(user)
    return [CabinetAdminOut(**dict(row)) for row in store.list_cabinets(None)]
