from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from app.deps import current_user, get_store, get_upload_root
from app.files import delete_stored
from app.store import Store

router = APIRouter()


class CabinetIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


class CabinetOut(BaseModel):
    id: int
    owner_id: int
    title: str
    created_at: str


def require_owned_cabinet(cabinet_id: int, user: Any, store: Store) -> Any:
    cabinet = store.cabinet_by_id(cabinet_id)
    if cabinet is None:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] != "admin" and cabinet["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return cabinet


@router.get("/cabinets", response_model=list[CabinetOut])
def list_cabinets(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[CabinetOut]:
    owner = None if user["role"] == "admin" else user["id"]
    return [CabinetOut(**dict(row)) for row in store.list_cabinets(owner)]


@router.post("/cabinets", response_model=CabinetOut, status_code=201)
def create_cabinet(
    body: CabinetIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> CabinetOut:
    row = store.create_cabinet(user["id"], body.title)
    return CabinetOut(**dict(row))


@router.get("/cabinets/{cabinet_id}", response_model=CabinetOut)
def get_cabinet(
    cabinet_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> CabinetOut:
    return CabinetOut(**dict(require_owned_cabinet(cabinet_id, user, store)))


@router.put("/cabinets/{cabinet_id}", response_model=CabinetOut)
def update_cabinet(
    cabinet_id: int,
    body: CabinetIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> CabinetOut:
    require_owned_cabinet(cabinet_id, user, store)
    row = store.update_cabinet(cabinet_id, body.title)
    return CabinetOut(**dict(row))


@router.delete("/cabinets/{cabinet_id}", status_code=204)
def delete_cabinet(
    cabinet_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
    upload_root=Depends(get_upload_root),
) -> Response:
    require_owned_cabinet(cabinet_id, user, store)
    for doc in store.list_documents(cabinet_id):
        delete_stored(upload_root, doc["stored_name"])
    store.delete_cabinet(cabinet_id)
    return Response(status_code=204)
